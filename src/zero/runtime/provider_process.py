"""Drop a future Kali provider child below a trusted coordinator identity.

This is a process primitive, not a Codex launcher. The caller must keep the
coordinator's event pipe separate from every process running as the actor UID.
"""
from __future__ import annotations

import asyncio
import os
import signal
from pathlib import Path
from typing import Mapping, Sequence


ACTOR_UID = 10001
ACTOR_GID = 10001
_CAP_SETGID = 1 << 6
_CAP_SETUID = 1 << 7
_COORDINATOR_CAPS = _CAP_SETGID | _CAP_SETUID


class ProviderBoundaryError(RuntimeError):
    """The expected coordinator or provider process identity is absent."""


def _process_status(pid: int) -> dict[str, str]:
    try:
        lines = Path(f"/proc/{pid}/status").read_text().splitlines()
        return dict(line.split(":", 1) for line in lines if ":" in line)
    except OSError as exc:
        raise ProviderBoundaryError("cannot inspect process identity") from exc


def require_coordinator_profile() -> None:
    """Require the narrow root profile needed solely to drop provider UID/GID."""
    if os.geteuid() != 0 or os.getegid() != 0:
        raise ProviderBoundaryError("provider coordinator must be root")
    status = _process_status(os.getpid())
    try:
        caps = (int(status["CapEff"].strip(), 16),
                int(status["CapPrm"].strip(), 16),
                int(status["CapBnd"].strip(), 16))
        no_new_privileges = int(status["NoNewPrivs"].strip())
    except (KeyError, ValueError) as exc:
        raise ProviderBoundaryError("coordinator capability profile is unavailable") from exc
    if caps != (_COORDINATOR_CAPS,) * 3 or no_new_privileges != 1:
        raise ProviderBoundaryError("coordinator capability profile is not restricted")


def _verify_provider(pid: int) -> None:
    status = _process_status(pid)
    try:
        uids = [int(value) for value in status["Uid"].split()]
        gids = [int(value) for value in status["Gid"].split()]
        caps = [int(status[name].strip(), 16) for name in ("CapEff", "CapPrm", "CapAmb")]
        no_new_privileges = int(status["NoNewPrivs"].strip())
    except (KeyError, ValueError) as exc:
        raise ProviderBoundaryError("provider identity is unavailable") from exc
    if (uids != [ACTOR_UID] * 4 or gids != [ACTOR_GID] * 4
            or caps != [0, 0, 0] or no_new_privileges != 1):
        raise ProviderBoundaryError("provider retained coordinator identity or capabilities")


async def _signal_as_actor(group: int, signum: signal.Signals) -> None:
    # With only CAP_SETUID/CAP_SETGID, root cannot signal a different UID.
    # A short fixed helper drops to the actor UID and signals that process group.
    script = (
        "import os,signal,sys\n"
        "try: os.killpg(int(sys.argv[1]), int(sys.argv[2]))\n"
        "except ProcessLookupError: pass\n"
    )
    helper = await asyncio.create_subprocess_exec(
        "/usr/bin/python3", "-I", "-c", script, str(group), str(int(signum)),
        user=ACTOR_UID, group=ACTOR_GID,
        env={"PATH": "/usr/bin:/bin", "PYTHONNOUSERSITE": "1"},
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    if await helper.wait():
        raise ProviderBoundaryError("could not signal provider process group")


async def _group_exists_as_actor(group: int) -> bool:
    script = (
        "import os,sys\n"
        "try: os.killpg(int(sys.argv[1]), 0); print('yes')\n"
        "except ProcessLookupError: print('no')\n"
    )
    helper = await asyncio.create_subprocess_exec(
        "/usr/bin/python3", "-I", "-c", script, str(group),
        user=ACTOR_UID, group=ACTOR_GID,
        env={"PATH": "/usr/bin:/bin", "PYTHONNOUSERSITE": "1"},
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    output, _ = await helper.communicate()
    if helper.returncode or output not in {b"yes\n", b"no\n"}:
        raise ProviderBoundaryError("cannot inspect provider process group")
    return output == b"yes\n"


async def _wait_group_gone(group: int, timeout: float) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout
    while await _group_exists_as_actor(group):
        if asyncio.get_running_loop().time() >= deadline:
            return False
        await asyncio.sleep(0.05)
    return True


class ProviderProcess:
    """A child whose identity was checked before returning it to the coordinator."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process

    async def aclose(self, *, timeout: float = 3) -> None:
        # The leader may already have exited while a tool remains in its
        # process group. Always signal the group, even after wait() reaps it.
        await _signal_as_actor(self.process.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(self.process.wait(), timeout)
        except TimeoutError:
            pass
        if not await _wait_group_gone(self.process.pid, timeout):
            # A descendant can ignore SIGTERM even after its leader exits.
            await _signal_as_actor(self.process.pid, signal.SIGKILL)
        try:
            await asyncio.wait_for(self.process.wait(), timeout)
        except TimeoutError as exc:
            raise ProviderBoundaryError("provider did not stop after SIGKILL") from exc
        if not await _wait_group_gone(self.process.pid, timeout):
            raise ProviderBoundaryError("provider process group remains after SIGKILL")


async def spawn_provider_process(
    argv: Sequence[str], *, cwd: Path, env: Mapping[str, str],
    limit: int = 64 * 1024,
) -> ProviderProcess:
    """Spawn one provider as UID/GID 10001, or reap it and fail.

    The coordinator must run in a networkless, read-only container with
    no-new-privileges and only CAP_SETUID/CAP_SETGID. The process is given a new
    session so teardown can signal its original process group.
    """
    require_coordinator_profile()
    if not argv or any(not isinstance(part, str) or not part for part in argv):
        raise ProviderBoundaryError("provider command must be a nonempty argument list")
    process = await asyncio.create_subprocess_exec(
        *argv, cwd=cwd, env=dict(env), user=ACTOR_UID, group=ACTOR_GID,
        start_new_session=True, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        limit=limit,
    )
    child = ProviderProcess(process)
    try:
        _verify_provider(process.pid)
    except Exception:
        await child.aclose()
        raise
    return child
