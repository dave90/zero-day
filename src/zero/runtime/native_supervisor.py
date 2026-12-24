"""Host-owned Docker launcher for one Kali-resident actor session.

This entry point is separate from CLI and Studio. Docker failures never start
an agent on the host.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Callable

from zero.container.native_layout import NativeLayout, _validate_layout
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostCommand, HostEvent
from zero.runtime.stdio_collector import RuntimeStdioCollector


class NativeSessionError(RuntimeError):
    """The Docker actor or its ordered event stream stopped."""


class NativeSessionTimeout(NativeSessionError):
    """The actor remains active, but its expected event exceeded the host wait."""


async def _docker(*args: str, timeout: float = 30) -> int:
    process = await asyncio.create_subprocess_exec(
        "docker", *args, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await asyncio.wait_for(process.wait(), timeout)
    except TimeoutError:
        process.kill()
        await process.wait()
        raise NativeSessionError("Docker command timed out") from None
    return process.returncode or 0


class NativeSessionSupervisor:
    """Persist host commands and runtime observations for a single actor.

    This slice launches the deterministic, no-token AgentSession only. The
    worker has a Codex adapter, but scope and egress controls are not wired.
    """

    def __init__(self, journal: RuntimeJournal, layout: NativeLayout, *, image: str,
                 session_id: str, run_id: str, actor_id: str) -> None:
        _validate_layout(layout)
        if journal.path.resolve().is_relative_to(layout.run_root):
            raise ValueError("host journal must be outside the native run directory")
        self.journal = journal
        self.layout = layout
        self.image = image
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.name = f"zero-native-{uuid.uuid4().hex[:12]}"
        self._container_started = False
        self._started = False
        self._process: asyncio.subprocess.Process | None = None
        self._collector_task: asyncio.Task[int] | None = None
        self._write_lock = asyncio.Lock()
        self._used_turns: set[str] = set()
        self._active_turn: str | None = None
        self._cancel_requested: set[str] = set()
        self.turn_wait_credit: Callable[[str], float] | None = None

    async def start(self, *, timeout: float = 30) -> None:
        if self._started or self._container_started:
            raise NativeSessionError("native session already started")
        if self.journal.events_after(self.session_id) or self.journal.pending_commands(
            self.session_id
        ):
            raise NativeSessionError("session ID already has journal state")
        layout = self.layout
        args = [
            "run", "-d", "--name", self.name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", "10002:10002",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
            "--mount", f"type=bind,src={layout.work_dir},dst=/work",
            "--mount", f"type=bind,src={layout.evidence_dir},dst=/evidence",
            "--mount", f"type=bind,src={layout.scope.snapshot_path},dst=/work/pentest.md,readonly",
            "-w", "/work", "--entrypoint", "/bin/sh", self.image,
            "-c", "sleep infinity",
        ]
        try:
            if await _docker(*args, timeout=timeout):
                raise NativeSessionError("Docker could not start the native container")
            self._container_started = True
            self._process = await asyncio.create_subprocess_exec(
                "docker", "exec", "-i", "--user", "10002:10002", self.name,
                "python3", "-u", "-m", "zero.runtime.native_worker",
                "--session-id", self.session_id, "--run-id", self.run_id,
                "--actor-id", self.actor_id, "--backend", "scripted",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            assert self._process.stdin is not None and self._process.stdout is not None
            collector = RuntimeStdioCollector(
                self.journal, session_id=self.session_id, run_id=self.run_id,
                write_lock=self._write_lock,
            )
            self._collector_task = asyncio.create_task(
                collector.collect(self._process.stdout, self._process.stdin),
            )
            await self._wait_for("actor_started", None, timeout=timeout)
            self.journal.append_host(HostEvent(
                session_id=self.session_id, run_id=self.run_id,
                event_id=uuid.uuid4().hex, origin="supervisor", actor_id=self.actor_id,
                kind="session_started", payload={"container": self.name},
            ))
            self._started = True
        except BaseException:
            await self._teardown()
            raise

    async def start_turn(self, prompt: str, *, turn_id: str,
                         scripted_wait_seconds: float = 0.2,
                         replay_last: bool = False) -> HostCommand:
        """Persist and deliver a turn; test options exercise delay and replay."""
        if not self._started:
            raise NativeSessionError("native session is not running")
        if self._active_turn is not None:
            raise NativeSessionError("another actor turn is active")
        if turn_id in self._used_turns:
            raise NativeSessionError("turn ID was already used")
        command = HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=uuid.uuid4().hex, kind="start_turn", actor_id=self.actor_id,
            turn_id=turn_id,
            payload={"prompt": prompt, "_test_wait_seconds": scripted_wait_seconds,
                     "_test_replay_last": replay_last},
        )
        self._used_turns.add(turn_id)
        self._active_turn = turn_id
        await self._deliver(command)
        return command

    async def cancel_turn(self, turn_id: str) -> HostCommand:
        if not self._started:
            raise NativeSessionError("native session is not running")
        if self._active_turn != turn_id:
            raise NativeSessionError("turn is not active")
        if turn_id in self._cancel_requested:
            raise NativeSessionError("turn cancellation already requested")
        if any(row["origin"] == "runtime" and row["event"]["kind"] == "actor_finished"
               and row["event"]["turn_id"] == turn_id
               for row in self.journal.events_after(self.session_id)):
            raise NativeSessionError("turn already finished")
        command = HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=uuid.uuid4().hex, kind="cancel_turn", actor_id=self.actor_id,
            turn_id=turn_id,
        )
        self._cancel_requested.add(turn_id)
        await self._deliver(command)
        return command

    async def wait_turn(self, turn_id: str, *, timeout: float = 30) -> dict:
        if turn_id not in self._used_turns:
            raise NativeSessionError("unknown turn ID")
        if self._active_turn != turn_id:
            raise NativeSessionError("turn is not active")
        event = await self._wait_for("actor_finished", turn_id, timeout=timeout)
        self._active_turn = None
        return event

    async def _deliver(self, command: HostCommand) -> None:
        self.journal.submit_command(command)
        process = self._process
        if process is None or process.returncode is not None or process.stdin is None:
            raise NativeSessionError("native worker is unavailable")
        frame = {"type": "host_command", "command": command.to_dict()}
        async with self._write_lock:
            process.stdin.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n")
            try:
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError) as exc:
                raise NativeSessionError("native worker command pipe closed") from exc

    async def _wait_for(self, kind: str, turn_id: str | None, *, timeout: float) -> dict:
        credit = self.turn_wait_credit if kind == "actor_finished" and turn_id is not None else None
        started = asyncio.get_running_loop().time()
        initial_credit = credit(turn_id) if credit is not None else 0.0

        async def find() -> dict:
            position = 0
            while True:
                for row in self.journal.events_after(self.session_id, position):
                    position = row["position"]
                    event = row["event"]
                    if (row["origin"] == "runtime" and event["kind"] == kind
                            and event["actor_id"] == self.actor_id
                            and event["turn_id"] == turn_id):
                        return event
                if self._collector_task is not None and self._collector_task.done():
                    try:
                        await self._collector_task
                    except Exception as exc:  # noqa: BLE001
                        raise NativeSessionError("native event collector failed") from exc
                    raise NativeSessionError("native event stream closed")
                if credit is not None:
                    # Credit is host-owned actual blocked time, never the
                    # model-requested wait duration. Keep observing terminals
                    # and collector failures even while this clock is paused.
                    elapsed = asyncio.get_running_loop().time() - started
                    credited = max(0.0, credit(turn_id) - initial_credit)
                    if elapsed - credited >= timeout:
                        raise NativeSessionTimeout(f"timed out waiting for {kind}")
                await asyncio.sleep(0.02)
        try:
            return await find() if credit is not None else await asyncio.wait_for(find(), timeout)
        except TimeoutError as exc:
            raise NativeSessionTimeout(f"timed out waiting for {kind}") from exc

    async def close(self) -> None:
        interrupted_turn = None
        if self._started and self._active_turn is not None:
            turn_id = self._active_turn
            try:
                await self.cancel_turn(turn_id)
            except NativeSessionError:
                pass
            try:
                await self.wait_turn(turn_id, timeout=3)
            except NativeSessionError:
                interrupted_turn = turn_id
        if self._started and self._process is not None and self._process.returncode is None:
            try:
                await self._deliver(HostCommand(
                    session_id=self.session_id, run_id=self.run_id,
                    command_id=uuid.uuid4().hex, kind="stop_session", actor_id=self.actor_id,
                ))
                await asyncio.wait_for(self._process.wait(), 5)
            except (NativeSessionError, TimeoutError):
                pass
        await self._teardown()
        if self._started:
            if interrupted_turn is not None:
                self.journal.append_host(HostEvent(
                    session_id=self.session_id, run_id=self.run_id,
                    event_id=uuid.uuid4().hex, origin="supervisor", actor_id=self.actor_id,
                    kind="runtime_interrupted", turn_id=interrupted_turn,
                    payload={"reason": "worker stopped before terminal event"},
                ))
            self.journal.append_host(HostEvent(
                session_id=self.session_id, run_id=self.run_id,
                event_id=uuid.uuid4().hex, origin="supervisor", actor_id=self.actor_id,
                kind="session_closed", payload={},
            ))
            self._started = False

    async def _teardown(self) -> None:
        if self._container_started:
            if await _docker("rm", "-f", self.name):
                # Keep the container/session live in host state so a caller can
                # retry removal. Closing the journal now would claim a stop we
                # have not observed.
                raise NativeSessionError("Docker could not remove the native container")
            self._container_started = False
        if self._process is not None and self._process.returncode is None:
            try:
                await asyncio.wait_for(self._process.wait(), 5)
            except TimeoutError:
                self._process.kill()
                await self._process.wait()
        if self._collector_task is not None:
            if not self._collector_task.done():
                self._collector_task.cancel()
            try:
                await self._collector_task
            except (asyncio.CancelledError, Exception):
                pass
