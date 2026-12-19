"""Synthetic Docker proof for an untrusted process crossing a runtime stdio fd."""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import uuid

import pytest


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not _image_exists(),
        reason=f"{IMAGE} image not built — run `docker build -t {IMAGE} -f docker/Dockerfile .`",
    ),
]


async def _run(*args: str) -> tuple[int, str, str]:
    process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), 30)
    return process.returncode or 0, stdout.decode(), stderr.decode()


@pytest.mark.parametrize(
    ("coordinator_uid", "other_uid"),
    [("10001:10001", "10002:10002"), ("10002:10002", "10001:10001")],
)
async def test_other_uid_cannot_write_runtime_docker_exec_stdout(
    coordinator_uid: str, other_uid: str,
):
    """A Docker exec stdio channel is protected only when actors use distinct UIDs."""
    name = f"zero-stdio-{uuid.uuid4().hex[:8]}"
    rc, _out, err = await _run(
        "docker", "run", "-d", "--rm", "--name", name,
        "--network", "none", "--entrypoint", "/bin/sh", IMAGE, "-c", "sleep 60",
    )
    assert rc == 0, err
    coordinator = None
    try:
        coordinator = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", coordinator_uid, name,
            "python3", "-u", "-c",
            "import os,sys; print(os.getpid(),flush=True); sys.stdin.readline(); print('DONE')",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert coordinator.stdout is not None
        pid_line = await asyncio.wait_for(coordinator.stdout.readline(), 10)
        pid = int(pid_line)
        probe = (
            "import os,sys; "
            "p=f'/proc/{sys.argv[1]}/fd/1'; "
            "\ntry:\n fd=os.open(p,os.O_WRONLY); os.write(fd,b'FORGED\\n'); print('wrote')"
            "\nexcept OSError: print('denied')"
        )
        rc, out, err = await _run(
            "docker", "exec", "--user", other_uid, name,
            "python3", "-c", probe, str(pid),
        )
        assert rc == 0, err
        assert out.strip() == "denied"
        # The same UID can open the stream, proving that DAC separation is the
        # useful boundary, rather than Docker exec somehow hiding the fd.
        rc, out, err = await _run(
            "docker", "exec", "--user", coordinator_uid, name,
            "python3", "-c", probe, str(pid),
        )
        assert rc == 0, err
        assert out.strip() == "wrote"
        assert await asyncio.wait_for(coordinator.stdout.readline(), 10) == b"FORGED\n"
    finally:
        if coordinator is not None and coordinator.returncode is None:
            if coordinator.stdin is not None:
                coordinator.stdin.write(b"\n")
                await coordinator.stdin.drain()
            await asyncio.wait_for(coordinator.wait(), 10)
        await _run("docker", "rm", "-f", name)
