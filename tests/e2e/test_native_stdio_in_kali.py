"""A container runtime event reaches the host journal without a published port."""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.stdio_collector import RuntimeStdioCollector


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


async def _run(*argv: str) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), 30)
    return proc.returncode or 0, stdout, stderr


async def test_docker_exec_stdio_event_is_persisted_before_ack(tmp_path: Path):
    name = f"zero-collector-{uuid.uuid4().hex[:8]}"
    rc, _out, err = await _run(
        "docker", "run", "-d", "--rm", "--name", name,
        "--network", "none", "--entrypoint", "/bin/sh", IMAGE, "-c", "sleep 60",
    )
    assert rc == 0, err.decode()
    script = (
        "import json,sys\n"
        "event={'session_id':'s','run_id':'r','event_id':'e1','sequence':1,"
        "'actor_id':'lead','kind':'actor_started'}\n"
        "print(json.dumps({'type':'runtime_event','event':event}),flush=True)\n"
        "ack=json.loads(sys.stdin.readline())\n"
        "sys.exit(0 if ack == {'type':'ack','schema_version':1,'session_id':'s',"
        "'run_id':'r','sequence':1} else 21)\n"
    )
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", "10001:10001", name,
            "python3", "-u", "-c", script,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert process.stdin is not None and process.stdout is not None
        with RuntimeJournal(tmp_path / "host-only" / "events.sqlite3") as journal:
            collector = RuntimeStdioCollector(journal, session_id="s", run_id="r")
            assert await asyncio.wait_for(
                collector.collect(process.stdout, process.stdin), 15,
            ) == 1
            assert len(journal.events_after("s")) == 1
        assert await asyncio.wait_for(process.wait(), 10) == 0
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        await _run("docker", "rm", "-f", name)
