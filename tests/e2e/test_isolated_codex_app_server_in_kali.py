"""No-token Kali check for the isolated Codex app-server process boundary."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(), reason=f"Build {IMAGE} for isolated Codex proof"),
]


_PROBE = r'''
import asyncio,json,os
from pathlib import Path
from zero.llm.codex_app_server import CodexStdioTransport

async def main():
    env={**os.environ,'HOME':'/tmp','CODEX_HOME':'/tmp','NO_COLOR':'1'}
    transport=await CodexStdioTransport.start(
        Path('/tmp'),env=env,timeout=15,enable_hooks=True,isolated_provider=True,
    )
    pid=transport.process.pid
    try:
        response=await transport.request('initialize',{'clientInfo':{
            'name':'zero-isolated-probe','version':'0',
        }})
        assert isinstance(response,dict)
        await transport.notify('initialized',{})
    finally:
        await transport.aclose()
    print(json.dumps({'initialized':True,'reaped':transport.process.returncode is not None,
                      'pid_gone':not Path(f'/proc/{pid}').exists()}),flush=True)

asyncio.run(main())
'''


def test_isolated_codex_initializes_and_reaps_without_auth_or_model_turn():
    result = subprocess.run([
        "docker", "run", "--rm", "--init", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
        "--security-opt", "no-new-privileges", "--user", "0:0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
        "--entrypoint", "/usr/bin/python3", IMAGE, "-u", "-c", _PROBE,
    ], capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip()) == {
        "initialized": True, "reaped": True, "pid_gone": True,
    }
