"""Probe the proposed provider/agent identity boundary with synthetic secrets.

Run: uv run pytest -m native_feasibility -q tests/feasibility/test_native_identity.py
This tests Linux process permissions, not the unfinished Kali runtime wiring.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


IMAGE = "node:24-bookworm-slim"
PROBE = Path(__file__).with_name("native_identity_probe.js")


@pytest.mark.docker
@pytest.mark.native_feasibility
def test_same_identity_exposes_auth_environment_and_event_socket():
    if shutil.which("docker") is None:
        pytest.skip("Docker is unavailable")
    available = subprocess.run(["docker", "images", "-q", IMAGE], capture_output=True, text=True)
    if available.returncode or not available.stdout.strip():
        pytest.skip(f"{IMAGE} is absent; pull it before running the feasibility probe")

    run = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
         "--mount", f"type=bind,src={PROBE},dst=/probe.js,readonly", "--entrypoint", "node",
         IMAGE, "/probe.js"],
        capture_output=True, text=True, timeout=30,
    )
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["sameIdentity"] == {
        "file": True, "fileWrite": True, "env": True, "socket": True,
    }
    assert result["separateIdentity"] == {
        "file": False, "fileWrite": False, "env": False, "socket": False,
    }
    assert result["forgedEventReceived"] is True
