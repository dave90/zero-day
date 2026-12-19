"""Opt-in Codex adapter smoke in the candidate Kali image.

Run: uv run pytest -m live_codex tests/feasibility/test_codex_agent_session_kali_live.py -q
This is a text-only event check, not an action, scope, or credential isolation gate.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


pytestmark = [pytest.mark.docker, pytest.mark.live, pytest.mark.live_codex]
IMAGE = "zero-native-browser:candidate"
SCRIPT = Path(__file__).with_name("native_codex_adapter_smoke.py")
PACKAGE = Path(__file__).resolve().parents[2] / "src" / "zero"


def test_codex_agent_session_streams_in_candidate_kali(tmp_path: Path):
    if shutil.which("docker") is None:
        pytest.skip("Docker is unavailable")
    source_auth = Path.home() / ".codex" / "auth.json"
    if not source_auth.is_file():
        pytest.skip("Host Codex auth.json is unavailable")
    image = os.environ.get("ZERO_NATIVE_CANDIDATE_IMAGE", IMAGE)
    available = subprocess.run(["docker", "image", "inspect", image],
                               capture_output=True, text=True)
    if available.returncode:
        pytest.skip(f"Build the candidate Kali image as {image} first")

    home = tmp_path / "codex-home"
    home.mkdir(mode=0o700)
    auth = home / "auth.json"
    shutil.copyfile(source_auth, auth)
    auth.chmod(0o600)
    try:
        result = subprocess.run([
            "docker", "run", "--rm", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev",
            "--entrypoint", "python3", "--mount",
            f"type=bind,src={PACKAGE},dst=/opt/zero/zero,readonly",
            "--mount", f"type=bind,src={SCRIPT},dst=/probe.py,readonly",
            "--mount", f"type=bind,src={home},dst=/codex-home",
            "--mount", f"type=bind,src={tmp_path},dst=/work",
            "-e", "CODEX_HOME=/codex-home", "-e", "PYTHONPATH=/opt/zero",
            "-w", "/work", image, "/probe.py",
        ], capture_output=True, text=True, timeout=180)
    finally:
        auth.unlink(missing_ok=True)
    assert result.returncode == 0, f"candidate Kali adapter exited {result.returncode}"
    details = json.loads(result.stdout)
    assert details["terminal"] == "turn_completed", details
    assert "text_completed" in details["kinds"], details
    assert not any(kind.startswith("tool_") for kind in details["kinds"]), details
    assert details["actors"] == ["kali-smoke-actor"]
    assert details["turns"] == ["kali-smoke-turn"]
    assert details["provider_turn_count"] == 1
