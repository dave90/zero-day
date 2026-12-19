"""Opt-in text-only Codex turn through the networkless candidate egress seam."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


pytestmark = [pytest.mark.docker, pytest.mark.live, pytest.mark.live_codex]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
SCRIPT = Path(__file__).with_name("native_codex_adapter_smoke.py")
PROXY = "http://127.0.0.1:18080"
BRIEF = (
    "# Synthetic scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],'
    '"exclude":["http://host.docker.internal:9090"]}\n```\n'
)


def test_codex_text_turn_can_use_host_provider_connect_without_target_route(tmp_path: Path):
    source = Path.home() / ".codex" / "auth.json"
    if not source.is_file():
        pytest.skip("host Codex login unavailable")
    if shutil.which("docker") is None:
        pytest.skip("Docker unavailable")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"build candidate Kali image as {IMAGE} first")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(BRIEF)
    frozen = freeze_pentest_md(engagement, tmp_path / "scope")
    auth_home = tmp_path / "codex-home"
    auth_home.mkdir(mode=0o700)
    auth = auth_home / "auth.json"
    shutil.copyfile(source, auth)
    auth.chmod(0o600)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    name = f"zero-codex-egress-{uuid.uuid4().hex[:8]}"
    observations: list[tuple[str, str, bool]] = []
    gateway = ScopeGateway(
        frozen,
        {Origin("http", "host.docker.internal", 8080): GatewayEndpoint("127.0.0.1", 8080)},
        {Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
         Origin("https", "api.openai.com", 443): GatewayEndpoint("api.openai.com", 443)},
        observer=lambda method, target, allowed: observations.append((method, target, allowed)),
    )
    try:
        with gateway:
            started = subprocess.run([
                "docker", "run", "-d", "--rm", "--init", "--name", name,
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--tmpfs", "/tmp:rw,uid=10001,gid=10001,size=1g",
                "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
                "--mount", f"type=bind,src={auth_home},dst=/codex-home",
                "--mount", f"type=bind,src={work},dst=/work",
                "--mount", f"type=bind,src={SCRIPT},dst=/probe.py,readonly",
                "--entrypoint", "sh", IMAGE, "-c", "sleep 180",
            ], capture_output=True, text=True, timeout=30)
            assert started.returncode == 0, f"Kali start exited {started.returncode}"
            try:
                with DockerExecEgressRelay(name, gateway):
                    result = subprocess.run([
                        "docker", "exec", "--user", "10001:10001", "-w", "/work",
                        "-e", "CODEX_HOME=/codex-home", "-e", "HOME=/home/zero-browser",
                        "-e", f"HTTPS_PROXY={PROXY}", "-e", f"HTTP_PROXY={PROXY}",
                        "-e", f"ALL_PROXY={PROXY}", "-e", "NO_PROXY=",
                        name, "python3", "/probe.py",
                    ], capture_output=True, text=True, timeout=150)
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)
    finally:
        auth.unlink(missing_ok=True)
    assert result.returncode == 0, (
        f"Codex text probe exited {result.returncode}; provider route decisions: "
        f"{[(method, target, allowed) for method, target, allowed in observations]}"
    )
    details = json.loads(result.stdout)
    assert details["terminal"] == "turn_completed", details
    assert "text_completed" in details["kinds"], details
    assert not any(kind.startswith("tool_") for kind in details["kinds"]), details
    assert any(method == "CONNECT" and allowed for method, _target, allowed in observations)
    assert not any(target.endswith(":9090") and allowed for _method, target, allowed in observations)
