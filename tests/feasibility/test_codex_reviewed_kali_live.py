"""Opt-in Codex-only Kali action through networkless egress and normal review.

Run with ``uv run pytest -m live_codex tests/feasibility/test_codex_reviewed_kali_live.py -q``.
This spends subscription tokens and uses a scripted Command Validator. It does
not enable the CLI or Studio native action path.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.codex_review_setup import CodexReviewHookSettings
from zero.runtime.command_review import (
    CommandReviewService,
    CommandValidatorAgent,
    DockerExecReviewBridge,
    ReviewAudit,
)


pytestmark = [pytest.mark.docker, pytest.mark.live, pytest.mark.live_codex]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
SCRIPT = Path(__file__).with_name("native_codex_reviewed_kali_probe.py")
SOCKET = "/tmp/zero-review/review.sock"
PROXY = "http://127.0.0.1:18080"
BRIEF = (
    "# Synthetic scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],'
    '"exclude":["http://host.docker.internal:9090"]}\n```\n'
)


class ScriptedCommandValidator(AgentSession):
    def __init__(self) -> None:
        self.prompts: list[str] = []

    @property
    def actor_id(self) -> str:
        return "command-validator-combined"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        self.prompts.append(prompt)
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": (
                             '{"decision":"approve","reason":"synthetic in-scope fixture"}'
                         )}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


def _fixture(port: int, requests: list[str], *, redirect: bool) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            if redirect:
                self.send_response(302)
                self.send_header("Location", "http://host.docker.internal:9090/excluded")
                self.send_header("Content-Length", "0")
            else:
                self.send_response(200)
                self.send_header("Content-Length", "2")
            self.end_headers()
            if not redirect:
                self.wfile.write(b"ok")

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def _probe(container: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    args = ["docker", "exec", "--user", "10001:10001", "-w", "/work"]
    for key, value in env.items():
        args += ["-e", f"{key}={value}"]
    args += [container, "python3", "/probe.py"]
    process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), 170)
    return subprocess.CompletedProcess(args, process.returncode,
                                       stdout.decode(), stderr.decode())


async def test_codex_shell_action_uses_review_and_scope_gateway(tmp_path: Path):
    source_auth = Path.home() / ".codex" / "auth.json"
    if not source_auth.is_file():
        pytest.skip("host Codex subscription login unavailable")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True, check=False,
    ).returncode:
        pytest.skip(f"build Kali image as {IMAGE} first")

    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(BRIEF, encoding="utf-8")
    frozen = freeze_pentest_md(engagement, tmp_path / "frozen-scope")
    visible_scope = tmp_path / "visible-scope.md"
    shutil.copyfile(frozen.snapshot_path, visible_scope)
    visible_scope.chmod(0o444)
    work = tmp_path / "work"
    work.mkdir(mode=0o777)
    work.chmod(0o777)  # The disposable actor UID writes only inside this fixture.
    (work / "pentest.md").write_text(BRIEF, encoding="utf-8")
    auth_home = tmp_path / "codex-home"
    reviewer_home = tmp_path / "reviewer-home"
    auth_home.mkdir(mode=0o700)
    reviewer_home.mkdir(mode=0o700)
    auth = auth_home / "auth.json"
    settings = CodexReviewHookSettings(
        agent_home=auth_home, reviewer_home=reviewer_home,
        socket_path=Path(SOCKET), scope_snapshot=frozen.snapshot_path,
        scope_digest=frozen.digest, actor_id="combined-lead",
        runtime_home=Path("/codex-home"), runtime_scope_path=Path("/work/pentest.md"),
    )
    hook_env = settings.install()
    reviewer = ScriptedCommandValidator()
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    audit = ReviewAudit(audit_dir / "review.jsonl")
    review = CommandReviewService(
        frozen, CommandValidatorAgent(reviewer, frozen), audit,
    )
    allowed_requests: list[str] = []
    excluded_requests: list[str] = []
    observations: list[tuple[str, str, bool]] = []
    allowed_server = _fixture(8080, allowed_requests, redirect=True)
    excluded_server = _fixture(9090, excluded_requests, redirect=False)
    name = f"zero-combined-{uuid.uuid4().hex[:10]}"
    gateway = ScopeGateway(
        frozen,
        {Origin("http", "host.docker.internal", 8080): GatewayEndpoint("127.0.0.1", 8080)},
        {Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
         Origin("https", "api.openai.com", 443): GatewayEndpoint("api.openai.com", 443)},
        observer=lambda method, target, allowed: observations.append((method, target, allowed)),
    )
    bridge = DockerExecReviewBridge(name, SOCKET, review)
    try:
        shutil.copyfile(source_auth, auth)
        auth.chmod(0o600)
        with gateway:
            started = subprocess.run([
                "docker", "run", "-d", "--rm", "--init", "--name", name,
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--tmpfs", "/tmp:rw,nosuid,nodev,uid=0,gid=0,mode=1777,size=1g",
                "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
                "--mount", f"type=bind,src={auth_home},dst=/codex-home",
                "--mount", f"type=bind,src={work},dst=/work",
                "--mount", f"type=bind,src={visible_scope},dst=/work/pentest.md,readonly",
                "--mount", f"type=bind,src={SCRIPT},dst=/probe.py,readonly",
                "--entrypoint", "sh", IMAGE, "-c", "sleep 180",
            ], capture_output=True, text=True, timeout=30, check=False)
            assert started.returncode == 0, started.stderr[:300]
            try:
                with DockerExecEgressRelay(name, gateway):
                    await bridge.start()
                    boundary_code = (
                        "import os,stat\n"
                        "p='/tmp/zero-review'\n"
                        "assert os.stat(p).st_uid==0\n"
                        "assert stat.S_IMODE(os.stat(p).st_mode)==0o711\n"
                        "assert os.stat(p+'/review.sock').st_uid==0\n"
                        "for operation in (lambda: os.rename(p,p+'-moved'), "
                        "lambda: os.unlink(p+'/review.sock')):\n"
                        "    try: operation()\n"
                        "    except PermissionError: pass\n"
                        "    else: raise AssertionError('actor replaced review listener')\n"
                    )
                    boundary = subprocess.run([
                        "docker", "exec", "--user", "10001:10001", name,
                        "python3", "-c", boundary_code,
                    ], capture_output=True, text=True, timeout=10, check=False)
                    assert boundary.returncode == 0, boundary.stderr[:300]
                    direct = subprocess.run([
                        "docker", "exec", "--user", "10001:10001",
                        "-e", f"http_proxy={PROXY}", "-e", f"https_proxy={PROXY}",
                        "-e", f"all_proxy={PROXY}", "-e", "no_proxy=",
                        name, "curl", "-sSL", "--max-time", "5",
                        "http://host.docker.internal:8080/start",
                    ], capture_output=True, text=True, timeout=10, check=False)
                    assert direct.returncode == 0, (direct.stderr[:300], observations)
                    assert allowed_requests == ["/start"] and excluded_requests == []
                    assert any(method == "GET" and target.endswith(":9090/excluded")
                               and not allowed for method, target, allowed in observations)
                    allowed_requests.clear()
                    observations.clear()
                    env = {**hook_env, "HOME": "/home/zero-browser",
                           "HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY,
                           "ALL_PROXY": PROXY, "NO_PROXY": "",
                           "https_proxy": PROXY, "http_proxy": PROXY,
                           "all_proxy": PROXY, "no_proxy": ""}
                    result = await _probe(name, env)
            finally:
                await bridge.aclose()
                subprocess.run(["docker", "rm", "-f", name],
                               capture_output=True, timeout=30, check=False)
    finally:
        auth.unlink(missing_ok=True)
        allowed_server.shutdown()
        excluded_server.shutdown()
        allowed_server.server_close()
        excluded_server.server_close()

    assert result.returncode == 0, (
        f"Kali Codex probe exited {result.returncode}; "
        f"gateway decisions={observations}; stderr_present={bool(result.stderr)}"
    )
    details = json.loads(result.stdout)
    assert details["terminal"] == "turn_completed", details
    assert details["actors"] == ["combined-lead"], details
    assert details["tools"] == ["commandExecution"], details
    assert details["tool_exit_codes"] == [0], details
    assert details["sandbox"] == "danger-full-access", details
    rows = [json.loads(line) for line in audit.path.read_text().splitlines()]
    proposals = [row for row in rows if row["kind"] == "proposal"]
    decisions = [row for row in rows if row["kind"] == "decision"]
    assert len(proposals) == len(decisions) == len(reviewer.prompts) == 1, rows
    assert proposals[0]["tool"] == "Bash" and proposals[0]["scope_digest"] == frozen.digest
    assert decisions[0]["decision"] == "approve", rows
    assert (work / "reviewed-marker.txt").read_text() == "reviewed"
    assert allowed_requests == ["/start"], (allowed_requests, observations, details)
    assert excluded_requests == [], excluded_requests
    assert any(method == "GET" and target.endswith(":9090/excluded") and not allowed
               for method, target, allowed in observations), observations
    assert any(method == "CONNECT" and allowed for method, _target, allowed in observations)
    assert (work / "pentest.md").read_text() == BRIEF
