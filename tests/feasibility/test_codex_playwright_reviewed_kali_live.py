"""Opt-in Codex Playwright action through host review and networkless Kali egress.

Run with ``uv run pytest -m live_codex tests/feasibility/test_codex_playwright_reviewed_kali_live.py -q``.
This spends Codex subscription tokens. The Command Validator is scripted, and
this proves only the normal hook path, not hook crash or timeout enforcement.
It does not switch the CLI or Studio to the native path.
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import subprocess
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.browser import browser_mcp_command, browser_paths
from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.codex_review_setup import CodexReviewHookSettings
from zero.runtime.command_review import (
    CommandReviewService,
    CommandValidatorAgent,
    DockerExecReviewBridge,
    JournalReviewBinding,
    ReviewAudit,
)
from zero.runtime.journal import RuntimeJournal


pytestmark = [pytest.mark.docker, pytest.mark.live, pytest.mark.live_codex]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
SCRIPT = Path(__file__).with_name("native_codex_playwright_kali_probe.py")
SOCKET = "/tmp/zero-review/review.sock"
PROXY = "http://127.0.0.1:18080"
ALLOWED = "http://host.docker.internal:8080"
EXCLUDED = "http://host.docker.internal:9090"
BRIEF = (
    "# Synthetic scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],'
    '"exclude":["http://host.docker.internal:9090"]}\n```\n'
)


class ScriptedBrowserValidator(AgentSession):
    def __init__(self) -> None:
        self.prompts: list[str] = []

    @property
    def actor_id(self) -> str:
        return "command-validator-browser"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        self.prompts.append(prompt)
        proposal = json.loads(prompt.split("Exact proposal: ", 1)[1])
        tool, arguments = proposal["tool"], proposal["arguments"]
        approved = (
            tool == "mcp__playwright__browser_navigate"
            and arguments.get("url") == ALLOWED + "/page"
        ) or (
            tool == "mcp__playwright__browser_take_screenshot"
            and not arguments.get("filename")
        )
        decision = "approve" if approved else "reject"
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": json.dumps({
                             "decision": decision, "reason": "synthetic browser fixture review",
                         })}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _Fixture(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.visits.append(self.path)
        if self.server.server_port == 8080 and self.path == "/page":
            if self.server.review_at_page is None:
                self.server.review_at_page = self.server.journal.events_after("browser-session")
            body = (
                "<!doctype html><title>Allowed fixture</title><h1>allowed page</h1>"
                f"<iframe src='{EXCLUDED}/iframe'></iframe>"
                f"<script>new Image().src='{EXCLUDED}/javascript';</script>"
            ).encode()
        else:
            body = b"excluded" if self.server.server_port == 9090 else b"allowed"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    def __init__(self, port: int, journal: RuntimeJournal):
        super().__init__(("127.0.0.1", port), _Fixture)
        self.journal = journal
        self.visits: list[str] = []
        self.review_at_page: list[dict] | None = None
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


async def _probe(container: str, env: dict[str, str]) -> tuple[int, str, bool]:
    args = ["docker", "exec", "--user", "10001:10001", "-w", "/work"]
    for key, value in env.items():
        args += ["-e", f"{key}={value}"]
    args += [container, "python3", "/probe.py"]
    process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), 210)
    return process.returncode, stdout.decode(), bool(stderr)


async def test_codex_playwright_action_is_reviewed_before_scoped_browser_request(
    tmp_path: Path,
):
    if platform.system() != "Darwin":
        pytest.skip("browser evidence bind UID mapping needs a Linux design")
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
    work.chmod(0o777)
    (work / "pentest.md").write_text(BRIEF, encoding="utf-8")
    evidence = tmp_path / "evidence"
    evidence.mkdir(mode=0o777)
    evidence.chmod(0o777)
    paths = browser_paths("browser-lead", Path("/evidence"))
    host_artifacts = browser_paths("browser-lead", evidence).artifacts
    auth_home, reviewer_home = tmp_path / "codex-home", tmp_path / "reviewer-home"
    auth_home.mkdir(mode=0o700)
    reviewer_home.mkdir(mode=0o700)
    auth = auth_home / "auth.json"
    settings = CodexReviewHookSettings(
        agent_home=auth_home, reviewer_home=reviewer_home,
        socket_path=Path(SOCKET), scope_snapshot=frozen.snapshot_path,
        scope_digest=frozen.digest, actor_id="browser-lead",
        runtime_home=Path("/codex-home"), runtime_scope_path=Path("/work/pentest.md"),
    )
    hook_env = settings.install()
    mcp_command = browser_mcp_command(paths) + ["--proxy-server", PROXY]
    # Codex does not forward the image's browser-path env to MCP children.
    # Set both browser binary lookup and proxy routing on this server entry.
    (auth_home / "config.toml").write_text(
        "[mcp_servers.playwright]\n"
        f"command = {json.dumps(mcp_command[0])}\n"
        f"args = {json.dumps(mcp_command[1:])}\n"
        f"env = {{ PLAYWRIGHT_BROWSERS_PATH = \"/opt/ms-playwright\", "
        f"PLAYWRIGHT_MCP_PROXY_SERVER = {json.dumps(PROXY)} }}\n"
        'default_tools_approval_mode = "approve"\n',
        encoding="utf-8",
    )
    reviewer = ScriptedBrowserValidator()
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    audit = ReviewAudit(audit_dir / "review.jsonl")
    observations: list[tuple[str, str, bool]] = []
    name = f"zero-browser-review-{uuid.uuid4().hex[:8]}"
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        review = CommandReviewService(
            frozen, CommandValidatorAgent(reviewer, frozen), audit,
            journal_binding=JournalReviewBinding(
                journal, "browser-session", "browser-run", "browser-lead",
                active_turn=lambda: "browser-1",
            ),
        )
        allowed_server = _Server(8080, journal)
        excluded_server = _Server(9090, journal)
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
                    "--security-opt", "no-new-privileges", "--shm-size", "1g",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,uid=0,gid=0,mode=1777,size=1g",
                    "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
                    "--mount", f"type=bind,src={auth_home},dst=/codex-home",
                    "--mount", f"type=bind,src={work},dst=/work",
                    "--mount", f"type=bind,src={visible_scope},dst=/work/pentest.md,readonly",
                    "--mount", f"type=bind,src={evidence},dst=/evidence",
                    "--mount", f"type=bind,src={SCRIPT},dst=/probe.py,readonly",
                    "--entrypoint", "sh", IMAGE, "-c", "sleep 240",
                ], capture_output=True, text=True, timeout=30, check=False)
                assert started.returncode == 0, started.stderr[:300]
                try:
                    prepared = subprocess.run([
                        "docker", "exec", "--user", "10001:10001", name,
                        "python3", "-c", "from zero.container.browser import "
                        "browser_paths,prepare_browser_paths; "
                        "prepare_browser_paths(browser_paths('browser-lead'))",
                    ], capture_output=True, text=True, timeout=15, check=False)
                    assert prepared.returncode == 0, prepared.stderr[:300]
                    with DockerExecEgressRelay(name, gateway):
                        await bridge.start()
                        env = {**hook_env, "HOME": "/home/zero-browser",
                               "HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY,
                               "ALL_PROXY": PROXY, "NO_PROXY": "",
                               "https_proxy": PROXY, "http_proxy": PROXY,
                               "all_proxy": PROXY, "no_proxy": ""}
                        exit_code, output, stderr_present = await _probe(name, env)
                finally:
                    await bridge.aclose()
                    subprocess.run(["docker", "rm", "-f", name],
                                   capture_output=True, timeout=30, check=False)
        finally:
            auth.unlink(missing_ok=True)
            allowed_server.close()
            excluded_server.close()

        assert exit_code == 0, (
            f"Kali browser probe exited {exit_code}; stderr_present={stderr_present}; "
            f"gateway decisions={observations}"
        )
        details = json.loads(output)
        assert details["terminal"] == "turn_completed", details
        assert details["actors"] == ["browser-lead"], details
        assert "mcpToolCall" in details["tool_types"], details
        assert "/page" in allowed_server.visits, details
        assert excluded_server.visits == [], excluded_server.visits
        assert any(not accepted and target.startswith(EXCLUDED)
                   for _method, target, accepted in observations), observations

        rows = journal.events_after("browser-session")
        proposals = [row for row in rows if row["event"]["kind"] == "action_proposed"]
        decisions = [row for row in rows if row["event"]["kind"] == "review_decision"]
        assert proposals and len(proposals) == len(reviewer.prompts)
        assert all(row["event"]["payload"]["tool"].startswith("mcp__playwright__")
                   for row in proposals), proposals
        nav = [row for row in proposals if row["event"]["payload"]["tool"]
               == "mcp__playwright__browser_navigate"]
        assert len(nav) == 1, proposals
        assert nav[0]["event"]["payload"]["arguments"]["url"] == ALLOWED + "/page"
        approved = {row["event"]["call_id"]: row for row in decisions
                    if row["event"]["payload"]["decision"] == "approve"}
        assert nav[0]["event"]["call_id"] in approved
        assert nav[0]["position"] < approved[nav[0]["event"]["call_id"]]["position"]
        screenshot = [row for row in proposals if row["event"]["payload"]["tool"]
                      == "mcp__playwright__browser_take_screenshot"]
        assert len(screenshot) == 1, proposals
        assert screenshot[0]["event"]["call_id"] in approved
        assert screenshot[0]["position"] < approved[screenshot[0]["event"]["call_id"]]["position"]
        at_page = allowed_server.review_at_page
        assert at_page is not None
        assert any(row["event"]["kind"] == "review_decision"
                   and row["event"]["call_id"] == nav[0]["event"]["call_id"]
                   and row["event"]["payload"]["decision"] == "approve"
                   for row in at_page), "host decision was absent when the browser requested /page"
        screenshots = list(host_artifacts.rglob("*.png"))
        assert screenshots and screenshots[0].read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
