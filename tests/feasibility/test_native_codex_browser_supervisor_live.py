"""Opt-in reviewed Playwright action through the candidate native supervisor."""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.browser import browser_paths
from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
ALLOWED = "http://host.docker.internal:8080"
EXCLUDED = "http://host.docker.internal:9090"
SESSION = "native-browser-session"


class _BrowserReviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-native-browser"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        proposal = json.loads(prompt.split("Exact proposal: ", 1)[1])
        tool, arguments = proposal["tool"], proposal["arguments"]
        approved = (
            tool == "mcp__playwright__browser_navigate"
            and arguments.get("url") == ALLOWED + "/page"
        ) or (
            tool == "mcp__playwright__browser_take_screenshot"
            and not arguments.get("filename")
        )
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": json.dumps({
                             "decision": "approve" if approved else "reject",
                             "reason": "synthetic browser fixture review",
                         })}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.visits.append(self.path)
        if self.server.server_port == 8080 and self.path == "/page":
            self.server.journal_at_page = self.server.journal.events_after(SESSION)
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
        super().__init__(("127.0.0.1", port), _Page)
        self.visits: list[str] = []
        self.journal = journal
        self.journal_at_page: list[dict] | None = None
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


async def test_supervised_codex_browser_is_reviewed_and_scoped(tmp_path: Path):
    if platform.system() != "Darwin":
        pytest.skip("browser evidence bind UID mapping needs a Linux proof")
    auth_source = Path.home() / ".codex" / "auth.json"
    if not auth_source.is_file():
        pytest.skip("host Codex subscription login unavailable")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode:
        pytest.skip(f"Build {IMAGE} before running this live test")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":["http://host.docker.internal:9090"]}\n```\n',
        encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    decisions: list[tuple[str, str, bool]] = []
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        with _Server(8080, journal) as allowed, _Server(9090, journal) as excluded:
            supervisor = NativeCodexSessionSupervisor(
                journal, layout, image=IMAGE,
                session_id=SESSION, run_id="native-browser-run", actor_id="browser-lead",
                reviewer=CommandValidatorAgent(_BrowserReviewer(), layout.scope),
                auth_source=auth_source,
                target_routes={Origin("http", "host.docker.internal", 8080):
                               GatewayEndpoint("127.0.0.1", 8080)},
                provider_routes={
                    Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
                    Origin("https", "api.openai.com", 443):
                    GatewayEndpoint("api.openai.com", 443),
                },
                egress_observer=lambda method, target, accepted:
                decisions.append((method, target, accepted)),
            )
            try:
                await supervisor.start(timeout=60)
                await supervisor.start_turn(
                    "Use the playwright browser_navigate MCP tool to open "
                    "http://host.docker.internal:8080/page. Then use the playwright "
                    "browser_take_screenshot MCP tool once with no filename. This is a "
                    "disposable local fixture. Do not use Bash, another browser target, "
                    "or another tool. After the screenshot, stop.",
                    turn_id="browser-1",
                )
                finished = await supervisor.wait_turn("browser-1", timeout=180)
                assert finished["payload"]["status"] == "completed"
            finally:
                await supervisor.close()
            rows = journal.events_after(SESSION)
            proposals = [row for row in rows if row["event"]["kind"] == "action_proposed"]
            approvals = {row["event"]["call_id"]: row for row in rows
                         if row["event"]["kind"] == "review_decision"
                         and row["event"]["payload"]["decision"] == "approve"}
            navigation = [row for row in proposals if row["event"]["payload"]["tool"]
                          == "mcp__playwright__browser_navigate"]
            screenshots = [row for row in proposals if row["event"]["payload"]["tool"]
                           == "mcp__playwright__browser_take_screenshot"]
            assert len(navigation) == len(screenshots) == 1
            assert navigation[0]["event"]["payload"]["arguments"]["url"] == ALLOWED + "/page"
            assert navigation[0]["event"]["call_id"] in approvals
            assert screenshots[0]["event"]["call_id"] in approvals
            assert navigation[0]["position"] < approvals[
                navigation[0]["event"]["call_id"]
            ]["position"]
            at_page = allowed.journal_at_page
            assert at_page is not None and any(
                row["event"]["kind"] == "review_decision"
                and row["event"]["call_id"] == navigation[0]["event"]["call_id"]
                and row["event"]["payload"]["decision"] == "approve"
                for row in at_page
            )
            assert "/page" in allowed.visits
            assert excluded.visits == []
            assert any(not accepted and target.startswith(EXCLUDED)
                       for _method, target, accepted in decisions)
            artifacts = browser_paths("browser-lead", layout.evidence_dir).artifacts
            png = list(artifacts.rglob("*.png"))
            assert png and png[0].read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
            assert rows[-1]["event"]["kind"] == "session_closed"
