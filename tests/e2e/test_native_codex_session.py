"""No-token reviewed Codex session through the real Kali Docker boundaries."""
from __future__ import annotations

import asyncio
import os
import shutil
import stat
import subprocess
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.browser import browser_paths
from zero.container.native_layout import prepare_native_layout
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
FAKE_CODEX = Path(__file__).parents[1] / "fixtures" / "fake_codex_native_session.py"
ALLOWED = "http://host.docker.internal:8080"
EXCLUDED = "http://host.docker.internal:9090"


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(),
                       reason=f"Build {IMAGE} to run candidate native Codex session"),
]


class _Target(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.visits.append(self.path)
        if self.server.server_port == 8080:
            self.send_response(302)
            self.send_header("Location", EXCLUDED + "/blocked")
            self.send_header("Content-Length", "0")
        else:
            self.send_response(200)
            self.send_header("Content-Length", "8")
        self.end_headers()
        if self.server.server_port == 9090:
            self.wfile.write(b"excluded")

    def log_message(self, *_args: object) -> None:
        pass


class _Fixture(ThreadingHTTPServer):
    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), _Target)
        self.visits: list[str] = []
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


class _Reviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-offline"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("text_completed", self.actor_id, turn_id, "fake-review", "review-thread",
                         payload={"item": {"text": (
                             '{"decision":"approve","reason":"local synthetic fixture"}'
                         )}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "fake-review", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _FakeCodexSupervisor(NativeCodexSessionSupervisor):
    def _container_args(self) -> list[str]:
        args = super()._container_args()
        position = args.index("-w")
        args[position:position] = [
            "--mount", f"type=bind,src={FAKE_CODEX},dst=/usr/local/bin/fake-codex,readonly",
        ]
        return args


async def test_reviewed_native_codex_session_round_trip_and_cancel(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":["http://host.docker.internal:9090"]}\n```\n',
        encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    auth_source = tmp_path / "fake-host-auth.json"
    auth_source.write_text('{"synthetic":true}', encoding="utf-8")
    routes = {Origin("http", "host.docker.internal", 8080):
              GatewayEndpoint("127.0.0.1", 8080)}
    with _Fixture(8080) as allowed, _Fixture(9090) as excluded:
        with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
            supervisor = _FakeCodexSupervisor(
                journal, layout, image=IMAGE,
                session_id="native-codex-session", run_id="native-codex-run", actor_id="lead",
                reviewer=CommandValidatorAgent(_Reviewer(), layout.scope),
                auth_source=auth_source, target_routes=routes,
                codex_binary="/usr/local/bin/fake-codex",
            )
            try:
                await supervisor.start(timeout=45)
                assert not (layout.run_root / "auth-stage").exists()
                trusted = subprocess.run([
                    "docker", "exec", "--user", "0:0", supervisor.name,
                    "cat", "/codex-home/config.toml",
                ], capture_output=True, text=True, timeout=10)
                assert trusted.returncode == 0 and "trusted_hash" in trusted.stdout
                mcp = tomllib.loads(trusted.stdout)["mcp_servers"]["playwright"]
                assert mcp["command"] == "/usr/bin/python3"
                assert mcp["args"] == ["-m", "zero.container.browser", "lead"]
                assert mcp["env"] == {
                    "PYTHONPATH": "/opt/zero",
                    "PLAYWRIGHT_BROWSERS_PATH": "/opt/ms-playwright",
                    "PLAYWRIGHT_MCP_PROXY_SERVER": "http://127.0.0.1:18080",
                }
                assert mcp["default_tools_approval_mode"] == "approve"
                profile_probe = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", supervisor.name,
                    "python3", "-c",
                    "from zero.container.browser import browser_paths,prepare_browser_paths; "
                    "import stat; p=browser_paths('lead'); prepare_browser_paths(p); "
                    "assert stat.S_IMODE(p.profile.stat().st_mode)==0o700; "
                    "assert stat.S_IMODE(p.artifacts.stat().st_mode)==0o700",
                ], capture_output=True, text=True, timeout=15)
                assert profile_probe.returncode == 0, profile_probe.stderr[:300]
                assert browser_paths("lead", layout.evidence_dir).profile.is_dir()
                assert stat.S_IMODE(layout.run_root.stat().st_mode) == 0o700
                assert not (layout.work_dir / "auth.json").exists()

                command = await supervisor.start_turn("review local fixture", turn_id="turn-1")
                finished = await supervisor.wait_turn("turn-1", timeout=30)
                assert finished["payload"]["status"] == "completed"
                assert finished["payload"]["command_id"] == command.command_id
                assert (layout.work_dir / "reviewed-marker.txt").read_text() == "reviewed"
                assert (layout.work_dir / "http-status.txt").read_text() == "403"
                assert allowed.visits == ["/start"] and excluded.visits == []
                rows = journal.events_after("native-codex-session")
                kinds = [row["event"]["kind"] for row in rows]
                assert kinds.index("action_proposed") < kinds.index("scope_decision")
                assert kinds.index("scope_decision") < kinds.index("review_decision")
                assert kinds.index("review_decision") < kinds.index("agent_tool_observation")
                assert "action_started" not in kinds
                observations = [row["event"] for row in rows
                                if row["event"]["kind"] == "agent_tool_observation"]
                assert len(observations) == 2
                assert all(item["call_id"] is None for item in observations)
                assert {item["payload"]["event"] for item in observations} == {
                    "tool_started", "tool_completed",
                }

                await supervisor.start_turn("wait for cancellation", turn_id="turn-2")
                for _ in range(100):
                    if (layout.work_dir / "waiting-marker.txt").exists():
                        break
                    await asyncio.sleep(0.05)
                assert (layout.work_dir / "waiting-marker.txt").exists()
                await supervisor.cancel_turn("turn-2")
                cancelled = await supervisor.wait_turn("turn-2", timeout=30)
                assert cancelled["payload"]["status"] == "cancelled"
                assert not supervisor._container_started
            finally:
                if supervisor._container_started or supervisor._started:
                    await supervisor.close()
            final = journal.events_after("native-codex-session")
            assert final[-1]["event"]["kind"] == "session_closed"
            assert not (layout.run_root / "auth-stage").exists()
            assert not (layout.run_root / "actor-scope.md").exists()
            assert stat.S_IMODE(layout.work_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(layout.evidence_dir.stat().st_mode) == 0o700
            assert subprocess.run(
                ["docker", "container", "inspect", supervisor.name], capture_output=True,
            ).returncode != 0
