"""No-token reviewed Codex session through the real Kali Docker boundaries."""
from __future__ import annotations

import asyncio
import hashlib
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
from zero.runtime.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_codex_auth import NativeCodexAuthState
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor
from zero.runtime.native_supervisor import NativeSessionError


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


class _SerialReviewer(_Reviewer):
    def __init__(self) -> None:
        self.active = 0
        self.peak = 0

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(0.05)
            async for event in super().stream_turn(prompt, turn_id=turn_id):
                yield event
        finally:
            self.active -= 1


class _FakeCodexSupervisor(NativeCodexSessionSupervisor):
    def _container_args(self) -> list[str]:
        args = super()._container_args()
        position = args.index("-w")
        args[position:position] = [
            "--mount", f"type=bind,src={FAKE_CODEX},dst=/usr/local/bin/fake-codex,readonly",
        ]
        return args


async def test_codex_auth_refresh_survives_turn_and_new_container(tmp_path: Path):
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
    auth_source.write_text('{"synthetic":"initial"}', encoding="utf-8")
    state = NativeCodexAuthState(layout.run_root)
    routes = {Origin("http", "host.docker.internal", 8080):
              GatewayEndpoint("127.0.0.1", 8080)}

    def make_supervisor(journal: RuntimeJournal, session_id: str) -> _FakeCodexSupervisor:
        return _FakeCodexSupervisor(
            journal, layout, image=IMAGE, session_id=session_id,
            run_id="auth-refresh-run", actor_id="lead",
            reviewer=CommandValidatorAgent(_Reviewer(), layout.scope),
            auth_source=auth_source, target_routes=routes,
            codex_binary="/usr/local/bin/fake-codex",
        )

    def replace_container_auth(container: str, value: str) -> None:
        result = subprocess.run([
            "docker", "exec", "-i", "--user", "10001:10001", container,
            "python3", "-c",
            "from pathlib import Path; import sys; "
            "Path('/codex-home/auth.json').write_text(sys.stdin.read())",
        ], input=value, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr[:200]

    after_turn = b'{"synthetic":"after-turn"}'
    after_close = b'{"synthetic":"after-close"}'
    with _Fixture(8080) as allowed, _Fixture(9090) as excluded:
        with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
            first = make_supervisor(journal, "auth-session-1")
            try:
                await first.start(timeout=45)
                assert state.path.read_bytes() == auth_source.read_bytes()
                assert str(state.root) not in " ".join(first._container_args())
                replace_container_auth(first.name, after_turn.decode())
                await first.start_turn("review local fixture", turn_id="auth-turn-1")
                finished = await first.wait_turn("auth-turn-1", timeout=30)
                assert finished["payload"]["status"] == "completed"
                assert state.path.read_bytes() == after_turn
                replace_container_auth(first.name, after_close.decode())
            finally:
                await first.close()
            assert state.path.read_bytes() == after_close
            assert stat.S_IMODE(state.path.stat().st_mode) == 0o600
            assert auth_source.read_bytes() == b'{"synthetic":"initial"}'

            second = make_supervisor(journal, "auth-session-2")
            try:
                await second.start(timeout=45)
                digest = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", second.name,
                    "python3", "-c",
                    "import hashlib,pathlib; print(hashlib.sha256("
                    "pathlib.Path('/codex-home/auth.json').read_bytes()).hexdigest())",
                ], capture_output=True, text=True, timeout=10)
                assert digest.returncode == 0
                assert digest.stdout.strip() == hashlib.sha256(after_close).hexdigest()
                replace_container_auth(second.name, "not-json")
                await second.start_turn("review local fixture", turn_id="auth-turn-2")
                with pytest.raises(NativeSessionError, match="Codex auth checkpoint"):
                    await second.wait_turn("auth-turn-2", timeout=30)
                assert state.path.read_bytes() == after_close
                assert subprocess.run(
                    ["docker", "container", "inspect", second.name], capture_output=True,
                ).returncode != 0
            finally:
                await second.close()
            assert allowed.visits == ["/start", "/start"] and excluded.visits == []
            assert not (layout.work_dir / "auth.json").exists()
            assert not (layout.evidence_dir / "auth.json").exists()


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


async def test_two_native_actors_have_separate_containers_and_writable_roots(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":["http://host.docker.internal:9090"]}\n```\n',
        encoding="utf-8",
    )
    reviewer_scope = freeze_pentest_md(engagement, tmp_path / "reviewer-scope")
    auth_source = tmp_path / "fake-host-auth.json"
    auth_source.write_text('{"synthetic":true}', encoding="utf-8")
    routes = {Origin("http", "host.docker.internal", 8080):
              GatewayEndpoint("127.0.0.1", 8080)}
    with _Fixture(8080) as allowed, _Fixture(9090) as excluded:
        with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
            review_session = _SerialReviewer()
            manager = NativeActorManager(
                journal, engagement, tmp_path / "native-actors", image=IMAGE,
                run_id="multi-actor", reviewer=CommandValidatorAgent(
                    review_session, reviewer_scope,
                ), auth_source=auth_source, target_routes=routes,
                max_concurrent=2, max_total_actors=2,
                timeouts={},
                supervisor_factory=_FakeCodexSupervisor,
                codex_binary="/usr/local/bin/fake-codex",
            )
            names: tuple[str, str] | None = None
            try:
                lead, pentester = await asyncio.gather(
                    manager.start_actor("lead", "lead", timeout=45),
                    manager.start_actor("pentester", "pentester-1", timeout=45),
                )
                names = (lead.container_name, pentester.container_name)
                assert len(set(names)) == 2
                assert lead.session_id != pentester.session_id
                assert lead.scope_digest == pentester.scope_digest == manager.scope.digest
                assert lead.work_dir.parent != pentester.work_dir.parent
                assert lead.evidence_dir != pentester.evidence_dir
                (lead.work_dir / "lead-only.txt").write_text("lead", encoding="utf-8")
                (lead.evidence_dir / "lead-only.txt").write_text("lead", encoding="utf-8")
                probe = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", pentester.container_name,
                    "/bin/sh", "-c",
                    "test ! -e /work/lead-only.txt && test ! -e /evidence/lead-only.txt",
                ], capture_output=True, timeout=10)
                assert probe.returncode == 0, probe.stderr[:300]
                await asyncio.gather(
                    manager.start_turn("lead", "review local fixture", turn_id="lead-turn"),
                    manager.start_turn("pentester-1", "review local fixture",
                                       turn_id="pentester-turn"),
                )
                terminals = await asyncio.gather(
                    manager.wait_turn("lead", "lead-turn", timeout=30),
                    manager.wait_turn("pentester-1", "pentester-turn", timeout=30),
                )
                assert [item["payload"]["status"] for item in terminals] == [
                    "completed", "completed",
                ]
                assert (lead.work_dir / "reviewed-marker.txt").read_text() == "reviewed"
                assert (pentester.work_dir / "reviewed-marker.txt").read_text() == "reviewed"
                assert (lead.work_dir / "http-status.txt").read_text() == "403"
                assert (pentester.work_dir / "http-status.txt").read_text() == "403"
                assert sorted(allowed.visits) == ["/start", "/start"]
                assert excluded.visits == []
                assert review_session.peak == 1
                assert review_session.active == 0
                for handle in (lead, pentester):
                    rows = journal.events_after(handle.session_id)
                    assert all(row["event"]["actor_id"] == handle.actor_id for row in rows)
                    kinds = [row["event"]["kind"] for row in rows]
                    assert kinds.index("action_proposed") < kinds.index("scope_decision")
                    assert kinds.index("scope_decision") < kinds.index("review_decision")
                    assert kinds.index("review_decision") < kinds.index("agent_tool_observation")
                    assert rows[-1]["event"]["kind"] == "actor_finished"
                    assert rows[-1]["event"]["turn_id"] == (
                        "lead-turn" if handle.role == "lead" else "pentester-turn"
                    )
            finally:
                await manager.close()
            assert names is not None
            for name in names:
                assert subprocess.run(
                    ["docker", "container", "inspect", name], capture_output=True,
                ).returncode != 0


@pytest.mark.parametrize("pause_orchestrator", [False, True])
async def test_elapsed_timeout_removes_an_idle_docker_actor_without_model_tokens(tmp_path: Path, pause_orchestrator):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Scope\n```zero-scope\n{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":[]}\n```\n', encoding="utf-8",
    )
    scope = freeze_pentest_md(engagement, tmp_path / "reviewer-scope")
    auth = tmp_path / "auth.json"
    auth.write_text('{"synthetic":true}', encoding="utf-8")
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        role = "lead" if pause_orchestrator else "pentester"
        manager = NativeActorManager(
            journal, engagement, tmp_path / "actors", image=IMAGE, run_id="idle-timeout",
            reviewer=CommandValidatorAgent(_Reviewer(), scope), auth_source=auth,
            target_routes={Origin("http", "host.docker.internal", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            max_concurrent=1, timeouts={role: .1},
            supervisor_factory=_FakeCodexSupervisor, codex_binary="/usr/local/bin/fake-codex",
        )
        if pause_orchestrator:
            manager.reserve_lead_capacity()
        try:
            actor = await manager.start_actor(role, "idle-worker", timeout=45)
            if pause_orchestrator:
                with manager.pause_orchestrator_timer(actor.actor_id):
                    await asyncio.sleep(.2)
                    assert not manager._state(actor.actor_id).expired.is_set()
                    assert manager.active_count == 1
            await asyncio.wait_for(manager.wait_actor_timeout(actor.actor_id), 5)
            await asyncio.wait_for(manager.close_actor(actor.actor_id), 45)
            assert manager.active_count == 0
            assert subprocess.run(["docker", "container", "inspect", actor.container_name],
                                  capture_output=True).returncode != 0
            timers = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                      if row["event"]["kind"] == "actor_timer"]
            assert timers[-1]["timed_out"]
            assert timers[-1]["finished_at"] - timers[-1]["started_at"] >= .1
            assert not any(row["event"]["kind"] == "action_proposed"
                           for row in journal.events_for_run(manager.run_id))
        finally:
            await manager.close()
