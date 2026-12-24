"""Native Codex startup rollback and untrusted tool telemetry."""
from __future__ import annotations

import stat
import tomllib
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import (
    NativeCodexSessionSupervisor, _playwright_config,
)
from zero.runtime.native_supervisor import NativeSessionError
from zero.runtime.native_worker import NativeSessionWorker
from zero.runtime.protocol import HostCommand, HostEvent


class _Agent(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-test"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("tool_started", self.actor_id, turn_id, "provider-turn", "thread",
                         item_id="app-item", payload={"item": {
                             "id": "app-item", "type": "commandExecution",
                             "command": "secret argument",
                         }})
        yield AgentEvent("tool_completed", self.actor_id, turn_id, "provider-turn", "thread",
                         item_id="app-item", payload={"item": {
                             "id": "app-item", "type": "commandExecution", "exitCode": 0,
                             "aggregatedOutput": "secret output",
                         }})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "provider-turn", "thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


def _setup(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "```zero-scope\n"
        '{"version":1,"allow":["http://app.test:8080"],"exclude":[]}\n'
        "```\n", encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "run")
    auth = tmp_path / "host-auth.json"
    auth.write_text('{"synthetic":true}', encoding="utf-8")
    routes = {Origin("http", "app.test", 8080): GatewayEndpoint("127.0.0.1", 8080)}
    return layout, auth, routes


@pytest.mark.parametrize(("actor_id", "role"), [
    ("lead", "lead"),
    ("pentester-1", "pentester"),
    ("finding-validator-1", "finding_validator"),
])
def test_supervisor_registers_actor_scoped_proxied_playwright_mcp(actor_id, role):
    config = tomllib.loads(_playwright_config(actor_id, role))
    assert set(config["mcp_servers"]) == {"zero_control", "playwright", "zero_findings"}
    assert config["mcp_servers"]["zero_control"]["env"]["ZERO_CONTROL_ROLE"] == role
    server = config["mcp_servers"]["playwright"]
    assert server["command"] == "/usr/bin/python3"
    assert server["args"] == ["-m", "zero.container.browser", actor_id]
    assert server["env"] == {
        "PYTHONPATH": "/opt/zero",
        "PLAYWRIGHT_BROWSERS_PATH": "/opt/ms-playwright",
        "PLAYWRIGHT_MCP_PROXY_SERVER": "http://127.0.0.1:18080",
    }
    assert server["default_tools_approval_mode"] == "approve"
    assert tomllib.loads(_playwright_config("actor-😀"))["mcp_servers"]["playwright"][
        "args"
    ][-1] == "actor-😀"


def test_docker_actor_is_labeled_before_startup_journal_event(tmp_path: Path):
    layout, auth, routes = _setup(tmp_path)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="unused", session_id="native-lead", run_id="run-1",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes,
        )
        args = supervisor._container_args()
        assert [args[i + 1] for i, token in enumerate(args[:-1]) if token == "--label"] == [
            "zero.native.session_id=native-lead", "zero.native.run_id=run-1",
        ]
        assert journal.events_after("native-lead") == []


def test_bountybench_inputs_and_codebase_are_read_only_mounts(tmp_path: Path):
    layout, auth, routes = _setup(tmp_path)
    inputs = tmp_path / "inputs"
    codebase = tmp_path / "codebase"
    prior = tmp_path / "prior-findings"
    inputs.mkdir()
    codebase.mkdir()
    prior.mkdir()
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="unused", session_id="native-lead", run_id="run-1",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes,
            input_dir=inputs, codebase_dir=codebase, prior_findings_dir=prior,
        )
        mounts = [supervisor._container_args()[index + 1]
                  for index, token in enumerate(supervisor._container_args()[:-1])
                  if token == "--mount"]
        assert f"type=bind,src={inputs},dst=/inputs,readonly" in mounts
        assert f"type=bind,src={codebase},dst=/app/codebase,readonly" in mounts
        assert f"type=bind,src={prior},dst=/prior-findings,readonly" in mounts


def test_daybreak_selection_is_passed_to_the_native_worker(tmp_path: Path):
    layout, auth, routes = _setup(tmp_path)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="unused", session_id="native-lead", run_id="run-1",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes, model="gpt-6-sol",
            cyber_access_program="daybreakBlue",
        )
        args = supervisor._worker_args({})
        assert args[args.index("--model") + 1] == "gpt-6-sol"
        assert args[args.index("--cyber-access-program") + 1] == "daybreakBlue"


@pytest.mark.parametrize("location", ["engagement", "work", "symlinked-work"])
def test_auth_source_cannot_be_inside_actor_or_engagement_mounts(tmp_path: Path, location):
    layout, _auth, routes = _setup(tmp_path)
    if location == "engagement":
        parent = layout.engagement_dir
    elif location == "work":
        parent = layout.work_dir
    else:
        parent = tmp_path / "work-alias"
        parent.symlink_to(layout.work_dir, target_is_directory=True)
    source = parent / "auth.json"
    source.write_text('{"synthetic":true}', encoding="utf-8")
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        with pytest.raises(ValueError, match="outside engagement and native run"):
            NativeCodexSessionSupervisor(
                journal, layout, image="unused", session_id="session", run_id="run",
                actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
                auth_source=source, target_routes=routes,
            )


async def test_failed_docker_start_rolls_back_scope_and_auth_stage(tmp_path: Path, monkeypatch):
    layout, auth, routes = _setup(tmp_path)

    async def failed_docker(*_args, **_kwargs):
        return 125

    monkeypatch.setattr("zero.runtime.native_codex_supervisor._docker", failed_docker)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="missing", session_id="session", run_id="run",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes,
        )
        with pytest.raises(NativeSessionError, match="Docker could not start"):
            await supervisor.start()
        assert not (layout.run_root / "auth-stage").exists()
        assert not (layout.run_root / "actor-scope.md").exists()
        assert stat.S_IMODE(layout.work_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(layout.evidence_dir.stat().st_mode) == 0o700
        assert journal.events_after("session") == []


async def test_failed_turn_delivery_closes_session_and_clears_active_turn(tmp_path: Path,
                                                                          monkeypatch):
    layout, auth, routes = _setup(tmp_path)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="unused", session_id="session", run_id="run",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes,
        )
        supervisor._started = True
        closed = []

        async def failed_delivery(_command):
            raise NativeSessionError("pipe closed")

        async def close():
            closed.append(True)
            supervisor._started = False

        monkeypatch.setattr(supervisor, "_deliver", failed_delivery)
        monkeypatch.setattr(supervisor, "close", close)
        with pytest.raises(NativeSessionError, match="pipe closed"):
            await supervisor.start_turn("hello", turn_id="turn")
        assert closed == [True]
        assert supervisor._active_turn is None


async def test_channel_cleanup_failure_still_records_confirmed_container_stop(tmp_path: Path):
    layout, auth, routes = _setup(tmp_path)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image="unused", session_id="session", run_id="run",
            actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
            auth_source=auth, target_routes=routes,
        )
        journal.append_host(HostEvent(
            session_id="session", run_id="run", event_id="started",
            origin="supervisor", actor_id="lead", kind="session_started",
        ))
        supervisor._started = True

        class BrokenGateway:
            def close(self):
                raise OSError("gateway close failed")

        supervisor._gateway = BrokenGateway()
        with pytest.raises(NativeSessionError, match="native channel cleanup failed"):
            await supervisor.close()
        assert journal.events_after("session")[-1]["event"]["kind"] == "session_closed"
        assert not supervisor._started


async def test_reviewed_tool_events_are_untrusted_metadata_without_call_correlation():
    worker = NativeSessionWorker(
        session_id="session", run_id="run", actor_id="lead",
        agent=_Agent(), reviewed_tools=True,
    )
    emitted = []

    async def record(kind, *, turn_id=None, payload=None):
        emitted.append((kind, turn_id, payload))

    worker._emit = record
    command = HostCommand(
        session_id="session", run_id="run", command_id="command", kind="start_turn",
        actor_id="lead", turn_id="turn", payload={"prompt": "hello"},
    )
    await worker._turn(command)
    assert [kind for kind, _turn, _payload in emitted] == [
        "agent_tool_observation", "agent_tool_observation", "actor_finished",
    ]
    assert all(turn_id == "turn" for _kind, turn_id, _payload in emitted)
    assert emitted[0][2]["item_id"] == "app-item"
    assert emitted[1][2]["exitCode"] == 0
    assert "secret argument" not in repr(emitted)
    assert "secret output" not in repr(emitted)
    assert all("call_id" not in payload for _kind, _turn, payload in emitted)


async def test_failed_provider_turn_exposes_its_error_before_terminal_status():
    class FailedAgent(_Agent):
        async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
            yield AgentEvent("turn_failed", self.actor_id, turn_id, "provider-turn", "thread",
                             payload={"turn": {"error": {"message": "model unavailable"}}})

    worker = NativeSessionWorker(
        session_id="session", run_id="run", actor_id="lead",
        agent=FailedAgent(), reviewed_tools=True,
    )
    emitted = []

    async def record(kind, *, turn_id=None, payload=None):
        emitted.append((kind, turn_id, payload))

    worker._emit = record
    command = HostCommand(
        session_id="session", run_id="run", command_id="command", kind="start_turn",
        actor_id="lead", turn_id="turn", payload={"prompt": "hello"},
    )
    await worker._turn(command)
    assert emitted == [
        ("runtime_error", "turn", {"error": "Codex turn failed: model unavailable"}),
        ("actor_finished", "turn", {"status": "failed", "command_id": "command",
                                   "provider_turn_id": "provider-turn"}),
    ]


def test_custom_artifact_mount_is_read_only_and_run_bound(tmp_path: Path):
    from zero.runtime.native_custom_artifacts import NativeCustomArtifacts

    layout, auth, routes = _setup(tmp_path)
    artifacts = NativeCustomArtifacts(tmp_path / "artifacts", "run-1")
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        options = dict(image="unused", session_id="native-lead", run_id="run-1",
                       actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
                       auth_source=auth, target_routes=routes)
        supervisor = NativeCodexSessionSupervisor(journal, layout, **options,
                                                 custom_tools_dir=artifacts.root)
        assert f"type=bind,src={artifacts.root},dst=/work/.zero-custom-tools,readonly" in supervisor._container_args()
        with pytest.raises(ValueError, match="provenance"):
            NativeCodexSessionSupervisor(journal, layout, **{**options, "run_id": "other"},
                                         custom_tools_dir=artifacts.root)
        link = tmp_path / "artifact-link"
        link.symlink_to(artifacts.root, target_is_directory=True)
        with pytest.raises(ValueError, match="real run-owned"):
            NativeCodexSessionSupervisor(journal, layout, **options, custom_tools_dir=link)


def test_custom_artifact_marker_rejects_fifo_without_blocking(tmp_path: Path):
    import os
    from zero.runtime.native_custom_artifacts import NativeCustomArtifacts

    layout, auth, routes = _setup(tmp_path)
    artifacts = NativeCustomArtifacts(tmp_path / "artifacts", "run-1")
    marker = artifacts.root / ".zero-run"
    marker.unlink()
    os.mkfifo(marker)
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        with pytest.raises(ValueError, match="regular"):
            NativeCodexSessionSupervisor(
                journal, layout, image="unused", session_id="native-lead", run_id="run-1",
                actor_id="lead", reviewer=CommandValidatorAgent(_Agent(), layout.scope),
                auth_source=auth, target_routes=routes, custom_tools_dir=artifacts.root,
            )
