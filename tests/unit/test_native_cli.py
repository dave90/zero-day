"""Codex native CLI preflight and host lifecycle without model or Docker use."""
from __future__ import annotations

import asyncio
import json
import stat
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from zero.cli import main
from zero.container.native_egress import GatewayEndpoint
from zero.runtime.frozen_scope import Origin, freeze_pentest_md, parse_scope
from zero.runtime.native_cli import (
    NativeCLIError, NativeRunReport, NativeRunSettings, parse_target_routes,
    _cleanup_swarm_orphans,
    read_swarm_manifest, resolve_codex_provider_routes, resolve_public_target_routes,
    run_native_codex,
)
from zero.runtime.native_orchestrated_flow import NativeOrchestratedResult, NativePentesterTurn
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_swarm_board import NativeSwarmBoard
from zero.runtime.native_swarm_flow import NativeSwarmResult
from zero.llm.agent_session import AgentEvent
from zero.runtime.command_review import ActionProposal, assess_scope

from tests.unit.test_native_swarm_board import plan


@pytest.mark.parametrize("container", ["zero-native-012345abcdef", "unrelated-container"])
async def test_resume_cleans_labeled_native_names_with_docker_formatting(monkeypatch, container):
    containers = {container}
    removed = []

    class Process:
        returncode = 0

        def __init__(self, output):
            self.output = output

        async def communicate(self):
            return self.output.encode(), b""

    async def spawn(command, *args, **_kwargs):
        assert command == "docker"
        if args[0] == "ps":
            assert "label=zero.native.run_id=run-id" in args
            quiet = any("q" in arg for arg in args[1:] if arg.startswith("-"))
            return Process("012345abcdef" if quiet and containers else "\n".join(containers))
        assert args == ("rm", "-f", container)
        removed.append(container)
        containers.remove(container)
        return Process(container)

    monkeypatch.setattr("zero.runtime.native_cli.asyncio.create_subprocess_exec", spawn)
    if container == "unrelated-container":
        with pytest.raises(NativeCLIError, match="unexpected Docker container"):
            await _cleanup_swarm_orphans("run-id")
        assert not removed and containers == {container}
    else:
        await _cleanup_swarm_orphans("run-id")
        assert removed == [container] and not containers


@pytest.fixture(autouse=True)
def _fixture_provider_routes(monkeypatch):
    monkeypatch.setattr(
        "zero.runtime.native_cli.resolve_codex_provider_routes",
        lambda: {Origin("https", "chatgpt.com", 443): GatewayEndpoint("8.8.8.8", 443),
                 Origin("https", "api.openai.com", 443): GatewayEndpoint("8.8.4.4", 443)},
    )


def test_provider_dns_is_pinned_once_and_rejects_private_answers(monkeypatch):
    def lookup(host, port, *, type):
        assert port == 443 and type != 0
        return [(None, None, None, None, ("8.8.8.8", 443)),
                (None, None, None, None, ("1.1.1.1", 443))]

    monkeypatch.setattr("zero.runtime.native_cli.socket.getaddrinfo", lookup)
    routes = resolve_codex_provider_routes()
    assert set(routes.values()) == {GatewayEndpoint("1.1.1.1", 443)}

    def rebound(_host, _port, *, type):
        return [(None, None, None, None, ("8.8.8.8", 443)),
                (None, None, None, None, ("127.0.0.1", 443))]

    monkeypatch.setattr("zero.runtime.native_cli.socket.getaddrinfo", rebound)
    with pytest.raises(NativeCLIError, match="non-public"):
        resolve_codex_provider_routes()


def test_public_target_routes_pin_scope_origin_and_reject_private_dns(monkeypatch):
    scope = parse_scope(
        '```zero-scope\n{"version":2,"allow":[{"origin":'
        '"https://google-gruyere.appspot.com:443","path_prefix":"/instance/"}],'
        '"exclude":[]}\n```'
    )

    def public(host, port, *, type):
        assert host == "google-gruyere.appspot.com" and port == 443 and type != 0
        return [(None, None, None, None, ("8.8.8.8", port))]

    monkeypatch.setattr("zero.runtime.native_cli.socket.getaddrinfo", public)
    assert resolve_public_target_routes(scope) == (
        "https://google-gruyere.appspot.com:443=8.8.8.8:443",
    )

    def mixed(_host, port, *, type):
        return [(None, None, None, None, ("8.8.8.8", port)),
                (None, None, None, None, ("127.0.0.1", port))]

    monkeypatch.setattr("zero.runtime.native_cli.socket.getaddrinfo", mixed)
    with pytest.raises(NativeCLIError, match="non-public"):
        resolve_public_target_routes(scope)


def _engagement(tmp_path: Path, *, version: int = 1, scheme: str = "http") -> Path:
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    if version == 1:
        rule = (f'{{"version":1,"allow":["{scheme}://fixture.test:8080"],'
                '"exclude":[]}')
    else:
        rule = ('{"version":2,"allow":[{"origin":'
                f'"{scheme}://fixture.test:8080","path_prefix":"/instance/"}}],'
                '"exclude":[]}')
    (engagement / "pentest.md").write_text(f"```zero-scope\n{rule}\n```\n")
    return engagement


def _scope(tmp_path: Path, *, version: int = 1, scheme: str = "http"):
    return freeze_pentest_md(
        _engagement(tmp_path, version=version, scheme=scheme), tmp_path / "scope",
    )


def test_target_routes_require_exact_pinned_coverage(tmp_path):
    scope = _scope(tmp_path)
    routes = parse_target_routes(scope, ("http://fixture.test:8080=127.0.0.1:8081",))
    assert routes == {Origin("http", "fixture.test", 8080): GatewayEndpoint("127.0.0.1", 8081)}
    with pytest.raises(NativeCLIError, match="exactly cover"):
        parse_target_routes(scope, ())
    with pytest.raises(NativeCLIError, match="duplicate"):
        parse_target_routes(scope, (
            "http://fixture.test:8080=127.0.0.1:8081",
            "http://FIXTURE.TEST:8080=127.0.0.1:8082",
        ))
    for invalid in (
        "http://fixture.test:8080=example.com:8080",
        "http://fixture.test:8080/path=127.0.0.1:8080",
        "http://fixture.test:8080=127.0.0.1",
    ):
        with pytest.raises(NativeCLIError, match="ORIGIN=IP:PORT"):
            parse_target_routes(scope, (invalid,))


def test_swarm_resume_rejects_journal_symlink(tmp_path):
    path = tmp_path / "run-1.sqlite3"
    path.write_bytes(b"fixture")
    redirected = tmp_path / "redirect.sqlite3"
    redirected.symlink_to(path)
    with pytest.raises(NativeCLIError, match="regular file"):
        read_swarm_manifest(redirected)


def test_cli_reads_swarm_board_summary_and_task_details(tmp_path):
    journal_path = tmp_path / "native-test.sqlite3"
    (tmp_path / "swarm-run.json").write_text(json.dumps({
        "version": 1, "execution_mode": "swarm", "run_id": "native-test",
        "scope_digest": "a" * 64, "run_roots": [],
    }))
    with RuntimeJournal(journal_path) as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Coverage is mapped")
        board.approve_plan(1, operator_id="operator")
        board.assign("read", "worker-1", lease_seconds=60)
    summary = CliRunner().invoke(main, ["board", "--journal", str(journal_path)])
    assert summary.exit_code == 0
    assert json.loads(summary.output)["areas"][0]["incomplete_tasks"] == 1
    detail = CliRunner().invoke(main, [
        "board", "--journal", str(journal_path), "--task", "read",
    ])
    assert detail.exit_code == 0
    result = json.loads(detail.output)
    assert result["task"]["assigned_worker"] == "worker-1"
    assert [item["operation"] for item in result["history"]] == ["task_assigned"]


@pytest.mark.parametrize("version", [1, 2])
def test_https_target_scope_requires_pinned_tls_inspection_route(tmp_path, version):
    scope = _scope(tmp_path, version=version, scheme="https")
    route = "https://fixture.test:8080=127.0.0.1:8080"
    assert parse_target_routes(scope, (route,)) == {
        Origin("https", "fixture.test", 8080): GatewayEndpoint("127.0.0.1", 8080),
    }
    with pytest.raises(NativeCLIError, match="exactly cover"):
        parse_target_routes(scope, ())


def _settings(tmp_path: Path) -> NativeRunSettings:
    engagement = _engagement(tmp_path)
    auth = tmp_path / "auth.json"
    auth.write_text('{"account":"fixture"}')
    return NativeRunSettings(
        engagement_dir=engagement, run_root=tmp_path / "native-run",
        auth_source=auth, image="fixture-image", goal="Inspect the local fixture",
        target_routes=("http://fixture.test:8080=127.0.0.1:8080",),
    )


async def test_native_command_wires_reviewer_manager_journal_and_closes(tmp_path, monkeypatch):
    settings = replace(_settings(tmp_path), lead_timeout=2,
                       pentester_timeout=3, validator_timeout=4)
    selected_auth = '{"account":"selected-secret-marker"}'
    settings.auth_source.write_text(selected_auth)
    host_home = tmp_path / "other-codex-home"
    host_home.mkdir()
    (host_home / "auth.json").write_text('{"account":"host-other"}')
    monkeypatch.setenv("CODEX_HOME", str(host_home))
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-openai-key-marker")
    monkeypatch.setenv("CODEX_API_KEY", "ambient-codex-key-marker")
    closed: list[str] = []
    captured: dict = {}
    cancel_event = asyncio.Event()
    cancel_event.set()

    async def on_ready(run_id, journal_path, actor_sessions):
        assert journal_path.exists()
        captured["ready"] = (run_id, journal_path, actor_sessions)

    settings = NativeRunSettings(
        engagement_dir=settings.engagement_dir, run_root=settings.run_root,
        auth_source=settings.auth_source, image=settings.image, goal=settings.goal,
        target_routes=settings.target_routes, run_id="studio-run-01",
        lead_timeout=settings.lead_timeout,
        pentester_timeout=settings.pentester_timeout,
        validator_timeout=settings.validator_timeout,
        on_ready=on_ready, cancel_event=cancel_event,
    )

    class Transport:
        @classmethod
        async def start(cls, cwd, *, env):
            captured["review_cwd"] = cwd
            reviewer_home = Path(env["CODEX_HOME"])
            captured["review_codex_home"] = reviewer_home
            assert reviewer_home != host_home
            assert reviewer_home.parent == cwd
            assert (reviewer_home / "auth.json").read_text() == selected_auth
            assert stat.S_IMODE(reviewer_home.stat().st_mode) == 0o700
            assert stat.S_IMODE((reviewer_home / "auth.json").stat().st_mode) == 0o600
            assert "selected-secret-marker" not in str(env)
            assert "OPENAI_API_KEY" not in env and "CODEX_API_KEY" not in env
            return object()

    class Session:
        def __init__(self, transport, **kwargs):
            captured["reviewer_actor"] = kwargs["actor_id"]
            captured["reviewer_sandbox"] = kwargs["sandbox"]
            self.actor_id = kwargs["actor_id"]

        async def aclose(self):
            closed.append("reviewer")

    class Manager:
        def __init__(self, journal, engagement, run_root, **kwargs):
            captured["journal"] = journal.path
            captured["engagement"] = engagement
            captured["run_root"] = run_root
            captured["manager"] = kwargs

        def planned_session_id(self, actor_id):
            return "native-fixture-" + actor_id

        async def close(self):
            closed.append("manager")

    class Flow:
        def __init__(self, manager, **kwargs):
            captured["flow"] = kwargs

        def request_cancel(self):
            captured["cancelled"] = True

        async def run(self, goal):
            assert "ready" in captured
            captured["goal"] = goal
            return NativeSingleFlowResult("no_candidates", "completed")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeSingleAgentFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")

    async def operator(_proposal, _verdict):
        return False

    report = await run_native_codex(settings, operator=operator)
    assert report.result.outcome == "no_candidates"
    assert report.journal_path.exists()
    assert not report.journal_path.is_relative_to(settings.engagement_dir)
    assert report.journal_path.parent.stat().st_mode & 0o777 == 0o700
    assert captured["ready"] == (
        "studio-run-01", report.journal_path,
        {"lead": "native-fixture-lead"},
    )
    assert captured["cancelled"] is True
    assert captured["reviewer_actor"].startswith("command-validator-")
    assert captured["reviewer_sandbox"] == "read-only"
    assert captured["manager"]["reviewer"].scope.digest == report.scope_digest
    assert captured["manager"]["auth_source"] == settings.auth_source
    assert captured["manager"]["max_concurrent"] == 1
    assert captured["manager"]["max_total_actors"] == 4
    assert captured["manager"]["timeouts"] == {
        "lead": 2, "pentester": 3, "finding_validator": 4,
    }
    assert captured["manager"]["operator"] is operator
    assert captured["manager"]["target_routes"] == {
        Origin("http", "fixture.test", 8080): GatewayEndpoint("127.0.0.1", 8080),
    }
    assert captured["goal"] == settings.goal
    assert closed == ["manager", "reviewer"]
    assert not captured["review_cwd"].exists()
    assert not captured["review_codex_home"].exists()
    assert (host_home / "auth.json").read_text() == '{"account":"host-other"}'
    assert b"selected-secret-marker" not in report.journal_path.read_bytes()


@pytest.mark.parametrize("restart,attach_recovery,reply", [
    (False, True, True), (True, True, True), (False, False, False), (False, True, False),
])
async def test_native_reviewer_restart_requires_operator_choice_and_closes_sessions(
    tmp_path, monkeypatch, restart, attach_recovery, reply,
):
    sessions = []
    transports = []
    closed = []
    asked = asyncio.Event()
    answer_ready = asyncio.Event()
    answered = asyncio.Event()
    resolved = asyncio.Event()

    class Transport:
        @classmethod
        async def start(cls, cwd, *, env):
            transports.append((cwd, dict(env)))
            return object()

    class Session:
        def __init__(self, transport, **kwargs):
            self.actor_id = kwargs["actor_id"]
            self.number = len(sessions)
            self.config = kwargs
            self.prompts = []
            sessions.append(self)

        async def stream_turn(self, prompt, *, turn_id):
            self.prompts.append(prompt)
            if self.number == 0:
                yield AgentEvent("turn_failed", self.actor_id, turn_id, "provider", "thread")
                return
            yield AgentEvent("text_completed", self.actor_id, turn_id, "provider", "thread",
                             payload={"item": {"text": '{"decision":"approve","reason":"scoped"}'}})
            yield AgentEvent("turn_completed", self.actor_id, turn_id, "provider", "thread")

        async def aclose(self):
            closed.append(f"reviewer-{self.number}")

    async def question(actor_id, arguments):
        assert actor_id == "lead"
        assert arguments["options"] == ["Keep review stopped", "Restart Command Validator"]
        assert "does not approve or retry" in arguments["question"]
        asked.set()
        try:
            await answer_ready.wait()
            answered.set()
            return {"answer": arguments["options"][int(restart)]}
        finally:
            resolved.set()

    class Manager:
        def __init__(self, journal, engagement, run_root, **kwargs):
            self.reviewer = kwargs["reviewer"]

        def planned_session_id(self, actor_id):
            return "fixture-" + actor_id

        async def close(self):
            closed.append("manager")

    class Flow:
        def __init__(self, manager, **kwargs):
            self.manager = manager

        async def run(self, goal):
            reviewer = self.manager.reviewer
            action = ActionProposal("lead", "call-1", "codex", "Bash", {"command": "pwd"},
                                    "/work", reviewer.scope.digest)
            assert (await reviewer.review(action, assess_scope(action, reviewer.scope))).decision == "reject"
            if not attach_recovery:
                await asyncio.sleep(0.01)
                assert not asked.is_set()
                return NativeSingleFlowResult("no_candidates", "completed")
            await asyncio.wait_for(asked.wait(), 0.2)
            assert len(sessions) == 1
            if not reply:
                return NativeSingleFlowResult("no_candidates", "completed")
            answer_ready.set()
            await asyncio.wait_for(answered.wait(), 0.2)
            if restart:
                async with asyncio.timeout(1):
                    while reviewer.failure is not None:
                        await asyncio.sleep(0)
                action = replace(action, call_id="call-2")
                assert (await reviewer.review(action, assess_scope(action, reviewer.scope))).decision == "approve"
            else:
                assert reviewer.failure is not None
            return NativeSingleFlowResult("no_candidates", "completed")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeSingleAgentFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda name: "/fixture/bin")
    settings = replace(_settings(tmp_path), operator_question=question)
    if attach_recovery:
        settings = replace(settings, reviewer_recovery_question=question)
    report = await run_native_codex(settings)
    with RuntimeJournal(report.journal_path) as journal:
        choices = [row for row in journal.events_for_run(report.run_id)
                   if row["event"]["kind"] == "reviewer_recovery"]
    assert len(choices) == int(attach_recovery and reply)
    assert resolved.is_set() == attach_recovery
    if choices:
        assert choices[0]["origin"] == "operator"
        assert choices[0]["event"]["payload"]["choice"] == ("restart" if restart else "keep_stopped")
        assert choices[0]["event"]["payload"]["scope_digest"] == report.scope_digest
    assert len(sessions) == 1 + int(restart)
    assert len(sessions[0].prompts) == 1
    if restart:
        assert sessions[1].config == sessions[0].config
        assert transports[0] == transports[1]
        assert closed == ["reviewer-0", "manager", "reviewer-1"]
    else:
        assert closed == ["manager", "reviewer-0"]


async def test_orchestrated_command_wires_bounded_actors_and_studio_readiness(
    tmp_path, monkeypatch,
):
    captured: dict = {}
    closed: list[str] = []

    async def on_ready(run_id, journal_path, actor_sessions):
        assert journal_path.exists()
        captured["ready"] = (run_id, actor_sessions)

    cancel_event = asyncio.Event()
    cancel_event.set()
    settings = replace(
        _settings(tmp_path), execution_mode="c", max_pentesters=2, max_concurrent=2,
        max_validations=1, run_id="studio-orchestrated-01", on_ready=on_ready,
        cancel_event=cancel_event,
    )

    class Transport:
        @classmethod
        async def start(cls, _cwd, *, env):
            return object()

    class Session:
        def __init__(self, _transport, **kwargs):
            self.actor_id = kwargs["actor_id"]

        async def aclose(self):
            closed.append("reviewer")

    class Manager:
        def __init__(self, _journal, _engagement, _run_root, **kwargs):
            captured["manager"] = kwargs

        def planned_session_id(self, actor_id):
            return "native-fixture-" + actor_id

        async def close(self):
            closed.append("manager")

    class Flow:
        def __init__(self, _manager, **kwargs):
            captured["flow"] = kwargs

        def request_cancel(self):
            captured["cancelled"] = True

        async def run(self, goal):
            captured["goal"] = goal
            return NativeOrchestratedResult("no_candidates", "completed")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeOrchestratedFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")

    report = await run_native_codex(settings)
    assert report.result.outcome == "no_candidates"
    assert captured["manager"]["max_concurrent"] == 2
    assert captured["manager"]["max_total_actors"] == 4
    assert captured["flow"]["max_pentesters"] == 2
    assert captured["flow"]["max_validations"] == 1
    assert captured["flow"]["operator_messages"] is settings.operator_messages
    assert captured["flow"]["operator_reply"] is settings.operator_reply
    assert captured["flow"]["operator_question"] is settings.operator_question
    assert captured["flow"]["keep_alive"] is settings.persistent_orchestrator
    assert captured["ready"] == (
        "studio-orchestrated-01",
        {"lead": "native-fixture-lead"},
    )
    assert captured["goal"] == settings.goal
    assert captured["cancelled"] is True
    assert closed == ["manager", "reviewer"]


@pytest.mark.parametrize("child_limit", [None, 0, 11, 1000])
async def test_swarm_command_routes_operator_messages_to_swarm_flow(tmp_path, monkeypatch, child_limit):
    captured = {}
    messages: asyncio.Queue[str] = asyncio.Queue()

    async def reply(_text: str) -> None:
        pass

    async def checkpoint(_request: dict) -> dict[str, str]:
        return {"decision": "approve"}

    settings = replace(
        _settings(tmp_path), execution_mode="swarm", max_concurrent=2,
        operator_messages=messages, operator_reply=reply,
        max_children_per_task=child_limit,
    )

    class Transport:
        @classmethod
        async def start(cls, _cwd, *, env):
            return object()

    class Session:
        def __init__(self, _transport, **kwargs):
            self.actor_id = kwargs["actor_id"]

        async def aclose(self):
            pass

    class Manager:
        def __init__(self, _journal, _engagement, _run_root, **kwargs):
            captured["manager"] = kwargs

        def planned_session_id(self, actor_id):
            return "native-fixture-" + actor_id

        async def close(self):
            pass

    class Flow:
        def __init__(self, _manager, _board, **kwargs):
            captured["flow"] = kwargs

        def request_cancel(self):
            pass

        async def run(self, _goal):
            return NativeSwarmResult("complete", "completed", {"areas": []})

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeSwarmFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")
    report = await run_native_codex(settings, plan_checkpoint=checkpoint)
    assert report.result.outcome == "complete"
    assert captured["flow"]["operator_messages"] is messages
    assert captured["flow"]["operator_reply"] is reply
    assert captured["flow"]["checkpoint"] is checkpoint
    assert captured["manager"]["max_concurrent"] == 2
    assert captured["flow"]["max_children_per_task"] == child_limit
    assert read_swarm_manifest(report.journal_path)["max_children_per_task"] == child_limit


async def test_native_command_closes_manager_and_reviewer_after_flow_error(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    closed: list[str] = []

    class Transport:
        @classmethod
        async def start(cls, _cwd, *, env):
            return object()

    class Session:
        actor_id = "command-validator-test"

        def __init__(self, _transport, **_kwargs):
            pass

        async def aclose(self):
            closed.append("reviewer")

    class Manager:
        def __init__(self, *_args, **_kwargs):
            pass

        async def close(self):
            closed.append("manager")

    class Flow:
        def __init__(self, _manager, **_kwargs):
            pass

        async def run(self, _goal):
            raise RuntimeError("fixture flow failure")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeSingleAgentFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")
    with pytest.raises(RuntimeError, match="fixture flow failure"):
        await run_native_codex(settings)
    assert closed == ["manager", "reviewer"]


async def test_native_preflight_rejects_auth_in_engagement_before_model(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    auth = settings.engagement_dir / "auth.json"
    auth.write_text("fixture login")
    settings = NativeRunSettings(
        engagement_dir=settings.engagement_dir, run_root=settings.run_root,
        auth_source=auth, image=settings.image, goal=settings.goal,
        target_routes=settings.target_routes,
    )
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")

    async def fail_start(_cwd):
        raise AssertionError("model started before auth preflight")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport.start", fail_start)
    with pytest.raises(NativeCLIError, match="outside the engagement"):
        await run_native_codex(settings)


async def test_orchestrated_preflight_rejects_invalid_mode_and_limits_before_model(
    tmp_path, monkeypatch,
):
    settings = _settings(tmp_path)

    async def fail_start(_cwd):
        raise AssertionError("model started before mode preflight")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport.start", fail_start)
    for invalid, reason in (
        (replace(settings, execution_mode="unknown"), "execution mode"),
        (replace(settings, execution_mode="c", max_pentesters=-1), "counts"),
        (replace(settings, execution_mode="c", max_pentesters=501), "counts"),
        (replace(settings, execution_mode="c", max_concurrent=0), "counts"),
        (replace(settings, execution_mode="c", max_concurrent=101), "counts"),
    ):
        with pytest.raises(NativeCLIError, match=reason):
            await run_native_codex(invalid)


async def test_native_preflight_rejects_unsafe_run_id_and_journal_symlink(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")

    async def fail_start(_cwd):
        raise AssertionError("model started before journal preflight")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport.start", fail_start)
    with pytest.raises(NativeCLIError, match="path-safe"):
        await run_native_codex(replace(settings, run_id="../escape"))
    host_home = tmp_path / "native-run-host"
    host_home.symlink_to(settings.engagement_dir)
    with pytest.raises(NativeCLIError, match="journal directory must be fresh"):
        await run_native_codex(settings)


@pytest.mark.parametrize("field,value", [
    ("lead_timeout", 0), ("pentester_timeout", -1),
    ("validator_timeout", True),
])
async def test_native_turn_budget_preflight_precedes_model_start(
    tmp_path, monkeypatch, field, value,
):
    settings = _settings(tmp_path)

    async def fail_start(_cwd):
        raise AssertionError("model started before turn-budget preflight")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport.start", fail_start)
    with pytest.raises(NativeCLIError, match="timeouts"):
        await run_native_codex(replace(settings, **{field: value}))


def test_native_cli_reports_a_failed_flow_without_claiming_findings(tmp_path, monkeypatch):
    settings = _settings(tmp_path)

    async def fake_run(_settings, *, operator):
        assert operator is not None
        return NativeRunReport(
            "native-test", tmp_path / "journal.sqlite3", "a" * 64,
            NativeSingleFlowResult("failed", "failed", error="Docker startup failed"),
        )

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fake_run)
    result = CliRunner().invoke(main, [
        "run", "--goal", settings.goal,
        "--engagement-dir", str(settings.engagement_dir),
        "--run-root", str(settings.run_root),
        "--target-route", settings.target_routes[0],
    ])
    assert result.exit_code != 0
    assert "Outcome: failed" in result.output
    assert "Docker startup failed" in result.output
    assert "Finding:" not in result.output


@pytest.mark.parametrize("decision,feedback", [
    ("approve", ""), ("abort", ""), ("revise", "Add an admin role comparison"),
])
def test_swarm_cli_supports_exact_plan_checkpoint_answers(tmp_path, monkeypatch, decision, feedback):
    settings = _settings(tmp_path)
    captured = {}

    async def fake_run(value, *, operator, plan_checkpoint):
        captured["settings"] = value
        assert operator is not None
        answer = await plan_checkpoint({
            "revision": 2, "plan": {"goal": value.goal, "epics": [], "tasks": []},
            "previous_plan": {"goal": value.goal, "epics": [], "tasks": []},
            "review_feedback": "Coverage mapped",
        })
        captured["answer"] = answer
        return NativeRunReport(
            "native-test", tmp_path / "journal.sqlite3", "a" * 64,
            NativeSwarmResult("complete", "completed", {"areas": []}),
        )

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fake_run)
    result = CliRunner().invoke(main, [
        "run", "--execution-mode", "swarm", "--goal", settings.goal,
        "--engagement-dir", str(settings.engagement_dir),
        "--run-root", str(settings.run_root),
        "--target-route", settings.target_routes[0],
        "--swarm-worker-timeout", "3",
    ], input=f"{decision}\n" + (f"{feedback}\n" if feedback else ""))
    assert result.exit_code == 0, result.output
    assert "Swarm plan revision 2" in result.output
    assert "Planning review: Coverage mapped" in result.output
    assert "Outcome: complete" in result.output
    assert captured["answer"] == {"decision": decision, "feedback": feedback}
    assert captured["settings"].swarm_worker_timeout == 3


def test_native_cli_explicit_mode_c_reports_pentester_status(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    captured = {}

    async def fake_run(value, *, operator):
        captured["settings"] = value
        assert operator is not None
        return NativeRunReport(
            "native-test", tmp_path / "journal.sqlite3", "a" * 64,
            NativeOrchestratedResult(
                "no_candidates", "completed",
                pentesters=(NativePentesterTurn("pentester-1", "completed"),),
            ),
        )

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fake_run)
    result = CliRunner().invoke(main, [
        "run", "--execution-mode", "c", "--max-pentesters", "2",
        "--lead-timeout", "3", "--pentester-timeout", "4",
        "--validator-timeout", "5",
        "--max-concurrent", "2", "--goal", settings.goal,
        "--engagement-dir", str(settings.engagement_dir),
        "--run-root", str(settings.run_root),
        "--target-route", settings.target_routes[0],
    ])
    assert result.exit_code == 0, result.output
    assert captured["settings"].execution_mode == "c"
    assert captured["settings"].max_pentesters == 2
    assert captured["settings"].max_concurrent == 2
    assert (captured["settings"].lead_timeout,
            captured["settings"].pentester_timeout,
            captured["settings"].validator_timeout) == (3, 4, 5)
    assert "Execution mode: c" in result.output
    assert "Pentester: pentester-1 completed" in result.output


def test_native_cli_reports_peer_timeout_warning_on_completed_run(tmp_path, monkeypatch):
    settings = _settings(tmp_path)

    async def fake_run(_settings, *, operator):
        assert operator is not None
        return NativeRunReport(
            "native-test", tmp_path / "journal.sqlite3", "a" * 64,
            NativeOrchestratedResult(
                "no_candidates", "completed",
                pentesters=(
                    NativePentesterTurn("pentester-1", "completed"),
                    NativePentesterTurn("pentester-2", "timed_out", "native wait timed out"),
                ),
                error="pentester-2: native wait timed out",
            ),
        )

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fake_run)
    result = CliRunner().invoke(main, [
        "run", "--execution-mode", "c", "--goal", settings.goal,
        "--engagement-dir", str(settings.engagement_dir),
        "--run-root", str(settings.run_root),
        "--target-route", settings.target_routes[0],
    ])
    assert result.exit_code == 0, result.output
    assert "Outcome: no_candidates" in result.output
    assert "Pentester: pentester-2 timed_out" in result.output
    assert "Warning: pentester-2: native wait timed out" in result.output


def test_native_cli_daybreak_flag_selects_supported_default_model(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    captured = {}

    async def fake_run(value, *, operator):
        captured["settings"] = value
        return NativeRunReport(
            "native-test", tmp_path / "journal.sqlite3", "a" * 64,
            NativeSingleFlowResult("no_candidates", "completed"),
        )

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fake_run)
    result = CliRunner().invoke(main, [
        "run", "--daybreak-blue", "--goal", settings.goal,
        "--engagement-dir", str(settings.engagement_dir),
        "--run-root", str(settings.run_root),
        "--target-route", settings.target_routes[0],
    ])
    assert result.exit_code == 0, result.output
    assert captured["settings"].model == "gpt-6-sol"
    assert captured["settings"].cyber_access_program == "daybreakBlue"


async def test_daybreak_catalog_preflight_stops_before_native_actor(tmp_path, monkeypatch):
    settings = replace(_settings(tmp_path), model="gpt-6-sol",
                       cyber_access_program="daybreakBlue")
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")

    class Transport:
        @classmethod
        async def start(cls, _cwd, *, env):
            return object()

    class Session:
        def __init__(self, _transport, **kwargs):
            assert kwargs["model"] == "gpt-6-sol"
            assert kwargs["cyber_access_program"] == "daybreakBlue"

        async def _ensure_thread(self):
            from zero.llm.codex_app_server import AppServerError
            raise AppServerError("catalog lacks Daybreak")

        async def aclose(self):
            pass

    def unexpected_manager(*_args, **_kwargs):
        raise AssertionError("native actor constructed before Daybreak preflight")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", unexpected_manager)
    with pytest.raises(NativeCLIError, match="Daybreak model is unavailable"):
        await run_native_codex(settings)
    assert not settings.run_root.exists()


async def test_daybreak_selection_reaches_reviewer_and_actor_manager(tmp_path, monkeypatch):
    settings = replace(_settings(tmp_path), model="gpt-6-sol",
                       cyber_access_program="daybreakBlue")
    captured = {}

    class Transport:
        @classmethod
        async def start(cls, _cwd, *, env):
            return object()

    class Session:
        def __init__(self, _transport, **kwargs):
            captured["reviewer"] = kwargs
            self.actor_id = kwargs["actor_id"]

        async def _ensure_thread(self):
            captured["catalog_checked"] = True

        async def aclose(self):
            pass

    class Manager:
        def __init__(self, _journal, _engagement, _run_root, **kwargs):
            assert captured["catalog_checked"]
            captured["manager"] = kwargs

        async def close(self):
            pass

    class Flow:
        def __init__(self, _manager, **_kwargs):
            pass

        async def run(self, _goal):
            return NativeSingleFlowResult("no_candidates", "completed")

    monkeypatch.setattr("zero.runtime.native_cli.CodexStdioTransport", Transport)
    monkeypatch.setattr("zero.runtime.native_cli.CodexAppServerSession", Session)
    monkeypatch.setattr("zero.runtime.native_cli.NativeActorManager", Manager)
    monkeypatch.setattr("zero.runtime.native_cli.NativeSingleAgentFlow", Flow)
    monkeypatch.setattr("zero.runtime.native_cli.shutil.which", lambda _name: "/fixture/bin")
    await run_native_codex(settings)
    for location in ("reviewer", "manager"):
        assert captured[location]["model"] == "gpt-6-sol"
        assert captured[location]["cyber_access_program"] == "daybreakBlue"


async def test_mode_c_cannot_replace_original_lead_with_findings_readout(tmp_path):
    settings = replace(_settings(tmp_path), execution_mode="c", findings_readout=True,
                       continuation_context="Previous scoped investigation")
    with pytest.raises(NativeCLIError, match="original orchestrator"):
        await run_native_codex(settings)
