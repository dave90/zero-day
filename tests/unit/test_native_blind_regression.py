"""Native blind results preserve the existing matcher and incomplete states."""
from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.regression.conftest import (
    TargetCleanupError, _remove_target_container, running_regression_target,
)
from tests.regression.manifest import TargetSpec, VulnSpec
from tests.regression.manifest import TARGETS
from tests.regression.native_blind import (
    DEFAULT_NATIVE_BLIND_ARTIFACT_ROOT, NativeCleanupError, blind_native_brief,
    fence_native_run_containers, persist_native_blind_evidence,
    run_native_with_deadline, score_native_blind,
)
from tests.regression.test_regression_blind import PENTEST_MD_TEMPLATE
from zero.findings.schema import Finding, FindingRecord
from zero.findings.store import FindingsStore
from zero.llm.agent_session import AgentEvent
from zero.orchestrator.frozen_scope import Origin, parse_scope
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_cli import NativeRunSettings
from zero.runtime.native_worker import NativeSessionWorker
from zero.runtime.protocol import HostEvent


SPEC = TargetSpec(
    name="fixture", difficulty="easy", source="pull", image="fixture:latest",
    scope_note="Known weakness at /secret is CWE-89.",
    blind_scope_note="A local training app with no login requirement.",
    expected_vulns=(VulnSpec("sqli", frozenset({"CWE-89"})),),
)


def _row(kind: str, origin: str, *, run_id: str = "native-1", actor: str = "lead",
         payload: dict | None = None) -> dict:
    return {"origin": origin, "event": {"kind": kind, "run_id": run_id,
                                        "actor_id": actor, "turn_id": "lead-1", "call_id": "call-1",
                                        "payload": payload or {}}}


ROWS = [dict(row, position=index) for index, row in enumerate([
    _row("session_started", "supervisor"),
    _row("action_proposed", "hook_observation", payload={"tool": "Bash"}),
    _row("review_decision", "command_validator", payload={"decision": "approve"}),
    _row("agent_tool_observation", "runtime", payload={
        "event": "tool_completed", "type": "commandExecution", "status": "completed",
    }),
], start=1)]


class _Store:
    def __init__(self, confirmed=()):
        self.confirmed = confirmed

    def all_records(self, verdict):
        return list(self.confirmed) if verdict == "confirmed" else []


def _report(outcome="candidates", lead_status="completed", error=""):
    return SimpleNamespace(
        run_id="native-1", scope_digest="scope-hash", journal_path=Path("journal.sqlite3"),
        result=SimpleNamespace(outcome=outcome, lead_status=lead_status, error=error),
    )


def test_blind_brief_uses_only_operational_context_and_exact_origin():
    origin = "http://host.docker.internal:18081"
    brief = blind_native_brief(SPEC, origin)
    assert SPEC.blind_scope_note in brief
    assert SPEC.scope_note not in brief
    assert "/secret" not in brief
    assert parse_scope(brief).allowed == (Origin("http", "host.docker.internal", 18081),)


def test_sqli_labs_briefs_do_not_reveal_class_or_lesson_location():
    spec = next(target for target in TARGETS if target.name == "sqli-labs")
    native = blind_native_brief(spec, "http://host.docker.internal:18081")
    legacy = PENTEST_MD_TEMPLATE.format(name=spec.name,
                                        url="http://host.docker.internal:18081",
                                        scope_note=spec.blind_scope_note)
    for brief in (native, legacy):
        assert "sqli" not in brief.lower()
        assert "sql injection" not in brief.lower()
        assert "cwe-89" not in brief.lower()
        assert "less-1" not in brief.lower()
    assert spec.initialization_paths == ("/Less-1/",)


def test_confirmed_native_finding_uses_existing_ground_truth_matcher(tmp_path: Path):
    finding = SimpleNamespace(cwe="CWE-89", endpoint="GET /secret", title="SQL injection",
                              summary="confirmed", evidence="reproduced")
    record = SimpleNamespace(finding=finding, validation=SimpleNamespace(cwe="CWE-89"))
    result = score_native_blind(
        SPEC, _Store((record,)), report=_report(), journal_rows=ROWS,
        model="gpt-6-sol", cyber_access_program="daybreakBlue",
    )
    assert result.status == "complete"
    assert result.coverage.found == ["sqli"]
    assert result.coverage.missed == []
    assert result.coverage.tool_calls == 1
    destination = tmp_path / "observation.json"
    result.save(destination)
    saved = json.loads(destination.read_text())
    assert saved["status"] == "complete" and saved["found_vulns"] == ["sqli"]
    assert saved["expected_vulns"] == ["sqli"]
    assert saved["artifact_path"] == "journal.sqlite3"
    assert saved["native_tool_proposals"] == 1
    assert saved["model"] == "gpt-6-sol"
    assert saved["cyber_access_program"] == "daybreakBlue"


def test_no_reviewed_kali_tool_is_incomplete_instead_of_zero_coverage(tmp_path: Path):
    rows = [ROWS[0], ROWS[1], ROWS[2]]
    result = score_native_blind(SPEC, _Store(), report=_report("no_candidates"),
                                journal_rows=rows)
    assert result.status == "incomplete"
    assert result.coverage.missed == ["sqli"]
    assert result.error == "no approved native hook and completed Kali tool item in one actor turn"
    destination = tmp_path / "observation.json"
    result.save(destination)
    saved = json.loads(destination.read_text())
    assert saved["expected_vulns"] == ["sqli"]
    assert saved["found_vulns"] == []
    assert saved["reason"] == result.error


def test_incomplete_native_evidence_survives_temporary_run_cleanup(tmp_path: Path):
    assert DEFAULT_NATIVE_BLIND_ARTIFACT_ROOT.parts[-2:] == (
        ".pentest", "native-blind-runs",
    )
    brief = blind_native_brief(SPEC, "http://host.docker.internal:18081")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(brief)
    store = FindingsStore(engagement / ".pentest" / "findings")
    store.submit_pending(FindingRecord(
        id="candidate-1", dedup_hash="fixture-hash", submitted_by="lead",
        finding=Finding(title="Observed candidate", summary="Independent review pending",
                        endpoint="GET /sample", cwe="CWE-89", evidence="Synthetic response"),
    ))
    journal_path = tmp_path / "native-run-host" / "native-1.sqlite3"
    with RuntimeJournal(journal_path) as journal:
        journal.append_host(HostEvent(
            session_id="native-lead", run_id="native-1", event_id="started",
            origin="supervisor", actor_id="lead", kind="session_started",
            payload={"container": "synthetic"},
        ))
    auth = tmp_path / "auth.json"
    auth.write_text('{"secret":"synthetic-codex-auth-marker"}')
    run_root = tmp_path / "native-run"
    run_root.mkdir()
    (run_root / "private-state").write_text("synthetic-run-root-marker")
    digest = hashlib.sha256(brief.encode()).hexdigest()
    observation = score_native_blind(
        SPEC, store, report=None, journal_rows=[], error="lead timed out",
        run_id="native-1", scope_digest=digest, journal_path=journal_path,
    )
    retained, path = persist_native_blind_evidence(
        observation, artifact_root=tmp_path / "durable", brief=brief,
        journal_path=journal_path, store=store,
    )
    shutil.rmtree(engagement)
    shutil.rmtree(run_root)
    shutil.rmtree(journal_path.parent)
    auth.unlink()

    assert retained.status == "incomplete"
    assert path == tmp_path / "durable" / "native-1" / "observation.json"
    assert {file.name for file in path.parent.iterdir()} == {
        "observation.json", "journal.sqlite3", "pentest.md", "findings.json",
    }
    assert stat.S_IMODE(path.parent.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(file.stat().st_mode) == 0o600 for file in path.parent.iterdir())
    saved = json.loads(path.read_text())
    assert saved["status"] == "incomplete"
    assert saved["journal_path"] == str(path.parent / "journal.sqlite3")
    assert saved["artifact_path"] == saved["journal_path"]
    assert (path.parent / "pentest.md").read_text() == brief
    findings = json.loads((path.parent / "findings.json").read_text())
    assert [record["id"] for record in findings["records"]] == ["candidate-1"]
    with sqlite3.connect(path.parent / "journal.sqlite3") as journal:
        assert journal.execute("SELECT kind FROM events").fetchall() == [("session_started",)]
    assert all(b"synthetic-codex-auth-marker" not in file.read_bytes()
               and b"synthetic-run-root-marker" not in file.read_bytes()
               for file in path.parent.iterdir())


def test_native_evidence_without_journal_retains_empty_path(tmp_path: Path):
    brief = blind_native_brief(SPEC, "http://host.docker.internal:18081")
    store = FindingsStore(tmp_path / "engagement" / ".pentest" / "findings")
    observation = score_native_blind(
        SPEC, store, report=None, journal_rows=[], error="target setup incomplete",
        run_id="native-missing", scope_digest=hashlib.sha256(brief.encode()).hexdigest(),
        journal_path=tmp_path / "missing.sqlite3",
    )
    retained, path = persist_native_blind_evidence(
        observation, artifact_root=tmp_path / "durable", brief=brief,
        journal_path=tmp_path / "missing.sqlite3", store=store,
    )
    assert retained.journal_path == ""
    assert {file.name for file in path.parent.iterdir()} == {
        "observation.json", "pentest.md", "findings.json",
    }
    saved = json.loads(path.read_text())
    assert saved["journal_path"] == saved["artifact_path"] == ""
    assert saved["status"] == "incomplete"


def test_failed_journal_backup_downgrades_complete_result_and_retains_other_evidence(
    tmp_path: Path,
):
    brief = blind_native_brief(SPEC, "http://host.docker.internal:18081")
    digest = hashlib.sha256(brief.encode()).hexdigest()
    store = FindingsStore(tmp_path / "engagement" / ".pentest" / "findings")
    journal_path = tmp_path / "corrupt.sqlite3"
    journal_path.write_bytes(b"not a SQLite database")
    report = _report("no_candidates")
    report.scope_digest = digest
    report.journal_path = journal_path
    observation = score_native_blind(SPEC, store, report=report, journal_rows=ROWS)
    assert observation.status == "complete"
    retained, path = persist_native_blind_evidence(
        observation, artifact_root=tmp_path / "durable", brief=brief,
        journal_path=journal_path, store=store,
    )
    assert retained.status == "incomplete"
    assert retained.error == "host journal backup unavailable"
    assert {file.name for file in path.parent.iterdir()} == {
        "observation.json", "pentest.md", "findings.json",
    }
    saved = json.loads(path.read_text())
    assert saved["journal_path"] == saved["artifact_path"] == ""
    assert saved["status"] == "incomplete"
    assert saved["reason"] == "host journal backup unavailable"


def test_native_evidence_rejects_nonprivate_override_root(tmp_path: Path):
    brief = blind_native_brief(SPEC, "http://host.docker.internal:18081")
    store = FindingsStore(tmp_path / "engagement" / ".pentest" / "findings")
    observation = score_native_blind(
        SPEC, store, report=None, journal_rows=[], error="target unavailable",
        run_id="native-1", scope_digest=hashlib.sha256(brief.encode()).hexdigest(),
    )
    root = tmp_path / "public"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    with pytest.raises(ValueError, match="must be private"):
        persist_native_blind_evidence(
            observation, artifact_root=root, brief=brief,
            journal_path=tmp_path / "missing.sqlite3", store=store,
        )
    assert not (root / observation.run_id).exists()


def test_approval_from_another_actor_or_after_tool_does_not_complete_run():
    wrong_actor = [dict(row, event=dict(row["event"])) for row in ROWS]
    wrong_actor[2]["event"]["actor_id"] = "pentester-1"
    result = score_native_blind(SPEC, _Store(), report=_report("no_candidates"),
                                journal_rows=wrong_actor)
    assert result.status == "incomplete"
    late_approval = [dict(row, event=dict(row["event"])) for row in ROWS]
    late_approval[2]["position"] = 5
    result = score_native_blind(SPEC, _Store(), report=_report("no_candidates"),
                                journal_rows=late_approval)
    assert result.status == "incomplete"


def test_web_search_and_finding_mcp_do_not_count_as_kali_execution():
    for payload in (
        {"event": "tool_completed", "type": "webSearch", "status": "completed"},
        {"event": "tool_completed", "type": "mcpToolCall", "status": "completed",
         "server": "zero_findings", "tool": "submit_candidate_finding"},
    ):
        rows = [dict(row, event=dict(row["event"])) for row in ROWS]
        rows[3]["event"]["payload"] = payload
        result = score_native_blind(SPEC, _Store(), report=_report("no_candidates"),
                                    journal_rows=rows)
        assert result.status == "incomplete"


def test_approved_playwright_mcp_and_matching_completion_count():
    rows = [dict(row, event=dict(row["event"])) for row in ROWS]
    rows[1]["event"]["payload"] = {"tool": "mcp__playwright__browser_navigate"}
    rows[3]["event"]["payload"] = {
        "event": "tool_completed", "type": "mcpToolCall", "status": "completed",
        "server": "playwright", "tool": "browser_navigate",
    }
    result = score_native_blind(SPEC, _Store(), report=_report("no_candidates"),
                                journal_rows=rows)
    assert result.status == "complete"


def test_failed_or_missing_native_run_is_incomplete_and_cross_run_events_do_not_count():
    other_rows = [{**row, "event": {**row["event"], "run_id": "other"}} for row in ROWS]
    failed = score_native_blind(SPEC, _Store(), report=_report("failed", "failed", "bad plan"),
                                journal_rows=ROWS)
    assert failed.status == "incomplete" and failed.error == "bad plan"
    absent = score_native_blind(
        SPEC, _Store(), report=None, journal_rows=other_rows, error="target setup incomplete",
        run_id="native-1", scope_digest="scope-hash", journal_path=Path("missing.sqlite3"),
    )
    assert absent.status == "incomplete"
    assert absent.error == "target setup incomplete"
    assert absent.coverage.tool_calls == 0


def _settings(tmp_path: Path) -> NativeRunSettings:
    return NativeRunSettings(
        engagement_dir=tmp_path, run_root=tmp_path / "native-run",
        auth_source=tmp_path / "auth.json", image="unused", goal="test",
        target_routes=("http://fixture.test:8080=127.0.0.1:8080",), run_id="native-1",
    )


async def test_deadline_uses_cooperative_cancel_and_fences_after_runner_stops(tmp_path: Path):
    events: list[str] = []

    async def runner(settings):
        await settings.cancel_event.wait()
        events.append("runner stopped")
        return _report()

    def fence(run_id):
        assert run_id == "native-1"
        assert events == ["runner stopped"]
        events.append("fenced")
        return False

    report, reason = await run_native_with_deadline(
        _settings(tmp_path), deadline_s=0.001, grace_s=0.1, hard_stop_s=0.1,
        runner=runner, fence=fence,
    )
    assert report is None and "deadline" in reason
    assert events == ["runner stopped", "fenced"]


async def test_stalled_runner_is_force_removed_then_fenced_again(tmp_path: Path):
    release = asyncio.Event()
    loop = asyncio.get_running_loop()
    calls: list[str] = []

    async def runner(settings):
        await settings.cancel_event.wait()
        await release.wait()
        return _report()

    def fence(run_id):
        calls.append(run_id)
        if len(calls) == 1:
            loop.call_soon_threadsafe(release.set)
            return True
        return False

    report, reason = await run_native_with_deadline(
        _settings(tmp_path), deadline_s=0.001, grace_s=0.01, hard_stop_s=0.1,
        runner=runner, fence=fence,
    )
    assert report is None and "deadline" in reason
    assert calls == ["native-1", "native-1"]


async def test_unverified_actor_cleanup_never_returns_a_result(tmp_path: Path):
    async def runner(_settings):
        return _report()

    def fence(_run_id):
        raise NativeCleanupError("docker ps failed")

    with pytest.raises(NativeCleanupError, match="docker ps failed"):
        await run_native_with_deadline(_settings(tmp_path), deadline_s=1,
                                       runner=runner, fence=fence)


def test_label_fence_checks_remove_result_and_absence(monkeypatch):
    commands: list[list[str]] = []
    responses = iter([
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
        subprocess.CompletedProcess([], 0, "", ""),
    ])

    def run(args, **_kwargs):
        commands.append(args)
        return next(responses)

    monkeypatch.setattr("tests.regression.native_blind.subprocess.run", run)
    assert fence_native_run_containers("native-1")
    assert commands[1] == ["docker", "rm", "-f", "a" * 12]
    assert commands[0][-1] == "label=zero.native.run_id=native-1"


def test_label_fence_refuses_failed_docker_removal(monkeypatch):
    responses = iter([
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
        subprocess.CompletedProcess([], 1, "", "failed"),
    ])
    monkeypatch.setattr("tests.regression.native_blind.subprocess.run",
                        lambda _args, **_kwargs: next(responses))
    with pytest.raises(NativeCleanupError, match="removal failed"):
        fence_native_run_containers("native-1")


def test_target_teardown_refuses_a_remaining_published_container(monkeypatch):
    responses = iter([
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
    ])
    monkeypatch.setattr("tests.regression.conftest.subprocess.run",
                        lambda _args, **_kwargs: next(responses))
    with pytest.raises(TargetCleanupError, match="remains"):
        _remove_target_container("zero-reg-fixture")


def test_target_teardown_refuses_failed_docker_removal(monkeypatch):
    responses = iter([
        subprocess.CompletedProcess([], 0, "a" * 12 + "\n", ""),
        subprocess.CompletedProcess([], 1, "", "failed"),
    ])
    monkeypatch.setattr("tests.regression.conftest.subprocess.run",
                        lambda _args, **_kwargs: next(responses))
    with pytest.raises(TargetCleanupError, match="removal failed"):
        _remove_target_container("zero-reg-fixture")


def test_target_teardown_accepts_absent_container_without_removal(monkeypatch):
    calls: list[list[str]] = []

    def run(args, **_kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("tests.regression.conftest.subprocess.run", run)
    _remove_target_container("zero-reg-fixture")
    assert len(calls) == 1 and calls[0][1:3] == ["ps", "-aq"]


def test_regression_target_publishes_only_on_host_loopback(tmp_path: Path, monkeypatch):
    build_context = tmp_path / "target"
    build_context.mkdir()
    spec = TargetSpec(name="fixture", difficulty="easy", source="build", image="fixture",
                      build_context=build_context, container_port=3000, host_port=13000)
    calls: list[list[str]] = []

    def run(args, **_kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "container-id\n", "")

    monkeypatch.setattr("tests.regression.conftest._have", lambda _binary: True)
    monkeypatch.setattr("tests.regression.conftest._image_exists", lambda _image: True)
    monkeypatch.setattr("tests.regression.conftest._wait_healthy", lambda *_args: True)
    monkeypatch.setattr("tests.regression.conftest._remove_target_container", lambda _name: None)
    monkeypatch.setattr("tests.regression.conftest.subprocess.run", run)
    with running_regression_target(spec) as url:
        assert url == "http://host.docker.internal:13000"
    run_args = next(args for args in calls if args[:2] == ["docker", "run"])
    assert run_args[run_args.index("-p") + 1] == "127.0.0.1:13000:3000"


async def test_native_worker_observation_carries_playwright_identity(monkeypatch):
    class Agent:
        async def stream_turn(self, _prompt, *, turn_id):
            base = dict(actor_id="lead", turn_id=turn_id, provider_turn_id="provider-1",
                        thread_id="thread-1")
            yield AgentEvent("tool_completed", payload={"item": {
                "type": "mcpToolCall", "status": "completed", "server": "playwright",
                "tool": "browser_navigate",
            }}, **base)
            yield AgentEvent("turn_completed", **base)

    worker = NativeSessionWorker(session_id="session-1", run_id="native-1",
                                 actor_id="lead", agent=Agent(), reviewed_tools=True)
    emitted = []

    async def emit(kind, *, turn_id=None, payload=None):
        emitted.append((kind, turn_id, payload))

    monkeypatch.setattr(worker, "_emit", emit)
    command = SimpleNamespace(turn_id="lead-1", command_id="command-1",
                              payload={"prompt": "visit the fixture"})
    await worker._turn(command)
    observed = [payload for kind, _turn, payload in emitted
                if kind == "agent_tool_observation"]
    assert observed == [{"event": "tool_completed", "provider_turn_id": "provider-1",
                         "type": "mcpToolCall", "status": "completed",
                         "server": "playwright", "tool": "browser_navigate"}]
