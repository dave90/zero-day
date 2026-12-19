"""Offline collaboration and recovery regressions for the Ralph/swarm adapter."""
from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from dataclasses import asdict

import pytest
from click.testing import CliRunner

from zero.cli import main
from zero.llm.backend import LLMBackend, LLMResponse
from zero.orchestrator.orchestrator import Orchestrator, OrchestratorConfig
from zero.orchestrator.router import AgentRouter
from zero.ralph import state
from zero.ralph.checkpoint import save_checkpoint
from zero.ralph.driver import RalphDriver
from zero.ralph.execution import RalphExecution
from zero.ralph.prd import PRD, PRDTask, load_prd, save_prd
from zero.swarm.models import RalphPassResult, RalphTaskOutcome
from zero.swarm.runtime import SwarmRuntime
from zero.swarm.store import SwarmStore
from zero.tools.remote import wrap_with_remote
from zero.tools.base import ToolResult
from tests.unit.test_swarm_runtime import (
    FINDING, BlockingBackend, ScriptedBackend, action, final, pentester_final, validator_final,
)
from tests.unit.test_router import _finding, _crashing_driver, _confirming_driver


def task(tid, **kwargs):
    return PRDTask(id=tid, title=f"Investigate {tid}", acceptanceCriteria="tested with evidence",
                   **kwargs)


def make_orch(tmp_path, **kwargs):
    return Orchestrator(OrchestratorConfig(
        cwd=tmp_path, backend="echo", use_container=False, ralph=True,
        swarm_size=2, ralph_resume=True, ralph_iterations=1,
        ralph_epics=False, ralph_approve_prd=False, **kwargs,
    ))


def close(orch):
    orch.audit.close()
    orch.thinking.close()


class Judge(LLMBackend):
    def __init__(self):
        self.prompts = []

    async def run(self, system_prompt, messages, tools):
        self.prompts.append("\n".join(m.content for m in messages))
        tid = "t1" if '"id": "t1"' in self.prompts[-1] else "t2"
        return LLMResponse(text=final(json.dumps({"verdicts": [
            {"task_id": tid, "completed": True, "reason": "independently checked evidence"}
        ]})))


async def test_parallel_tasks_share_evidence_and_complete_independently(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    prd = PRD(tasks=[task("t1", priority=1), task("t2", priority=2),
                     task("later", priority=3)])
    save_prd(state.prd_path(tmp_path), prd)
    orch = make_orch(tmp_path)
    judge = Judge()
    orch.backend = judge
    content = "Authorization: Bearer chain-token"
    eid = "ev_" + hashlib.sha256(content.encode()).hexdigest()[:16]
    peer1 = ScriptedBackend([
        action("swarm_publish_evidence", {
            "kind": "credential", "target": "/login", "summary": "token", "content": content,
        }),
        action("swarm_send", {"to": "worker-2", "body": "Use the recovered token",
                              "evidence_ids": [eid]}),
        action("await_swarm_event", {"timeout": 0.1}),
        final("t1: token recovery tested"),
    ])
    peer2 = ScriptedBackend([
        action("await_swarm_event", {"timeout": 0.1}),
        action("swarm_query_evidence", {"evidence_id": eid}),
        action("dispatch_pentester", {"target": "/admin", "attack_idea": "use recovered token",
                                       "context": content}),
        action("await_subagents", {"which": "all"}),
        action("dispatch_validator", {**FINDING, "source_subagent": "peer child"}),
        action("await_subagents", {"which": "all"}),
        final("t2: independently confirmed admin token access"),
    ])
    orch._swarm_backend_factory = lambda i: peer1 if i.worker_id == "worker-1" else peer2
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("Combined evidence")])
    orch._subagent_backend_factory = lambda rec: ScriptedBackend([pentester_final()])
    orch.router = AgentRouter(store=orch.findings_store,
                             backend=ScriptedBackend([validator_final()]),
                             tools=orch.registry.catalog(), project_context=None)
    try:
        await asyncio.wait_for(RalphDriver(orch, None).run(), 10)
        saved = load_prd(state.prd_path(tmp_path))
        assert [(t.status, t.passes) for t in saved.tasks] == [
            ("completed", 1), ("completed", 1), ("pending", 0)
        ]
        assert len(judge.prompts) == 2
        assert content in judge.prompts[1]
        assert "chain-token" in "\n".join(peer2.histories[-1])
        assert len(orch.findings_store.all_records("confirmed")) == 1
        assert (tmp_path / ".ralph/swarm/state.sqlite3").exists()
        assert (tmp_path / ".ralph_logs/.pentest_1/swarm/state.sqlite3").exists()
        assert "later" in state.final_report_path(tmp_path).read_text()
        assert orch._swarm_runtime is None
        with sqlite3.connect(tmp_path / ".ralph/swarm/state.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM work_items WHERE owner_worker_id IS NOT NULL").fetchone()[0] == 0
            assert db.execute("SELECT count(*) FROM ralph_attempts").fetchone()[0] == 2
    finally:
        close(orch)


def test_ready_tasks_respect_dependencies_priority_and_mutable_resources():
    prd = PRD(tasks=[task("blocked", priority=0, depends_on=["parent"]),
                     task("parent", priority=1, resource_keys=["account"]),
                     task("same-account", priority=2, resource_keys=["account"]),
                     task("independent", priority=3)])
    prd.validate_graph()
    assert [t.id for t in prd.ready(3)] == ["parent", "independent"]
    prd.by_id("parent").status = "completed"
    assert [t.id for t in prd.ready(2)] == ["blocked", "same-account"]


@pytest.mark.parametrize("tasks", [
    [task("same"), task("same")], [task("unknown", depends_on=["missing"])],
    [task("a", depends_on=["b"]), task("b", depends_on=["a"])],
])
def test_invalid_dependency_graphs_are_rejected(tasks):
    with pytest.raises(ValueError):
        PRD(tasks=tasks).validate_graph()


def test_prd_mapping_priorities_shared_evidence_and_definition_changes(tmp_path):
    store = SwarmStore(tmp_path / "state.sqlite3")
    store.register_worker("worker-1", "actor", "zero-1")
    prd = PRD(tasks=[task("t1", priority=1), task("t2", priority=2, depends_on=["t1"])])
    try:
        mapping = store.sync_prd(prd)
        assert store.list_work()[0]["prd_task_id"] == "t1"
        assert store.claim_work("worker-1", mapping["t2"]) is None
        for tid in ("t1", "t2"):
            store.publish_evidence("worker-1", kind="observation", target="/", summary="same",
                                   content="shared observation", work_id=mapping[tid])
        assert store.task_evidence("t1")[0]["evidence_id"] == store.task_evidence("t2")[0]["evidence_id"]
        for t in prd.tasks:
            t.status = "completed"
        prd.by_id("t1").description = "changed test"
        new = store.sync_prd(prd)
        assert new["t1"] != mapping["t1"]
        assert all(t.status == "pending" for t in prd.tasks)
        assert store.task_evidence("t1") == []
        store.backup(tmp_path / "backup.sqlite3")
        with sqlite3.connect(tmp_path / "backup.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM ralph_tasks").fetchone()[0] == 2
    finally:
        store.close()


async def test_fewer_tasks_than_peers_needs_no_fake_bootstrap_work(tmp_path):
    orch = make_orch(tmp_path)
    runtime = SwarmRuntime(orch, None, store_path=tmp_path / ".ralph/swarm/state.sqlite3")
    runtime.store.sync_prd(PRD(tasks=[task("t1")]))
    orch._swarm_backend_factory = lambda i: ScriptedBackend([final("t1 covered")])
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("one task")])
    try:
        result = await runtime.run_ralph_pass(1, [task("t1")], "execute approved task")
        assert len(result.outcomes) == 1
        assert len(runtime.workers) == 1
        assert len(runtime.store.list_work()) == 1
        assert runtime.workers[0].rate_limiter is runtime.shared_limiter
        assert not result.interrupted
    finally:
        await runtime.close()
        close(orch)


async def test_timeout_stops_workers_and_preserves_partial_work(tmp_path):
    orch = make_orch(tmp_path, ralph_pass_timeout_seconds=0.05)
    runtime = SwarmRuntime(orch, None, store_path=tmp_path / ".ralph/swarm/state.sqlite3")
    runtime.store.sync_prd(PRD(tasks=[task("t1")]))
    orch._swarm_backend_factory = lambda i: BlockingBackend()
    try:
        result = await asyncio.wait_for(runtime.run_ralph_pass(1, [task("t1")], "execute"), 3)
        assert result.interrupted and result.outcomes[0].interrupted
        assert runtime.store.task_evidence("t1")[0]["kind"] == "attempt_started"
        assert all(t.done() for t in runtime._tasks)
        assert all(w._lease_task.done() for w in runtime.workers)
    finally:
        await runtime.close()
        close(orch)


async def test_peer_failure_does_not_discard_healthy_peer_result(tmp_path, monkeypatch):
    monkeypatch.setattr("zero.swarm.worker._TURN_RETRY_DELAYS", (0, 0))
    orch = make_orch(tmp_path)
    runtime = SwarmRuntime(orch, None, store_path=tmp_path / ".ralph/swarm/state.sqlite3")
    tasks = [task("t1"), task("t2")]
    runtime.store.sync_prd(PRD(tasks=tasks))
    orch._swarm_backend_factory = lambda i: ScriptedBackend(
        [] if i.worker_id == "worker-1" else [final("healthy work retained")]
    )
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("partial wave")])
    try:
        result = await runtime.run_ralph_pass(1, tasks, "execute")
        assert result.outcomes[0].interrupted
        assert not result.interrupted  # a local peer crash permits the next retry wave
        assert not result.outcomes[1].interrupted
        assert result.outcomes[1].summary == "healthy work retained"
        assert all(w._finished for w in runtime.workers)
    finally:
        await runtime.close()
        close(orch)


def test_v1_database_migration_preserves_coordination_and_evidence(tmp_path):
    path = tmp_path / "state.sqlite3"
    store = SwarmStore(path)
    store.register_worker("worker-1", "actor", "zero-1")
    wid, _ = store.create_work("worker-1", kind="recon", title="old work", target="/", hypothesis="h")
    ev = store.publish_evidence("worker-1", kind="http", target="/", summary="old evidence",
                                content="old response", work_id=wid)
    store.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE schema_meta SET version=1")
        for name in ("ralph_tasks", "ralph_attempts", "evidence_links"):
            db.execute(f"DROP TABLE {name}")
        db.execute("ALTER TABLE work_items DROP COLUMN prd_task_id")
    recovered = SwarmStore(path)
    try:
        assert recovered.list_work()[0]["title"] == "old work"
        assert recovered.query_evidence("worker-1", work_id=wid)[0]["evidence_id"] == ev.evidence_id
        assert recovered._db.execute("SELECT version FROM schema_meta").fetchone()[0] == 2
        assert recovered._db.execute("SELECT count(*) FROM evidence_links").fetchone()[0] == 1
    finally:
        recovered.close()


def test_expired_owner_cannot_renew_or_publish_work_completion(tmp_path):
    now = [100.0]
    store = SwarmStore(tmp_path / "state.sqlite3", clock=lambda: now[0])
    store.register_worker("worker-1", "actor-1", "zero-1")
    wid, _ = store.create_work("worker-1", kind="recon", title="t", target="/", hypothesis="h")
    claim = store.claim_work("worker-1", wid, lease_seconds=1)
    try:
        now[0] += 2
        assert not store.update_work("worker-1", wid, claim.lease_token, action="renew")
        assert not store.update_work("worker-1", wid, claim.lease_token, action="complete")
        assert not store.owns_work("worker-1", wid, claim.lease_token)
    finally:
        store.close()


async def test_multiple_waves_keep_task_specific_review_gaps(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    orch = make_orch(tmp_path)
    orch.cfg.ralph_iterations = 2
    save_prd(state.prd_path(tmp_path), PRD(tasks=[task("t1"), task("t2")]))
    judge = ScriptedBackend([
        final(json.dumps({"verdicts": [{"task_id": "t1", "completed": False, "reason": "test the second role"}]})),
        final(json.dumps({"verdicts": [{"task_id": "t2", "completed": True, "reason": "covered"}]})),
        final(json.dumps({"verdicts": [{"task_id": "t1", "completed": True, "reason": "both roles checked"}]})),
    ])
    orch.backend = judge
    peers = []

    def backend(identity):
        iteration = orch._swarm_runtime.iteration
        peer = ScriptedBackend([
            action("swarm_publish_evidence", {"kind": "test", "target": "/", "summary": "observed",
                                               "content": f"{iteration}: {identity.worker_id} tested"}),
            final(f"wave {iteration} tests complete"),
        ])
        peers.append((identity.actor_id, peer))
        return peer

    orch._swarm_backend_factory = backend
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("wave summary")])
    try:
        await RalphDriver(orch, None).run()
        prd = load_prd(state.prd_path(tmp_path))
        assert [(t.status, t.passes) for t in prd.tasks] == [("completed", 2), ("completed", 1)]
        assert len(peers) == 3 and len({aid for aid, _ in peers}) == 3
        assert "test the second role" in "\n".join(peers[-1][1].histories[0])
        assert (tmp_path / ".ralph_logs/.pentest_2/swarm/state.sqlite3").exists()
    finally:
        close(orch)


def test_dossier_names_do_not_collide_after_sanitizing(tmp_path):
    assert state.dossier_path(tmp_path, "a/b") != state.dossier_path(tmp_path, "a_b")
    assert state.dossier_path(tmp_path, "../t1").parent == state.dossiers_dir(tmp_path)


async def test_remote_cleanup_uses_actor_identity_and_fails_before_reset(tmp_path):
    class RPC:
        def __init__(self):
            self.calls = []
            self.fail = False

        async def call(self, name, args):
            self.calls.append((name, args))
            if self.fail:
                return ToolResult(ok=False, output="cleanup unavailable")
            return ToolResult(ok=True, output="bg1 running" if args.get("action") == "list" else "ok")

    orch = make_orch(tmp_path)
    rpc = RPC()
    try:
        for name in ("python_exec", "python_bg"):
            orch.registry.replace(wrap_with_remote(orch.registry.get(name), rpc))
        await orch._invoke_tool(orch.registry.get("python_exec"), {
            "code": "print(1)", "session_id": "forged",
        }, session_id="actual-peer")
        await orch._close_tool_sessions(strict=True)
        assert all(args["session_id"] == "actual-peer" for _, args in rpc.calls)
        assert any(name == "python_exec" and args.get("action") == "cancel" for name, args in rpc.calls)
        assert any(name == "python_bg" and args.get("action") == "stop" for name, args in rpc.calls)
        await orch._invoke_tool(orch.registry.get("python_exec"), {}, session_id="actual-peer")
        rpc.fail = True
        with pytest.raises(RuntimeError, match="Cannot safely reset"):
            await orch._close_tool_sessions(strict=True)
    finally:
        close(orch)


async def test_stalled_tasks_do_not_starve_other_ready_tasks(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    orch = make_orch(tmp_path)
    orch.cfg.ralph_iterations = 5
    save_prd(state.prd_path(tmp_path), PRD(tasks=[task(f"t{i}", priority=i) for i in range(1, 5)]))

    class IncompleteJudge(LLMBackend):
        async def run(self, system_prompt, messages, tools):
            text = "\n".join(m.content for m in messages)
            tid = next(f"t{i}" for i in range(1, 5) if f'"id": "t{i}"' in text)
            return LLMResponse(text=final(json.dumps({"verdicts": [
                {"task_id": tid, "completed": False, "reason": "Concrete testing still needed"}
            ]})))

    orch.backend = IncompleteJudge()
    orch._swarm_backend_factory = lambda i: ScriptedBackend([final("No new observations")])
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("Still pending")])
    try:
        await RalphDriver(orch, None).run()
        prd = load_prd(state.prd_path(tmp_path))
        assert [t.passes for t in prd.tasks] == [3, 3, 2, 2]
        assert all(t.status == "pending" for t in prd.tasks)
        assert prd.by_id("t1").note.startswith("Stalled")
    finally:
        close(orch)


def test_changed_prerequisites_archive_dossiers_and_invalidate_completion(tmp_path):
    orch = make_orch(tmp_path)
    execution = RalphExecution(RalphDriver(orch, None))
    execution.store = SwarmStore(execution.database)
    prd = PRD(tasks=[task("t1"), task("t2", depends_on=["t1"])])
    try:
        execution._prepare_dossiers(prd)
        execution.store.sync_prd(prd)
        for t in prd.tasks:
            t.status = "completed"
            path = state.dossier_path(tmp_path, t.id)
            path.write_text(path.read_text() + "obsolete conclusion\n")
        prd.by_id("t1").description = "Revised prerequisite coverage"
        execution._prepare_dossiers(prd)
        execution.store.sync_prd(prd)
        assert all(t.status == "pending" for t in prd.tasks)
        assert all("obsolete conclusion" not in state.dossier_path(tmp_path, t.id).read_text()
                   for t in prd.tasks)
        assert len(list((state.logs_dir(tmp_path) / "revised_tasks").glob("*.md"))) == 2
    finally:
        execution.store.close()
        close(orch)


async def test_cancel_retains_evidence_and_leaves_task_pending(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    orch = make_orch(tmp_path)
    save_prd(state.prd_path(tmp_path), PRD(tasks=[task("t1")]))
    blocked = BlockingBackend()
    orch._swarm_backend_factory = lambda i: blocked
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("partial work")])
    running = asyncio.create_task(RalphDriver(orch, None).run())
    try:
        await asyncio.wait_for(blocked.started.wait(), 3)
        assert orch._swarm_runtime.respond_now()
        await asyncio.wait_for(running, 5)
        saved = load_prd(state.prd_path(tmp_path))
        assert saved.by_id("t1").status == "pending"
        assert "Interrupted" in state.dossier_path(tmp_path, "t1").read_text() or "cancelled" in state.dossier_path(tmp_path, "t1").read_text()
        assert not [t for t in asyncio.all_tasks() if t.get_name().startswith("lease-renewal-")]
    finally:
        running.cancel()
        await asyncio.gather(running, return_exceptions=True)
        close(orch)


async def test_cancelled_child_tool_observations_are_saved_before_its_final(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    files = tmp_path / "zero_files"
    files.mkdir()
    (files / "source.txt").write_text("concrete access-control evidence")
    monkeypatch.setenv("ZERO_FILES_ROOT", str(files))
    orch = make_orch(tmp_path)
    runtime = SwarmRuntime(orch, None, store_path=tmp_path / ".ralph/swarm/state.sqlite3")
    orch._swarm_runtime = runtime
    runtime.store.sync_prd(PRD(tasks=[task("t1")]))
    blocked = asyncio.Event()

    class Child(LLMBackend):
        calls = 0

        async def run(self, system_prompt, messages, tools):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(text=action("read_file", {"path": "source.txt"}))
            blocked.set()
            await asyncio.Event().wait()

    orch._subagent_backend_factory = lambda rec: Child()
    orch._swarm_backend_factory = lambda i: ScriptedBackend([
        action("dispatch_pentester", {"target": "/", "attack_idea": "check access"}),
        action("await_subagents", {"which": "all"}),
    ])
    orch._swarm_summarizer_backend_factory = lambda: ScriptedBackend([final("partial")])
    running = asyncio.create_task(runtime.run_ralph_pass(1, [task("t1")], "execute"))
    try:
        await asyncio.wait_for(blocked.wait(), 3)
        runtime.cancel_turns()
        result = await asyncio.wait_for(running, 3)
        assert result.interrupted
        observations = runtime.store.task_evidence("t1")
        assert any(e["kind"] == "tool_result" and "concrete access-control evidence" in e["content"]
                   for e in observations)
        assert runtime.workers[0].subagents.running_counts() == (0, 0)
    finally:
        running.cancel()
        await asyncio.gather(running, return_exceptions=True)
        await runtime.close()
        orch._swarm_runtime = None
        close(orch)


async def test_pending_finding_can_be_revalidated_without_duplicate_files(tmp_path):
    orch = make_orch(tmp_path)
    router = AgentRouter(store=orch.findings_store, backend=orch.backend, tools=[], project_context=None)
    try:
        pending = await router.handle_finding_submit(_finding(), drive_validator=_crashing_driver)
        confirmed = await router.handle_finding_submit(
            _finding(), drive_validator=_confirming_driver, retry_pending=True
        )
        assert confirmed.record.id == pending.record.id
        assert len(orch.findings_store.all_records("confirmed")) == 1
        assert orch.findings_store.all_records("pending") == []
        store = SwarmStore(tmp_path / "coordination.sqlite3")
        try:
            store.register_worker("worker-1", "actor", "zero-1")
            cid, _ = store.reserve_candidate("same", {}, "worker-1")
            store.commit_candidate_verdict(cid, "pending", "validator-1")
            assert store.reserve_candidate("same", {}, "worker-1")[1]
        finally:
            store.close()
    finally:
        close(orch)


@pytest.mark.parametrize("phase", ["executing", "reviewing", "committed"])
async def test_resume_checkpoint_is_idempotent_and_can_switch_to_single(tmp_path, monkeypatch, phase):
    monkeypatch.chdir(tmp_path)
    prd = PRD(tasks=[task("t1")])
    save_prd(state.prd_path(tmp_path), prd)
    checkpoint = {
        "run_id": "old-run", "version": 1, "iteration": 1, "phase": phase,
        "prd": prd.model_dump(), "task_ids": ["t1"], "verdicts": {},
        "result": asdict(RalphPassResult(1, [RalphTaskOutcome("t1", "worker-1", "concrete tests")],
                                         "concrete tests")),
    }
    if phase == "committed":
        prd.by_id("t1").status = "completed"
        prd.by_id("t1").passes = 1
        checkpoint["committed_prd"] = prd.model_dump()
        checkpoint["verdicts"] = {"t1": {"task_id": "t1", "completed": True, "reason": "verified"}}
        save_prd(state.prd_path(tmp_path), prd)
    save_checkpoint(tmp_path / ".ralph/passes/000001.json", checkpoint)
    if phase == "executing":
        store = SwarmStore(tmp_path / ".ralph/swarm/state.sqlite3")
        store.sync_prd(prd)
        store.start_task(1, "t1", "worker-1")
        store.close()
    orch = make_orch(tmp_path)
    orch.cfg.swarm_size = 1
    orch.backend = Judge()
    calls = []

    async def single(**kwargs):
        calls.append(kwargs)
        return "t1 tested"

    orch._run_orchestrated_pass = single
    try:
        await RalphDriver(orch, None).run()
        saved = load_prd(state.prd_path(tmp_path))
        assert saved.by_id("t1").status == "completed"
        assert saved.by_id("t1").passes == (2 if phase == "executing" else 1)
        assert len(calls) == (1 if phase == "executing" else 0)
        assert state.progress_path(tmp_path).read_text().count("## Iteration 1\n") == 1
        before = state.progress_path(tmp_path).read_text()
        orch.cfg.ralph_iterations = 0
        await RalphDriver(orch, None).run()
        assert state.progress_path(tmp_path).read_text() == before
        assert load_prd(state.prd_path(tmp_path)).by_id("t1").passes == saved.by_id("t1").passes
    finally:
        close(orch)


async def test_recovery_does_not_count_a_task_that_never_started(tmp_path):
    prd = PRD(tasks=[task("t1")])
    save_prd(state.prd_path(tmp_path), prd)
    save_checkpoint(tmp_path / ".ralph/passes/000001.json", {
        "run_id": "before-start", "version": 1, "iteration": 1,
        "phase": "executing", "prd": prd.model_dump(), "task_ids": ["t1"], "verdicts": {},
    })
    orch = make_orch(tmp_path)
    orch.cfg.ralph_iterations = 0
    try:
        await RalphDriver(orch, None).run()
        assert load_prd(state.prd_path(tmp_path)).by_id("t1").passes == 0
    finally:
        close(orch)


def test_cli_accepts_ralph_swarm_without_starting_a_backend(monkeypatch, tmp_path):
    seen = []

    async def fake_run(self):
        seen.append(self.cfg)

    monkeypatch.setattr(Orchestrator, "run_interactive", fake_run)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["run", "--ralph", "--swarm-size", "3",
                                     "--ralph-pass-timeout", "90", "--no-container"])
    assert result.exit_code == 0, result.output
    assert seen[0].swarm_size == 3 and seen[0].ralph_pass_timeout_seconds == 90
