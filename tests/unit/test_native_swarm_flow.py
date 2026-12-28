"""Scripted native swarm actors exercise board and verdict authority."""
from __future__ import annotations

import asyncio
import copy
import json
import time

import pytest

from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_swarm_board import NativeSwarmBoard
from zero.runtime.native_swarm_flow import NativeSwarmFlow

from tests.unit.test_native_single_flow import VALIDATION, _manager, _Plan, _Supervisor
from tests.unit.test_native_swarm_board import dossier, plan


def _worker_json() -> str:
    return json.dumps({"delegate": [], "dossier": dossier(),
                       "messages": [], "discoveries": []})


def _task_review(decision: str, reason: str, next_action: str = "") -> str:
    return json.dumps({"decision": decision, "reason": reason, "next_action": next_action})


def _epic_close() -> _Plan:
    return _Plan(texts=(json.dumps({
        "covered": True, "reason": "Every observed order surface passed Task Review",
        "missing_work": "",
    }),))


def _budgets() -> dict[str, int]:
    return {"lead": 5, "pentester": 1, "finding_validator": 1,
            "swarm_worker": 2, "plan_reviewer": 1, "task_reviewer": 1}


async def _approve(_request: dict) -> dict[str, str]:
    return {"decision": "approve"}


async def test_unanswered_reviewed_plan_automatically_approves_and_cleans_prompt(tmp_path, monkeypatch):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .02)
    prompt_closed = asyncio.Event()
    received = []

    async def checkpoint(request):
        received.append(request)
        assert 0 < request["expires_at"] - time.time() <= .02
        assert board.snapshot()["plan_review"]["approved"]
        try:
            await asyncio.Event().wait()
        finally:
            prompt_closed.set()

    manager, journal, _ = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(plan()),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({"approved": True, "feedback": "Mapped"}),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read tested"),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Write tested"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete", result.error
        assert len(received) == 1 and prompt_closed.is_set()
        assert board.snapshot()["approved_revision"] == 1
        approvals = [row["event"]["payload"]["detail"] for row in journal.events_for_run(manager.run_id)
                     if row["origin"] == "swarm_board"
                     and row["event"]["payload"].get("operation") == "plan_approved"]
        assert approvals == [{"revision": 1, "operator_id": "operator-timeout"}]
        assert any("automatically approved" in message["text"] for message in board.snapshot()["messages"])
    finally:
        journal.close()


@pytest.mark.parametrize("decision", ["approve", "revise", "abort"])
async def test_manual_plan_answer_takes_precedence_over_timeout(tmp_path, monkeypatch, decision):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .02)

    async def checkpoint(_request):
        return {"decision": decision, "feedback": "Operator response"}

    manager, journal, _ = _manager(tmp_path, {}, max_concurrent=2)
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    flow = NativeSwarmFlow(manager, board, checkpoint=checkpoint)
    try:
        assert await flow._plan_checkpoint({"revision": 1, "plan": plan()}) == {
            "decision": decision, "feedback": "Operator response",
        }
        await asyncio.sleep(.03)
        assert board.snapshot()["approved_revision"] is None
    finally:
        journal.close()


@pytest.mark.parametrize("cancel", [False, True])
async def test_plan_response_stops_timeout_while_revision_feedback_is_pending(tmp_path, monkeypatch, cancel):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .02)
    entered, feedback = asyncio.Event(), asyncio.Event()

    async def checkpoint(request):
        request["on_response"]()
        entered.set()
        await feedback.wait()
        return {"decision": "revise", "feedback": "Cover both roles"}

    manager, journal, _ = _manager(tmp_path, {}, max_concurrent=2)
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    board.propose_plan(plan(), source="lead")
    flow = NativeSwarmFlow(manager, board, checkpoint=checkpoint)
    task = asyncio.create_task(flow._plan_checkpoint({"revision": 1, "plan": plan()}))
    try:
        await entered.wait()
        await asyncio.sleep(.04)
        assert not task.done()
        if cancel:
            flow.request_cancel()
        else:
            feedback.set()
        answer = await asyncio.wait_for(task, .5)
        assert answer["decision"] == ("abort" if cancel else "revise")
        assert board.snapshot()["approved_revision"] is None
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        journal.close()


async def test_cancelled_plan_checkpoint_cannot_automatically_approve(tmp_path, monkeypatch):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .02)
    entered, closed = asyncio.Event(), asyncio.Event()

    async def checkpoint(_request):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            closed.set()

    manager, journal, _ = _manager(tmp_path, {}, max_concurrent=2)
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    flow = NativeSwarmFlow(manager, board, checkpoint=checkpoint)
    task = asyncio.create_task(flow._plan_checkpoint({"revision": 1, "plan": plan()}))
    try:
        await entered.wait()
        flow.request_cancel()
        assert (await task)["decision"] == "abort"
        assert closed.is_set()
        await asyncio.sleep(.03)
        assert board.snapshot()["approved_revision"] is None
    finally:
        journal.close()


async def test_stale_plan_checkpoint_cannot_approve_another_revision(tmp_path, monkeypatch):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .01)

    async def checkpoint(_request):
        await asyncio.Event().wait()

    manager, journal, _ = _manager(tmp_path, {}, max_concurrent=2)
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    board.propose_plan(plan(), source="lead")
    flow = NativeSwarmFlow(manager, board, checkpoint=checkpoint)
    try:
        with pytest.raises(ValueError, match="no longer matches"):
            await flow._plan_checkpoint({"revision": 0, "plan": plan()})
        assert board.snapshot()["approved_revision"] is None
    finally:
        journal.close()


async def test_plan_callback_failure_does_not_count_as_an_unanswered_timeout(tmp_path):
    async def checkpoint(_request):
        raise TimeoutError("Prompt transport failed")

    manager, journal, _ = _manager(tmp_path, {}, max_concurrent=2)
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    flow = NativeSwarmFlow(manager, board, checkpoint=checkpoint)
    try:
        with pytest.raises(TimeoutError, match="Prompt transport failed"):
            await flow._plan_checkpoint({"revision": 1, "plan": plan()})
        assert board.snapshot()["approved_revision"] is None
    finally:
        journal.close()


async def test_swarm_plan_concurrent_workers_and_independent_task_closure(tmp_path):
    draft = plan()
    draft["tasks"][1]["dependencies"] = []
    gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({"approved": True,
                                                  "feedback": "Coverage is mapped"}),)),
        "worker-1": _Plan(texts=(_worker_json(),), wait_gate=gate),
        "worker-2": _Plan(texts=(_worker_json(),), wait_gate=gate),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Both roles tested"),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Write cases tested"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=3, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    flow = NativeSwarmFlow(manager, board, checkpoint=_approve, max_workers=2,
                           max_validations=1)
    run = asyncio.create_task(flow.run("Assess the shop"))
    try:
        async def both_workers_waiting() -> None:
            while not all(any(actor.actor_id == actor_id and actor.wait_entered.is_set()
                              for actor in _Supervisor.instances)
                          for actor_id in ("worker-1", "worker-2")):
                await asyncio.sleep(0)

        await asyncio.wait_for(both_workers_waiting(), 2)
        gate.set()
        result = await asyncio.wait_for(run, 2)
        assert result.outcome == "complete"
        assert result.board["areas"][0]["closed_tasks"] == 2
        assert board.snapshot()["epics"]["orders"]["closed"]
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        gate.set()
        if not run.done():
            await run
        journal.close()


async def test_finished_worker_slot_refills_while_another_worker_is_running(tmp_path):
    draft = plan()
    draft["tasks"][1]["dependencies"] = []
    draft["inventory"].append({
        "id": "orders_export", "description": "GET /orders/export", "epic_id": "orders",
    })
    draft["tasks"].append({
        "id": "export", "epic_id": "orders", "title": "Export isolation",
        "description": "Check exported orders", "priority": 3,
        "acceptance_criteria": ["Compare two accounts"],
        "dependencies": ["read"], "surface_ids": ["orders_export"],
    })
    gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Coverage is mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "worker-2": _Plan(texts=(_worker_json(),), wait_gate=gate),
        "worker-3": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read checked"),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Export checked"),)),
        "task-reviewer-3": _Plan(texts=(_task_review("complete", "Write checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=3, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    run = asyncio.create_task(NativeSwarmFlow(
        manager, board, checkpoint=_approve, max_workers=2, max_validations=1,
    ).run("Assess the shop"))
    try:
        async def replacement_started() -> None:
            while not any(actor.actor_id == "worker-3" and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)

        await asyncio.wait_for(replacement_started(), 2)
        assert not gate.is_set()
        assert board.snapshot()["tasks"]["write"]["status"] == "in_progress"
        gate.set()
        assert (await asyncio.wait_for(run, 2)).outcome == "complete"
    finally:
        gate.set()
        if not run.done():
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
        journal.close()


async def test_invalid_surface_free_report_task_is_revised_before_operator_review(tmp_path):
    valid = plan()
    invalid = copy.deepcopy(valid)
    invalid["epics"].append({
        "id": "report", "title": "Validation and report", "description": "Summarize the run",
        "priority": 2, "acceptance_criteria": ["Produce a report"],
    })
    invalid["tasks"].append({
        "id": "write_report", "epic_id": "report", "title": "Write the report",
        "description": "Summarize all other tasks", "priority": 2,
        "acceptance_criteria": ["Include coverage"], "dependencies": ["read", "write"],
        "surface_ids": [],
    })
    checkpoint_revisions = []

    async def checkpoint(request: dict) -> dict[str, str]:
        checkpoint_revisions.append(request["revision"])
        return {"decision": "approve"}

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((json.dumps(invalid),), (json.dumps(valid),))),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "App surfaces are covered",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Reads checked"),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Writes checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert checkpoint_revisions == [1]
        assert any("task write_report must cover surfaces in its own epic" in message["text"]
                   for message in board.snapshot()["messages"])
        lead = next(actor for actor in _Supervisor.instances if actor.actor_id == "lead")
        assert "task write_report must cover surfaces in its own epic" in lead.prompts[1]
    finally:
        journal.close()


async def test_repeated_invalid_swarm_plan_fails_after_bounded_feedback(tmp_path):
    invalid = plan()
    invalid["tasks"][0]["surface_ids"] = []
    checkpoint_calls = []

    async def checkpoint(request: dict) -> dict[str, str]:
        checkpoint_calls.append(request)
        return {"decision": "approve"}

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=tuple((json.dumps(invalid),) for _ in range(5))),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "failed"
        assert "planning exceeded five attempts" in result.error
        assert "task read must cover surfaces in its own epic" in result.error
        assert board.snapshot()["pending_plan"] is None
        assert len(board.snapshot()["messages"]) == 5
        assert checkpoint_calls == []
    finally:
        journal.close()


async def test_worker_messages_reach_peer_and_lead_after_child_handoff(tmp_path):
    gate = asyncio.Event()
    first = json.dumps({
        "delegate": ["Check the account B response"], "dossier": dossier(),
        "messages": [
            {"recipients": "workers", "text": "Account B receives a denial on reads"},
            {"recipients": "lead", "text": "Read route is covered"},
            {"recipients": ["worker-9"], "text": "Private note"},
        ],
        "discoveries": [],
    })
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(plan()),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Coverage is mapped",
        }),)),
        "worker-1": _Plan(turn_texts=((first,), (_worker_json(),))),
        "pentester-1": _Plan(texts=("Account B received 403",), wait_gate=gate),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read roles tested"),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Write roles tested"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    run = asyncio.create_task(NativeSwarmFlow(
        manager, board, checkpoint=_approve, max_workers=1,
        max_children_per_task=1, max_validations=1,
    ).run("Assess the shop"))
    try:
        async def child_started() -> None:
            while not any(actor.actor_id == "pentester-1" and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)

        await asyncio.wait_for(child_started(), 2)
        assert len(board.snapshot()["messages"]) == 3
        gate.set()
        result = await asyncio.wait_for(run, 2)
        assert result.outcome == "complete"
        peer_prompt = next(actor for actor in _Supervisor.instances
                           if actor.actor_id == "worker-2").prompts[0]
        lead_prompt = next(actor for actor in _Supervisor.instances
                           if actor.actor_id == "lead-close-1").prompts[0]
        assert "Account B receives a denial" in peer_prompt
        assert "Read route is covered" not in peer_prompt
        assert "Private note" not in peer_prompt
        assert "Read route is covered" in lead_prompt
        assert board.snapshot()["tasks"]["read"]["dossier"]["child_agent_ids"] == [
            "pentester-1",
        ]
    finally:
        gate.set()
        if not run.done():
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
        journal.close()


@pytest.mark.parametrize("limit", [None, 0, 10, 11])
async def test_worker_delegation_uses_only_an_explicit_child_limit(tmp_path, limit):
    first = json.dumps({
        "delegate": [f"Focused question {index}" for index in range(11)],
        "dossier": dossier(), "messages": [], "discoveries": [],
    })
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(plan()),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({"approved": True, "feedback": "Mapped"}),)),
        "worker-1": _Plan(turn_texts=((first,), (_worker_json(),))),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read cases tested"),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Write cases tested"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=_approve, max_workers=1,
            max_children_per_task=limit, max_validations=1, max_task_attempts=1,
        ).run("Assess the shop")
        children = [actor for actor in _Supervisor.instances if actor.actor_id.startswith("pentester-")]
        if limit in {0, 10}:
            assert result.outcome == "incomplete", result.error
            assert not children
            return
        assert result.outcome == "complete", result.error
        assert len(board.snapshot()["tasks"]["read"]["dossier"]["child_agent_ids"]) == 11
        assert len(children) == 11 and all(actor.closed for actor in children)
        worker = next(actor for actor in _Supervisor.instances if actor.actor_id == "worker-1")
        assert ("Child limit: none (no per-task limit)" if limit is None else "Child limit: 11") in worker.prompts[0]
    finally:
        journal.close()


async def test_workers_with_overlapping_surfaces_run_sequentially(tmp_path):
    draft = plan()
    draft["tasks"][1]["dependencies"] = []
    draft["tasks"][1]["surface_ids"].append("orders_read")
    gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Coverage is mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),), wait_gate=gate),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read roles tested"),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Write roles tested"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=3, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    run = asyncio.create_task(NativeSwarmFlow(
        manager, board, checkpoint=_approve, max_workers=2, max_validations=1,
    ).run("Assess the shop"))
    try:
        async def first_started() -> None:
            while not any(actor.actor_id == "worker-1" and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)

        await asyncio.wait_for(first_started(), 2)
        assert not any(actor.actor_id == "worker-2" for actor in _Supervisor.instances)
        gate.set()
        assert (await asyncio.wait_for(run, 2)).outcome == "complete"
    finally:
        gate.set()
        if not run.done():
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
        journal.close()


async def test_operator_revision_precedes_first_worker_assignment(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    revised = json.loads(json.dumps(draft))
    revised["tasks"][0]["acceptance_criteria"] = ["Compare account A and account B"]
    checkpoints: list[dict] = []

    async def checkpoint(request: dict) -> dict[str, str]:
        checkpoints.append(request)
        return ({"decision": "revise", "feedback": "Name both roles"}
                if len(checkpoints) == 1 else {"decision": "approve"})

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((json.dumps(draft),), (json.dumps(revised),))),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "plan-reviewer-2": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Roles are explicit",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Both roles checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert [request["revision"] for request in checkpoints] == [1, 2]
        assert checkpoints[1]["previous_plan"] is None
        assert board.snapshot()["tasks"]["read"]["spec_revision"] == 2
        assert board.snapshot()["messages"][0]["sender"] == "operator"
        assert _Supervisor.instances[0].actor_id == "lead"
        assert next(actor for actor in _Supervisor.instances
                    if actor.actor_id == "worker-1").prompts[0].find("account B") >= 0
    finally:
        journal.close()


async def test_failed_planning_review_returns_to_lead_before_operator(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    reviewed = []

    async def checkpoint(request: dict) -> dict[str, str]:
        reviewed.append(request["revision"])
        return {"decision": "approve"}

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((json.dumps(draft),), (json.dumps(draft),))),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": False, "feedback": "Clarify the role comparison",
        }),)),
        "plan-reviewer-2": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Comparison is testable",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Roles checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert reviewed == [2]
        assert board.snapshot()["approved_revision"] == 2
        assert board.snapshot()["messages"][0]["sender"] == "plan-reviewer-1"
    finally:
        journal.close()


async def test_swarm_rejected_task_retries_and_finding_verdict_stays_independent(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({"approved": True,
                                                  "feedback": "Route is mapped"}),)),
        "worker-1": _Plan(texts=(_worker_json(),), candidates=1),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
        "task-reviewer-1": _Plan(texts=(_task_review(
            "needs_work", "Allowed response missing", "Record account A's allowed response",
        ),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Both outcomes captured"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=_approve, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert result.board["areas"][0]["closed_tasks"] == 1
        assert result.records[0].validation.verdict == "confirmed"
        task = board.snapshot()["tasks"]["read"]
        assert task["attempts"] == 2
        assert [review["decision"] for review in task["review_history"]] == [
            "needs_work", "complete",
        ]
        assert task["review_history"][0]["reviewer_id"] != "worker-1"
    finally:
        journal.close()


async def test_swarm_resumes_interrupted_worker_with_original_scope(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    gate = asyncio.Event()
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Observed route is mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),), wait_gate=gate),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    original_scope = manager.scope
    flow = NativeSwarmFlow(manager, board, checkpoint=_approve, max_workers=1,
                           max_validations=1)
    run = asyncio.create_task(flow.run("Assess the shop"))
    try:
        async def worker_started() -> None:
            while not any(actor.actor_id == "worker-1" and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)

        await asyncio.wait_for(worker_started(), 2)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run
        assert board.snapshot()["tasks"]["read"]["status"] == "in_progress"
        (engagement / "pentest.md").write_text("# Edited after the run\n")
        _Supervisor.plans = {
            "worker-2": _Plan(texts=(_worker_json(),)),
            "task-reviewer-1": _Plan(texts=(_task_review("complete", "Both roles tested"),)),
            "lead-close-1": _epic_close(),
        }
        resumed_manager = NativeActorManager(
            journal, engagement, tmp_path / "native-run-resumed",
            image="unused", run_id=manager.run_id, reviewer=manager.reviewer,
            auth_source=manager.auth_source, target_routes=manager.target_routes,
            max_concurrent=2, timeouts=_budgets(),
            supervisor_factory=_Supervisor, frozen_scope=original_scope,
        )
        recovered = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
        result = await NativeSwarmFlow(
            resumed_manager, recovered, checkpoint=_approve, max_workers=1,
            max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert recovered.snapshot()["tasks"]["read"]["attempts"] == 2
        assert resumed_manager.scope.digest == original_scope.digest
        assert resumed_manager.scope.text == original_scope.text
        assert any(actor.actor_id == "worker-2" for actor in _Supervisor.instances)
    finally:
        gate.set()
        if not run.done():
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
        journal.close()


@pytest.mark.parametrize("auto_approve_revision", [False, True])
async def test_operator_can_query_and_revise_active_swarm_task(tmp_path, monkeypatch, auto_approve_revision):
    monkeypatch.setattr("zero.runtime.native_swarm_flow.PLAN_APPROVAL_TIMEOUT_SECONDS", .02)
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    changed = json.loads(json.dumps(draft))
    changed["tasks"][0]["acceptance_criteria"] = ["Compare two accounts and an admin"]
    gate = asyncio.Event()
    messages: asyncio.Queue[str] = asyncio.Queue()
    replies: list[str] = []
    checkpoints = []

    async def checkpoint(request):
        checkpoints.append(request)
        if request["revision"] == 2 and auto_approve_revision:
            await asyncio.Event().wait()
        return {"decision": "approve"}

    async def reply(text: str) -> None:
        replies.append(text)

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),), wait_gate=gate),
        "lead-update-1": _Plan(texts=(json.dumps({
            "reply": "Added admin comparison", "plan": changed,
        }),)),
        "plan-reviewer-2": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Criterion is testable",
        }),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Admin checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    run = asyncio.create_task(NativeSwarmFlow(
        manager, board, checkpoint=checkpoint, max_workers=1, max_validations=1,
        operator_messages=messages, operator_reply=reply,
    ).run("Assess the shop"))
    try:
        async def worker_started() -> None:
            while not any(actor.actor_id == "worker-1" and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)

        await asyncio.wait_for(worker_started(), 2)
        await messages.put("/status")
        await asyncio.wait_for(messages.join(), 2)
        assert "0/1 tasks closed" in replies[0]
        await messages.put("Also compare the admin account")
        await asyncio.wait_for(messages.join(), 2)
        assert board.snapshot()["approved_revision"] == 2
        assert [request["revision"] for request in checkpoints] == [1, 2]
        assert checkpoints[1]["expires_at"] > checkpoints[0]["expires_at"]
        approvals = [row["event"]["payload"]["detail"] for row in journal.events_for_run(manager.run_id)
                     if row["origin"] == "swarm_board"
                     and row["event"]["payload"].get("operation") == "plan_approved"]
        assert approvals[-1]["operator_id"] == ("operator-timeout" if auto_approve_revision else "operator")
        assert board.snapshot()["tasks"]["read"]["spec_revision"] == 2
        gate.set()
        result = await asyncio.wait_for(run, 2)
        assert result.outcome == "complete"
        assert board.snapshot()["tasks"]["read"]["attempts"] == 1
        assert "Added admin comparison" in replies
    finally:
        gate.set()
        if not run.done():
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
        journal.close()


async def test_discovered_surface_adds_task_without_material_plan_change(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    expanded = json.loads(json.dumps(draft))
    expanded["inventory"].append({
        "id": "orders_export", "description": "GET /orders/export", "epic_id": "orders",
    })
    expanded["tasks"].append({
        "id": "export", "epic_id": "orders", "title": "Assess order export",
        "description": "Check who may export orders", "priority": 2,
        "acceptance_criteria": ["Compare allowed and denied exports"],
        "dependencies": [], "surface_ids": ["orders_export"],
    })
    first = json.loads(_worker_json())
    first["discoveries"] = ["GET /orders/export"]
    checkpoints: list[int] = []

    async def approve(request: dict) -> dict[str, str]:
        checkpoints.append(request["revision"])
        return {"decision": "approve"}

    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "worker-1": _Plan(texts=(json.dumps(first),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read checked"),)),
        "lead-update-1": _Plan(texts=(json.dumps({
            "reply": "Added export coverage", "plan": expanded,
        }),)),
        "plan-reviewer-2": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Export task is bounded",
        }),)),
        "worker-2": _Plan(texts=(_worker_json(),)),
        "task-reviewer-2": _Plan(texts=(_task_review("complete", "Export checked"),)),
        "lead-close-1": _epic_close(),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=approve, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert checkpoints == [1]
        assert board.snapshot()["approved_revision"] == 2
        assert board.snapshot()["tasks"]["export"]["status"] == "closed"
        assert board.snapshot()["discoveries"][0]["resolved"]
    finally:
        journal.close()


async def test_task_reviewer_only_receives_bounded_actor_evidence(tmp_path):
    manager, journal, _engagement = _manager(
        tmp_path, {}, max_concurrent=2, timeouts=_budgets(),
    )
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    flow = NativeSwarmFlow(manager, board, checkpoint=_approve, max_validations=1)
    try:
        await manager.start_actor("swarm_worker", "worker-1")
        evidence = manager.actor("worker-1").evidence_dir
        (evidence / "response.txt").write_text("HTTP/1.1 403 Forbidden\n")
        outside = tmp_path / "outside.txt"
        outside.write_text("host secret")
        (evidence / "redirect.txt").symlink_to(outside)
        submission = dossier()
        submission["artifacts"] = ["/evidence/response.txt", "/evidence/redirect.txt",
                                   "/etc/passwd"]
        task = {"submission": {"worker_id": "worker-1"}, "dossier": submission}
        excerpts = flow._artifact_excerpts(task)
        assert excerpts[0]["excerpt"] == "HTTP/1.1 403 Forbidden\n"
        assert excerpts[1]["status"] == "Evidence file unavailable"
        assert excerpts[2]["status"] == "Only /evidence files can be reviewed"
        assert "host secret" not in json.dumps(excerpts)
    finally:
        await manager.close()
        journal.close()


async def test_epic_stays_open_when_lead_finds_criteria_gap(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Read checked"),)),
        "lead-close-1": _Plan(texts=(json.dumps({
            "covered": False, "reason": "Admin role remains untested",
            "missing_work": "Add an admin role comparison task",
        }),)),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=_approve, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "incomplete"
        assert board.snapshot()["tasks"]["read"]["status"] == "closed"
        assert not board.snapshot()["epics"]["orders"]["closed"]
        assert result.board["areas"][0]["coverage_reason"] == (
            "Add an admin role comparison task"
        )
    finally:
        journal.close()


async def test_resumed_incomplete_epic_can_add_operator_approved_task(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    expanded = json.loads(json.dumps(draft))
    expanded["tasks"].append({
        "id": "admin", "epic_id": "orders", "title": "Check admin reads",
        "description": "Compare admin access", "priority": 1,
        "acceptance_criteria": ["Check admin role read"],
        "dependencies": [], "surface_ids": ["orders_read"],
    })
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "worker-1": _Plan(texts=(_worker_json(),)),
        "task-reviewer-1": _Plan(texts=(_task_review("complete", "Account reads checked"),)),
        "lead-close-1": _Plan(texts=(json.dumps({
            "covered": False, "reason": "Admin untested", "missing_work": "Check admin role",
        }),)),
        "lead-update-1": _Plan(texts=(json.dumps({
            "reply": "An operator revision is needed", "plan": None,
        }),)),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        first = await NativeSwarmFlow(
            manager, board, checkpoint=_approve, max_workers=1, max_validations=1,
        ).run("Assess the shop")
        assert first.outcome == "incomplete"
        _Supervisor.plans = {
            "lead-update-2": _Plan(texts=(json.dumps({
                "reply": "Added the admin task", "plan": expanded,
            }),)),
            "plan-reviewer-2": _Plan(texts=(json.dumps({
                "approved": True, "feedback": "Admin criterion is testable",
            }),)),
            "worker-2": _Plan(texts=(_worker_json(),)),
            "task-reviewer-2": _Plan(texts=(_task_review("complete", "Admin checked"),)),
            "lead-close-2": _epic_close(),
        }
        resumed_manager = NativeActorManager(
            journal, engagement, tmp_path / "native-run-resumed",
            image="unused", run_id=manager.run_id, reviewer=manager.reviewer,
            auth_source=manager.auth_source, target_routes=manager.target_routes,
            max_concurrent=2, timeouts=_budgets(),
            supervisor_factory=_Supervisor, frozen_scope=manager.scope,
        )
        recovered = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
        revisions = []

        async def approve(request: dict) -> dict[str, str]:
            revisions.append(request["revision"])
            return {"decision": "approve"}

        result = await NativeSwarmFlow(
            resumed_manager, recovered, checkpoint=approve, max_workers=1,
            max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "complete"
        assert revisions == [2]
        assert recovered.snapshot()["tasks"]["read"]["status"] == "closed"
        assert recovered.snapshot()["tasks"]["admin"]["status"] == "closed"
    finally:
        journal.close()


async def test_failed_worker_retains_submitted_candidate_as_pending(tmp_path):
    draft = plan()
    draft["inventory"] = draft["inventory"][:1]
    draft["gaps"] = []
    draft["tasks"] = draft["tasks"][:1]
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(json.dumps(draft),)),
        "plan-reviewer-1": _Plan(texts=(json.dumps({
            "approved": True, "feedback": "Mapped",
        }),)),
        "worker-1": _Plan(candidates=1, status="failed"),
    }, max_concurrent=2, timeouts=_budgets())
    board = NativeSwarmBoard(journal, manager.run_id, manager.scope.digest)
    try:
        result = await NativeSwarmFlow(
            manager, board, checkpoint=_approve, max_workers=1,
            max_task_attempts=1, max_validations=1,
        ).run("Assess the shop")
        assert result.outcome == "incomplete"
        assert len(result.records) == 1
        assert result.records[0].validation is None
        assert board.snapshot()["tasks"]["read"]["blocker"] == (
            "Task attempt budget exhausted"
        )
    finally:
        journal.close()
