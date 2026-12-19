"""Native lead dispatch and independent validation with journaled fake actors."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zero.findings.schema import Finding
from zero.findings.store import FindingsStore
from zero.runtime.native_orchestrated_flow import (
    NativeDispatchPlanError,
    NativeOrchestratedFlow,
    parse_native_dispatch_plan,
)
from zero.runtime.native_validation_flow import CONTINUE_MARKER

from tests.unit.test_native_single_flow import VALIDATION, _manager, _Plan, _Supervisor


def _plan(*goals: str) -> str:
    return json.dumps({"pentester_goals": list(goals)})


async def test_final_empty_dispatch_after_earlier_message_has_no_candidates(tmp_path: Path):
    manager, journal, engagement = _manager(
        tmp_path, {"lead": _Plan(texts=("I checked the scoped app", _plan()))},
    )
    try:
        result = await NativeOrchestratedFlow(manager).run("Check the scoped app")
        assert result.outcome == "no_candidates"
        assert result.lead_status == "completed"
        assert result.pentesters == result.records == result.attempts == ()
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert manager.scope.digest in _Supervisor.instances[0].prompts[0]
        assert FindingsStore(engagement / ".pentest" / "findings").all_records() == []
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_orchestrated_lead_defers_plan_and_pentester_continues_in_same_actor(
    tmp_path: Path,
):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((CONTINUE_MARKER,), (_plan("Check orders"),))),
        "pentester-1": _Plan(
            turn_texts=((CONTINUE_MARKER,), ("Finished order investigation",)),
            turn_candidates=(0, 1),
        ),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    }, turn_budgets={"lead": 2, "pentester": 2, "finding_validator": 1})
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=1).run("Investigate")
        assert result.outcome == "candidates"
        assert result.lead_status == "completed"
        assert result.pentesters[0].status == "completed"
        assert result.records[0].submitted_by == "pentester-1"
        assert result.records[0].source_turn_id == "pentest-1-2"
        assert result.records[0].validation is not None
        assert [len(actor.prompts) for actor in _Supervisor.instances] == [2, 2, 1]
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        journal.close()


async def test_exhausted_lead_budget_does_not_parse_marker_as_dispatch_plan(tmp_path: Path):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((CONTINUE_MARKER,), (CONTINUE_MARKER,)),
                      turn_candidates=(1, 0)),
    }, turn_budgets={"lead": 2, "pentester": 1, "finding_validator": 1})
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed"
        assert result.lead_status == "budget_exhausted"
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(_Supervisor.instances[0].prompts) == 2
    finally:
        journal.close()


async def test_lead_candidate_with_empty_dispatch_still_gets_finding_validator(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=(_plan(),)),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates" and result.pentesters == ()
        assert len(result.records) == len(result.attempts) == 1
        assert result.records[0].submitted_by == "lead"
        assert result.records[0].validation is not None
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("confirmed")) == 1
    finally:
        journal.close()


async def test_lead_and_pentesters_submit_candidates_then_distinct_validators_commit(
    tmp_path: Path,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=(_plan("Check order access", "Check profile"),)),
        "pentester-1": _Plan(candidates=1, candidate_offset=1),
        "pentester-2": _Plan(),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    }, max_concurrent=2)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=2).run(
            "Investigate order isolation"
        )
        assert result.outcome == "candidates" and result.lead_status == "completed"
        assert [(turn.actor_id, turn.status) for turn in result.pentesters] == [
            ("pentester-1", "completed"), ("pentester-2", "completed"),
        ]
        assert len(result.records) == len(result.attempts) == 2
        assert {record.submitted_by for record in result.records} == {"lead", "pentester-1"}
        assert all(record.validation is not None
                   and record.validation.verdict == "confirmed" for record in result.records)
        assert {attempt.outcome for attempt in result.attempts} == {"confirmed"}
        assert all(record.validator_session_id != record.source_session_id
                   for record in result.records)
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("confirmed")) == 2
        assert all(actor.closed for actor in _Supervisor.instances)
        assert manager.active_count == 0
        assert "Delegated goal: Check order access" in next(
            actor for actor in _Supervisor.instances if actor.actor_id == "pentester-1"
        ).prompts[0]
    finally:
        journal.close()


async def test_duplicate_across_lead_and_pentester_receives_one_validation(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=(_plan("Recheck this order"),)),
        "pentester-1": _Plan(candidates=1),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates"
        assert len(result.records) == len(result.attempts) == 1
        assert result.records[0].submitted_by == "lead"
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("confirmed")) == 1
    finally:
        journal.close()


async def test_pentesters_run_with_bounded_concurrency_and_cancel_together(tmp_path: Path):
    gates = (asyncio.Event(), asyncio.Event())
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("One", "Two"),)),
        "pentester-1": _Plan(candidates=1, wait_gate=gates[0]),
        "pentester-2": _Plan(candidates=1, candidate_offset=1, wait_gate=gates[1]),
    }, max_concurrent=2)
    try:
        flow = NativeOrchestratedFlow(manager, max_pentesters=2)
        task = asyncio.create_task(flow.run("Investigate"))
        while len(_Supervisor.instances) < 3:
            await asyncio.sleep(0)
        pentesters = [actor for actor in _Supervisor.instances
                      if actor.actor_id.startswith("pentester-")]
        await asyncio.gather(*(actor.wait_entered.wait() for actor in pentesters))
        assert manager.active_count == 2
        flow.request_cancel()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "cancelled"
        assert all(actor.cancelled and actor.closed for actor in pentesters)
        assert result.records == ()
        assert FindingsStore(engagement / ".pentest" / "findings").all_records() == []
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_invalid_lead_dispatch_plan_preserves_pending_candidate(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=(_plan(), "I found a vulnerability")),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "dispatch plan" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
    finally:
        journal.close()


async def test_lead_timeout_replays_candidate_after_actor_teardown(
    tmp_path: Path, monkeypatch,
):
    manager, journal, engagement = _manager(tmp_path, {"lead": _Plan()})
    original_wait = _Supervisor.wait_turn

    async def stall_after_candidate(self, turn_id, *, timeout=30):
        if self.actor_id != "lead":
            return await original_wait(self, turn_id, timeout=timeout)
        finding = Finding(title="Pending evidence", summary="Observed before stall",
                          endpoint="GET /orders/1041", evidence="Read response")
        self._emit("candidate_finding", turn_id,
                   {"finding": finding.model_dump(mode="json")}, 0)
        raise TimeoutError("simulated stalled turn")

    monkeypatch.setattr(_Supervisor, "wait_turn", stall_after_candidate)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "TimeoutError" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert _Supervisor.instances[0].closed and manager.active_count == 0
    finally:
        journal.close()


async def test_failed_pentester_candidate_remains_pending_without_verdict(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order"),)),
        "pentester-1": _Plan(candidates=1, status="failed"),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "pentester-1: failed" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert result.attempts == ()
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_one_failed_pentester_does_not_discard_peer_candidate(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check another order"),)),
        "pentester-1": _Plan(candidates=1, status="failed"),
        "pentester-2": _Plan(candidates=1, candidate_offset=1),
    }, max_concurrent=2)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=2).run("Investigate")
        assert result.outcome == "failed" and "pentester-1: failed" in result.error
        assert [(turn.actor_id, turn.status) for turn in result.pentesters] == [
            ("pentester-1", "failed"), ("pentester-2", "completed"),
        ]
        assert len(result.records) == 2
        assert {record.submitted_by for record in result.records} == {
            "pentester-1", "pentester-2",
        }
        assert all(record.validation is None for record in result.records)
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 2
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        journal.close()


async def test_total_actor_limit_leaves_pentester_candidate_pending(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order"),)),
        "pentester-1": _Plan(candidates=1),
    }, max_total_actors=2)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "total limit" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        journal.close()


async def test_validation_limit_leaves_second_actor_candidate_pending(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=(_plan("Check another order"),)),
        "pentester-1": _Plan(candidates=1, candidate_offset=1),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(
            manager, max_pentesters=1, max_validations=1,
        ).run("Investigate")
        assert result.outcome == "candidates"
        assert len(result.records) == 2 and len(result.attempts) == 1
        store = FindingsStore(engagement / ".pentest" / "findings")
        assert len(store.all_records("confirmed")) == 1
        assert len(store.all_records("pending")) == 1
    finally:
        journal.close()


async def test_malformed_finding_validator_output_keeps_pentester_pending(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check another order"),)),
        "pentester-1": _Plan(candidates=1),
        "finding-validator-1": _Plan(texts=("I can confirm it",)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates"
        assert len(result.records) == len(result.attempts) == 1
        assert result.records[0].validation is None
        assert result.attempts[0].outcome == "unvalidated"
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
    finally:
        journal.close()


def test_dispatch_parser_rejects_prose_extras_duplicates_and_budget():
    assert parse_native_dispatch_plan(_plan("A", " B "), max_pentesters=2) == ("A", "B")
    for invalid in (
        "Let me delegate: " + _plan("A"),
        '{"pentester_goals":[],"pentester_goals":["A"]}',
        '{"pentester_goals":[],"finding":{"verdict":"confirmed"}}',
        _plan("A", "B"),
        _plan("A", " a "),
        '{"pentester_goals":"A"}',
        _plan(""),
        _plan("line one\nline two"),
        '{"pentester_goals":' + '9' * 5000 + '}',
        "\ud800",
    ):
        with pytest.raises(NativeDispatchPlanError):
            parse_native_dispatch_plan(invalid, max_pentesters=1)
    with pytest.raises(NativeDispatchPlanError, match="duplicate"):
        parse_native_dispatch_plan(_plan("A", " a "), max_pentesters=2)


async def test_orchestrated_flow_is_one_shot(tmp_path: Path):
    manager, journal, _engagement = _manager(
        tmp_path, {"lead": _Plan(texts=(_plan(),))},
    )
    try:
        flow = NativeOrchestratedFlow(manager)
        assert (await flow.run("Investigate")).outcome == "no_candidates"
        with pytest.raises(RuntimeError, match="one-shot"):
            await flow.run("Investigate again")
    finally:
        journal.close()
