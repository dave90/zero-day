"""Native lead dispatch and independent validation with journaled fake actors."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zero.findings.schema import Finding, Validation
from zero.findings.store import FindingsStore
from zero.runtime.native_actor_manager import NativeActorManagerError
from zero.runtime.native_orchestrated_flow import (
    NativeDispatchPlanError,
    NativeOrchestratedFlow,
    parse_native_dispatch_plan,
)
from zero.runtime.native_validation_flow import CONTINUE_MARKER
from zero.runtime.native_supervisor import NativeSessionTimeout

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
        lead = _Supervisor.instances[0]
        assert "Delegate early" in lead.prompts[0]
        assert "blocking prerequisite" in lead.prompts[0]
        assert "dispatch JSON now" in lead.prompts[1]
        assert "lead turn 2 of 2" in lead.prompts[1]
        assert CONTINUE_MARKER not in lead.prompts[1]
        pentester = _Supervisor.instances[1]
        assert "Complete the delegated test promptly" in pentester.prompts[0]
        assert "concrete unfinished test" in pentester.prompts[0]
        assert "pentester turn 2 of 2" in pentester.prompts[1]
        assert CONTINUE_MARKER not in pentester.prompts[1]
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


async def _wait_until(predicate) -> None:
    async def poll() -> None:
        while not predicate():
            await asyncio.sleep(0)

    await asyncio.wait_for(poll(), 2)


async def test_completed_lead_turn_validates_while_lead_continues(
    tmp_path: Path, monkeypatch,
):
    next_turn_gate = asyncio.Event()
    validator_gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_candidates=(1, 0),
                      turn_texts=((CONTINUE_MARKER,), (_plan(),))),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=validator_gate),
    }, max_concurrent=2, turn_budgets={
        "lead": 2, "pentester": 1, "finding_validator": 1,
    })
    original_wait = _Supervisor.wait_turn

    async def pause_second_lead_turn(self, turn_id, *, timeout=30):
        if self.actor_id == "lead" and turn_id == "lead-1-2":
            await next_turn_gate.wait()
        return await original_wait(self, turn_id, timeout=timeout)

    monkeypatch.setattr(_Supervisor, "wait_turn", pause_second_lead_turn)
    task = asyncio.create_task(NativeOrchestratedFlow(manager).run("Investigate"))
    try:
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.wait_entered.is_set()
            for actor in _Supervisor.instances
        ))
        assert len(next(actor for actor in _Supervisor.instances
                        if actor.actor_id == "lead").prompts) == 2
        assert manager.active_count == 2
        validator_gate.set()
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.closed
            for actor in _Supervisor.instances
        ))
        next_turn_gate.set()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "candidates"
        assert result.attempts[0].outcome == "confirmed"
        assert result.records[0].source_turn_id == "lead-1"
        rows = journal.events_for_run(manager.run_id)
        source_terminal = next(row["position"] for row in rows
                               if row["event"]["kind"] == "actor_finished"
                               and row["event"]["actor_id"] == "lead"
                               and row["event"]["turn_id"] == "lead-1")
        validator_terminal = next(row["position"] for row in rows
                                  if row["event"]["kind"] == "actor_finished"
                                  and row["event"]["actor_id"] == "finding-validator-1")
        next_terminal = next(row["position"] for row in rows
                             if row["event"]["kind"] == "actor_finished"
                             and row["event"]["actor_id"] == "lead"
                             and row["event"]["turn_id"] == "lead-1-2")
        assert source_terminal < validator_terminal < next_terminal
    finally:
        next_turn_gate.set()
        validator_gate.set()
        await asyncio.wait_for(task, 2)
        journal.close()


async def test_completed_pentester_validates_while_peer_investigates(tmp_path: Path):
    peer_gate = asyncio.Event()
    validator_gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check profile"),)),
        "pentester-1": _Plan(candidates=1),
        "pentester-2": _Plan(wait_gate=peer_gate),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=validator_gate),
    }, max_concurrent=2)
    task = asyncio.create_task(NativeOrchestratedFlow(manager, max_pentesters=2).run(
        "Investigate",
    ))
    try:
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.wait_entered.is_set()
            for actor in _Supervisor.instances
        ))
        peer = next(actor for actor in _Supervisor.instances
                    if actor.actor_id == "pentester-2")
        assert peer.wait_entered.is_set() and not peer.closed
        assert manager.active_count == 2
        validator_gate.set()
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.closed
            for actor in _Supervisor.instances
        ))
        peer_gate.set()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "candidates"
        assert result.attempts[0].outcome == "confirmed"
        rows = journal.events_for_run(manager.run_id)
        validator_terminal = next(row["position"] for row in rows
                                  if row["event"]["kind"] == "actor_finished"
                                  and row["event"]["actor_id"] == "finding-validator-1")
        peer_terminal = next(row["position"] for row in rows
                             if row["event"]["kind"] == "actor_finished"
                             and row["event"]["actor_id"] == "pentester-2")
        assert validator_terminal < peer_terminal
    finally:
        peer_gate.set()
        validator_gate.set()
        await asyncio.wait_for(task, 2)
        journal.close()


async def test_queued_validators_do_not_start_after_cancel(
    tmp_path: Path, monkeypatch,
):
    next_turn_gate = asyncio.Event()
    validator_gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_candidates=(2, 0),
                      turn_texts=((CONTINUE_MARKER,), (_plan(),))),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=validator_gate),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    }, max_concurrent=2, turn_budgets={
        "lead": 2, "pentester": 1, "finding_validator": 1,
    })
    original_wait = _Supervisor.wait_turn

    async def pause_second_lead_turn(self, turn_id, *, timeout=30):
        if self.actor_id == "lead" and turn_id == "lead-1-2":
            await next_turn_gate.wait()
        return await original_wait(self, turn_id, timeout=timeout)

    monkeypatch.setattr(_Supervisor, "wait_turn", pause_second_lead_turn)
    flow = NativeOrchestratedFlow(manager)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.wait_entered.is_set()
            for actor in _Supervisor.instances
        ))
        assert not any(actor.actor_id == "finding-validator-2"
                       for actor in _Supervisor.instances)
        flow.request_cancel()
        next_turn_gate.set()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "cancelled"
        assert not any(actor.actor_id == "finding-validator-2"
                       for actor in _Supervisor.instances)
        assert not any(row["event"]["kind"] == "finding_verdict"
                       for row in journal.events_for_run(manager.run_id))
        assert manager.active_count == 0
    finally:
        next_turn_gate.set()
        validator_gate.set()
        await asyncio.wait_for(task, 2)
        journal.close()


async def test_repeated_task_cancel_still_joins_validators_and_closes_actors(
    tmp_path: Path, monkeypatch,
):
    next_turn_gate = asyncio.Event()
    validator_gate = asyncio.Event()
    close_started = asyncio.Event()
    close_gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_candidates=(2, 0),
                      turn_texts=((CONTINUE_MARKER,), (_plan(),))),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=validator_gate),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    }, max_concurrent=2, turn_budgets={
        "lead": 2, "pentester": 1, "finding_validator": 1,
    })
    original_wait = _Supervisor.wait_turn
    original_close = manager.close

    async def pause_second_lead_turn(self, turn_id, *, timeout=30):
        if self.actor_id == "lead" and turn_id == "lead-1-2":
            await next_turn_gate.wait()
        return await original_wait(self, turn_id, timeout=timeout)

    async def pause_cleanup():
        close_started.set()
        await close_gate.wait()
        await original_close()

    monkeypatch.setattr(_Supervisor, "wait_turn", pause_second_lead_turn)
    monkeypatch.setattr(manager, "close", pause_cleanup)
    task = asyncio.create_task(NativeOrchestratedFlow(manager).run("Investigate"))
    try:
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.wait_entered.is_set()
            for actor in _Supervisor.instances
        ))
        task.cancel()
        await asyncio.wait_for(close_started.wait(), 2)
        task.cancel()
        close_gate.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        assert manager.active_count == 0
        assert all(actor.closed for actor in _Supervisor.instances)
        assert not any(actor.actor_id == "finding-validator-2"
                       for actor in _Supervisor.instances)
    finally:
        next_turn_gate.set()
        validator_gate.set()
        close_gate.set()
        if not task.done():
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        journal.close()


async def test_failed_peer_does_not_cancel_earlier_completed_turn_validation(tmp_path: Path):
    peer_gate = asyncio.Event()
    validator_gate = asyncio.Event()
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check profile"),)),
        "pentester-1": _Plan(candidates=1),
        "pentester-2": _Plan(status="failed", wait_gate=peer_gate),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=validator_gate),
    }, max_concurrent=2)
    task = asyncio.create_task(NativeOrchestratedFlow(manager, max_pentesters=2).run(
        "Investigate",
    ))
    try:
        await _wait_until(lambda: any(
            actor.actor_id == "finding-validator-1" and actor.wait_entered.is_set()
            for actor in _Supervisor.instances
        ))
        peer_gate.set()
        await _wait_until(lambda: any(
            actor.actor_id == "pentester-2" and actor.closed
            for actor in _Supervisor.instances
        ))
        validator_gate.set()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "failed" and "pentester-2: failed" in result.error
        assert len(result.attempts) == 1 and result.attempts[0].outcome == "confirmed"
        assert result.records[0].validation is not None
        assert manager.active_count == 0
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        peer_gate.set()
        validator_gate.set()
        await asyncio.wait_for(task, 2)
        journal.close()


async def test_peer_wait_timeout_seals_xss_and_rejects_post_cutoff_claim(
    tmp_path: Path, monkeypatch,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check profile"),)),
        "pentester-1": _Plan(),
        "pentester-2": _Plan(),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    }, max_concurrent=2)
    original_wait = _Supervisor.wait_turn
    original_close = _Supervisor.close

    async def timeout_after_unfinished_claim(self, turn_id, *, timeout=30):
        if self.actor_id == "pentester-1":
            finding = Finding(
                title="Login SQL injection", summary="Quoted input changed login query",
                endpoint="/login", method="POST", cwe="CWE-89",
                payload_shape="quote in username", evidence="Response changed with quote",
            )
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, 0)
        if self.actor_id == "pentester-2":
            finding = Finding(
                title="Reflected search XSS", summary="Search reflected a marker",
                endpoint="/search", method="GET", cwe="CWE-79",
                payload_shape="search marker", evidence="Marker reflected in HTML",
            )
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, 0)
            raise NativeSessionTimeout("pentester wait timed out")
        return await original_wait(self, turn_id, timeout=timeout)

    async def teardown_after_timeout(self):
        if self.actor_id == "pentester-2":
            late = Finding(
                title="Late forged search claim", summary="Arrived during teardown",
                endpoint="/late-search", method="GET", cwe="CWE-79",
                payload_shape="late marker", evidence="After the timeout cutoff",
            )
            self._emit("candidate_finding", "pentest-2",
                       {"finding": late.model_dump(mode="json")}, 99)
            self._emit("actor_finished", "pentest-2",
                       {"status": "cancelled", "command_id": self.command.command_id}, 1)
        await original_close(self)

    monkeypatch.setattr(_Supervisor, "wait_turn", timeout_after_unfinished_claim)
    monkeypatch.setattr(_Supervisor, "close", teardown_after_timeout)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=2).run("Investigate")
        assert result.outcome == "candidates" and result.lead_status == "completed"
        assert [(turn.actor_id, turn.status) for turn in result.pentesters] == [
            ("pentester-1", "completed"), ("pentester-2", "timed_out"),
        ]
        assert "pentester-2: NativeTurnTimeout" in result.error
        assert "timed out during wait" in result.error
        assert len(result.records) == 3 and len(result.attempts) == 2
        sql = next(record for record in result.records if record.finding.cwe == "CWE-89")
        xss = next(record for record in result.records
                   if record.finding.title == "Reflected search XSS")
        late = next(record for record in result.records
                    if record.finding.title == "Late forged search claim")
        assert sql.validation is not None and xss.validation is not None
        assert {attempt.outcome for attempt in result.attempts} == {"confirmed"}
        assert late.validation is None
        rows = journal.events_for_run(manager.run_id)
        handoff = next(row for row in rows if row["event"]["kind"] == "candidate_handoff")
        assert handoff["event"]["payload"]["reason"] == "pentester_timeout"
        assert handoff["event"]["payload"]["candidate_event_ids"] == [xss.source_event_id]
        late_position = next(row["position"] for row in rows
                             if row["event"]["kind"] == "candidate_finding"
                             and row["event"]["event_id"] == late.source_event_id)
        assert handoff["event"]["payload"]["timeout_cutoff_position"] < late_position
        validator_terminal = next(row["position"] for row in rows
                                  if row["event"]["kind"] == "actor_finished"
                                  and row["event"]["actor_id"] == xss.validated_by)
        assert handoff["position"] < validator_terminal
        with pytest.raises(NativeActorManagerError, match="completed manager actor turn"):
            manager.commit_finding_verdict(
                candidate_actor_id="pentester-2", candidate_event_id=late.source_event_id,
                validator_actor_id=xss.validated_by,
                validator_turn_id=xss.validator_turn_id,
                validation=Validation.model_validate(json.loads(VALIDATION)["validation"]),
            )
        store = FindingsStore(engagement / ".pentest" / "findings")
        assert len(store.all_records("confirmed")) == 2
        assert len(store.all_records("pending")) == 1
        assert manager.active_count == 0
    finally:
        journal.close()


@pytest.mark.parametrize("unsafe_case", [
    "operator_cancel", "pre_cutoff_terminal", "teardown_failure",
])
async def test_pentester_timeout_handoff_requires_safe_teardown_and_cutoff(
    tmp_path: Path, monkeypatch, unsafe_case: str,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check profile"),)),
        "pentester-1": _Plan(),
        "pentester-2": _Plan(),
    }, max_concurrent=2)
    original_wait = _Supervisor.wait_turn
    original_close = _Supervisor.close
    flow = NativeOrchestratedFlow(manager, max_pentesters=2)

    async def unsafe_wait(self, turn_id, *, timeout=30):
        if self.actor_id != "pentester-2":
            return await original_wait(self, turn_id, timeout=timeout)
        finding = Finding(
            title="Unfinished timeout claim", summary="Observed before timeout",
            endpoint="/unfinished", method="GET", cwe="CWE-79",
            payload_shape="marker", evidence="Response captured before timeout",
        )
        self._emit("candidate_finding", turn_id,
                   {"finding": finding.model_dump(mode="json")}, 0)
        if unsafe_case == "operator_cancel":
            flow.request_cancel()
        if unsafe_case == "pre_cutoff_terminal":
            self._emit("actor_finished", turn_id,
                       {"status": "completed", "command_id": self.command.command_id}, 0)
        raise NativeSessionTimeout("pentester wait timed out")

    async def unsafe_close(self):
        if self.actor_id == "pentester-2" and unsafe_case == "teardown_failure":
            raise RuntimeError("container removal failed")
        await original_close(self)

    monkeypatch.setattr(_Supervisor, "wait_turn", unsafe_wait)
    monkeypatch.setattr(_Supervisor, "close", unsafe_close)
    try:
        result = await flow.run("Investigate")
        assert result.outcome == ("cancelled" if unsafe_case == "operator_cancel" else "failed")
        assert len(result.records) == 1 and result.records[0].validation is None
        assert result.attempts == ()
        assert not any(row["event"]["kind"] == "candidate_handoff"
                       for row in journal.events_for_run(manager.run_id))
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        if unsafe_case == "pre_cutoff_terminal":
            assert "timeout handoff failed" in result.error
        if unsafe_case == "teardown_failure":
            assert "container removal failed" in result.error
    finally:
        journal.close()


async def test_pentester_timeout_seals_later_category_before_validation_cap(
    tmp_path: Path, monkeypatch,
):
    plans = {
        "lead": _Plan(texts=(_plan("Check order", "Check search"),)),
        "pentester-1": _Plan(),
        "pentester-2": _Plan(),
        **{f"finding-validator-{index}": _Plan(texts=(VALIDATION,))
           for index in range(1, 7)},
    }
    manager, journal, _engagement = _manager(tmp_path, plans, max_concurrent=3)
    original_wait = _Supervisor.wait_turn

    async def timeout_after_eight_claims(self, turn_id, *, timeout=30):
        if self.actor_id != "pentester-2":
            return await original_wait(self, turn_id, timeout=timeout)
        for index in range(8):
            finding = Finding(
                title=f"Candidate {index}", summary="Observed response difference",
                endpoint=f"/route/{index}", method="GET",
                cwe="CWE-79" if index == 7 else "CWE-89",
                payload_shape=f"shape-{index}", evidence="Captured request and response",
            )
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, index)
        raise NativeSessionTimeout("pentester wait timed out")

    monkeypatch.setattr(_Supervisor, "wait_turn", timeout_after_eight_claims)
    try:
        result = await NativeOrchestratedFlow(
            manager, max_pentesters=2, max_validations=6,
        ).run("Investigate")
        assert result.outcome == "candidates"
        assert result.pentesters[1].status == "timed_out"
        assert len(result.records) == 8 and len(result.attempts) == 6
        xss = next(record for record in result.records if record.finding.cwe == "CWE-79")
        assert xss.validation is not None
        handoff = next(row["event"] for row in journal.events_for_run(manager.run_id)
                       if row["event"]["kind"] == "candidate_handoff")
        assert len(handoff["payload"]["candidate_event_ids"]) == 8
        assert xss.source_event_id in handoff["payload"]["candidate_event_ids"]
    finally:
        journal.close()


async def test_peer_wait_timeout_without_completed_pentester_still_fails(
    tmp_path: Path, monkeypatch,
):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order"),)),
        "pentester-1": _Plan(),
    })
    original_wait = _Supervisor.wait_turn

    async def timeout_pentester(self, turn_id, *, timeout=30):
        if self.actor_id == "pentester-1":
            raise NativeSessionTimeout("pentester wait timed out")
        return await original_wait(self, turn_id, timeout=timeout)

    monkeypatch.setattr(_Supervisor, "wait_turn", timeout_pentester)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=1).run("Investigate")
        assert result.outcome == "failed"
        assert result.pentesters[0].status == "timed_out"
        assert "pentester-1: NativeTurnTimeout" in result.error
    finally:
        journal.close()


async def test_peer_start_timeout_remains_a_hard_failure(tmp_path: Path, monkeypatch):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(texts=(_plan("Check order", "Check profile"),)),
        "pentester-1": _Plan(candidates=1),
        "pentester-2": _Plan(),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    }, max_concurrent=2)
    original_start_turn = _Supervisor.start_turn

    async def timeout_start(self, prompt, *, turn_id):
        if self.actor_id == "pentester-2":
            raise TimeoutError("turn start timed out")
        return await original_start_turn(self, prompt, turn_id=turn_id)

    monkeypatch.setattr(_Supervisor, "start_turn", timeout_start)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=2).run("Investigate")
        assert result.outcome == "failed"
        assert result.pentesters[1].status == "failed"
        assert "pentester-2: NativeTurnTimeout" in result.error
        assert "timed out during start" in result.error
    finally:
        journal.close()


async def test_later_completed_turn_gets_reserved_validator_for_new_cwe(
    tmp_path: Path, monkeypatch,
):
    plans = {
        "lead": _Plan(turn_candidates=(6, 0),
                      turn_texts=((CONTINUE_MARKER,), (_plan(),))),
        **{f"finding-validator-{index}": _Plan(texts=(VALIDATION,))
           for index in range(1, 7)},
    }
    manager, journal, _engagement = _manager(tmp_path, plans, max_concurrent=3,
        turn_budgets={"lead": 2, "pentester": 1, "finding_validator": 1})
    original_wait = _Supervisor.wait_turn

    async def add_later_category(self, turn_id, *, timeout=30):
        if self.actor_id == "lead" and turn_id == "lead-1-2":
            finding = Finding(
                title="Reflected search input", summary="Search response reflected a marker",
                endpoint="/search", method="GET", cwe="CWE-79",
                payload_shape="search marker", evidence="Marker reflected in HTML response",
            )
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, 0)
        return await original_wait(self, turn_id, timeout=timeout)

    monkeypatch.setattr(_Supervisor, "wait_turn", add_later_category)
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=6).run("Investigate")
        assert result.outcome == "candidates"
        assert len(result.records) == 7 and len(result.attempts) == 6
        xss = next(record for record in result.records if record.finding.cwe == "CWE-79")
        assert xss.source_turn_id == "lead-1-2"
        assert xss.validation is not None
        assert len([record for record in result.records if record.validation is None]) == 1
    finally:
        journal.close()


async def test_failed_later_turn_drains_reserved_validations_from_completed_turn(
    tmp_path: Path,
):
    plans = {
        "lead": _Plan(turn_candidates=(6, 0),
                      turn_texts=((CONTINUE_MARKER,), ()),
                      turn_statuses=("completed", "failed")),
        **{f"finding-validator-{index}": _Plan(texts=(VALIDATION,))
           for index in range(1, 7)},
    }
    manager, journal, _engagement = _manager(tmp_path, plans, max_concurrent=3,
        turn_budgets={"lead": 2, "pentester": 1, "finding_validator": 1})
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=6).run("Investigate")
        assert result.outcome == "failed" and result.lead_status == "failed"
        assert len(result.records) == len(result.attempts) == 6
        assert all(record.validation is not None for record in result.records)
        assert manager.active_count == 0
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
        assert len(result.attempts) == 1 and result.attempts[0].outcome == "unvalidated"
        assert [actor.actor_id for actor in _Supervisor.instances] == [
            "lead", "finding-validator-1",
        ]
    finally:
        journal.close()


async def test_lead_timeout_seals_acknowledged_candidate_after_teardown_then_validates(
    tmp_path: Path, monkeypatch,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(), "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    original_wait = _Supervisor.wait_turn
    original_start = _Supervisor.start
    original_close = _Supervisor.close

    async def validator_starts_after_lead_closes(self, *, timeout=30):
        if self.actor_id == "finding-validator-1":
            assert _Supervisor.instances[0].closed
        await original_start(self, timeout=timeout)

    async def stall_after_candidate(self, turn_id, *, timeout=30):
        if self.actor_id != "lead":
            return await original_wait(self, turn_id, timeout=timeout)
        for index in range(2):
            finding = Finding(title=f"Pending evidence {index}",
                              summary="Observed before stall",
                              endpoint=f"GET /orders/{1041 + index}",
                              payload_shape=f"order-{index}", evidence="Read response")
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, index)
        unrelated = Finding(title="Wrong turn", summary="Unbound candidate",
                            endpoint="GET /orders/unrelated", payload_shape="wrong-turn",
                            evidence="Should stay pending")
        self._emit("candidate_finding", "unrelated-turn",
                   {"finding": unrelated.model_dump(mode="json")}, 0)
        raise NativeSessionTimeout("timed out waiting for actor_finished")

    async def teardown_after_timeout(self):
        if self.actor_id == "lead":
            late = Finding(title="Late candidate", summary="Arrived during teardown",
                           endpoint="GET /orders/late", payload_shape="late",
                           evidence="Untrusted after timeout")
            self._emit("candidate_finding", "lead-1",
                       {"finding": late.model_dump(mode="json")}, 99)
            self._emit("actor_finished", "lead-1",
                       {"status": "cancelled", "command_id": self.command.command_id}, 1)
        await original_close(self)

    monkeypatch.setattr(_Supervisor, "wait_turn", stall_after_candidate)
    monkeypatch.setattr(_Supervisor, "start", validator_starts_after_lead_closes)
    monkeypatch.setattr(_Supervisor, "close", teardown_after_timeout)
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=1).run("Investigate")
        assert result.outcome == "failed" and "TimeoutError" in result.error
        assert result.lead_status == "timed_out"
        assert len(result.records) == 4 and len(result.attempts) == 1
        assert result.records[0].validation is not None
        assert all(record.validation is None for record in result.records[1:])
        assert result.attempts[0].outcome == "confirmed"
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("confirmed")) == 1
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 3
        rows = journal.events_for_run(manager.run_id)
        positions = {row["event"]["kind"]: row["position"] for row in rows
                     if row["event"]["kind"] in {
                         "candidate_finding", "candidate_handoff", "finding_verdict",
                     }}
        validator_terminal = next(row["position"] for row in rows
                                  if row["event"]["kind"] == "actor_finished"
                                  and row["event"]["actor_id"] == "finding-validator-1")
        assert (positions["candidate_finding"] < positions["candidate_handoff"]
                < validator_terminal < positions["finding_verdict"])
        handoff = next(row["event"] for row in rows
                       if row["event"]["kind"] == "candidate_handoff")
        assert handoff["origin"] == "supervisor"
        assert handoff["payload"]["candidate_event_ids"] == [
            record.source_event_id for record in result.records[:2]
        ]
        late_position = next(row["position"] for row in rows
                             if row["event"]["kind"] == "candidate_finding"
                             and row["event"]["event_id"]
                                 == result.records[-1].source_event_id)
        assert handoff["payload"]["timeout_cutoff_position"] < late_position
        assert _Supervisor.instances[0].closed and manager.active_count == 0
    finally:
        journal.close()


async def test_timeout_handoff_keeps_later_candidate_category_for_selection(
    tmp_path: Path, monkeypatch,
):
    plans = {
        "lead": _Plan(),
        **{f"finding-validator-{index}": _Plan(texts=(VALIDATION,))
           for index in range(1, 7)},
    }
    manager, journal, _engagement = _manager(tmp_path, plans, max_concurrent=3)
    original_wait = _Supervisor.wait_turn

    async def timeout_after_eight_candidates(self, turn_id, *, timeout=30):
        if self.actor_id != "lead":
            return await original_wait(self, turn_id, timeout=timeout)
        for index in range(8):
            finding = Finding(
                title=f"Candidate {index}", summary="Observed response difference",
                endpoint=f"/route/{index}", method="GET",
                cwe="CWE-79" if index == 7 else "CWE-639",
                payload_shape=f"shape-{index}", evidence="Captured request and response",
            )
            self._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, index)
        raise NativeSessionTimeout("lead timed out after candidate submissions")

    monkeypatch.setattr(_Supervisor, "wait_turn", timeout_after_eight_candidates)
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=6).run("Investigate")
        assert result.outcome == "failed" and result.lead_status == "timed_out"
        assert len(result.records) == 8 and len(result.attempts) == 6
        xss = next(record for record in result.records if record.finding.cwe == "CWE-79")
        assert xss.validation is not None
        handoff = next(row["event"] for row in journal.events_for_run(manager.run_id)
                       if row["event"]["kind"] == "candidate_handoff")
        assert len(handoff["payload"]["candidate_event_ids"]) == 8
        assert xss.source_event_id in handoff["payload"]["candidate_event_ids"]
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_lead_timeout_after_operator_cancel_does_not_handoff_or_validate(
    tmp_path: Path, monkeypatch,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(), "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    flow = NativeOrchestratedFlow(manager)

    async def cancel_and_stall(self, turn_id, *, timeout=30):
        finding = Finding(title="Pending evidence", summary="Observed before cancel",
                          endpoint="GET /orders/1041", evidence="Read response")
        self._emit("candidate_finding", turn_id,
                   {"finding": finding.model_dump(mode="json")}, 0)
        flow.request_cancel()
        raise TimeoutError("operator cancelled while lead was stalled")

    monkeypatch.setattr(_Supervisor, "wait_turn", cancel_and_stall)
    try:
        result = await flow.run("Investigate")
        assert result.outcome == "cancelled" and result.attempts == ()
        assert len(result.records) == 1 and result.records[0].validation is None
        assert not any(row["event"]["kind"] == "candidate_handoff"
                       for row in journal.events_for_run(manager.run_id))
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
    finally:
        journal.close()


async def test_failed_lead_turn_keeps_candidate_pending_without_timeout_handoff(
    tmp_path: Path,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, status="failed"),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed" and result.attempts == ()
        assert len(result.records) == 1 and result.records[0].validation is None
        assert not any(row["event"]["kind"] == "candidate_handoff"
                       for row in journal.events_for_run(manager.run_id))
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
    finally:
        journal.close()


async def test_lead_timeout_with_failed_teardown_cannot_start_validator(
    tmp_path: Path, monkeypatch,
):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(), "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })

    async def stall(self, turn_id, *, timeout=30):
        finding = Finding(title="Pending evidence", summary="Observed before stall",
                          endpoint="GET /orders/1041", evidence="Read response")
        self._emit("candidate_finding", turn_id,
                   {"finding": finding.model_dump(mode="json")}, 0)
        raise TimeoutError("lead stalled")

    async def failed_close(self):
        raise RuntimeError("container removal failed")

    monkeypatch.setattr(_Supervisor, "wait_turn", stall)
    monkeypatch.setattr(_Supervisor, "close", failed_close)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed"
        assert "container removal failed" in result.error
        assert result.attempts == ()
        assert not any(row["event"]["kind"] == "candidate_handoff"
                       for row in journal.events_for_run(manager.run_id))
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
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
    assert parse_native_dispatch_plan(
        '{"pentester_goals":[{"goal":" A "},"B"]}', max_pentesters=2,
    ) == ("A", "B")
    assert parse_native_dispatch_plan(
        '{"pentester_goals":[{"name":"Input","goal":" A "}]}', max_pentesters=1,
    ) == ("A",)
    assert parse_native_dispatch_plan(
        '{"pentester_goals":[{"name":"Input","routes":["/search","/ping"],'
        '"goal":"Test both inputs."}]}', max_pentesters=1,
    ) == ("Test both inputs. Assigned routes: /search, /ping",)
    for invalid in (
        "Let me delegate: " + _plan("A"),
        '{"pentester_goals":[],"pentester_goals":["A"]}',
        '{"pentester_goals":[],"finding":{"verdict":"confirmed"}}',
        _plan("A", "B"),
        _plan("A", " a "),
        '{"pentester_goals":"A"}',
        '{"pentester_goals":[{"goal":"A","finding":"confirmed"}]}',
        '{"pentester_goals":[{"name":5,"goal":"A"}]}',
        '{"pentester_goals":[{"name":"A","goal":"B","finding":"confirmed"}]}',
        '{"pentester_goals":[{"routes":["/a","/b","/c","/d"],"goal":"A"}]}',
        '{"pentester_goals":[{"routes":[5],"goal":"A"}]}',
        '{"pentester_goals":[{"goal":"A","goal":"B"}]}',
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
