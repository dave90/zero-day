"""Persistent native control requests with real host journals and scripted actors."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zero.runtime import control_mcp
from zero.findings.schema import Finding
from zero.findings.store import FindingsStore
from zero.runtime.native_actor_manager import NativeActorManagerError
from zero.runtime.native_orchestrated_flow import (
    NativeOrchestratedFlow, parse_native_pentester_report,
)
from zero.runtime.native_supervisor import NativeSessionTimeout
from zero.runtime.native_validation_flow import CONTINUE_MARKER
from tests.unit.test_native_single_flow import VALIDATION, _manager, _Plan, _Supervisor


class _ControlSupervisor(_Supervisor):
    scripts: dict = {}

    async def control(self, tool, args=None, *, request_id=None):
        self.control_count = getattr(self, "control_count", 0) + 1
        context = ({"turn_id": self.command.turn_id}
                   if tool == "submit_worker_report" and self.command is not None else {})
        return await self.control_handler(self.actor_id, tool, args or {},
                                          request_id or f"{self.actor_id}-{self.control_count}",
                                          **context)

    async def wait_turn(self, turn_id, *, timeout=30):
        script = self.scripts.get(self.actor_id)
        if script is not None:
            await script(self, turn_id, self.wait_count)
        return await super().wait_turn(turn_id, timeout=timeout)


def _setup(tmp_path, script, plans=None, *, max_concurrent=1, max_total_actors=0,
           lead_timeout=None):
    manager, journal, engagement = _manager(
        tmp_path, {"lead": _Plan(texts=("Lead answer",)), **(plans or {})},
        max_concurrent=max_concurrent, max_total_actors=max_total_actors,
        timeouts={"lead": lead_timeout},
    )
    _ControlSupervisor.scripts = {"lead": script}
    manager.supervisor_factory = _ControlSupervisor
    return manager, journal, engagement


async def _settle(lead, *actor_ids):
    while True:
        view = await lead.control("list_subagents")
        pending = [item["actor_id"] for item in view["subagents"]
                   if item["actor_id"] in actor_ids and item["status"] in {"queued", "running"}]
        if not pending:
            return view
        await lead.control("await_subagents", {"actor_ids": pending, "timeout": 1})


@pytest.mark.parametrize("child_fails", [False, True])
async def test_subagent_mcp_calls_preserve_child_status_without_tool_errors(tmp_path, monkeypatch,
                                                                          child_fails):
    def mcp_result(tool, result):
        monkeypatch.setattr(control_mcp, "call_control", lambda *_args: result)
        reply = control_mcp._reply({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {}},
        }, role="lead")["result"]
        assert not reply["isError"], reply
        return json.loads(reply["content"][0]["text"])

    async def script(lead, _turn, _index):
        dispatched = mcp_result("dispatch_pentester", await lead.control(
            "dispatch_pentester", {"goal": "Check fixture"},
        ))
        await _settle(lead, dispatched["actor_id"])
        report = mcp_result("read_subagent_result", await lead.control(
            "read_subagent_result", {"actor_id": dispatched["actor_id"]},
        ))
        assert report["status"] == ("failed" if child_fails else "completed")
        assert bool(report["actor_error"]) is child_fails
        if child_fails:
            assert "total limit" in report["actor_error"]
        else:
            assert "Fixture complete" in report["text"]
        await lead.control("finalize", {"summary": "Checked fixture"})

    report = json.dumps({"coverage": "complete", "summary": "Fixture complete", "remaining": []})
    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(texts=(report,)),
    }, max_total_actors=1 if child_fails else 0)
    try:
        result = await NativeOrchestratedFlow(manager).run("Check fixture")
        assert result.outcome == ("incomplete" if child_fails else "no_candidates"), result.error
        states = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                  if row["event"]["kind"] == "subagent_state"]
        assert bool(states[-1]["error"]) is child_fails
    finally:
        journal.close()


def _candidate(lead, turn_id, *, index=0):
    finding = Finding(title=f"Observed access {index}", summary="Observed response",
                      endpoint=f"GET /orders/{index}", evidence="Paired request responses",
                      payload_shape=f"order-{index}")
    return lead._emit("candidate_finding", turn_id,
                      {"finding": finding.model_dump(mode="json")}, index).event_id


@pytest.mark.parametrize("text", [
    "no report", "{}", '{"coverage": [], "summary":"done", "remaining":[]}',
    '{"coverage":"complete","summary":"done","remaining":["left"]}',
    '{"coverage":"blocked","summary":"done","remaining":[]}',
])
def test_pentester_report_rejects_inconsistent_coverage(text):
    with pytest.raises(ValueError):
        parse_native_pentester_report(text)


def test_pentester_report_ignores_auxiliary_metadata_but_rejects_duplicate_keys():
    report = parse_native_pentester_report(json.dumps({
        "coverage": "complete", "summary": "Assigned checks completed", "remaining": [],
        "candidates": [{"id": "untrusted-report-only-claim"}],
        "validation": {"verdict": "confirmed"},
    }))
    assert report.coverage == "complete"
    assert report.summary == "Assigned checks completed"
    assert report.remaining == ()
    with pytest.raises(ValueError, match="exact JSON"):
        parse_native_pentester_report(
            '{"coverage":"complete","summary":"done","remaining":[],"extra":1,"extra":2}'
        )


async def test_auxiliary_pentester_report_fields_have_no_finding_authority(tmp_path: Path):
    text = json.dumps({
        "coverage": "complete", "summary": "Assigned checks completed", "remaining": [],
        "candidates": [{"title": "Report-only claim", "validation": {"verdict": "confirmed"}}],
        "validation": {"verdict": "confirmed"},
    })

    async def script(lead, _turn, _index):
        dispatched = await lead.control("dispatch_pentester", {"goal": "Check assigned routes"})
        await _settle(lead, dispatched["actor_id"])
        view = await lead.control("list_subagents")
        assert view["subagents"][0]["actor_error"] == ""
        await lead.control("finalize", {"summary": "Assigned checks completed"})

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(texts=(text,))})
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "no_candidates"
        assert result.pentesters[0].coverage == "complete"
        assert result.records == ()
        assert not any(row["event"]["kind"] in {"candidate_finding", "finding_verdict"}
                       for row in journal.events_for_run(manager.run_id))
    finally:
        journal.close()


async def test_worker_corrects_report_data_in_existing_turn(tmp_path: Path):
    async def worker_script(worker, _turn, _index):
        invalid = await worker.control("submit_worker_report", {
            "coverage": "complete", "summary": {"work": "Read fixture"}, "remaining": [],
        })
        assert invalid["status"] == "invalid"
        assert invalid["errors"][0]["path"] == "summary"
        accepted = await worker.control("submit_worker_report", {
            "coverage": "complete", "summary": "Read fixture", "remaining": [],
            "validation": {"verdict": "confirmed"},
        })
        assert accepted["status"] == "accepted"

    async def lead_script(lead, _turn, _index):
        worker = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        await _settle(lead, worker["actor_id"])
        await lead.control("finalize", {"summary": "Fixture report saved"})

    manager, journal, _ = _setup(tmp_path, lead_script, {
        "pentester-1": _Plan(texts=("The typed report is saved.",)),
    })
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == "no_candidates", result.error
        assert result.pentesters[0].summary == "Read fixture"
        assert result.pentesters[0].coverage == "complete"
        assert result.records == ()
        worker = next(actor for actor in _Supervisor.instances if actor.actor_id == "pentester-1")
        assert len(worker.prompts) == 1
        rows = journal.events_for_run(manager.run_id)
        assert sum(row["event"]["kind"] == "worker_report_submitted" for row in rows) == 1
        assert not any(row["event"]["kind"] in {"candidate_finding", "finding_verdict"} for row in rows)
    finally:
        journal.close()


@pytest.mark.parametrize("terminal", ["failed", "cancelled"])
async def test_accepted_report_cannot_hide_unsuccessful_worker_terminal(tmp_path: Path, terminal):
    async def worker_script(worker, _turn, _index):
        assert (await worker.control("submit_worker_report", {
            "coverage": "complete", "summary": "Read fixture", "remaining": [],
        }))["status"] == "accepted"

    async def lead_script(lead, _turn, _index):
        worker = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        await _settle(lead, worker["actor_id"])
        await lead.control("finalize", {"summary": "Fixture work incomplete"})

    manager, journal, _ = _setup(tmp_path, lead_script, {
        "pentester-1": _Plan(texts=("Report saved",), status=terminal),
    })
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == "incomplete"
        assert manager.control_store.report_for("pentester-1", "pentester-1-turn") is not None
        assert result.pentesters[0].status == terminal
        assert result.pentesters[0].coverage == "unfinished"
    finally:
        journal.close()


@pytest.mark.parametrize("coverage", ["complete", "blocked", "unfinished"])
async def test_accepted_report_stops_worker_continuation(tmp_path: Path, coverage):
    remaining = [] if coverage == "complete" else ["Needs a persistent account"]

    async def worker_script(worker, _turn, _index):
        assert (await worker.control("submit_worker_report", {
            "coverage": coverage, "summary": "Available checks finished", "remaining": remaining,
        }))["status"] == "accepted"

    async def lead_script(lead, _turn, _index):
        worker = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        await _settle(lead, worker["actor_id"])
        await lead.control("finalize", {"summary": "Fixture report saved"})

    manager, journal, _ = _setup(tmp_path, lead_script, {
        "pentester-1": _Plan(turn_texts=((CONTINUE_MARKER,), ("Unexpected continuation",))),
    })
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == ("no_candidates" if coverage == "complete" else "incomplete")
        assert result.pentesters[0].coverage == coverage
        assert result.pentesters[0].remaining == tuple(remaining)
        worker = next(actor for actor in _Supervisor.instances if actor.actor_id == "pentester-1")
        assert len(worker.prompts) == 1
    finally:
        journal.close()


async def test_report_from_prior_turn_cannot_replace_current_turn_report(tmp_path: Path):
    async def worker_script(worker, _turn, index):
        if index == 0:
            assert (await manager.control_store.call(worker.actor_id, "pentester", "submit_worker_report", {
                "coverage": "complete", "summary": "Earlier turn", "remaining": [],
            }, turn_id="earlier-turn"))["status"] == "accepted"

    async def lead_script(lead, _turn, _index):
        worker = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        await _settle(lead, worker["actor_id"])
        await lead.control("finalize", {"summary": "Current report unavailable"})

    manager, journal, _ = _setup(tmp_path, lead_script, {
        "pentester-1": _Plan(turn_texts=((CONTINUE_MARKER,), ("Malformed current report",))),
    })
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == "incomplete"
        assert result.pentesters[0].coverage == "unfinished"
        assert "coverage report unavailable" in result.error
        worker = next(actor for actor in _Supervisor.instances if actor.actor_id == "pentester-1")
        assert len(worker.prompts) == 2
    finally:
        journal.close()


async def test_report_committed_after_terminal_cannot_complete_worker_coverage(tmp_path: Path):
    async def lead_script(lead, _turn, _index):
        worker = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        await _settle(lead, worker["actor_id"])
        await lead.control("finalize", {"summary": "Late report rejected"})

    manager, journal, _ = _setup(tmp_path, lead_script, {
        "pentester-1": _Plan(texts=("No final report",)),
    })
    original_wait = manager.wait_turn

    async def wait_with_late_report(actor_id, turn_id, *, timeout=30):
        terminal = await original_wait(actor_id, turn_id, timeout=timeout)
        if actor_id == "pentester-1":
            assert (await manager.control_store.call(actor_id, "pentester", "submit_worker_report", {
                "coverage": "complete", "summary": "Too late", "remaining": [],
            }, turn_id=turn_id))["status"] == "accepted"
        return terminal

    manager.wait_turn = wait_with_late_report
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == "incomplete"
        assert "completed-turn provenance" in result.error
        assert result.pentesters[0].coverage == "unfinished"
    finally:
        journal.close()


async def test_live_dispatch_wait_and_finalize_use_original_lead(tmp_path: Path):
    async def script(lead, _turn, _index):
        dispatched = await lead.control("dispatch_pentester", {"goal": "Check orders"})
        await _settle(lead, dispatched["actor_id"])
        result = await lead.control("read_subagent_result", {"actor_id": dispatched["actor_id"]})
        assert '"coverage": "complete"' in result["text"]
        finalized = await lead.control("finalize", {"summary": "Assessment complete"})
        assert finalized == {"status": "idle", "outcome": "no_candidates", "pending": []}

    manager, journal, _ = _setup(tmp_path, script)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "no_candidates", result
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead", "pentester-1"]
        assert result.pentesters[0].coverage == "complete"
        assert all(actor.closed for actor in _Supervisor.instances)
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_same_lead_container_and_thread_handle_idle_followup(tmp_path: Path):
    messages = asyncio.Queue()
    idle = asyncio.Event()
    followup = asyncio.Event()
    replies = []

    async def script(lead, _turn, index):
        if index == 0:
            await lead.control("memory_write", {"content": "Remember scoped work"})
        else:
            assert "Explain the results" in lead.prompts[-1]
            assert (await lead.control("memory_read"))["content"] == "Remember scoped work"
            followup.set()
        await lead.control("finalize", {"summary": f"Goal {index} done"})
        idle.set()

    manager, journal, _ = _setup(tmp_path, script)
    flow = NativeOrchestratedFlow(manager, keep_alive=True, operator_messages=messages,
                                  operator_reply=lambda text: _append(replies, text))
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(idle.wait(), 1)
        await messages.put("Explain the results")
        await asyncio.wait_for(followup.wait(), 1)
        while len(replies) < 2:
            await asyncio.sleep(0)
        assert len(_Supervisor.instances) == 1
        lead = _Supervisor.instances[0]
        assert len(lead.prompts) == 2 and not lead.closed
        flow.request_cancel()
        result = await asyncio.wait_for(task, 1)
        assert result.outcome == "cancelled"
        assert lead.closed
        states = [row["event"]["payload"]["phase"] for row in journal.events_for_run(manager.run_id)
                  if row["event"]["kind"] == "orchestration_state"]
        assert states == ["running", "idle", "running", "idle"]
    finally:
        flow.request_cancel()
        await task
        journal.close()


async def _append(items, value):
    items.append(value)


async def test_operator_message_wakes_await_without_cancelling_children(tmp_path: Path):
    messages = asyncio.Queue()
    entered = asyncio.Event()
    gate = asyncio.Event()

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        entered.set()
        response = await lead.control("await_subagents", {"actor_ids": [child["actor_id"]],
                                                           "timeout": 10})
        assert response["status"] == "operator_message"
        assert response["message"] == "Report progress"
        worker = next(actor for actor in _Supervisor.instances if actor.actor_id == child["actor_id"])
        assert not worker.cancelled and not worker.closed
        gate.set()
        await _settle(lead, child["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    try:
        flow = NativeOrchestratedFlow(manager, operator_messages=messages)
        task = asyncio.create_task(flow.run("Investigate"))
        await asyncio.wait_for(entered.wait(), 1)
        await messages.put("Report progress")
        result = await asyncio.wait_for(task, 1)
        assert result.outcome == "no_candidates", result
    finally:
        journal.close()


async def test_live_lead_candidate_independent_validator_and_dedup_dispatch(tmp_path: Path):
    async def script(lead, turn_id, _index):
        candidate_id = _candidate(lead, turn_id)
        first = await lead.control("dispatch_validator", {"candidate_id": candidate_id})
        duplicate = await lead.control("dispatch_validator", {"candidate_id": candidate_id})
        assert first["actor_id"] == duplicate["actor_id"]
        await _settle(lead, first["actor_id"])
        records = await lead.control("list_findings")
        record = records["findings"][0]
        assert record["validation"]["verdict"] == "confirmed"
        assert (await lead.control("read_finding", {"finding_id": record["id"]}))["id"] == record["id"]
        await lead.control("finalize", {"summary": "One independently confirmed finding"})

    manager, journal, engagement = _setup(tmp_path, script, {
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates", result
        assert result.records[0].validated_by == "finding-validator-1"
        rows = journal.events_for_run(manager.run_id)
        seal = next(row for row in rows if row["event"]["kind"] == "candidate_handoff")
        verdict = next(row for row in rows if row["event"]["kind"] == "finding_verdict")
        terminal = next(row for row in rows if row["event"]["kind"] == "actor_finished"
                        and row["event"]["actor_id"] == "lead")
        assert seal["position"] < verdict["position"] < terminal["position"]
        assert seal["event"]["payload"]["reason"] == "lead_submitted"
        assert len(FindingsStore(engagement / ".pentest" / "findings").all_records("confirmed")) == 1
    finally:
        journal.close()


async def test_completed_pentester_candidate_can_be_validated_by_reference(tmp_path: Path):
    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check orders"})
        await _settle(lead, child["actor_id"])
        report = await lead.control("read_subagent_result", {"actor_id": child["actor_id"]})
        validator = await lead.control("dispatch_validator", {"candidate_id": report["candidate_ids"][0]})
        await _settle(lead, validator["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(candidates=1), "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates", result
        assert result.records[0].submitted_by == "pentester-1"
    finally:
        journal.close()


async def test_child_capacity_remains_available_with_persistent_lead(tmp_path: Path):
    async def script(lead, _turn, _index):
        children = [await lead.control("dispatch_pentester", {"goal": f"Task {index}"})
                    for index in range(3)]
        while len(_Supervisor.instances) < 2:
            await asyncio.sleep(0)
        assert manager.active_count == 2  # one lead, one checked child slot
        await _settle(lead, *(child["actor_id"] for child in children))
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, max_concurrent=1)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=3).run("Investigate")
        assert result.outcome == "no_candidates", result
        assert len(result.pentesters) == 3
    finally:
        journal.close()


async def test_finalize_pending_claim_and_explicit_remaining_stays_incomplete(tmp_path: Path):
    async def script(lead, turn_id, _index):
        _candidate(lead, turn_id)
        response = await lead.control("finalize", {"summary": "Unfinished", "remaining": ["Check profile"]})
        assert response["outcome"] == "incomplete"
        assert "Check profile" in response["pending"]

    manager, journal, _ = _setup(tmp_path, script)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete"
        assert any("no completed independent verdict" in goal for goal in result.remaining_goals)
        assert result.records[0].validation is None
    finally:
        journal.close()


@pytest.mark.parametrize("running", [False, True])
async def test_finalize_rejects_active_children_without_closing_goal(tmp_path: Path, running):
    gate = asyncio.Event()

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        if running:
            while not any(actor.actor_id == child["actor_id"] and actor.wait_entered.is_set()
                          for actor in _Supervisor.instances):
                await asyncio.sleep(0)
        response = await lead.control("finalize", {"summary": "Work remains"})
        assert response["status"] == "blocked"
        assert response["reason"] == "subagents_active"
        assert response["subagents"][0]["actor_id"] == child["actor_id"]
        assert not flow._finalized and flow._summary == "" and flow._remaining == ()
        assert not any(row["event"]["kind"] == "orchestration_state"
                       and row["event"]["payload"].get("phase") == "idle"
                       for row in journal.events_for_run(manager.run_id))
        gate.set()
        await _settle(lead, child["actor_id"])
        assert (await lead.control("finalize", {"summary": "Work finished"}))["status"] == "idle"

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    try:
        flow = NativeOrchestratedFlow(manager)
        result = await flow.run("Investigate")
        assert result.outcome == "no_candidates", result
        assert result.pentesters[0].coverage == "complete"
    finally:
        journal.close()


async def test_cancel_queued_child_prevents_launch_and_is_idempotent(tmp_path: Path):
    gate = asyncio.Event()

    async def script(lead, _turn, _index):
        first = await lead.control("dispatch_pentester", {"goal": "First"})
        while not any(actor.actor_id == first["actor_id"] and actor.wait_entered.is_set()
                      for actor in _Supervisor.instances):
            await asyncio.sleep(0)
        child = await lead.control("dispatch_pentester", {"goal": "Queued"})
        args = {"actor_id": child["actor_id"], "reason": "Duplicate investigation"}
        stopped = await lead.control("cancel_subagent", args, request_id="stop-once")
        assert stopped["status"] == "cancelled"
        assert stopped["cancel_reason"] == args["reason"]
        assert await lead.control("cancel_subagent", args, request_id="stop-once") == stopped
        assert await lead.control("cancel_subagent", args) == stopped
        assert not any(actor.actor_id == child["actor_id"] for actor in _Supervisor.instances)
        assert (await lead.control("dispatch_pentester", {"goal": "No budget refund"}))["status"] == "budget_exhausted"
        gate.set()
        await _settle(lead, first["actor_id"])
        assert (await lead.control("finalize", {"summary": "Skipped duplicate work"}))["status"] == "idle"

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=2).run("Investigate")
        assert result.outcome == "incomplete", result
        assert result.pentesters[1].status == "cancelled"
        assert result.pentesters[1].coverage == "unfinished"
        assert result.pentesters[1].remaining == ("Queued",)
        assert any("Duplicate investigation" in item for item in result.remaining_goals)
    finally:
        journal.close()


async def test_cancel_running_child_preserves_claim_for_independent_validation(tmp_path: Path):
    gate = asyncio.Event()

    async def worker_script(worker, turn_id, _index):
        _candidate(worker, turn_id)

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        while not any(actor.actor_id == child["actor_id"] and actor.wait_entered.is_set()
                      for actor in _Supervisor.instances):
            await asyncio.sleep(0)
        stopped = await lead.control("cancel_subagent", {
            "actor_id": child["actor_id"], "reason": "Enough evidence; stop probing",
        })
        assert stopped["status"] == "cancelled"
        assert manager.is_actor_closed(child["actor_id"])
        records = (await lead.control("list_findings"))["findings"]
        assert len(records) == 1 and records[0]["validation"] is None
        validator = await lead.control("dispatch_validator", {"candidate_id": records[0]["id"]})
        await _settle(lead, validator["actor_id"])
        assert (await lead.control("finalize", {"summary": "Validated saved evidence"}))["status"] == "idle"

    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(wait_gate=gate), "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert result.pentesters[0].status == "cancelled"
        assert result.records[0].validation.verdict == "confirmed"
        assert manager.active_count == 0
        states = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                  if row["event"]["kind"] == "subagent_state"]
        assert any(state["status"] == "cancelling" for state in states)
        assert any(state["status"] == "cancelled" and state["cancel_reason"] for state in states)
    finally:
        journal.close()


async def test_cancel_validator_cannot_award_verdict_and_can_be_replaced(tmp_path: Path):
    gate = asyncio.Event()

    async def script(lead, turn_id, _index):
        candidate = _candidate(lead, turn_id)
        child = await lead.control("dispatch_validator", {"candidate_id": candidate})
        while not any(actor.actor_id == child["actor_id"] and actor.wait_entered.is_set()
                      for actor in _Supervisor.instances):
            await asyncio.sleep(0)
        assert (await lead.control("finalize", {"summary": "Too early"}))["status"] == "blocked"
        stopped = await lead.control("cancel_subagent", {
            "actor_id": child["actor_id"], "reason": "Replace stalled validator",
        })
        assert stopped["status"] == "cancelled"
        assert (await lead.control("list_findings"))["findings"][0]["validation"] is None
        replacement = await lead.control("dispatch_validator", {"candidate_id": candidate})
        await _settle(lead, replacement["actor_id"])
        assert (await lead.control("finalize", {"summary": "Replacement completed"}))["outcome"] == "candidates"

    manager, journal, _ = _setup(tmp_path, script, {
        "finding-validator-1": _Plan(wait_gate=gate, texts=(VALIDATION,)),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "candidates", result
        assert result.attempts[0].outcome == "unvalidated"
        assert result.attempts[1].outcome == "confirmed"
        assert result.records[0].validation.verdict == "confirmed"
    finally:
        journal.close()


async def test_cancel_requires_owned_child_and_reason_and_preserves_completed_result(tmp_path: Path):
    async def worker_script(worker, _turn, _index):
        with pytest.raises(ValueError, match="original lead"):
            await worker.control("cancel_subagent", {"actor_id": "lead", "reason": "Spoof"})

    async def script(lead, _turn, _index):
        for child_id in ("lead", "command-validator", "unknown"):
            with pytest.raises(ValueError, match="dispatched children"):
                await lead.control("cancel_subagent", {"actor_id": child_id, "reason": "Stop"})
        child = await lead.control("dispatch_pentester", {"goal": "Read fixture"})
        for reason in (None, "", " ", "x" * 2_001):
            with pytest.raises(ValueError, match="reason"):
                await lead.control("cancel_subagent", {"actor_id": child["actor_id"], "reason": reason})
        await _settle(lead, child["actor_id"])
        stopped = await lead.control("cancel_subagent", {"actor_id": child["actor_id"], "reason": "Already done"})
        assert stopped["status"] == "completed" and stopped["cancel_reason"] == ""
        await lead.control("finalize", {"summary": "Completed normally"})

    manager, journal, _ = _setup(tmp_path, script)
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Read fixture")
        assert result.outcome == "no_candidates", result
    finally:
        journal.close()


async def test_cancel_cleanup_survives_disconnected_caller_and_blocks_finalize(tmp_path, monkeypatch):
    gate, closing, release_close = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_close = _ControlSupervisor.close

    async def close(actor):
        if actor.actor_id == "pentester-1":
            closing.set()
            await release_close.wait()
        await original_close(actor)

    monkeypatch.setattr(_ControlSupervisor, "close", close)

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        while not any(actor.actor_id == child["actor_id"] and actor.wait_entered.is_set()
                      for actor in _Supervisor.instances):
            await asyncio.sleep(0)
        args = {"actor_id": child["actor_id"], "reason": "Stop unnecessary work"}
        call = asyncio.create_task(lead.control("cancel_subagent", args))
        await closing.wait()
        call.cancel()
        await asyncio.gather(call, return_exceptions=True)
        assert (await lead.control("finalize", {"summary": "Still closing"}))["status"] == "blocked"
        assert not manager.is_actor_closed(child["actor_id"])
        release_close.set()
        assert (await lead.control("cancel_subagent", args))["status"] == "cancelled"
        assert manager.is_actor_closed(child["actor_id"])
        assert (await lead.control("finalize", {"summary": "Stopped and cleaned"}))["status"] == "idle"

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    try:
        result = await asyncio.wait_for(NativeOrchestratedFlow(manager).run("Investigate"), 3)
        assert result.outcome == "incomplete", result
        assert manager.active_count == 0
    finally:
        release_close.set()
        journal.close()


async def test_cancel_cleanup_failure_is_visible_and_prevents_finalize(tmp_path, monkeypatch):
    gate = asyncio.Event()
    fail_close = True
    original_close = _ControlSupervisor.close

    async def close(actor):
        if actor.actor_id == "pentester-1" and fail_close:
            raise RuntimeError("fixture removal failure")
        await original_close(actor)

    monkeypatch.setattr(_ControlSupervisor, "close", close)

    async def script(lead, _turn, _index):
        nonlocal fail_close
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        while not any(actor.actor_id == child["actor_id"] and actor.wait_entered.is_set()
                      for actor in _Supervisor.instances):
            await asyncio.sleep(0)
        args = {"actor_id": child["actor_id"], "reason": "Stop unnecessary work"}
        stopped = await lead.control("cancel_subagent", args)
        assert stopped["status"] == "cleanup_failed"
        assert "fixture removal failure" in stopped["error"]
        assert (await lead.control("finalize", {"summary": "Cannot close yet"}))["status"] == "blocked"
        fail_close = False
        stopped = await lead.control("cancel_subagent", args)
        assert stopped["status"] == "failed"
        assert manager.is_actor_closed(child["actor_id"])
        assert (await lead.control("finalize", {"summary": "Cleanup recovered; checks failed"}))["outcome"] == "failed"

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    try:
        result = await asyncio.wait_for(NativeOrchestratedFlow(manager).run("Investigate"), 3)
        assert result.outcome == "failed", result
        assert manager.active_count == 0
        states = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                  if row["event"]["kind"] == "subagent_state"]
        assert any("container cleanup failed" in state["error"] for state in states)
    finally:
        fail_close = False
        await manager.close()
        journal.close()


async def test_empty_await_and_dispatch_budgets_are_bounded(tmp_path: Path):
    async def script(lead, _turn, _index):
        assert (await lead.control("await_subagents", {"actor_ids": []}))["status"] == "ready"
        child = await lead.control("dispatch_pentester", {"goal": "Check access"}, request_id="dispatch-once")
        repeat = await lead.control("dispatch_pentester", {"goal": "Check access"}, request_id="dispatch-once")
        assert child == repeat
        with pytest.raises(ValueError, match="reused"):
            await lead.control("dispatch_pentester", {"goal": "Different"}, request_id="dispatch-once")
        assert (await lead.control("dispatch_pentester", {"goal": "No budget"}))["status"] == "budget_exhausted"
        await _settle(lead, child["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script)
    try:
        result = await NativeOrchestratedFlow(manager, max_pentesters=1).run("Investigate")
        assert result.outcome == "no_candidates", result
        assert len(result.pentesters) == 1
    finally:
        journal.close()


async def test_roles_cannot_dispatch_or_forge_candidate_identifiers(tmp_path: Path):
    async def worker_script(worker, _turn, _index):
        assert worker.role == "pentester"
        with pytest.raises(ValueError, match="original lead"):
            await worker.control("dispatch_pentester", {"goal": "Unauthorized"})
        assert "error" in await worker.control("custom_tool_delete", {"name": "tool"})
        assert (await worker.control("memory_write", {"content": "Worker memory"}))["actor_id"] == worker.actor_id

    async def script(lead, _turn, _index):
        with pytest.raises(ValueError, match="unknown journaled"):
            await lead.control("dispatch_validator", {"candidate_id": "forged"})
        with pytest.raises(ValueError, match="unknown orchestration"):
            await lead.control("dispatch_pentester", {"goal": "Check", "actor_id": "lead"})
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        assert (await lead.control("read_subagent_memory", {"actor_id": child["actor_id"]}))["content"] == "Worker memory"
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script)
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "no_candidates", result
    finally:
        journal.close()


async def test_all_roles_can_ask_operator_through_host_callback(tmp_path: Path):
    questions = []

    async def question(actor_id, args):
        questions.append((actor_id, args))
        return {"answer": "Use staging account"}

    async def worker_script(worker, _turn, _index):
        result = await worker.control("ask_user", {"question": "Which test account?"})
        assert result["answer"] == "Use staging account"

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script)
    _ControlSupervisor.scripts["pentester-1"] = worker_script
    try:
        result = await NativeOrchestratedFlow(manager, operator_question=question).run("Investigate")
        assert result.outcome == "no_candidates", result
        assert questions == [("pentester-1", {"question": "Which test account?"})]
    finally:
        journal.close()


async def test_full_worker_result_pages_are_retained_even_invalid_report(tmp_path: Path):
    text = "Full unstructured result " + "evidence " * 5_000

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        pages = []
        offset = 0
        while offset is not None:
            result = await lead.control("read_subagent_result", {"actor_id": child["actor_id"],
                                                                 "offset": offset, "limit": 1_000})
            pages.append(result["text"])
            offset = result["next_offset"]
        assert "".join(pages) == text
        await lead.control("finalize", {"summary": "Incomplete coverage"})

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(texts=(text,))})
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete"
        assert "coverage report unavailable" in result.error
    finally:
        journal.close()


async def test_cancellation_joins_active_and_queued_children(tmp_path: Path):
    gate = asyncio.Event()
    entered = asyncio.Event()

    async def script(lead, _turn, _index):
        await lead.control("dispatch_pentester", {"goal": "First"})
        await lead.control("dispatch_pentester", {"goal": "Queued"})
        entered.set()
        await lead.control("await_subagents", {"timeout": 10})

    manager, journal, _ = _setup(tmp_path, script, {"pentester-1": _Plan(wait_gate=gate)})
    flow = NativeOrchestratedFlow(manager)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        while len(_Supervisor.instances) < 2:
            await asyncio.sleep(0)
        flow.request_cancel()
        result = await asyncio.wait_for(task, 1)
        assert result.outcome == "cancelled"
        assert all(actor.closed for actor in _Supervisor.instances)
        assert not any(actor.actor_id == "pentester-2" for actor in _Supervisor.instances)
        assert manager.active_count == 0
    finally:
        flow.request_cancel()
        await task
        journal.close()


async def test_failed_worker_claim_is_sealed_and_validator_can_use_it(tmp_path: Path):
    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        report = await lead.control("read_subagent_result", {"actor_id": child["actor_id"]})
        validator = await lead.control("dispatch_validator", {"candidate_id": report["candidate_ids"][0]})
        await _settle(lead, validator["actor_id"])
        await lead.control("finalize", {"summary": "Partial work with confirmed finding"})

    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(candidates=1, status="failed", runtime_error="Provider failed"),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert result.records[0].validation.verdict == "confirmed"
        assert "Provider failed" in result.error
        assert any(row["event"]["kind"] == "candidate_handoff"
                   and row["event"]["payload"]["reason"] == "pentester_failed"
                   for row in journal.events_for_run(manager.run_id))
    finally:
        journal.close()


async def test_timed_out_worker_seals_only_pre_cutoff_claim(tmp_path: Path):
    async def stalled(worker, turn_id, _index):
        _candidate(worker, turn_id)
        raise NativeSessionTimeout("Worker stalled")

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        record = (await lead.control("list_findings"))["findings"][0]
        validator = await lead.control("dispatch_validator", {"candidate_id": record["id"]})
        await _settle(lead, validator["actor_id"])
        await lead.control("finalize", {"summary": "Partial work"})

    manager, journal, _ = _setup(tmp_path, script, {"finding-validator-1": _Plan(texts=(VALIDATION,))})
    _ControlSupervisor.scripts["pentester-1"] = stalled
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert result.pentesters[0].status == "timed_out"
        assert result.records[0].validation.verdict == "confirmed"
        assert any(row["event"]["kind"] == "candidate_handoff"
                   and row["event"]["payload"]["reason"] == "pentester_timeout"
                   for row in journal.events_for_run(manager.run_id))
    finally:
        journal.close()


async def test_lead_explicitly_retries_unvalidated_and_pending_verdicts(tmp_path: Path):
    pending = json.dumps({"validation": {"verdict": "pending", "rationale": "Need another account",
                                          "reproducer": "Compare accounts"}})

    async def script(lead, turn_id, _index):
        candidate = _candidate(lead, turn_id)
        for index in range(3):
            child = await lead.control("dispatch_validator", {"candidate_id": candidate})
            assert child["actor_id"] == f"finding-validator-{index + 1}"
            await _settle(lead, child["actor_id"])
        await lead.control("finalize", {"summary": "Confirmed after independent retry"})

    manager, journal, _ = _setup(tmp_path, script, {
        "finding-validator-1": _Plan(texts=("No verdict",)),
        "finding-validator-2": _Plan(texts=(pending,)),
        "finding-validator-3": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=3).run("Investigate")
        assert result.records[0].validation.verdict == "confirmed", result
        assert [attempt.outcome for attempt in result.attempts] == ["unvalidated", "pending", "confirmed"]
        verdicts = [row for row in journal.events_for_run(manager.run_id)
                    if row["event"]["kind"] == "finding_verdict"]
        assert len(verdicts) == 1
        assert verdicts[0]["event"]["payload"]["validator_actor_id"] == "finding-validator-3"
    finally:
        journal.close()


async def test_pending_validator_is_committed_once_at_finalize(tmp_path: Path):
    pending = json.dumps({"validation": {"verdict": "pending", "rationale": "No second account",
                                          "reproducer": "Compare accounts"}})

    async def script(lead, turn_id, _index):
        child = await lead.control("dispatch_validator", {"candidate_id": _candidate(lead, turn_id)})
        await _settle(lead, child["actor_id"])
        assert (await lead.control("dispatch_validator", {"candidate_id": child["goal"]}))["status"] == "budget_exhausted"
        response = await lead.control("finalize", {"summary": "Unable to validate"})
        assert response["outcome"] == "incomplete"

    manager, journal, _ = _setup(tmp_path, script, {"finding-validator-1": _Plan(texts=(pending,))})
    try:
        result = await NativeOrchestratedFlow(manager, max_validations=1).run("Investigate")
        assert result.outcome == "incomplete", result
        assert result.records[0].validation.verdict == "pending"
        assert any("No second account" in item for item in result.remaining_goals)
    finally:
        journal.close()


async def test_failed_child_start_surfaces_error_and_preserves_lead_session(tmp_path: Path):
    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        report = await lead.control("read_subagent_result", {"actor_id": child["actor_id"]})
        assert "total limit" in report["actor_error"]
        await lead.control("finalize", {"summary": "Budget prevented investigation"})

    manager, journal, _ = _setup(tmp_path, script, max_total_actors=1)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert "total limit" in result.error
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert any(row["event"]["kind"] == "subagent_state"
                   and row["event"]["payload"]["status"] == "failed"
                   for row in journal.events_for_run(manager.run_id))
    finally:
        journal.close()


async def test_no_fixed_plan_or_replacement_actors_on_lead_budget_exhaustion(tmp_path: Path):
    async def script(_lead, _turn, _index):
        await asyncio.sleep(.1)

    manager, journal, _ = _setup(tmp_path, script, lead_timeout=.03)
    try:
        flow = NativeOrchestratedFlow(manager)
        result = await flow.run("Investigate")
        assert result.outcome == "failed"
        assert "timed out" in result.error
        assert len(_Supervisor.instances) == 1
        assert len(_Supervisor.instances[0].prompts) == 1
        assert "pentester_goals" not in _Supervisor.instances[0].prompts[0]
        with pytest.raises(RuntimeError, match="one-shot"):
            await flow.run("Again")
    finally:
        journal.close()


async def test_late_failed_worker_candidate_cannot_use_preterminal_seal(tmp_path: Path, monkeypatch):
    original = _ControlSupervisor.wait_turn

    async def append_late(self, turn_id, *, timeout=30):
        terminal = await original(self, turn_id, timeout=timeout)
        if self.actor_id == "pentester-1":
            _candidate(self, turn_id, index=99)
        return terminal

    monkeypatch.setattr(_ControlSupervisor, "wait_turn", append_late)

    async def script(lead, _turn, _index):
        child = await lead.control("dispatch_pentester", {"goal": "Check access"})
        await _settle(lead, child["actor_id"])
        records = (await lead.control("list_findings"))["findings"]
        late = next(record for record in records if record["finding"]["title"] == "Observed access 99")
        with pytest.raises(NativeActorManagerError, match="active turn or sealed handoff"):
            await lead.control("dispatch_validator", {"candidate_id": late["id"]})
        early = next(record for record in records if record is not late)
        validator = await lead.control("dispatch_validator", {"candidate_id": early["id"]})
        await _settle(lead, validator["actor_id"])
        await lead.control("finalize", {"summary": "Incomplete source turn"})

    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(candidates=1, status="failed"),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert len(result.records) == 2
        assert sum(record.validation is not None for record in result.records) == 1
        seal = next(row["event"] for row in journal.events_for_run(manager.run_id)
                    if row["event"]["kind"] == "candidate_handoff")
        assert len(seal["payload"]["candidate_event_ids"]) == 1
    finally:
        journal.close()


async def test_lead_wait_timeout_seals_acknowledged_claim_and_reports_failure(tmp_path: Path):
    async def script(lead, turn_id, _index):
        _candidate(lead, turn_id)
        raise NativeSessionTimeout("Lead stalled")

    manager, journal, _ = _setup(tmp_path, script)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "failed", result
        assert result.lead_status == "timed_out"
        assert result.records[0].validation is None
        assert len(_Supervisor.instances) == 1
        assert _Supervisor.instances[0].closed
        seal = next(row["event"] for row in journal.events_for_run(manager.run_id)
                    if row["event"]["kind"] == "candidate_handoff")
        assert seal["payload"]["reason"] == "lead_timeout"
    finally:
        journal.close()


async def test_cleanup_failure_is_hard_failure_without_leaking_peer_tasks(tmp_path: Path, monkeypatch):
    original_close = _ControlSupervisor.close

    async def failed_close(self):
        if self.actor_id == "pentester-1":
            raise RuntimeError("Container removal failed")
        await original_close(self)

    monkeypatch.setattr(_ControlSupervisor, "close", failed_close)

    async def script(lead, _turn, _index):
        first = await lead.control("dispatch_pentester", {"goal": "First"})
        second = await lead.control("dispatch_pentester", {"goal": "Second"})
        await _settle(lead, first["actor_id"], second["actor_id"])
        await lead.control("finalize", {"summary": "Failed cleanup"})

    manager, journal, _ = _setup(tmp_path, script, max_concurrent=2)
    try:
        flow = NativeOrchestratedFlow(manager)
        result = await flow.run("Investigate")
        assert result.outcome == "failed", result
        assert "cleanup failed" in result.error
        assert next(actor for actor in _Supervisor.instances if actor.actor_id == "lead").closed
        assert next(actor for actor in _Supervisor.instances if actor.actor_id == "pentester-2").closed
        assert all(item.task.done() for item in flow._subagents.values())
    finally:
        # Restore only after the failure was surfaced, then release the fixture.
        monkeypatch.setattr(_ControlSupervisor, "close", original_close)
        await manager.close()
        journal.close()



async def test_default_await_waits_for_active_work_after_prior_worker_completed(tmp_path: Path):
    messages = asyncio.Queue()
    gate = asyncio.Event()

    async def script(lead, _turn, _index):
        completed = await lead.control("dispatch_pentester", {"goal": "First task"})
        await _settle(lead, completed["actor_id"])
        active = await lead.control("dispatch_pentester", {"goal": "Second task"})
        while len(_Supervisor.instances) < 3:
            await asyncio.sleep(0)
        await messages.put("Progress question")
        result = await lead.control("await_subagents")
        assert result["status"] == "operator_message"
        assert result["subagents"][0]["actor_id"] == active["actor_id"]
        gate.set()
        await _settle(lead, active["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, {"pentester-2": _Plan(wait_gate=gate)})
    try:
        result = await NativeOrchestratedFlow(manager, operator_messages=messages).run("Investigate")
        assert result.outcome == "no_candidates", result
    finally:
        journal.close()


async def test_persistent_goal_followup_can_validate_same_pending_candidate(tmp_path: Path):
    pending = json.dumps({"validation": {
        "verdict": "pending", "rationale": "Need another account",
        "reproducer": "Compare accounts",
    }})
    messages = asyncio.Queue()
    first_idle = asyncio.Event()
    second_idle = asyncio.Event()
    candidate_ids = []
    replies = []

    async def reply(text):
        replies.append(text)
        (first_idle if len(replies) == 1 else second_idle).set()

    async def script(lead, turn_id, index):
        if index == 0:
            candidate_ids.append(_candidate(lead, turn_id))
        else:
            assert "second account is available" in lead.prompts[-1]
        child = await lead.control("dispatch_validator", {"candidate_id": candidate_ids[0]})
        assert child["actor_id"] == f"finding-validator-{index + 1}"
        await _settle(lead, child["actor_id"])
        if index == 0:
            report = await lead.control("read_subagent_result", {"actor_id": child["actor_id"]})
            assert "Need another account" in report["text"]
        else:
            settled = await lead.control("dispatch_validator", {"candidate_id": candidate_ids[0]})
            assert settled["status"] == "settled" and settled["verdict"] == "confirmed"
        response = await lead.control("finalize", {"summary": "Current goal complete"})
        assert response["outcome"] == ("incomplete" if index == 0 else "candidates")

    manager, journal, _ = _setup(tmp_path, script, {
        "finding-validator-1": _Plan(texts=(pending,)),
        "finding-validator-2": _Plan(texts=(VALIDATION,)),
    })
    flow = NativeOrchestratedFlow(manager, max_validations=2, keep_alive=True,
                                  operator_messages=messages, operator_reply=reply)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(first_idle.wait(), 1)
        assert flow._records()[0].validation is None
        assert not any(row["event"]["kind"] == "finding_verdict"
                       for row in journal.events_for_run(manager.run_id))
        assert any(row["event"]["kind"] == "agent_text_end"
                   and row["event"]["actor_id"] == "finding-validator-1"
                   and "Need another account" in row["event"]["payload"]["text"]
                   for row in journal.events_for_run(manager.run_id))
        await messages.put("The second account is available; validate the same candidate")
        await asyncio.wait_for(second_idle.wait(), 1)
        flow.request_cancel()
        result = await asyncio.wait_for(task, 1)
        assert result.records[0].validation.verdict == "confirmed", result
        assert [attempt.outcome for attempt in result.attempts] == ["pending", "confirmed"]
        assert result.attempts[0].validation.rationale == "Need another account"
        assert result.records[0].validated_by == "finding-validator-2"
        verdicts = [row["event"] for row in journal.events_for_run(manager.run_id)
                    if row["event"]["kind"] == "finding_verdict"]
        assert len(verdicts) == 1
        assert verdicts[0]["payload"]["validator_actor_id"] == "finding-validator-2"
        leads = [actor for actor in _Supervisor.instances if actor.actor_id == "lead"]
        assert len(leads) == 1 and len(leads[0].prompts) == 2
    finally:
        flow.request_cancel()
        await task
        journal.close()


async def test_persistent_pending_verdict_is_sealed_on_actual_session_shutdown(tmp_path: Path):
    pending = json.dumps({"validation": {
        "verdict": "pending", "rationale": "No second account",
        "reproducer": "Compare accounts",
    }})
    idle = asyncio.Event()

    async def reply(_text):
        idle.set()

    async def script(lead, turn_id, _index):
        child = await lead.control("dispatch_validator", {"candidate_id": _candidate(lead, turn_id)})
        await _settle(lead, child["actor_id"])
        await lead.control("finalize", {"summary": "Awaiting an account"})

    manager, journal, _ = _setup(tmp_path, script, {
        "finding-validator-1": _Plan(texts=(pending,)),
    })
    flow = NativeOrchestratedFlow(manager, keep_alive=True, operator_reply=reply)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(idle.wait(), 1)
        assert flow._records()[0].validation is None
        flow.request_cancel()
        result = await asyncio.wait_for(task, 1)
        assert result.records[0].validation.verdict == "pending", result
        assert result.records[0].validation.rationale == "No second account"
        assert result.attempts[0].validator_actor_id == "finding-validator-1"
        assert sum(row["event"]["kind"] == "finding_verdict"
                   for row in journal.events_for_run(manager.run_id)) == 1
    finally:
        flow.request_cancel()
        await task
        journal.close()


async def test_large_findings_are_enumerable_and_readable_through_control_collector(tmp_path: Path):
    from zero.runtime.protocol import RuntimeEvent
    from zero.runtime.stdio_collector import RuntimeStdioCollector

    class Writer:
        def __init__(self):
            self.frames = []

        def write(self, raw):
            self.frames.append(json.loads(raw))

        async def drain(self):
            pass

    async def script(lead, turn_id, _index):
        findings = []
        for index in range(5):
            finding = Finding(
                title=f"Observed {index} " + "title" * 400,
                summary="Observed response difference", endpoint=f"GET /orders/{index}?q=" + "x" * 2_000,
                method="GET", cwe="CWE-" + "6" * 250, severity_hint="medium" * 20,
                evidence=f"Evidence {index}: " + "e" * 58_000, payload_shape=f"order-{index}",
            )
            assert len(json.dumps({"finding": finding.model_dump(mode="json")}).encode()) < 65_536
            findings.append(finding)
            lead._emit("candidate_finding", turn_id,
                       {"finding": finding.model_dump(mode="json")}, index)
        collector = RuntimeStdioCollector(
            lead.journal, session_id=lead.session_id, run_id=lead.run_id,
            actor_id=lead.actor_id, control_handler=lead.control_handler,
            active_turn=lambda: turn_id,
        )
        writer = Writer()

        async def call(tool, args):
            request_id = f"catalog-{len(writer.frames)}"
            event = RuntimeEvent(
                session_id=lead.session_id, run_id=lead.run_id,
                event_id=f"control-{request_id}", sequence=lead.journal.runtime_ack(lead.session_id) + 1,
                actor_id=lead.actor_id, turn_id=turn_id, kind="control_request",
                payload={"tool": tool, "arguments": args, "request_id": request_id},
            )
            await collector._accept(json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode(), writer)
            await collector._control_tasks[request_id]
            response = next(frame["result"] for frame in writer.frames
                            if frame["type"] == "control_response" and frame["request_id"] == request_id)
            assert "error" not in response, response
            return response

        catalog = await call("list_findings", {})
        assert len(catalog["findings"]) == 5
        assert len(json.dumps(catalog).encode()) < 180_000
        for record in catalog["findings"]:
            metadata = record["finding"]
            assert len(metadata["title"]) <= 256
            assert len(metadata["endpoint"]) <= 512
            assert len(metadata["cwe"]) <= 64
            assert len(metadata["severity_hint"]) <= 32
            assert not {"evidence", "summary", "notes"} & metadata.keys()
        listed = []
        offset = 0
        while offset is not None:
            page = await call("list_findings", {"offset": offset, "limit": 2})
            assert page["offset"] == offset and page["limit"] == 2 and page["total"] == 5
            listed.extend(page["findings"])
            offset = page["next_offset"]
        assert len({record["id"] for record in listed}) == 5
        for index, metadata in enumerate(listed):
            record = await call("read_finding", {"finding_id": metadata["id"]})
            assert record["finding"] == findings[index].model_dump(mode="json")
            assert record["source_event_id"] == metadata["source_event_id"]
        await lead.control("finalize", {"summary": "Evidence captured; validation pending"})

    manager, journal, _ = _setup(tmp_path, script)
    try:
        result = await NativeOrchestratedFlow(manager).run("Investigate")
        assert result.outcome == "incomplete", result
        assert len(result.records) == 5
    finally:
        journal.close()


def test_finding_catalog_pages_bound_escaped_unicode_bytes_without_losing_ids(tmp_path: Path, monkeypatch):
    from zero.findings.schema import FindingRecord

    manager, journal, _ = _setup(tmp_path, None)
    try:
        records = tuple(FindingRecord(
            id=f"{index:010x}", dedup_hash=f"record-{index}", submitted_by="lead",
            source_event_id=f"candidate-{index}",
            finding=Finding(title="💣" * 256, endpoint="💣" * 512, method="💣" * 16,
                            cwe="💣" * 64, severity_hint="💣" * 32, summary="", evidence=""),
        ) for index in range(30))
        flow = NativeOrchestratedFlow(manager)
        monkeypatch.setattr(flow, "_records", lambda: records)
        offset = 0
        ids = []
        while offset is not None:
            page = flow._list_findings({"offset": offset, "limit": 100})
            assert len(json.dumps(page).encode()) <= 180_000
            assert page["findings"]
            ids.extend(record["id"] for record in page["findings"])
            offset = page["next_offset"]
        assert ids == [record.id for record in records]
        for args in ({"offset": -1}, {"offset": True}, {"limit": 0}, {"limit": 101}):
            with pytest.raises(ValueError, match="catalog page"):
                flow._list_findings(args)
    finally:
        journal.close()


async def test_new_idle_goal_resumes_same_lead_clock_and_thread(tmp_path: Path):
    messages = asyncio.Queue()
    first_idle = asyncio.Event()
    second_idle = asyncio.Event()
    replies = []

    async def reply(text):
        replies.append(text)
        (first_idle if len(replies) == 1 else second_idle).set()

    async def script(lead, _turn, index):
        if index:
            assert "Explain the results" in lead.prompts[-1]
        response = await lead.control("finalize", {"summary": f"Goal {index + 1} answered"})
        assert response["status"] == "idle"

    manager, journal, _ = _setup(tmp_path, script, lead_timeout=None, max_total_actors=1)
    flow = NativeOrchestratedFlow(manager, keep_alive=True, operator_messages=messages,
                                  operator_reply=reply)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(first_idle.wait(), 1)
        await messages.put("Explain the results")
        await asyncio.wait_for(second_idle.wait(), 1)
        assert not task.done()
        lead = next(actor for actor in _Supervisor.instances if actor.actor_id == "lead")
        assert len(_Supervisor.instances) == 1 and len(lead.prompts) == 2
        rows = journal.events_for_run(manager.run_id)
        completed = [row["event"]["turn_id"] for row in rows
                     if row["event"]["kind"] == "actor_finished"
                     and row["event"]["actor_id"] == "lead"]
        assert completed == ["lead-1", "lead-2"]
        timers = [row["event"] for row in rows if row["event"]["kind"] == "actor_timer"]
        assert len({timer["payload"]["started_at"] for timer in timers}) == 1
        assert [timer["payload"]["paused"] for timer in timers] == [False, True, False, True]
        elapsed = [timer["payload"]["elapsed_seconds"] for timer in timers]
        assert elapsed == sorted(elapsed)
        assert timers[0]["payload"]["timeout_seconds"] is None
    finally:
        flow.request_cancel()
        await task
        journal.close()


async def test_child_waits_pause_lead_but_not_child_time_budget(tmp_path: Path):
    gate = asyncio.Event()

    async def script(lead, _turn, _index):
        dispatched = await lead.control("dispatch_pentester", {"goal": "Wait for fixture"})
        asyncio.get_running_loop().call_later(.12, gate.set)
        await _settle(lead, dispatched["actor_id"])
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, {
        "pentester-1": _Plan(wait_gate=gate),
    }, lead_timeout=.08)
    try:
        result = await asyncio.wait_for(NativeOrchestratedFlow(manager).run("Investigate"), 1)
        assert result.lead_status == "completed"
        assert result.outcome == "no_candidates"
        assert manager.active_count == 0
        timers = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                  if row["event"]["kind"] == "actor_timer"]
        assert any(timer["role"] == "lead" and timer["paused"] for timer in timers)
        assert not any(timer["role"] == "pentester" and timer["paused"] for timer in timers)
    finally:
        journal.close()
