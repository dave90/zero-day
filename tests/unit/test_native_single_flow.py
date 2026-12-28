"""One-lead native flow using journaled fake supervisors and no model tokens."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.findings.schema import Finding, Validation
from zero.findings.store import FindingsStore
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_single_flow import (
    NativeSingleAgentFlow,
    NativeValidationOutputError,
    parse_native_validation,
)
from zero.runtime.native_validation_flow import CONTINUE_MARKER
from zero.runtime.protocol import HostCommand, RuntimeEvent


BRIEF = (
    "# Frozen scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
    "```\n"
)
VALIDATION = json.dumps({"validation": {
    "verdict": "confirmed", "rationale": "Two accounts independently compared",
    "reproducer": "Sign in as each account and request the same order",
    "cwe": "CWE-639",
}})


@dataclass
class _Plan:
    candidates: int = 0
    candidate_offset: int = 0
    texts: tuple[str, ...] = ()
    turn_texts: tuple[tuple[str, ...], ...] = ()
    turn_candidates: tuple[int, ...] = ()
    turn_statuses: tuple[str, ...] = ()
    status: str = "completed"
    runtime_error: str = ""
    wait_gate: asyncio.Event | None = None


class _ReviewerSession(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-fixture"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "fixture", "review")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _Supervisor:
    plans: dict[str, _Plan] = {}
    instances: list[_Supervisor] = []

    def __init__(self, journal, layout, *, image, session_id, run_id, actor_id,
                 reviewer, auth_source, target_routes, provider_routes, codex_binary,
                 control_handler=None, role="pentester", custom_tools_dir=None):
        self.control_handler = control_handler
        self.custom_tools_dir = custom_tools_dir
        self.role = role
        self.journal = journal
        self.layout = layout
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.name = f"fake-{actor_id}"
        self.plan = self.plans.get(actor_id, _Plan())
        self.prompts: list[str] = []
        self.wait_entered = asyncio.Event()
        self.command: HostCommand | None = None
        self.wait_count = 0
        self.cancelled = False
        self.closed = False
        self.instances.append(self)

    async def start(self, *, timeout=30):
        pass

    async def start_turn(self, prompt, *, turn_id):
        self.prompts.append(prompt)
        self.command = HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=f"start-{self.actor_id}-{turn_id}", kind="start_turn",
            actor_id=self.actor_id, turn_id=turn_id, payload={"prompt": prompt},
        )
        return self.command

    def _emit(self, kind: str, turn_id: str, payload: dict, index: int) -> RuntimeEvent:
        event = RuntimeEvent(
            session_id=self.session_id, run_id=self.run_id,
            event_id=f"{kind}-{self.actor_id}-{turn_id}-{index}",
            sequence=self.journal.runtime_ack(self.session_id) + 1,
            actor_id=self.actor_id, turn_id=turn_id, kind=kind, payload=payload,
        )
        self.journal.append_runtime(event)
        return event

    async def wait_turn(self, turn_id, *, timeout=30):
        assert self.command is not None and self.command.turn_id == turn_id
        turn_index = self.wait_count
        self.wait_count += 1
        self.wait_entered.set()
        if self.plan.wait_gate is not None:
            await asyncio.wait_for(self.plan.wait_gate.wait(), timeout)
        if not self.cancelled:
            candidates = (self.plan.turn_candidates[turn_index]
                          if turn_index < len(self.plan.turn_candidates)
                          else self.plan.candidates)
            texts = (self.plan.turn_texts[turn_index]
                     if turn_index < len(self.plan.turn_texts)
                     else self.plan.texts)
            if not texts and self.actor_id.startswith("pentester-"):
                texts = (json.dumps({"coverage": "complete", "summary": "Assigned checks done",
                                     "remaining": []}),)
            if not texts and self.actor_id == "lead-final":
                texts = ("Final lead report",)
            if not texts and self.actor_id.startswith("lead-review-"):
                texts = (json.dumps({"pentester_goals": []}),)
            for index in range(candidates):
                number = index + self.plan.candidate_offset
                finding = Finding(
                    title=f"Cross-account order read {number}",
                    summary="Another account's order was returned",
                    endpoint=f"/orders/{1041 + number}", method="GET", cwe="CWE-639",
                    payload_shape=f"order {number}", evidence="Two account responses differ",
                )
                self._emit("candidate_finding", turn_id,
                           {"finding": finding.model_dump(mode="json")}, index)
            for index, text in enumerate(texts):
                self._emit("agent_text_end", turn_id, {"text": text}, index)
        status = (self.plan.turn_statuses[turn_index]
                  if turn_index < len(self.plan.turn_statuses) else self.plan.status)
        if status == "failed" and self.plan.runtime_error:
            self._emit("runtime_error", turn_id, {"error": self.plan.runtime_error}, 0)
        terminal = self._emit(
            "actor_finished", turn_id,
            {"status": "cancelled" if self.cancelled else status,
             "command_id": self.command.command_id}, 0,
        )
        if self.cancelled:
            await self.close()
        return terminal.to_dict()

    async def cancel_turn(self, turn_id):
        assert self.command is not None and self.command.turn_id == turn_id
        self.cancelled = True
        if self.plan.wait_gate is not None:
            self.plan.wait_gate.set()
        return HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=f"cancel-{self.actor_id}-{turn_id}", kind="cancel_turn",
            actor_id=self.actor_id, turn_id=turn_id,
        )

    async def close(self):
        self.closed = True


def _manager(tmp_path: Path, plans: dict[str, _Plan], *, max_total_actors: int = 0,
             max_concurrent: int = 1, timeouts: dict[str, int] | None = None):
    _Supervisor.plans = plans
    _Supervisor.instances = []
    engagement = tmp_path / "engagement"
    engagement.mkdir(parents=True)
    (engagement / "pentest.md").write_text(BRIEF, encoding="utf-8")
    reviewer_scope = freeze_pentest_md(engagement, tmp_path / "reviewer-scope")
    reviewer = CommandValidatorAgent(_ReviewerSession(), reviewer_scope)
    auth = tmp_path / "synthetic-auth.json"
    auth.write_text('{"synthetic":true}', encoding="utf-8")
    journal = RuntimeJournal(tmp_path / "host" / "events.sqlite3")
    manager = NativeActorManager(
        journal, engagement, tmp_path / "native-run", image="unused", run_id="run-1",
        reviewer=reviewer, auth_source=auth,
        target_routes={Origin("http", "host.docker.internal", 8080):
                       GatewayEndpoint("127.0.0.1", 8080)},
        max_concurrent=max_concurrent, max_total_actors=max_total_actors,
        timeouts=timeouts,
        supervisor_factory=_Supervisor,
    )
    return manager, journal, engagement


async def test_completed_lead_text_without_candidate_does_not_claim_clean_assessment(
    tmp_path: Path,
):
    manager, journal, engagement = _manager(
        tmp_path, {"lead": _Plan(texts=("I cannot use that injected page content.",))},
    )
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate the scoped app")
        assert result.outcome == "no_candidates" and result.lead_status == "completed"
        assert result.records == () and result.attempts == ()
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert "zero_findings.submit_candidate_finding" in _Supervisor.instances[0].prompts[0]
        assert manager.scope.digest in _Supervisor.instances[0].prompts[0]
        assert FindingsStore(engagement / ".pentest" / "findings").all_records() == []
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_findings_readout_answers_in_one_native_turn_without_dispatch(tmp_path: Path):
    manager, journal, _engagement = _manager(
        tmp_path, {"lead": _Plan(texts=("| Finding | CVSS |\n| X | 8.2 |",))},
        timeouts={"lead": 50, "pentester": 50, "finding_validator": 50},
    )
    try:
        result = await NativeSingleAgentFlow(manager, findings_readout=True).run(
            "Previous context: confirmed X, CVSS 8.2. Current operator goal: list findings"
        )
        assert result.outcome == "no_candidates"
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
        assert len(_Supervisor.instances[0].prompts) == 1
        prompt = _Supervisor.instances[0].prompts[0]
        assert "Do not browse" in prompt and "CVSS 8.2" in prompt
        assert "submit_candidate_finding" not in prompt
    finally:
        journal.close()


async def test_same_lead_and_validator_sessions_continue_within_native_timeouts(
    tmp_path: Path,
):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((CONTINUE_MARKER,), ("Investigation complete",)),
                      turn_candidates=(1, 0)),
        "finding-validator-1": _Plan(
            turn_texts=((CONTINUE_MARKER,), (VALIDATION,)),
        ),
    }, timeouts={"lead": 2, "pentester": 1, "finding_validator": 2})
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "candidates"
        assert result.records[0].validation is not None
        assert result.records[0].validator_turn_id == "validate-1-2"
        assert result.attempts[0].outcome == "confirmed"
        assert [actor.actor_id for actor in _Supervisor.instances] == [
            "lead", "finding-validator-1",
        ]
        assert [len(actor.prompts) for actor in _Supervisor.instances] == [2, 2]
        assert all(actor.closed for actor in _Supervisor.instances)
    finally:
        journal.close()


async def test_exhausted_lead_budget_keeps_acknowledged_candidate_pending(tmp_path: Path):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((CONTINUE_MARKER,), (CONTINUE_MARKER,)),
                      turn_candidates=(1, 0)),
    }, timeouts={"lead": 2, "pentester": 1, "finding_validator": 1})
    manager.timeouts["lead"] = .03
    original_wait = manager.supervisor_factory.wait_turn

    async def delayed_wait(self, turn_id, *, timeout=None):
        if self.wait_count:
            await asyncio.sleep(.1)
        return await original_wait(self, turn_id, timeout=timeout)

    manager.supervisor_factory.wait_turn = delayed_wait
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "failed"
        assert "TimeoutError" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert result.attempts == ()
        assert len(_Supervisor.instances[0].prompts) == 2
        assert manager.active_count == 0
    finally:
        manager.supervisor_factory.wait_turn = original_wait
        journal.close()


async def test_cancel_between_native_turns_does_not_start_another_turn(
    tmp_path: Path, monkeypatch,
):
    manager, journal, _engagement = _manager(tmp_path, {
        "lead": _Plan(turn_texts=((CONTINUE_MARKER,),), turn_candidates=(1,)),
    }, timeouts={"lead": 3, "pentester": 1, "finding_validator": 1})
    flow = NativeSingleAgentFlow(manager)
    original_wait = _Supervisor.wait_turn

    async def cancel_after_first(self, turn_id, *, timeout=30):
        terminal = await original_wait(self, turn_id, timeout=timeout)
        if self.actor_id == "lead":
            flow.request_cancel()
        return terminal

    monkeypatch.setattr(_Supervisor, "wait_turn", cancel_after_first)
    try:
        result = await flow.run("Investigate")
        assert result.outcome == "cancelled"
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(_Supervisor.instances[0].prompts) == 1
        assert manager.active_count == 0
    finally:
        journal.close()


async def test_failed_lead_still_persists_acknowledged_candidate_as_pending(tmp_path: Path):
    manager, journal, engagement = _manager(
        tmp_path, {"lead": _Plan(candidates=1, status="failed")},
    )
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "failed" and result.lead_status == "failed"
        assert len(result.records) == 1 and result.records[0].validation is None
        assert result.attempts == ()
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert [actor.actor_id for actor in _Supervisor.instances] == ["lead"]
    finally:
        journal.close()


@pytest.mark.parametrize("verdict", ["confirmed", "rejected", "pending"])
async def test_candidate_needs_distinct_completed_validator_turn(tmp_path: Path, verdict: str):
    output = json.loads(VALIDATION)
    output["validation"]["verdict"] = verdict
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1, texts=("Potential issue described in prose",)),
        "finding-validator-1": _Plan(texts=("I will verify with tools", json.dumps(output))),
    })
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate the scoped app")
        assert result.outcome == "candidates" and result.lead_status == "completed"
        assert len(result.records) == len(result.attempts) == 1
        record, attempt = result.records[0], result.attempts[0]
        assert record.validation is not None and record.validation.verdict == verdict
        assert attempt.outcome == verdict and attempt.candidate_event_id == record.source_event_id
        assert record.validator_session_id != record.source_session_id
        assert record.validator_turn_id == "validate-1"
        assert record.validated_by == "finding-validator-1"
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records(verdict)) == 1
        validator = _Supervisor.instances[1]
        assert record.id in validator.prompts[0]
        assert manager.scope.digest in validator.prompts[0]
        assert "Allowed target origin(s): http://host.docker.internal:8080" in validator.prompts[0]
        assert all(actor.closed for actor in _Supervisor.instances)
        assert manager.active_count == 0
        lead_rows = journal.events_after(record.source_session_id)
        assert len([row for row in lead_rows
                    if row["origin"] == "finding_validator"]) == 1
    finally:
        journal.close()


async def test_validator_evidence_alias_commits_independent_verdict(tmp_path: Path):
    output = json.loads(VALIDATION)
    output["validation"]["evidence"] = "Independent replay produced the same response"
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1),
        "finding-validator-1": _Plan(texts=(json.dumps(output),)),
    })
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate the scoped app")
        assert result.outcome == "candidates"
        assert result.attempts[0].outcome == "confirmed"
        assert result.records[0].validation is not None
        assert result.records[0].validation.additional_evidence == output["validation"]["evidence"]
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("confirmed")) == 1
        assert "additional_evidence" in _Supervisor.instances[1].prompts[0]
    finally:
        journal.close()


@pytest.mark.parametrize("bad_output", [
    'Result: {"validation":{"verdict":"confirmed"}}',
    '{"validation":{"verdict":"confirmed","rationale":"x","reproducer":"y",'
    '"verdict":"rejected"}}',
    '{"validation":{"verdict":"confirmed","rationale":"x","reproducer":"y",'
    '"candidate_event_id":"forged"}}',
    '{"validation":{"verdict":"confirmed","rationale":"x","reproducer":"y",'
    '"cvss40_score":"9.0"}}',
    '{"validation":' + '9' * 5000 + '}',
])
async def test_invalid_validator_output_keeps_candidate_pending(
    tmp_path: Path, bad_output: str,
):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1),
        "finding-validator-1": _Plan(texts=(bad_output,)),
    })
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "candidates"
        assert result.attempts[0].outcome == "unvalidated"
        assert result.records[0].validation is None
        store = FindingsStore(engagement / ".pentest" / "findings")
        assert len(store.all_records("pending")) == 1
        assert store.all_records("confirmed") == []
        assert all(row["origin"] != "finding_validator"
                   for row in journal.events_after(result.records[0].source_session_id))
    finally:
        journal.close()


async def test_malformed_final_validator_message_and_failed_turn_do_not_commit(tmp_path: Path):
    for index, plan in enumerate((
        _Plan(texts=(VALIDATION, "not JSON")),
        _Plan(texts=(VALIDATION,), status="failed"),
    )):
        manager, journal, engagement = _manager(
            tmp_path / f"case-{index}",
            {"lead": _Plan(candidates=1), "finding-validator-1": plan},
        )
        try:
            result = await NativeSingleAgentFlow(manager).run("Investigate")
            assert result.outcome == "candidates"
            assert result.attempts[0].outcome == "unvalidated"
            assert len(FindingsStore(engagement / ".pentest" / "findings")
                       .all_records("pending")) == 1
        finally:
            journal.close()


async def test_cancel_active_lead_wait_closes_actor_without_candidate(tmp_path: Path):
    gate = asyncio.Event()
    manager, journal, _engagement = _manager(
        tmp_path, {"lead": _Plan(candidates=1, wait_gate=gate)},
    )
    try:
        flow = NativeSingleAgentFlow(manager)
        task = asyncio.create_task(flow.run("Investigate"))
        while not _Supervisor.instances:
            await asyncio.sleep(0)
        supervisor = _Supervisor.instances[0]
        await supervisor.wait_entered.wait()
        flow.request_cancel()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "cancelled"
        assert supervisor.cancelled and supervisor.closed
        assert manager.active_count == 0
        assert not any(row["event"]["kind"] == "candidate_finding"
                       for row in journal.events_after(supervisor.session_id))
    finally:
        journal.close()


async def test_lead_wait_timeout_fails_and_closes_actor(tmp_path: Path):
    manager, journal, _engagement = _manager(
        tmp_path, {"lead": _Plan(wait_gate=asyncio.Event())}, timeouts={"lead": .02},
    )
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "TimeoutError" in result.error
        assert _Supervisor.instances[0].closed and manager.active_count == 0
    finally:
        journal.close()


async def test_lead_timeout_projects_candidate_acknowledged_before_stall(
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
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "TimeoutError" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
        assert _Supervisor.instances[0].closed and manager.active_count == 0
    finally:
        journal.close()


async def test_cancel_validator_keeps_candidate_pending(tmp_path: Path):
    gate = asyncio.Event()
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=1),
        "finding-validator-1": _Plan(texts=(VALIDATION,), wait_gate=gate),
    })
    try:
        flow = NativeSingleAgentFlow(manager)
        task = asyncio.create_task(flow.run("Investigate"))
        while len(_Supervisor.instances) < 2:
            await asyncio.sleep(0)
        validator = _Supervisor.instances[1]
        await validator.wait_entered.wait()
        flow.request_cancel()
        result = await asyncio.wait_for(task, 2)
        assert result.outcome == "cancelled"
        assert result.records[0].validation is None
        assert result.attempts[0].outcome == "unvalidated"
        assert validator.cancelled and validator.closed
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
    finally:
        journal.close()


async def test_total_actor_budget_leaves_candidate_pending(tmp_path: Path):
    manager, journal, engagement = _manager(
        tmp_path, {"lead": _Plan(candidates=1)}, max_total_actors=1,
    )
    try:
        result = await NativeSingleAgentFlow(manager).run("Investigate")
        assert result.outcome == "failed" and "total limit" in result.error
        assert len(result.records) == 1 and result.records[0].validation is None
        assert len(_Supervisor.instances) == 1 and _Supervisor.instances[0].closed
        assert len(FindingsStore(engagement / ".pentest" / "findings")
                   .all_records("pending")) == 1
    finally:
        journal.close()


async def test_validation_limit_keeps_other_candidates_pending(tmp_path: Path):
    manager, journal, engagement = _manager(tmp_path, {
        "lead": _Plan(candidates=2),
        "finding-validator-1": _Plan(texts=(VALIDATION,)),
    })
    try:
        result = await NativeSingleAgentFlow(manager, max_validations=1).run("Investigate")
        assert result.outcome == "candidates"
        assert len(result.records) == 2 and len(result.attempts) == 1
        store = FindingsStore(engagement / ".pentest" / "findings")
        assert len(store.all_records("confirmed")) == 1
        assert len(store.all_records("pending")) == 1
    finally:
        journal.close()


def test_parser_accepts_only_exact_structured_validation():
    parsed = parse_native_validation(VALIDATION)
    assert isinstance(parsed, Validation) and parsed.verdict == "confirmed"
    with pytest.raises(NativeValidationOutputError):
        parse_native_validation('{"validation":{"verdict":"confirmed",'
                                '"rationale":"x","reproducer":"y"}}\nextra')
    with pytest.raises(NativeValidationOutputError):
        parse_native_validation('{"validation":{"verdict":"confirmed",'
                                '"rationale":"x","reproducer":"y","cvss40_score":NaN}}')
    with pytest.raises(NativeValidationOutputError):
        parse_native_validation("\ud800")


@pytest.mark.parametrize("field", ["evidence", "additional_evidence"])
def test_parser_preserves_validator_evidence_in_canonical_field(field: str):
    output = json.loads(VALIDATION)
    output["validation"][field] = "Independent browser replay confirmed reflection"
    parsed = parse_native_validation(json.dumps(output))
    assert parsed.verdict == "confirmed"
    assert parsed.additional_evidence == output["validation"][field]


@pytest.mark.parametrize("extra", [
    {"evidence": "alias", "additional_evidence": "canonical"},
    {"evidence": "alias", "source_event_id": "forged"},
    {"evidence": ["wrong type"]},
])
def test_parser_rejects_ambiguous_or_unrecognized_evidence(extra: dict):
    output = json.loads(VALIDATION)
    output["validation"].update(extra)
    with pytest.raises(NativeValidationOutputError):
        parse_native_validation(json.dumps(output))
