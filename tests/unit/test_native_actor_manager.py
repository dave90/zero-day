"""Host actor pool semantics without Docker, provider tokens, or model turns."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.findings.schema import Finding, Validation
from zero.findings.store import FindingsStore
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.finding_projector import NativeFindingProjector, native_finding_id
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.protocol import HostCommand, HostEvent, ProtocolError, RuntimeEvent


BRIEF = (
    "# Frozen scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
    "```\n"
)
BUDGETS = {"lead": 2, "pentester": 1, "finding_validator": 1}


class _ReviewerSession(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-manager"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review",
                         payload={"item": {"text": '{"decision":"approve","reason":"fixture"}'}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _FakeSupervisor:
    instances: list[_FakeSupervisor] = []

    def __init__(self, journal, layout, *, image, session_id, run_id, actor_id,
                 reviewer, auth_source, target_routes, provider_routes, codex_binary,
                 model=None, cyber_access_program=None, custom_tools_dir=None, control_handler=None, role="pentester"):
        self.control_handler = control_handler
        self.role = role
        self.journal = journal
        self.layout = layout
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.reviewer = reviewer
        self.model = model
        self.cyber_access_program = cyber_access_program
        self.name = f"fake-container-{actor_id}"
        self.started = False
        self.closed = False
        self.close_calls = 0
        self.fail_closes = 0
        self.active_turn = None
        self.active_command_id = None
        self.cancelled = False
        self.next_status = None
        self.wait_gate: asyncio.Event | None = None
        self.wait_entered = asyncio.Event()
        self.instances.append(self)

    async def start(self, *, timeout=30):
        self.started = True

    async def start_turn(self, prompt, *, turn_id):
        self.active_turn = turn_id
        command = HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=f"start-{self.actor_id}-{turn_id}", kind="start_turn",
            actor_id=self.actor_id, turn_id=turn_id, payload={"prompt": prompt},
        )
        self.active_command_id = command.command_id
        return command

    async def wait_turn(self, turn_id, *, timeout=30):
        assert self.active_turn == turn_id
        self.wait_entered.set()
        if self.wait_gate is not None:
            await self.wait_gate.wait()
        status = self.next_status or ("cancelled" if self.cancelled else "completed")
        terminal = RuntimeEvent(
            session_id=self.session_id, run_id=self.run_id,
            event_id=f"finish-{self.actor_id}-{turn_id}",
            sequence=self.journal.runtime_ack(self.session_id) + 1,
            actor_id=self.actor_id, turn_id=turn_id, kind="actor_finished",
            payload={"status": status, "command_id": self.active_command_id},
        )
        self.journal.append_runtime(terminal)
        self.active_turn = None
        if self.cancelled:
            await self.close()
        return terminal.to_dict()

    async def cancel_turn(self, turn_id):
        assert self.active_turn == turn_id
        self.cancelled = True
        return HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=f"cancel-{self.actor_id}-{turn_id}", kind="cancel_turn",
            actor_id=self.actor_id, turn_id=turn_id,
        )

    async def close(self):
        self.close_calls += 1
        if self.fail_closes:
            self.fail_closes -= 1
            raise OSError("synthetic container removal failed")
        self.closed = True
        self.active_turn = None


def _manager(tmp_path: Path, *, max_concurrent=3, max_total_actors=0, prior_actors=0,
             model=None, cyber_access_program=None, custom_tools_dir=None, control_handler=None, role="pentester"):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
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
        prior_actors=prior_actors,
        turn_budgets=BUDGETS, supervisor_factory=_FakeSupervisor,
        model=model, cyber_access_program=cyber_access_program,
    )
    return manager, journal, engagement


def _candidate(journal: RuntimeJournal, manager: NativeActorManager, actor_id: str,
               turn_id: str, *, event_id: str = "candidate-1") -> RuntimeEvent:
    handle = manager.actor(actor_id)
    finding = Finding(
        title="Cross-account order read", summary="Another account's order was returned",
        endpoint="/orders/1041", method="GET", cwe="CWE-639",
        payload_shape="numeric order ID", evidence="Two account responses differ",
    )
    event = RuntimeEvent(
        session_id=handle.session_id, run_id=manager.run_id,
        event_id=event_id, sequence=journal.runtime_ack(handle.session_id) + 1,
        actor_id=actor_id, turn_id=turn_id, kind="candidate_finding",
        payload={"finding": finding.model_dump(mode="json")},
    )
    journal.append_runtime(event)
    return event


def _validation(verdict: str = "confirmed") -> Validation:
    return Validation(verdict=verdict, rationale="Independent account comparison",
                      reproducer="Repeat with two accounts", cwe="CWE-639")


async def test_actors_keep_one_frozen_scope_and_disjoint_identity_roots(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        lead = await manager.start_actor("lead", "lead")
        (engagement / "pentest.md").write_text("edited after freeze", encoding="utf-8")
        pentester = await manager.start_actor("pentester", "pentester-1")
        validator = await manager.start_actor("finding_validator", "finding-validator-1")
        handles = (lead, pentester, validator)
        assert {handle.role for handle in handles} == {
            "lead", "pentester", "finding_validator",
        }
        assert {handle.scope_digest for handle in handles} == {manager.scope.digest}
        assert len({handle.session_id for handle in handles}) == 3
        assert len({handle.container_name for handle in handles}) == 3
        assert len({handle.work_dir.parent for handle in handles}) == 3
        assert len({handle.evidence_dir for handle in handles}) == 3
        assert all(handle.work_dir != other.evidence_dir
                   for handle in handles for other in handles)
        assert all((handle.work_dir.parent / "scope" / f"{manager.scope.digest}.md")
                   .read_text() == BRIEF for handle in handles)
        assert all(instance.reviewer is manager.reviewer for instance in _FakeSupervisor.instances)
        assert manager.reviewer.session.actor_id not in {handle.actor_id for handle in handles}
        with pytest.raises(NativeActorManagerError, match="Command Validator"):
            await manager.start_actor("finding_validator", "command-validator-impostor")
    finally:
        await manager.close()
        journal.close()
    assert manager.active_count == 0


async def test_daybreak_selection_reaches_every_actor_role(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _engagement = _manager(
        tmp_path, model="gpt-6-sol", cyber_access_program="daybreakBlue",
    )
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "pentester-1")
        await manager.start_actor("finding_validator", "finding-validator-1")
        assert {instance.actor_id for instance in _FakeSupervisor.instances} == {
            "lead", "pentester-1", "finding-validator-1",
        }
        assert all(instance.model == "gpt-6-sol" for instance in _FakeSupervisor.instances)
        assert all(instance.cyber_access_program == "daybreakBlue"
                   for instance in _FakeSupervisor.instances)
    finally:
        await manager.close()
        journal.close()


async def test_actor_parent_is_recorded_by_host_at_start(tmp_path: Path):
    manager, journal, _engagement = _manager(tmp_path)
    try:
        handle = await manager.start_actor("pentester", "pentester-1", parent_id="lead")
        events = journal.events_after(handle.session_id)
        assert [(row["origin"], row["event"]["kind"], row["event"]["payload"])
                for row in events] == [
                    ("supervisor", "actor_parent", {"parent_id": "lead"}),
                ]
    finally:
        await manager.close()
        journal.close()


async def test_capacity_total_limit_and_role_turn_budgets(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _engagement = _manager(
        tmp_path, max_concurrent=2, max_total_actors=3,
    )
    try:
        await asyncio.gather(
            manager.start_actor("lead", "lead"),
            manager.start_actor("pentester", "pentester-1"),
        )
        with pytest.raises(NativeActorManagerError, match="concurrency limit"):
            await manager.start_actor("finding_validator", "finding-validator-1")
        await manager.start_turn("lead", "first", turn_id="lead-1")
        with pytest.raises(NativeActorManagerError, match="active turn"):
            await manager.start_turn("lead", "overlap", turn_id="lead-2")
        await manager.wait_turn("lead", "lead-1")
        await manager.start_turn("lead", "second", turn_id="lead-2")
        await manager.wait_turn("lead", "lead-2")
        with pytest.raises(NativeActorManagerError, match="budget exhausted"):
            await manager.start_turn("lead", "third", turn_id="lead-3")
        await manager.start_turn("pentester-1", "one", turn_id="pentest-1")
        await manager.wait_turn("pentester-1", "pentest-1")
        with pytest.raises(NativeActorManagerError, match="budget exhausted"):
            await manager.start_turn("pentester-1", "two", turn_id="pentest-2")
        await manager.close_actor("pentester-1")
        await manager.start_actor("finding_validator", "finding-validator-1")
        await manager.close_actor("lead")
        with pytest.raises(NativeActorManagerError, match="total limit"):
            await manager.start_actor("pentester", "pentester-2")
    finally:
        await manager.close()
        journal.close()


async def test_prior_actor_count_consumes_resume_budget(tmp_path: Path):
    manager, journal, _engagement = _manager(
        tmp_path, max_total_actors=3, prior_actors=2,
    )
    try:
        await manager.start_actor("lead", "lead-next")
        with pytest.raises(NativeActorManagerError, match="total limit"):
            await manager.start_actor("pentester", "pentester-next")
    finally:
        await manager.close()
        journal.close()


async def test_cancelled_turn_and_close_drain_all_actors_even_after_one_failure(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _engagement = _manager(tmp_path, max_concurrent=2)
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "pentester-1")
        await manager.start_turn("lead", "wait", turn_id="lead-1")
        await manager.start_turn("pentester-1", "wait", turn_id="pentest-1")
        await manager.cancel_turn("lead", "lead-1")
        terminal = await manager.wait_turn("lead", "lead-1")
        assert terminal["payload"]["status"] == "cancelled"
        assert manager.active_count == 1
        lead, pentester = _FakeSupervisor.instances
        assert lead.closed and not pentester.closed
        pentester.fail_closes = 1
        with pytest.raises(NativeActorManagerError, match="could not close 1"):
            await manager.close()
        assert pentester.close_calls == 1 and manager.active_count == 1
        await manager.close()
        assert pentester.closed and pentester.close_calls == 2
        assert manager.active_count == 0
        with pytest.raises(NativeActorManagerError, match="closing"):
            await manager.start_actor("pentester", "late")
    finally:
        await manager.close()
        journal.close()


async def test_only_one_waiter_consumes_an_actor_turn(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _engagement = _manager(tmp_path)
    try:
        await manager.start_actor("lead", "lead")
        supervisor = _FakeSupervisor.instances[0]
        supervisor.wait_gate = asyncio.Event()
        await manager.start_turn("lead", "one", turn_id="lead-1")
        first = asyncio.create_task(manager.wait_turn("lead", "lead-1"))
        await supervisor.wait_entered.wait()
        second = asyncio.create_task(manager.wait_turn("lead", "lead-1"))
        supervisor.wait_gate.set()
        assert (await first)["payload"]["status"] == "completed"
        with pytest.raises(NativeActorManagerError, match="not active"):
            await second
    finally:
        await manager.close()
        journal.close()


async def test_host_verdict_requires_completed_manager_validator_and_replays(
    tmp_path: Path,
):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        lead = await manager.start_actor("lead", "lead")
        validator = await manager.start_actor("finding_validator", "validator-1")
        await manager.start_turn("lead", "Investigate orders", turn_id="lead-1")
        candidate = _candidate(journal, manager, "lead", "lead-1")
        await manager.wait_turn("lead", "lead-1")
        await manager.start_turn("validator-1", "Reproduce the candidate", turn_id="val-1")
        with pytest.raises(NativeActorManagerError, match="has not completed"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        await manager.wait_turn("validator-1", "val-1")
        event = manager.commit_finding_verdict(
            candidate_actor_id="lead", candidate_event_id=candidate.event_id,
            validator_actor_id="validator-1", validator_turn_id="val-1",
            validation=_validation(),
        )
        assert event.origin == "finding_validator" and event.session_id == lead.session_id
        assert event.payload["validator_session_id"] == validator.session_id
        assert event.payload["validator_turn_id"] == "val-1"
        store = FindingsStore(engagement / ".pentest" / "findings")
        record = store.all_records("confirmed")[0]
        assert record.source_session_id == lead.session_id
        assert record.source_event_id == candidate.event_id
        assert record.source_turn_id == "lead-1"
        assert record.validated_by == "validator-1"
        assert record.validator_session_id == validator.session_id
        assert record.validator_turn_id == "val-1"
        assert manager.commit_finding_verdict(
            candidate_actor_id="lead", candidate_event_id=candidate.event_id,
            validator_actor_id="validator-1", validator_turn_id="val-1",
            validation=_validation(),
        ) == event
        with pytest.raises(ProtocolError, match="replay differs"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation("rejected"),
            )
        replay = NativeFindingProjector(
            journal, store, manager._state("lead").supervisor.layout,
            session_id=lead.session_id, run_id=manager.run_id,
        ).project()
        assert len(replay.records) == 1
        assert len(store.all_records("confirmed")) == 1
    finally:
        await manager.close()
        journal.close()


async def test_host_verdict_rejects_unregistered_roles_and_failed_turns(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "pentester-1")
        await manager.start_actor("finding_validator", "validator-1")
        await manager.start_turn("lead", "Investigate", turn_id="lead-1")
        candidate = _candidate(journal, manager, "lead", "lead-1")
        with pytest.raises(NativeActorManagerError, match="completed turn or sealed handoff"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        await manager.wait_turn("lead", "lead-1")
        with pytest.raises(NativeActorManagerError, match="unknown native actor"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="invented-validator", validator_turn_id="val-1",
                validation=_validation(),
            )
        with pytest.raises(NativeActorManagerError, match="independent validator"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="pentester-1", validator_turn_id="pentest-1",
                validation=_validation(),
            )
        failed = next(item for item in _FakeSupervisor.instances
                      if item.actor_id == "validator-1")
        failed.next_status = "failed"
        await manager.start_turn("validator-1", "Reproduce", turn_id="val-1")
        await manager.wait_turn("validator-1", "val-1")
        with pytest.raises(NativeActorManagerError, match="has not completed"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        assert FindingsStore(engagement / ".pentest" / "findings").all_records() == []
    finally:
        await manager.close()
        journal.close()


async def test_validator_turn_must_follow_candidate_and_have_journal_proof(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        lead = await manager.start_actor("lead", "lead")
        validator = await manager.start_actor("finding_validator", "validator-1")
        await manager.start_turn("validator-1", "Unrelated earlier work", turn_id="val-1")
        await manager.wait_turn("validator-1", "val-1")
        await manager.start_turn("lead", "Investigate", turn_id="lead-1")
        candidate = _candidate(journal, manager, "lead", "lead-1")
        await manager.wait_turn("lead", "lead-1")
        with pytest.raises(ValueError, match="completed matching turn"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        # A forged host row with provenance that does not follow the candidate
        # remains inert during replay, even though it names a real actor.
        journal.append_host(HostEvent(
            session_id=lead.session_id, run_id=manager.run_id,
            event_id="forged-early-verdict", origin="finding_validator",
            actor_id="lead", turn_id="lead-1", kind="finding_verdict",
            payload={
                "finding_id": native_finding_id(lead.session_id, candidate.event_id),
                "candidate_event_id": candidate.event_id,
                "validator_actor_id": "validator-1",
                "validator_session_id": validator.session_id,
                "validator_turn_id": "val-1",
                "verdict": "confirmed", "validation": _validation().model_dump(mode="json"),
            },
        ))
        store = FindingsStore(engagement / ".pentest" / "findings")
        NativeFindingProjector(
            journal, store, manager._state("lead").supervisor.layout,
            session_id=lead.session_id, run_id=manager.run_id,
        ).project()
        assert len(store.all_records("pending")) == 1
        assert store.all_records("confirmed") == []
    finally:
        await manager.close()
        journal.close()


async def test_candidate_emitted_after_its_turn_cannot_receive_verdict(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("finding_validator", "validator-1")
        await manager.start_turn("lead", "Investigate", turn_id="lead-1")
        await manager.wait_turn("lead", "lead-1")
        candidate = _candidate(journal, manager, "lead", "lead-1")
        await manager.start_turn("validator-1", "Reproduce", turn_id="val-1")
        await manager.wait_turn("validator-1", "val-1")
        with pytest.raises(NativeActorManagerError, match="completed journal turn"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        assert FindingsStore(engagement / ".pentest" / "findings").all_records() == []
    finally:
        await manager.close()
        journal.close()


async def test_active_candidate_seal_requires_exact_ack_and_later_independent_completion(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, engagement = _manager(tmp_path)
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("finding_validator", "validator-1")
        await manager.start_turn("lead", "Investigate", turn_id="lead-live")
        with pytest.raises(NativeActorManagerError, match="unknown acknowledged"):
            manager.seal_candidate_handoff("lead", "unacknowledged")
        candidate = _candidate(journal, manager, "lead", "lead-live")
        manager.seal_candidate_handoff("lead", candidate.event_id)
        manager.seal_candidate_handoff("lead", candidate.event_id)
        seals = [row for row in journal.events_for_run(manager.run_id)
                 if row["event"]["kind"] == "candidate_handoff"]
        assert len(seals) == 1
        assert seals[0]["event"]["payload"]["source_command_id"] == "start-lead-lead-live"
        assert seals[0]["event"]["payload"]["submission_cutoff_position"] < seals[0]["position"]
        await manager.start_turn("validator-1", "Reproduce", turn_id="val-1")
        with pytest.raises(NativeActorManagerError, match="has not completed"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        with pytest.raises(NativeActorManagerError, match="independent"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=candidate.event_id,
                validator_actor_id="lead", validator_turn_id="lead-live",
                validation=_validation(),
            )
        late = _candidate(journal, manager, "lead", "lead-live", event_id="after-seal")
        await manager.wait_turn("validator-1", "val-1")
        with pytest.raises(NativeActorManagerError, match="sealed handoff"):
            manager.commit_finding_verdict(
                candidate_actor_id="lead", candidate_event_id=late.event_id,
                validator_actor_id="validator-1", validator_turn_id="val-1",
                validation=_validation(),
            )
        manager.commit_finding_verdict(
            candidate_actor_id="lead", candidate_event_id=candidate.event_id,
            validator_actor_id="validator-1", validator_turn_id="val-1",
            validation=_validation(),
        )
        # The source turn is still active; the independently completed verdict
        # is the only authority that promoted its exact acknowledged claim.
        assert manager._state("lead").active_turn == "lead-live"
        assert len(FindingsStore(engagement / ".pentest" / "findings").all_records("confirmed")) == 1
    finally:
        await manager.close()
        journal.close()


async def test_active_seal_cannot_reopen_failed_or_wrong_turn_claim(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _ = _manager(tmp_path)
    try:
        await manager.start_actor("pentester", "worker")
        await manager.start_turn("worker", "Investigate", turn_id="worker-1")
        wrong_turn = _candidate(journal, manager, "worker", "forged-turn")
        with pytest.raises(NativeActorManagerError, match="active turn"):
            manager.seal_candidate_handoff("worker", wrong_turn.event_id)
        _FakeSupervisor.instances[-1].next_status = "failed"
        await manager.wait_turn("worker", "worker-1")
        late = _candidate(journal, manager, "worker", "worker-1", event_id="post-failed")
        with pytest.raises(NativeActorManagerError, match="active turn"):
            manager.seal_candidate_handoff("worker", late.event_id)
        await manager.close_actor("worker")
        assert manager.seal_failed_handoff("worker", "worker-1", max_candidates=100) == ()
    finally:
        await manager.close()
        journal.close()


async def test_default_manager_control_owns_state_for_all_roles(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _ = _manager(tmp_path)
    try:
        for index, role in enumerate(("lead", "pentester", "finding_validator")):
            actor_id = f"actor-{index}"
            await manager.start_actor(role, actor_id)
            supervisor = _FakeSupervisor.instances[-1]
            assert supervisor.role == role
            state = await supervisor.control_handler(actor_id, "memory_write",
                                                     {"content": role}, f"write-{index}")
            assert state["actor_id"] == actor_id and state["content"] == role
        state = await manager.control_store.call("actor-0", "lead", "list_memories", {})
        assert len(state["memories"]) == 3
    finally:
        await manager.close()
        journal.close()


async def test_dedicated_lead_does_not_bypass_checked_child_and_total_budgets(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _ = _manager(tmp_path, max_concurrent=1, max_total_actors=3)
    try:
        manager.reserve_lead_capacity()
        await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "child")
        assert manager.active_count == 2
        with pytest.raises(NativeActorManagerError, match="child concurrency"):
            await manager.start_actor("finding_validator", "blocked-child")
        with pytest.raises(NativeActorManagerError, match="lead capacity"):
            await manager.start_actor("lead", "second-lead")
        await manager.close_actor("child")
        await manager.start_actor("finding_validator", "validator")
        await manager.close_actor("validator")
        with pytest.raises(NativeActorManagerError, match="total limit"):
            await manager.start_actor("pentester", "over-budget")
    finally:
        await manager.close()
        journal.close()


async def test_lead_turn_renewal_requires_new_operator_message_after_completed_idle_goal(tmp_path: Path):
    _FakeSupervisor.instances.clear()
    manager, journal, _ = _manager(tmp_path)
    manager.reserve_lead_capacity()
    try:
        lead = await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "worker")
        await manager.start_turn("lead", "Investigate", turn_id="lead-1")
        journal.append_host(HostEvent(
            session_id=lead.session_id, run_id=manager.run_id, event_id="idle-1",
            origin="orchestrator", actor_id="lead", kind="orchestration_state",
            payload={"phase": "idle", "summary": "Goal complete"},
        ))
        with pytest.raises(NativeActorManagerError, match="completed idle goal"):
            manager.renew_lead_turn_budget("lead", completed_turn_id="lead-1",
                                           operator_message_event_id="operator-1")
        await manager.wait_turn("lead", "lead-1")
        with pytest.raises(NativeActorManagerError, match="new operator message"):
            manager.renew_lead_turn_budget("lead", completed_turn_id="lead-1",
                                           operator_message_event_id="unacknowledged")
        journal.append_host(HostEvent(
            session_id=lead.session_id, run_id=manager.run_id, event_id="operator-1",
            origin="orchestrator", actor_id="lead", kind="operator_message",
            payload={"text": "Explain the results"},
        ))
        with pytest.raises(NativeActorManagerError, match="completed idle goal"):
            manager.renew_lead_turn_budget("worker", completed_turn_id="lead-1",
                                           operator_message_event_id="operator-1")
        manager.renew_lead_turn_budget("lead", completed_turn_id="lead-1",
                                       operator_message_event_id="operator-1")
        with pytest.raises(NativeActorManagerError, match="completed idle goal"):
            manager.renew_lead_turn_budget("lead", completed_turn_id="lead-1",
                                           operator_message_event_id="operator-1")
        await manager.start_turn("lead", "Explain results", turn_id="lead-2")
        await manager.wait_turn("lead", "lead-2")
        journal.append_host(HostEvent(
            session_id=lead.session_id, run_id=manager.run_id, event_id="operator-2",
            origin="orchestrator", actor_id="lead", kind="operator_message",
            payload={"text": "An interjection without finalization"},
        ))
        with pytest.raises(NativeActorManagerError, match="after idle"):
            manager.renew_lead_turn_budget("lead", completed_turn_id="lead-2",
                                           operator_message_event_id="operator-2")
        with pytest.raises(NativeActorManagerError, match="after idle"):
            manager.renew_lead_turn_budget("lead", completed_turn_id="lead-1",
                                           operator_message_event_id="operator-2")
        await manager.start_turn("lead", "Continue existing goal", turn_id="lead-3")
        await manager.wait_turn("lead", "lead-3")
        with pytest.raises(NativeActorManagerError, match="turn budget exhausted"):
            await manager.start_turn("lead", "Beyond current goal allowance", turn_id="lead-4")
        assert manager.turn_budgets["pentester"] == 1
        renewed = [row for row in journal.events_for_run(manager.run_id)
                   if row["event"]["kind"] == "actor_budget_renewed"]
        assert len(renewed) == 1
    finally:
        await manager.close()
        journal.close()
