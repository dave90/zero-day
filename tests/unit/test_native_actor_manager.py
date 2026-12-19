"""Host actor pool semantics without Docker, provider tokens, or model turns."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.protocol import HostCommand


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
                 reviewer, auth_source, target_routes, provider_routes, codex_binary):
        self.journal = journal
        self.layout = layout
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.reviewer = reviewer
        self.name = f"fake-container-{actor_id}"
        self.started = False
        self.closed = False
        self.close_calls = 0
        self.fail_closes = 0
        self.active_turn = None
        self.cancelled = False
        self.wait_gate: asyncio.Event | None = None
        self.wait_entered = asyncio.Event()
        self.instances.append(self)

    async def start(self, *, timeout=30):
        self.started = True

    async def start_turn(self, prompt, *, turn_id):
        self.active_turn = turn_id
        return HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=f"start-{self.actor_id}-{turn_id}", kind="start_turn",
            actor_id=self.actor_id, turn_id=turn_id, payload={"prompt": prompt},
        )

    async def wait_turn(self, turn_id, *, timeout=30):
        assert self.active_turn == turn_id
        self.wait_entered.set()
        if self.wait_gate is not None:
            await self.wait_gate.wait()
        self.active_turn = None
        if self.cancelled:
            await self.close()
        return {"actor_id": self.actor_id, "turn_id": turn_id,
                "payload": {"status": "cancelled" if self.cancelled else "completed"}}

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


def _manager(tmp_path: Path, *, max_concurrent=3, max_total_actors=0):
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
        turn_budgets=BUDGETS, supervisor_factory=_FakeSupervisor,
    )
    return manager, journal, engagement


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
