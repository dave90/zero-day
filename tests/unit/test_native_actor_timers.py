"""Actor deadlines count running time for the orchestrator and wall time for specialists."""
import asyncio

import pytest

from zero.runtime.native_supervisor import NativeSessionTimeout
from tests.unit.test_native_actor_manager import _manager
from tests.unit.test_native_orchestrated_flow import _setup
from zero.runtime.native_orchestrated_flow import NativeOrchestratedFlow


@pytest.mark.parametrize("role", ["lead", "pentester", "finding_validator", "swarm_worker",
                                  "task_reviewer", "plan_reviewer"])
async def test_each_role_expires_without_an_active_turn(tmp_path, role):
    manager, journal, _ = _manager(tmp_path)
    manager.timeouts[role] = .025
    try:
        await manager.start_actor(role, "actor")
        await asyncio.wait_for(manager.wait_actor_timeout("actor"), .5)
        await manager.close_actor("actor")
        assert manager.active_count == 0
        timer = [row["event"]["payload"] for row in journal.events_for_run(manager.run_id)
                 if row["event"]["kind"] == "actor_timer"][-1]
        assert timer["timed_out"]
        assert timer["finished_at"] - timer["started_at"] >= .025
        assert timer["timeout_seconds"] == .025
    finally:
        await manager.close()
        journal.close()


async def test_unset_timeout_allows_more_than_old_turn_limit(tmp_path):
    manager, journal, _ = _manager(tmp_path)
    try:
        await manager.start_actor("lead", "lead")
        for number in range(105):
            turn = f"turn-{number}"
            await manager.start_turn("lead", "Continue", turn_id=turn)
            await manager.wait_turn("lead", turn)
        assert manager.remaining_seconds("lead") is None
        assert not manager._state("lead").expired.is_set()
        assert manager._state("lead").expiry_task is None
    finally:
        await manager.close()
        journal.close()


async def test_continuations_and_idle_do_not_reset_deadline(tmp_path):
    manager, journal, _ = _manager(tmp_path)
    manager.timeouts["lead"] = .06
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_turn("lead", "First", turn_id="first")
        await manager.wait_turn("lead", "first")
        initial = manager.remaining_seconds("lead")
        await asyncio.sleep(.02)
        await manager.start_turn("lead", "Second", turn_id="second")
        await manager.wait_turn("lead", "second")
        assert manager.remaining_seconds("lead") < initial - .01
        await asyncio.wait_for(manager.wait_actor_timeout("lead"), .5)
        with pytest.raises(NativeSessionTimeout):
            await manager.start_turn("lead", "Third", turn_id="third")
    finally:
        await manager.close()
        journal.close()


async def test_pending_operator_question_pauses_only_orchestrator_timeout(tmp_path):
    entered, answered = asyncio.Event(), asyncio.Event()

    async def question(_actor, _arguments):
        entered.set()
        await answered.wait()
        return {"answer": "Test account"}

    async def script(lead, _turn, _index):
        await lead.control("ask_user", {"question": "Which account?"})
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, lead_timeout=.08)
    flow = NativeOrchestratedFlow(manager, operator_question=question)
    task = asyncio.create_task(flow.run("Investigate"))
    try:
        await asyncio.wait_for(entered.wait(), .5)
        remaining = manager.remaining_seconds("lead")
        await asyncio.sleep(.12)
        assert not task.done()
        assert abs(manager.remaining_seconds("lead") - remaining) < .005
        answered.set()
        result = await asyncio.wait_for(task, .5)
        assert result.outcome == "no_candidates"
        assert manager.active_count == 0
    finally:
        answered.set()
        if not task.done():
            flow.request_cancel()
            await task
        await manager.close()
        journal.close()


async def test_persistent_lead_pauses_idle_then_resumes_same_budget(tmp_path):
    idle = asyncio.Event()

    async def reply(_text):
        idle.set()

    async def script(lead, _turn, index):
        if index:
            await asyncio.sleep(.2)
        await lead.control("finalize", {"summary": "Done"})

    manager, journal, _ = _setup(tmp_path, script, lead_timeout=.08)
    flow = NativeOrchestratedFlow(manager, keep_alive=True, operator_reply=reply)
    task = asyncio.create_task(flow.run("Goal"))
    try:
        await asyncio.wait_for(idle.wait(), .5)
        await asyncio.sleep(.12)
        assert not task.done()
        assert manager._state("lead").pause_depth == 1
        assert manager.remaining_seconds("lead") > .02
        await flow.operator_messages.put("Next goal")
        result = await asyncio.wait_for(task, .5)
        assert result.lead_status == "timed_out"
        assert manager.active_count == 0
    finally:
        if not task.done():
            flow.request_cancel()
            await task
        await manager.close()
        journal.close()


async def test_late_watchdog_scheduling_does_not_extend_deadline(tmp_path):
    import time

    manager, journal, _ = _manager(tmp_path)
    manager.timeouts["lead"] = .2
    try:
        await manager.start_actor("lead", "lead")
        # Simulate the host being busy before the newly scheduled watchdog runs.
        time.sleep(.22)
        await asyncio.wait_for(manager.wait_actor_timeout("lead"), .1)
        assert manager.remaining_seconds("lead") == 0
    finally:
        await manager.close()
        journal.close()


async def test_timer_journal_failure_cleans_started_actor_without_hanging(tmp_path, monkeypatch):
    manager, journal, _ = _manager(tmp_path)
    append = journal.append_host
    failed = False

    def fail_first_timer(event):
        nonlocal failed
        if event.kind == "actor_timer" and not failed:
            failed = True
            raise OSError("synthetic journal failure")
        return append(event)

    monkeypatch.setattr(journal, "append_host", fail_first_timer)
    try:
        with pytest.raises(OSError, match="journal failure"):
            await asyncio.wait_for(manager.start_actor("lead", "lead"), .5)
        assert manager.active_count == 0
        await asyncio.wait_for(manager.close(), .5)
    finally:
        await manager.close()
        journal.close()


async def test_nested_waits_preserve_budget_and_specialists_cannot_pause(tmp_path):
    manager, journal, _ = _manager(tmp_path)
    manager.reserve_lead_capacity()
    manager.timeouts.update(lead=.08, pentester=.03)
    try:
        await manager.start_actor("lead", "lead")
        await manager.start_actor("pentester", "child")
        with manager.pause_orchestrator_timer("lead"):
            remaining = manager.remaining_seconds("lead")
            with manager.pause_orchestrator_timer("lead"):
                with manager.pause_orchestrator_timer("child"):
                    await asyncio.sleep(.06)
            assert manager._state("child").expired.is_set()
            assert manager._state("lead").pause_depth == 1
            await asyncio.sleep(.06)
            assert manager.remaining_seconds("lead") == remaining
        await asyncio.wait_for(manager.wait_actor_timeout("lead"), .3)
    finally:
        await manager.close()
        journal.close()
