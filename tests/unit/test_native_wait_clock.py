"""Host child waits suspend only the bound lead's active execution budget."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_supervisor import NativeSessionError, NativeSessionSupervisor, NativeSessionTimeout
from zero.runtime.native_wait_clock import NativeWaitClock
from zero.runtime.protocol import RuntimeEvent
from tests.unit.test_native_session_supervisor import _layout


def test_overlap_credits_union_and_finally_closes_on_cancellation():
    now = [0.0]
    clock = NativeWaitClock("lead", "turn", monotonic=lambda: now[0])
    with clock.blocked():
        now[0] = 2
        with clock.blocked():
            now[0] = 5
            assert clock.credited() == 5
        now[0] = 7
    now[0] = 20
    assert clock.credited() == 7
    assert NativeWaitClock("lead", "next-turn", monotonic=lambda: now[0]).credited() == 0
    with pytest.raises(asyncio.CancelledError):
        with clock.blocked():
            now[0] = 21
            raise asyncio.CancelledError
    now[0] = 30
    assert clock.credited() == 8


async def test_watchdog_counts_active_time_after_long_actual_wait(tmp_path: Path):
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(journal, _layout(tmp_path), image="unused",
                                              session_id="s", run_id="r", actor_id="lead")
        clock = NativeWaitClock("lead", "turn")
        supervisor.turn_wait_credit = lambda turn: clock.credited() if turn == "turn" else 0
        waiter = asyncio.create_task(supervisor._wait_for("actor_finished", "turn", timeout=.08))
        await asyncio.sleep(.01)
        with clock.blocked():
            await asyncio.sleep(.12)
            assert not waiter.done()
        # Resume with remaining active budget, then observe the real timeout.
        with pytest.raises(NativeSessionTimeout):
            await asyncio.wait_for(waiter, .2)


@pytest.mark.parametrize("ending", ["completed", "collector_failure", "cancelled"])
async def test_watchdog_observes_terminal_crash_and_cancel_while_paused(tmp_path: Path, ending):
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(journal, _layout(tmp_path), image="unused",
                                              session_id="s", run_id="r", actor_id="lead")
        clock = NativeWaitClock("lead", "turn")
        supervisor.turn_wait_credit = lambda turn: clock.credited()
        waiter = asyncio.create_task(supervisor._wait_for("actor_finished", "turn", timeout=.04))
        await asyncio.sleep(.005)
        with clock.blocked():
            await asyncio.sleep(.07)
            assert not waiter.done()
            if ending == "collector_failure":
                async def failed():
                    raise ValueError("fixture transport failed")
                supervisor._collector_task = asyncio.create_task(failed())
                with pytest.raises(NativeSessionError, match="collector failed"):
                    await asyncio.wait_for(waiter, .1)
            else:
                journal.append_runtime(RuntimeEvent(
                    session_id="s", run_id="r", actor_id="lead", event_id="finished", sequence=1,
                    turn_id="turn", kind="actor_finished", payload={"status": ending},
                ))
                assert (await asyncio.wait_for(waiter, .1))["payload"]["status"] == ending


async def test_empty_credit_and_specialist_watchdogs_keep_wall_timeout(tmp_path: Path):
    with RuntimeJournal(tmp_path / "host/events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(journal, _layout(tmp_path), image="unused",
                                              session_id="s", run_id="r", actor_id="lead")
        supervisor.turn_wait_credit = lambda turn: 0
        with pytest.raises(NativeSessionTimeout):
            await supervisor._wait_for("actor_finished", "turn", timeout=.04)
        supervisor.turn_wait_credit = None
        with pytest.raises(NativeSessionTimeout):
            await supervisor._wait_for("actor_finished", "child", timeout=.04)
