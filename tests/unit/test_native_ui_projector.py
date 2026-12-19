"""Semantic journal projection without a frontend or model process."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from zero.runtime import HostCommand, HostEvent, RuntimeEvent, RuntimeJournal
from zero.runtime.ui_projector import NativeUIProjector, ProjectionError
from zero.ui.app import ZeroUI
from zero.ui.events import (
    ActivityLine,
    AgentTextDelta,
    AgentTextEnd,
    NativeProviderToolObservation,
    NativeReviewEvent,
    RuntimeFailure,
    SessionEnd,
    TurnCancelled,
)
from zero.ui.render import render_event


def runtime(sequence: int, kind: str, *, turn: str | None = "turn-1",
            payload: dict | None = None) -> RuntimeEvent:
    return RuntimeEvent(
        session_id="session-1", run_id="run-1", event_id=f"runtime-{sequence}",
        sequence=sequence, actor_id="pentester-1", kind=kind, turn_id=turn,
        payload=payload or {},
    )


def host(kind: str, origin: str, event_id: str, *, turn: str | None = "turn-1",
         call: str | None = None, payload: dict | None = None) -> HostEvent:
    return HostEvent(
        session_id="session-1", run_id="run-1", event_id=event_id, origin=origin,
        actor_id="pentester-1", kind=kind, turn_id=turn, call_id=call,
        payload=payload or {},
    )


def proposal() -> HostEvent:
    return host("action_proposed", "hook_observation", "hook-1", call="call-1", payload={
        "provider": "codex", "tool": "Bash", "arguments": {"command": "printf hello"},
        "cwd": "/work", "scope_digest": "a" * 64,
    })


def decision(kind: str, origin: str, value: str, event_id: str) -> HostEvent:
    payload = {"proposal_event_id": "hook-1", "decision": value, "reason": "test reason"}
    if kind == "scope_decision":
        payload["scope_digest"] = "a" * 64
    return host(kind, origin, event_id, call="call-1", payload=payload)


def ordered_rows(tmp_path: Path) -> list[dict]:
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        journal.append_runtime(runtime(1, "actor_started", turn=None))
        journal.append_host(host("session_started", "supervisor", "started", turn=None))
        journal.append_runtime(runtime(2, "agent_text_delta", payload={"text": "Hello "}))
        journal.append_runtime(runtime(3, "agent_text_end", payload={"text": "Hello world"}))
        journal.append_host(proposal())
        journal.append_host(decision("scope_decision", "scope_guard", "allow", "scope-1"))
        journal.append_host(decision("review_decision", "command_validator", "reject",
                                     "review-1"))
        journal.append_runtime(runtime(4, "runtime_error", payload={"error": "provider failed"}))
        journal.submit_command(HostCommand(
            session_id="session-1", run_id="run-1", command_id="cancel-1",
            kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1",
        ))
        journal.append_runtime(runtime(5, "actor_finished", payload={"status": "cancelled"}))
        journal.append_host(host("session_closed", "supervisor", "closed", turn=None))
        return journal.events_after("session-1")


def projector() -> NativeUIProjector:
    return NativeUIProjector(session_id="session-1", run_id="run-1",
                             actor_id="pentester-1")


def test_ordered_journal_projects_text_review_denial_cancel_and_close(tmp_path: Path):
    rows = ordered_rows(tmp_path)
    events = projector().project(rows)
    assert [type(event) for event in events] == [
        ActivityLine, ActivityLine, AgentTextDelta, AgentTextDelta, AgentTextEnd,
        NativeReviewEvent, NativeReviewEvent, NativeReviewEvent, RuntimeFailure,
        ActivityLine, TurnCancelled, SessionEnd,
    ]
    assert [event.text for event in events if isinstance(event, AgentTextDelta)] == [
        "Hello ", "world",
    ]
    assert all(event.actor_id == "pentester-1" for event in events)
    assert all(event.turn_id == "turn-1" for event in events[2:-1]
               if hasattr(event, "turn_id"))
    reviews = [event for event in events if isinstance(event, NativeReviewEvent)]
    assert [(event.stage, event.authority, event.final) for event in reviews] == [
        ("proposal", "untrusted_observation", False),
        ("scope", "host_decision", False),
        ("reviewer", "host_decision", True),
    ]
    assert {event.call_id for event in reviews} == {"call-1"}
    assert {event.proposal_event_id for event in reviews} == {"hook-1"}
    assert reviews[-1].decision == "reject" and reviews[-1].reason == "test reason"
    assert "DENIED" in "".join(render_event(reviews[-1]))
    assert events[-2].reason == "provider_cancelled"
    assert events[-1].session_id == "session-1"


def test_overlapping_replay_is_idempotent_and_matches_full_projection(tmp_path: Path):
    rows = ordered_rows(tmp_path)
    incremental = projector()
    first = incremental.project(rows[:4])
    rest = incremental.project(rows)
    assert incremental.project(rows) == []
    assert first + rest == projector().project(rows)
    assert incremental.position == rows[-1]["position"]


def test_excluded_scope_is_visible_as_final_denial(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_host(proposal())
        journal.append_host(decision("scope_decision", "scope_guard", "exclude", "scope-1"))
        events = projector().project(journal.events_after("session-1"))
    assert len(events) == 2
    assert isinstance(events[1], NativeReviewEvent)
    assert events[1].stage == "scope" and events[1].final
    assert "DENIED" in "".join(render_event(events[1]))


def test_operator_decision_is_final_only_after_ambiguous_review(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_host(proposal())
        journal.append_host(decision("scope_decision", "scope_guard", "ambiguous", "scope-1"))
        journal.append_host(decision("review_decision", "command_validator", "ask_user",
                                     "review-1"))
        journal.append_host(decision("operator_decision", "operator", "approve",
                                     "operator-1"))
        events = projector().project(journal.events_after("session-1"))
    reviews = [event for event in events if isinstance(event, NativeReviewEvent)]
    assert [(event.stage, event.decision, event.final) for event in reviews] == [
        ("proposal", "", False), ("scope", "ambiguous", False),
        ("reviewer", "ask_user", False), ("operator", "approve", True),
    ]
    assert all(event.tool == "Bash" and event.call_id == "call-1" for event in reviews)
    assert "APPROVED" in "".join(render_event(reviews[-1]))


def test_provider_tool_metadata_never_becomes_a_review_or_running_tool():
    row = {
        "position": 1, "origin": "runtime",
        "event": {
            "session_id": "session-1", "run_id": "run-1", "actor_id": "pentester-1",
            "event_id": "runtime-1", "kind": "agent_tool_observation",
            "turn_id": "turn-1", "call_id": None,
            "payload": {"event": "tool_completed", "provider_turn_id": "provider-1",
                        "item_id": "item-1", "type": "commandExecution",
                        "status": "completed", "exitCode": 0},
        },
    }
    event, = projector().project([row])
    assert isinstance(event, NativeProviderToolObservation)
    assert event.call_id is None and event.event == "tool_completed"
    assert event.actor_id == "pentester-1" and event.turn_id == "turn-1"
    assert event.exit_code == 0
    assert "untrusted telemetry" in "".join(render_event(event))
    forged = {**row, "position": 2, "event": {**row["event"], "kind": "review_decision",
                                                 "payload": {"decision": "approve"}}}
    assert projector().project([forged]) == []


def test_missing_text_deltas_use_completed_text_and_invalid_batch_preserves_cursor():
    rows = [{
        "position": 1, "origin": "runtime",
        "event": {"session_id": "session-1", "run_id": "run-1",
                  "event_id": "text-end", "actor_id": "pentester-1",
                  "kind": "agent_text_end", "turn_id": "turn-1", "call_id": None,
                  "payload": {"text": "only final text"}},
    }]
    projection = projector()
    with pytest.raises(ProjectionError, match="another session"):
        projection.project(rows + [{**rows[0], "position": 2,
                                   "event": {**rows[0]["event"], "session_id": "other"}}])
    assert projection.position == 0
    events = projection.project(rows)
    assert [type(event) for event in events] == [AgentTextDelta, AgentTextEnd]
    assert events[0].text == "only final text"


async def test_inline_ui_consumes_native_review_and_untrusted_provider_event(tmp_path: Path):
    class StubOrchestrator:
        def __init__(self) -> None:
            self.ui_queue: asyncio.Queue = asyncio.Queue()
            self.cfg = type("Cfg", (), {"cwd": tmp_path})()
            self.subagents = None

    stub = StubOrchestrator()
    ui = ZeroUI(stub)
    lines: list[str] = []
    ui._print = lambda rendered: lines.extend(rendered)
    events = projector().project(ordered_rows(tmp_path))
    telemetry = NativeProviderToolObservation(
        actor_id="pentester-1", turn_id="turn-1", event="tool_completed",
        provider_turn_id="provider-1", item_id="item-1",
    )
    for event in [*events[:-1], telemetry, events[-1]]:
        stub.ui_queue.put_nowait(event)
    await asyncio.wait_for(ui.pump_events(), 1)
    text = "\n".join(lines)
    assert "DENIED" in text and "untrusted telemetry" in text
    assert ui._pending_approval is None and ui._running_tools == {}
