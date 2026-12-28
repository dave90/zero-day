"""The native journal reaches Studio without changing its SSE or review contract."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from threading import Event

import pytest

from zero.runtime import HostEvent, RuntimeEvent, RuntimeJournal
from zero_web.native_bridge import NativeJournalStudioBridge
from zero_web.storage import Store


NATIVE_SID = "native-session-1"
ACTOR = "pentester-1"


def studio(tmp_path):
    store = Store(tmp_path / "studio")
    engagement = store.create("Fixture", "https://example.test", "# Scope")
    session = store.create_session(engagement["id"], {"backend": "codex"})
    return store, session["id"], session["run_id"]


def runtime(run_id, sequence, kind, *, session_id=NATIVE_SID, actor_id=ACTOR,
            payload=None, turn_id="turn-1"):
    return RuntimeEvent(
        session_id=session_id, run_id=run_id, event_id=f"runtime-{sequence}",
        sequence=sequence, actor_id=actor_id, kind=kind,
        turn_id=turn_id if kind != "actor_started" else None,
        payload=payload or {},
    )


def host(run_id, event_id, kind, origin, *, session_id=NATIVE_SID, actor_id=ACTOR,
         call_id=None, payload=None):
    return HostEvent(
        session_id=session_id, run_id=run_id, event_id=event_id, origin=origin,
        actor_id=actor_id, kind=kind, call_id=call_id,
        turn_id="turn-1" if call_id else None, payload=payload or {},
    )


def bridge(journal, store, sid, run_id, *, native_sid=NATIVE_SID, actor_id=ACTOR,
           lifecycle_owner=False):
    return NativeJournalStudioBridge(
        journal=journal, store=store, studio_session_id=sid,
        native_session_id=native_sid, run_id=run_id, actor_id=actor_id,
        lifecycle_owner=lifecycle_owner,
    )


@pytest.mark.parametrize("summary", ["Review remains", "Full assessment details. " * 200])
def test_persistent_lead_projects_saved_state_and_idle_without_closing(tmp_path, summary):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "memory", "memory_updated", "native_control",
                                 actor_id="lead", payload={"actor_id": "lead", "version": 1,
                                                           "content": "Review remaining routes"}))
        journal.append_host(host(run_id, "todos", "todo_updated", "native_control",
                                 actor_id="lead", payload={"actor_id": "lead", "version": 2,
                                                           "items": [{"id": "one", "text": "Review routes",
                                                                      "status": "in_progress"}]}))
        journal.append_host(host(run_id, "idle", "orchestration_state", "orchestrator",
                                 actor_id="lead", payload={"phase": "idle", "outcome": "incomplete",
                                                           "summary": summary}))
        projected = bridge(journal, store, sid, run_id, actor_id="lead")
        projected.poll()
        snapshot = store.session(sid)["snapshot"]
        assert snapshot["lifecycle"] == "idle"
        assert snapshot["warning"] == (
            "Assessment incomplete: some checks or findings remain unresolved. "
            "See the report above for details."
        )
        assert snapshot["actors"]["lead"]["memory"] == "Review remaining routes"
        assert snapshot["actors"]["lead"]["todo_version"] == 2
        assert snapshot["actors"]["lead"]["todos"][0]["status"] == "in_progress"
        assert next(row["event"]["payload"]["summary"]
                    for row in journal.events_for_run(run_id)
                    if row["event"]["kind"] == "orchestration_state") == summary
        assert projected.poll() == []
        journal.append_host(host(run_id, "active", "orchestration_state", "orchestrator",
                                 actor_id="lead", payload={"phase": "running"}))
        projected.poll()
        assert store.session(sid)["snapshot"]["lifecycle"] == "active"


def test_subagent_cancellation_reason_reaches_studio(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "cancelled", "subagent_state", "orchestrator",
                                 actor_id="lead", payload={
                                     "actor_id": ACTOR, "role": "pentester", "status": "cancelled",
                                     "goal": "Read fixture", "error": "",
                                     "cancel_reason": "Duplicate investigation",
                                 }))
        bridge(journal, store, sid, run_id, actor_id="lead").poll()
        actor = store.session(sid)["snapshot"]["actors"][ACTOR]
        assert actor["state"] == "cancelled"
        assert actor["status_text"] == "Duplicate investigation"


def test_committed_native_rows_reach_studio_with_actor_and_review_authority(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_runtime(runtime(run_id, 2, "agent_text_delta", payload={"text": "Hello "}))
        journal.append_runtime(runtime(run_id, 3, "agent_text_end", payload={"text": "Hello world"}))
        journal.append_host(host(run_id, "hook-1", "action_proposed", "hook_observation",
                                 call_id="call-1", payload={
                                     "provider": "codex", "tool": "Bash",
                                     "arguments": {"command": "printf hello"},
                                     "cwd": "/work", "scope_digest": "a" * 64,
                                 }))
        journal.append_host(host(run_id, "scope-1", "scope_decision", "scope_guard",
                                 call_id="call-1", payload={
                                     "proposal_event_id": "hook-1", "decision": "allow",
                                     "reason": "in scope", "scope_digest": "a" * 64,
                                 }))
        journal.append_host(host(run_id, "review-1", "review_decision", "command_validator",
                                 call_id="call-1", payload={
                                     "proposal_event_id": "hook-1", "decision": "reject",
                                     "reason": "unsafe command",
                                 }))
        journal.append_runtime(runtime(run_id, 4, "agent_tool_observation", payload={
            "event": "tool_completed", "provider_turn_id": "provider-1", "item_id": "item-1",
            "type": "commandExecution", "status": "completed", "exitCode": 0,
        }))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))

        emitted = bridge(journal, store, sid, run_id, lifecycle_owner=True).poll()
        assert store.events(sid) == emitted
        assert [event["kind"] for event in emitted] == [
            "runtime_state", "activity_line", "actor_snapshot", "activity_line", "agent_text_delta",
            "agent_text_delta", "agent_text_end", "native_review", "native_review",
            "native_review", "native_provider_tool_observation", "session_end", "runtime_state",
            "actor_snapshot",
        ]
        assert all(event["actor_id"] == ACTOR for event in emitted)
        assert all(event["run_id"] == run_id for event in emitted)
        assert [event["payload"]["authority"] for event in emitted
                if event["kind"] == "native_review"] == [
                    "untrusted_observation", "host_decision", "host_decision",
                ]
        assert [event["payload"]["stage"] for event in emitted
                if event["kind"] == "native_review"] == ["proposal", "scope", "reviewer"]
        assert {event["payload"]["call_id"] for event in emitted
                if event["kind"] == "native_review"} == {"call-1"}
        assert next(event for event in emitted
                    if event["kind"] == "native_provider_tool_observation")["payload"][
                        "provider_turn_id"] == "provider-1"
        assert store.native_binding(sid, NATIVE_SID)["position"] == 9
        snapshot = store.session(sid)["snapshot"]
        assert snapshot["lifecycle"] == "closed"
        assert snapshot["messages"][0]["text"] == "Hello world"
        assert snapshot["messages"][0]["complete"]
        assert snapshot["messages"][0]["actor"] == ACTOR
        assert snapshot["actors"][ACTOR]["state"] == "closed"
        assert "turn" not in snapshot["actors"][ACTOR]
        assert snapshot["interactions"] == {} and snapshot["tools"] == {}
        assert [item["kind"] for item in snapshot["native_activity"]] == [
            "native_review", "native_review", "native_review",
            "native_provider_tool_observation",
        ]


@pytest.mark.parametrize("last_status, expected_state", [
    ("completed", "done"), ("failed", "failed"), ("cancelled", "cancelled"),
])
def test_native_actor_snapshot_counts_observed_turns_and_terminal_state(
    tmp_path, last_status, expected_state,
):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_runtime(runtime(run_id, 2, "actor_finished",
                                       payload={"status": "completed"}))
        journal.append_runtime(runtime(run_id, 3, "actor_finished", turn_id="turn-2",
                                       payload={"status": last_status}))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        adapter = bridge(journal, store, sid, run_id)
        adapter.poll()
        assert adapter.poll() == []
        assert store.session(sid)["snapshot"]["actors"][ACTOR] == {
            "id": ACTOR, "subkind": "pentester", "state": expected_state,
        }


def test_native_actor_closed_before_turn_does_not_claim_work(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        bridge(journal, store, sid, run_id).poll()
        actor = store.session(sid)["snapshot"]["actors"][ACTOR]
        assert actor["state"] == "closed"
        assert "turn" not in actor


def test_native_actor_parent_survives_terminal_snapshot_and_replay(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_host(host(run_id, "parent", "actor_parent", "supervisor",
                                 payload={"parent_id": "worker-1"}))
        journal.append_runtime(runtime(run_id, 1, "actor_finished",
                                       payload={"status": "completed"}))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        bridge(journal, store, sid, run_id).poll()
        assert store.session(sid)["snapshot"]["actors"][ACTOR]["parent_id"] == "worker-1"
        store.db.close()
        restored = Store(tmp_path / "studio")
        bridge(journal, restored, sid, run_id).poll()
        assert restored.session(sid)["snapshot"]["actors"][ACTOR]["parent_id"] == "worker-1"


def test_later_unfinished_turn_cannot_inherit_earlier_completed_status(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_runtime(runtime(run_id, 2, "actor_finished",
                                       payload={"status": "completed"}))
        journal.append_runtime(runtime(run_id, 3, "agent_text_delta", turn_id="turn-2",
                                       payload={"text": "Interrupted work"}))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        bridge(journal, store, sid, run_id).poll()
        actor = store.session(sid)["snapshot"]["actors"][ACTOR]
        assert actor["state"] == "closed"
        assert "turn" not in actor


def test_restart_replays_text_context_without_duplicating_studio_events(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_runtime(runtime(run_id, 1, "agent_text_delta", payload={"text": "Hello "}))
        adapter = bridge(journal, store, sid, run_id)
        first, = adapter.poll()
        assert adapter.poll() == []
        store.db.close()
        restored = Store(tmp_path / "studio")
        journal.append_runtime(runtime(run_id, 2, "agent_text_end", payload={"text": "Hello world"}))
        delta, end = bridge(journal, restored, sid, run_id).poll()
        assert [delta["payload"]["text"], end["kind"]] == ["world", "agent_text_end"]
        assert {first["message_id"], delta["message_id"], end["message_id"]} == {
            first["message_id"]
        }
        assert bridge(journal, restored, sid, run_id).poll() == []
        assert len(restored.events(sid)) == 3
        assert restored.session(sid)["snapshot"]["messages"][0]["text"] == "Hello world"
        assert restored.native_binding(sid, NATIVE_SID)["position"] == 2


def test_native_row_and_cursor_rollback_together_when_projection_write_fails(tmp_path,
                                                                             monkeypatch):
    store, sid, run_id = studio(tmp_path)
    original_append = store._append_native_events

    def crash(*args, **kwargs):
        original_append(*args, **kwargs)
        raise RuntimeError("simulated write interruption")

    monkeypatch.setattr(store, "_append_native_events", crash)
    entry = ({"kind": "agent_text_delta", "actor_id": ACTOR, "turn_id": "turn-1",
              "text": "once"}, "native-message")
    with pytest.raises(RuntimeError, match="simulated"):
        store.append_native_row(sid, NATIVE_SID, run_id, ACTOR, 1, [entry])
    assert store.events(sid) == []
    assert store.native_binding(sid, NATIVE_SID) is None

    monkeypatch.setattr(store, "_append_native_events", original_append)
    once, = store.append_native_row(sid, NATIVE_SID, run_id, ACTOR, 1, [entry])
    assert store.append_native_row(sid, NATIVE_SID, run_id, ACTOR, 1, [entry]) == []
    assert store.events(sid) == [once]
    assert store.native_binding(sid, NATIVE_SID)["position"] == 1


def test_shared_connection_serializes_other_store_reads_and_writes(tmp_path, monkeypatch):
    store, sid, run_id = studio(tmp_path)
    engagement_id = store.session(sid)["engagement_id"]
    native_inserted = Event()
    release_native = Event()
    original_append = store._append_native_events

    def pause_after_event_insert(*args, **kwargs):
        result = original_append(*args, **kwargs)
        native_inserted.set()
        assert release_native.wait(2)
        return result

    monkeypatch.setattr(store, "_append_native_events", pause_after_event_insert)
    entry = ({"kind": "agent_text_delta", "actor_id": ACTOR, "turn_id": "turn-1",
              "text": "committed"}, "native-message")
    with ThreadPoolExecutor(max_workers=3) as pool:
        native = pool.submit(store.append_native_row, sid, NATIVE_SID, run_id, ACTOR, 1, [entry])
        assert native_inserted.wait(2)
        reading = Event()
        writing = Event()

        def read_engagement():
            reading.set()
            return store.engagement(engagement_id)

        def remember_command():
            writing.set()
            store.remember("concurrent-command", {"ok": True})

        read = pool.submit(read_engagement)
        write = pool.submit(remember_command)
        try:
            assert reading.wait(2) and writing.wait(2)
            with pytest.raises(FutureTimeout):
                read.result(timeout=0.1)
            with pytest.raises(FutureTimeout):
                write.result(timeout=0.1)
        finally:
            release_native.set()
        assert len(native.result(timeout=2)) == 1
        assert read.result(timeout=2)["id"] == engagement_id
        write.result(timeout=2)

    assert store.native_binding(sid, NATIVE_SID)["position"] == 1
    assert store.command("concurrent-command") == {"ok": True}
    assert store.session(sid)["snapshot"]["messages"][0]["text"] == "committed"


def test_malformed_row_emits_one_failure_and_stops_without_advancing_cursor(tmp_path,
                                                                            monkeypatch):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_runtime(runtime(run_id, 2, "agent_text_delta", payload={"text": "bad"}))
        rows = journal.events_after(NATIVE_SID)
        rows[1]["event"]["actor_id"] = "other-actor"
        monkeypatch.setattr(journal, "events_after", lambda _sid: rows)
        adapter = bridge(journal, store, sid, run_id)
        emitted = adapter.poll()
        assert [event["kind"] for event in emitted] == [
            "activity_line", "runtime_error", "runtime_state",
        ]
        assert len([event for event in emitted if event["kind"] == "runtime_error"]) == 1
        assert store.native_binding(sid, NATIVE_SID)["position"] == 1
        assert store.native_binding(sid, NATIVE_SID)["failure"]
        assert store.session(sid)["snapshot"]["lifecycle"] == "failed"
        assert adapter.poll() == []
        assert len(store.events(sid)) == 3


def test_source_positions_are_independent_for_interleaved_native_sessions(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_runtime(runtime(run_id, 1, "actor_started"))
        journal.append_runtime(runtime(run_id, 1, "actor_started",
                                       session_id="native-session-2", actor_id="pentester-2"))
        journal.append_runtime(runtime(run_id, 2, "agent_text_delta", payload={"text": "one"}))
        first = bridge(journal, store, sid, run_id)
        second = bridge(journal, store, sid, run_id, native_sid="native-session-2",
                        actor_id="pentester-2")
        assert len(first.poll()) == 2
        assert len(second.poll()) == 1
        assert store.native_binding(sid, NATIVE_SID)["position"] == 3
        assert store.native_binding(sid, "native-session-2")["position"] == 2
        assert first.poll() == second.poll() == []


def test_actor_close_does_not_end_shared_studio_run(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        first = bridge(journal, store, sid, run_id)
        second = bridge(journal, store, sid, run_id, native_sid="native-session-2",
                        actor_id="pentester-2")
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        assert [event["kind"] for event in first.poll()] == [
            "activity_line", "actor_snapshot", "session_end", "actor_snapshot",
        ]
        assert store.session(sid)["snapshot"]["lifecycle"] != "closed"

        journal.append_runtime(runtime(run_id, 1, "agent_text_delta",
                                       session_id="native-session-2", actor_id="pentester-2",
                                       payload={"text": "later actor"}))
        assert [event["kind"] for event in second.poll()] == ["agent_text_delta"]
        assert store.session(sid)["snapshot"]["messages"][0]["text"] == "later actor"


async def test_stream_drains_closed_session_and_stops(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "start", "session_started", "supervisor"))
        journal.append_host(host(run_id, "close", "session_closed", "supervisor"))
        emitted = [event async for event in bridge(
            journal, store, sid, run_id, lifecycle_owner=True,
        ).stream(
            asyncio.Event(), interval=0.001,
        )]
        assert [event["kind"] for event in emitted] == [
            "runtime_state", "activity_line", "actor_snapshot", "session_end",
            "runtime_state", "actor_snapshot",
        ]
        assert store.session(sid)["snapshot"]["lifecycle"] == "closed"


def test_host_actor_timer_survives_projection_and_reload_without_turn_counter(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        timer = {"role": "pentester", "started_at": 1000.0, "finished_at": None,
                 "timeout_seconds": 60, "timed_out": False}
        journal.append_host(host(run_id, "timer-start", "actor_timer", "supervisor", payload=timer))
        adapter = bridge(journal, store, sid, run_id)
        adapter.poll()
        actor = store.session(sid)["snapshot"]["actors"][ACTOR]
        assert actor["started_at"] == 1000.0
        assert actor["finished_at"] is None
        assert actor["timeout_seconds"] == 60
        journal.append_host(host(run_id, "timer-stop", "actor_timer", "supervisor", payload={
            **timer, "finished_at": 1060.0, "timed_out": True,
        }))
        adapter.poll()
        recovered = bridge(journal, store, sid, run_id)
        assert recovered.poll() == []
        actor = store.session(sid)["snapshot"]["actors"][ACTOR]
        assert actor["finished_at"] == 1060.0
        assert actor["timed_out"] is True
        assert "turn" not in actor


def test_orchestrator_idle_label_and_paused_clock_survive_completed_turn(tmp_path):
    store, sid, run_id = studio(tmp_path)
    with RuntimeJournal(tmp_path / "native.sqlite3") as journal:
        journal.append_host(host(run_id, "idle", "orchestration_state", "orchestrator",
                                 actor_id="lead", payload={"phase": "idle", "outcome": "no_candidates"}))
        journal.append_runtime(runtime(run_id, 1, "actor_finished", actor_id="lead",
                                       payload={"status": "completed"}))
        timer = {"role": "lead", "started_at": 1000.0, "finished_at": None,
                 "timeout_seconds": 60, "timed_out": False, "elapsed_seconds": 12.5,
                 "observed_at": 1200.0, "paused": True}
        journal.append_host(host(run_id, "paused", "actor_timer", "supervisor",
                                 actor_id="lead", payload=timer))
        adapter = bridge(journal, store, sid, run_id, actor_id="lead")
        adapter.poll()
        actor = store.session(sid)["snapshot"]["actors"]["lead"]
        assert actor["state"] == "idle"
        assert actor["timer_paused"] is True
        assert actor["timer_elapsed_seconds"] == 12.5
        assert actor["timer_observed_at"] == 1200.0
        assert actor["finished_at"] is None
        assert adapter.poll() == []
