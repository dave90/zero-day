"""The host/container protocol must stay safe across retries and transport loss."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from pathlib import Path
from threading import Event

import pytest

from zero.runtime import HostCommand, HostEvent, ProtocolError, RuntimeEvent, RuntimeJournal


def runtime(seq: int, kind: str, *, actor: str = "pentester-1", turn: str | None = "turn-1",
            call: str | None = "call-1", event_id: str | None = None,
            payload: dict | None = None) -> RuntimeEvent:
    return RuntimeEvent(
        session_id="session-1", run_id="goal-1", event_id=event_id or f"runtime-{seq}",
        sequence=seq, actor_id=actor, kind=kind, turn_id=turn, call_id=call,
        payload=payload or {},
    )


def proposed(seq: int = 1, **kwargs) -> RuntimeEvent:
    return runtime(seq, "action_proposed", payload={
        "provider": "codex", "tool": "shell", "arguments": {"command": "true"},
        "cwd": "/work", "scope_digest": "sha256:abc",
    }, **kwargs)


def host(kind: str, *, origin: str, event_id: str, decision: str | None = None,
         turn: str | None = "turn-1", call: str | None = "call-1",
         actor: str = "pentester-1", proposal: str = "runtime-1",
         finding_id: str = "finding-1") -> HostEvent:
    payload = {}
    if kind in {"scope_decision", "review_decision", "operator_decision"}:
        payload = {"decision": decision, "reason": "test", "proposal_event_id": proposal}
    if kind == "scope_decision":
        payload["scope_digest"] = "sha256:abc"
    if kind == "finding_verdict":
        payload = {"finding_id": finding_id, "verdict": decision or "confirmed"}
    return HostEvent(
        session_id="session-1", run_id="goal-1", event_id=event_id, origin=origin,
        actor_id=actor, kind=kind, turn_id=turn, call_id=call, payload=payload,
    )


def allow(journal: RuntimeJournal) -> None:
    journal.append_host(host("scope_decision", origin="scope_guard", event_id="scope-1",
                             decision="allow"))
    journal.append_host(host("review_decision", origin="command_validator", event_id="review-1",
                             decision="approve"))


def test_projection_read_waits_for_commit_and_never_sees_rolled_back_event(
    tmp_path: Path, monkeypatch,
):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        inserted = Event()
        release = Event()
        reading = Event()
        original_insert = journal._insert_event

        def pause_then_rollback(*args):
            original_insert(*args)
            inserted.set()
            assert release.wait(2)
            raise RuntimeError("simulate failed transaction")

        monkeypatch.setattr(journal, "_insert_event", pause_then_rollback)
        with ThreadPoolExecutor(max_workers=2) as pool:
            writer = pool.submit(journal.append_runtime,
                                 runtime(1, "actor_started", turn=None, call=None))
            assert inserted.wait(2)

            def read_for_studio():
                reading.set()
                return journal.events_after("session-1")

            reader = pool.submit(read_for_studio)
            try:
                assert reading.wait(2)
                with pytest.raises(FutureTimeout):
                    reader.result(timeout=0.1)
            finally:
                release.set()
            with pytest.raises(RuntimeError, match="failed transaction"):
                writer.result(timeout=2)
            assert reader.result(timeout=2) == []
        assert journal.runtime_ack("session-1") == 0


def test_replay_ack_survives_restart_and_rejects_changed_or_out_of_order_event(tmp_path: Path):
    path = tmp_path / "host" / "events.sqlite3"
    with RuntimeJournal(path) as journal:
        with pytest.raises(ProtocolError, match="expected 1"):
            journal.append_runtime(runtime(2, "actor_started", turn=None, call=None))
        assert journal.runtime_ack("session-1") == 0
        first = runtime(1, "actor_started", turn=None, call=None)
        assert journal.append_runtime(first) == 1
        assert journal.append_runtime(first) == 1
        with pytest.raises(ProtocolError, match="differs"):
            journal.append_runtime(runtime(1, "actor_finished", event_id="runtime-1",
                                           turn=None, call=None))
        assert journal.runtime_ack("session-1") == 1
    with RuntimeJournal(path) as journal:
        assert journal.append_runtime(first) == 1
        assert journal.append_runtime(proposed(2)) == 2
        assert [entry["event"]["event_id"] for entry in journal.events_after("session-1")] == [
            "runtime-1", "runtime-2",
        ]


def test_run_projection_combines_actor_sessions_without_other_runs(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(runtime(1, "actor_started", turn=None, call=None))
        journal.append_runtime(RuntimeEvent(
            session_id="session-2", run_id="goal-1", event_id="second-1",
            sequence=1, actor_id="pentester-2", kind="actor_started", payload={},
        ))
        journal.append_runtime(RuntimeEvent(
            session_id="session-3", run_id="other-goal", event_id="third-1",
            sequence=1, actor_id="pentester-3", kind="actor_started", payload={},
        ))
        assert [row["event"]["event_id"] for row in journal.events_for_run("goal-1")] == [
            "runtime-1", "second-1",
        ]
        assert journal.events_for_run("missing") == []


def test_actions_require_matching_scope_review_and_call_identity(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(proposed())
        with pytest.raises(ProtocolError, match="no final approval"):
            journal.append_runtime(runtime(2, "action_started"))
        with pytest.raises(ProtocolError, match="different run, actor, or turn"):
            journal.append_host(host("scope_decision", origin="scope_guard", event_id="wrong",
                                     decision="allow", actor="pentester-2"))
        allow(journal)
        with pytest.raises(ProtocolError, match="different run, actor, or turn"):
            journal.append_runtime(runtime(2, "action_started", actor="pentester-2"))
        assert journal.append_runtime(runtime(2, "action_started")) == 2
        assert journal.append_runtime(runtime(3, "action_result", payload={"ok": True})) == 3
        with pytest.raises(ProtocolError, match="already started"):
            journal.append_runtime(runtime(4, "action_started"))


def test_scope_digest_and_review_replay_are_bound_to_one_proposal(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(proposed())
        wrong_digest = HostEvent(
            session_id="session-1", run_id="goal-1", event_id="wrong-scope",
            origin="scope_guard", actor_id="pentester-1", kind="scope_decision",
            turn_id="turn-1", call_id="call-1",
            payload={"decision": "allow", "reason": "test", "scope_digest": "sha256:other",
                     "proposal_event_id": "runtime-1"},
        )
        with pytest.raises(ProtocolError, match="scope digest differs"):
            journal.append_host(wrong_digest)
        allow(journal)
        with pytest.raises(ProtocolError, match="already has a review decision"):
            journal.append_host(host("review_decision", origin="command_validator",
                                     event_id="review-2", decision="reject"))


def test_payload_rejects_non_json_argument_keys():
    with pytest.raises(ProtocolError, match="keys must be strings"):
        runtime(1, "action_proposed", payload={"arguments": {1: "bad"}})


def test_explicit_exclusion_cannot_be_overridden(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(proposed())
        journal.append_host(host("scope_decision", origin="scope_guard", event_id="excluded",
                                 decision="exclude"))
        with pytest.raises(ProtocolError, match="cannot bypass the scope guard"):
            journal.append_host(host("review_decision", origin="command_validator",
                                     event_id="bad-review", decision="approve"))
        with pytest.raises(ProtocolError, match="requires an ambiguous reviewed action"):
            journal.append_host(host("operator_decision", origin="operator",
                                     event_id="bad-operator", decision="approve"))
        with pytest.raises(ProtocolError, match="no final approval"):
            journal.append_runtime(runtime(2, "action_started"))
        assert journal.submit_command(HostCommand(
            session_id="session-1", run_id="goal-1", command_id="command-1",
            kind="review_decision", actor_id="pentester-1", turn_id="turn-1",
            call_id="call-1", payload={"decision": "reject"},
        ))


def test_ambiguous_review_needs_operator_and_cancellation_fences_late_answer(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(proposed())
        journal.append_host(host("scope_decision", origin="scope_guard", event_id="scope-1",
                                 decision="ambiguous"))
        journal.append_host(host("review_decision", origin="command_validator",
                                 event_id="review-1", decision="ask_user"))
        with pytest.raises(ProtocolError, match="no final approval"):
            journal.append_runtime(runtime(2, "action_started"))
        cancel = HostCommand(session_id="session-1", run_id="goal-1", command_id="cancel-1",
                             kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1")
        assert journal.submit_command(cancel)
        assert not journal.submit_command(cancel)
        with pytest.raises(ProtocolError, match="cancelled turn"):
            journal.append_host(host("operator_decision", origin="operator",
                                     event_id="late-operator", decision="approve"))
        with pytest.raises(ProtocolError, match="cancelled turn"):
            journal.submit_command(HostCommand(
                session_id="session-1", run_id="goal-1", command_id="late-answer",
                kind="answer_user", turn_id="turn-1", payload={"answer": "yes"},
            ))
        with pytest.raises(ProtocolError, match="cancelled turn"):
            journal.append_runtime(runtime(2, "action_started"))
        assert [item.kind for item in journal.pending_commands("session-1")] == ["cancel_turn"]
        journal.acknowledge_command("session-1", "cancel-1")
        assert journal.pending_commands("session-1") == []


def test_operator_approval_is_specific_to_one_ambiguous_call(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.append_runtime(proposed())
        journal.append_host(host("scope_decision", origin="scope_guard", event_id="scope-1",
                                 decision="ambiguous"))
        journal.append_host(host("review_decision", origin="command_validator",
                                 event_id="review-1", decision="ask_user"))
        journal.append_host(host("operator_decision", origin="operator", event_id="operator-1",
                                 decision="approve"))
        assert journal.append_runtime(runtime(2, "action_started")) == 2
        with pytest.raises(ProtocolError, match="matching final host decision"):
            journal.submit_command(HostCommand(
                session_id="session-1", run_id="goal-1", command_id="false-reject",
                kind="review_decision", actor_id="pentester-1", turn_id="turn-1",
                call_id="call-1", payload={"decision": "reject"},
            ))


def test_runtime_cannot_write_privileged_events_or_duplicate_host_verdict(tmp_path: Path):
    with pytest.raises(ProtocolError, match="runtime cannot emit"):
        runtime(1, "finding_verdict", payload={"verdict": "confirmed"})
    with pytest.raises(ProtocolError, match="runtime cannot emit"):
        runtime(1, "review_decision", payload={"decision": "approve"})
    with pytest.raises(ProtocolError, match="cannot emit"):
        host("finding_verdict", origin="supervisor", event_id="bad", decision="confirmed")
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        verdict = host("finding_verdict", origin="finding_validator", event_id="verdict-1",
                       decision="confirmed")
        position = journal.append_host(verdict)
        assert journal.append_host(verdict) == position
        with pytest.raises(ProtocolError, match="already has a validator verdict"):
            journal.append_host(host("finding_verdict", origin="finding_validator",
                                     event_id="verdict-2", decision="rejected"))


def test_command_retry_keeps_one_delivery(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        command = HostCommand(session_id="session-1", run_id="goal-1", command_id="start-1",
                              kind="start_turn", actor_id="pentester-1", turn_id="turn-1",
                              payload={"goal": "Inspect the app"})
        assert journal.submit_command(command)
        assert not journal.submit_command(command)
        with pytest.raises(ProtocolError, match="differs"):
            journal.submit_command(HostCommand(session_id="session-1", run_id="goal-1",
                                               command_id="start-1", kind="stop_session"))
        assert journal.pending_commands("session-1") == [command]
        journal.acknowledge_command("session-1", "start-1")
        assert journal.pending_commands("session-1") == []


def test_cancel_and_closed_session_survive_reopen(tmp_path: Path):
    path = tmp_path / "events.sqlite3"
    with RuntimeJournal(path) as journal:
        journal.append_runtime(proposed())
        journal.submit_command(HostCommand(session_id="session-1", run_id="goal-1",
                                           command_id="cancel-1", kind="cancel_turn",
                                           actor_id="pentester-1", turn_id="turn-1"))
    with RuntimeJournal(path) as journal:
        with pytest.raises(ProtocolError, match="cancelled turn"):
            journal.append_runtime(runtime(2, "action_started"))
        journal.append_host(host("session_closed", origin="supervisor", event_id="closed",
                                 turn=None, call=None))
        with pytest.raises(ProtocolError, match="session is closed"):
            journal.append_runtime(runtime(2, "actor_finished", turn=None, call=None))
        with pytest.raises(ProtocolError, match="session is closed"):
            journal.submit_command(HostCommand(session_id="session-1", run_id="goal-1",
                                               command_id="followup", kind="follow_up_goal"))


def hook_proposed(call: str = "call-1", *, turn: str = "turn-1",
                  payload: dict | None = None) -> HostEvent:
    return HostEvent(
        session_id="session-1", run_id="goal-1", event_id=f"hook:{call}",
        origin="hook_observation", actor_id="pentester-1", kind="action_proposed",
        turn_id=turn, call_id=call, payload=payload or {
            "provider": "codex", "tool": "Bash", "arguments": {"command": "true"},
            "cwd": "/work", "scope_digest": "abc",
        },
    )


def test_hook_proposal_requires_exact_fields_and_does_not_consume_runtime_sequence(
    tmp_path: Path,
):
    with pytest.raises(ProtocolError, match="turn_id and call_id"):
        HostEvent(session_id="session-1", run_id="goal-1", event_id="bad",
                  origin="hook_observation", actor_id="pentester-1",
                  kind="action_proposed", payload=hook_proposed().payload)
    with pytest.raises(ProtocolError, match="invalid exact arguments"):
        hook_proposed(payload={**hook_proposed().payload, "unknown": "field"})
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        event = hook_proposed()
        journal.append_host(event)
        assert journal.runtime_ack("session-1") == 0
        with pytest.raises(ProtocolError, match="already belongs"):
            journal.append_host(event)
        with pytest.raises(ProtocolError, match="replay differs"):
            journal.append_host(hook_proposed(call="call-1", turn="turn-2"))
        assert journal.append_runtime(runtime(1, "actor_started", turn=None, call=None)) == 1


def test_cancelled_or_closed_turn_cannot_add_hook_proposal(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        journal.submit_command(HostCommand(
            session_id="session-1", run_id="goal-1", command_id="cancel-1",
            kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1",
        ))
        with pytest.raises(ProtocolError, match="cancelled turn"):
            journal.append_host(hook_proposed())
        journal.append_host(host("session_closed", origin="supervisor", event_id="closed",
                                 turn=None, call=None))
        with pytest.raises(ProtocolError, match="session is closed"):
            journal.append_host(hook_proposed(call="call-2", turn="turn-2"))
