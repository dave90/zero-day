"""Studio reads native audit events from the host journal, including after close."""
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostEvent, RuntimeEvent
from zero_web.artifacts import logs
from zero_web.storage import Store, blank_state, project


def test_native_audit_paginates_filters_and_retains_closed_run(tmp_path):
    store = Store(tmp_path / "studio")
    engagement = store.create("Audit", "http://app.test", "# Scope")
    session = store.create_session(engagement["id"], {})
    store.annotate_session(session["id"], {"runtime": "native_codex"})
    path = store.root / "native-runs" / f"{session['id']}-host" / f"{session['run_id']}.sqlite3"
    with RuntimeJournal(path) as journal:
        journal.append_host(HostEvent(
            session_id="native-lead", run_id=session["run_id"], event_id="host-start",
            actor_id="lead", origin="supervisor", kind="session_started",
        ))
        journal.append_runtime(RuntimeEvent(
            session_id="native-lead", run_id=session["run_id"], event_id="text",
            sequence=1, actor_id="lead", turn_id="turn-1", kind="agent_text_end",
            payload={"text": "Finished scope review"},
        ))
    first = logs(store, engagement["id"], "audit", sid=session["id"],
                 offset=0, query="", actor="", limit=1)
    assert first["available"] and first["next_offset"] == 1
    assert first["items"][0]["record"]["event"] == "session_started"
    second = logs(store, engagement["id"], "audit", sid=session["id"],
                  offset=1, query="", actor="", limit=1)
    assert second["next_offset"] is None
    assert second["items"][0]["record"]["payload"]["text"] == "Finished scope review"
    filtered = logs(store, engagement["id"], "audit", sid=session["id"],
                    offset=0, query="Finished", actor="lead")
    assert len(filtered["items"]) == 1
    assert filtered["items"][0]["source"] == "native host journal"


def test_board_history_marks_older_transitions_as_hidden():
    state = blank_state()
    for index in range(201):
        state = project(state, {
            "seq": index + 1, "kind": "swarm_board", "run_id": "run",
            "timestamp": index, "actor_id": "host-board",
            "payload": {"board": {"phase": "active"}, "operation": f"step-{index}",
                        "detail": {"task_id": "task"}},
        })
    assert state["swarm_history_truncated"] is True
    assert len(state["swarm_history"]) == 200
    assert state["swarm_history"][0]["operation"] == "step-1"
