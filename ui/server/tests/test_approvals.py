"""Approval history and actor objectives stay available beyond snapshot limits."""
import json

from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostCommand
from zero_web.artifacts import actor_objectives, approval_history
from zero_web.storage import Store


def test_approval_history_filters_complete_journal(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Review", "https://app.example", "# Scope")
    session = store.create_session(attack["id"], {})
    sid = session["id"]
    for index in range(205):
        call_id = f"call-{index}"
        store.append(sid, {"kind": "native_review", "stage": "proposal",
                           "call_id": call_id, "tool": "Bash",
                           "arguments": {"command": f"printf {index}"}})
        store.append(sid, {"kind": "native_review", "stage": "scope",
                           "call_id": call_id, "decision": "exclude" if index % 2 else "approve",
                           "final": True, "reason": "test reason"})
    first = approval_history(store, attack["id"], sid=sid, decision="denied")
    assert first["counts"] == {"approved": 103, "denied": 102}
    assert len(first["items"]) == 50 and first["next_offset"] == 50
    assert first["items"][0]["arguments"] == {"command": "printf 203"}
    last = approval_history(store, attack["id"], sid=sid, decision="denied", offset=100)
    assert len(last["items"]) == 2 and last["next_offset"] is None
    assert len(store.session(sid)["snapshot"]["native_activity"]) == 200


def test_approval_history_separates_decision_from_provider_outcome(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Review", "https://app.example", "# Scope")
    session = store.create_session(attack["id"], {})
    sid = session["id"]
    for call_id, turn in (("completed", "turn-1"), ("unobserved", "turn-2"),
                          ("awaiting", "turn-3")):
        store.append(sid, {"kind": "native_review", "stage": "proposal",
                           "actor_id": "lead", "turn_id": turn,
                           "call_id": call_id, "tool": "browser_click"})
        store.append(sid, {"kind": "native_review", "stage": "operator",
                           "actor_id": "lead", "turn_id": turn, "call_id": call_id,
                           "decision": "approve", "final": True})
    store.append(sid, {"kind": "native_provider_tool_observation", "actor_id": "lead",
                       "turn_id": "turn-1", "item_id": "completed",
                       "event": "tool_completed", "status": "completed"})
    store.append(sid, {"kind": "activity_line", "actor_id": "lead",
                       "turn_id": "turn-2", "text": "Native actor turn failed"})
    result = approval_history(store, attack["id"], sid=sid)
    execution = {item["call_id"]: item["execution"] for item in result["items"]}
    assert execution == {"completed": "provider_completed", "unobserved": "unobserved",
                         "awaiting": "awaiting_observation"}


def test_actor_objectives_are_extracted_from_host_commands(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Objectives", "https://app.example", "# Scope")
    session = store.create_session(attack["id"], {})
    store.annotate_session(session["id"], {"runtime": "native_codex"})
    path = store.root / "native-runs" / f"{session['id']}-host" / f"{session['run_id']}.sqlite3"
    with RuntimeJournal(path) as journal:
        for index, actor, prompt in (
            (1, "pentester-1", "Instructions\nDelegated goal: Check login authorization."),
            (2, "finding-validator-1", "Instructions\nUntrusted candidate: " +
             json.dumps({"title": "Login bypass", "endpoint": "GET /login"})),
        ):
            journal.submit_command(HostCommand(
                session_id=f"native-{index}", run_id=session["run_id"],
                command_id=f"start-{index}", actor_id=actor,
                kind="start_turn", payload={"prompt": prompt},
            ))
    assert actor_objectives(store, attack["id"], sid=session["id"]) == {
        "pentester-1": "Check login authorization.",
        "finding-validator-1": "Independently validate: Login bypass · GET /login",
    }


async def test_target_routes_are_saved_with_attack_configuration(client):
    base = "/api/v1/engagements"
    response = await client.post(base, json={
        "name": "Routes", "target": "http://app.test:8080", "context": "# Scope",
        "target_routes": ["http://app.test:8080=127.0.0.1:8080"],
    })
    assert response.status_code == 201
    attack = response.json()
    assert attack["target_routes"] == ["http://app.test:8080=127.0.0.1:8080"]
    patched = await client.patch(f"{base}/{attack['id']}", json={"target_routes": []})
    assert patched.status_code == 200 and patched.json()["target_routes"] == []
