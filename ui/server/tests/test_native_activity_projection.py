"""Native review and provider telemetry survive Studio snapshot reloads."""
from zero_web.storage import Store


def test_native_activity_stays_separate_from_operator_interactions(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "https://example.test", "# Scope")
    session = store.create_session(attack["id"], {"backend": "codex"})
    sid = session["id"]
    store.append(sid, {
        "kind": "native_review", "actor_id": "lead", "turn_id": "turn-1",
        "call_id": "call-1", "proposal_event_id": "hook-1", "stage": "scope",
        "authority": "host_decision", "decision": "exclude", "reason": "excluded target",
        "final": True,
    })
    store.append(sid, {
        "kind": "native_provider_tool_observation", "actor_id": "lead",
        "turn_id": "turn-1", "call_id": None, "event": "tool_completed",
        "provider_turn_id": "provider-1", "item_id": "item-1",
    })
    reloaded = Store(tmp_path / "studio").session(sid)["snapshot"]
    assert [item["kind"] for item in reloaded["native_activity"]] == [
        "native_review", "native_provider_tool_observation",
    ]
    assert reloaded["native_activity"][0]["call_id"] == "call-1"
    assert reloaded["native_activity"][1]["call_id"] is None
    assert reloaded["interactions"] == {} and reloaded["tools"] == {}
