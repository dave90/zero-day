from zero_web.storage import blank_state, project


def event(seq: int, kind: str, payload: dict) -> dict:
    return {
        "seq": seq,
        "kind": kind,
        "payload": payload,
        "run_id": "run",
        "message_id": "",
        "actor_id": "orchestrator",
    }


def test_ralph_iteration_total_survives_swarm_and_review_phases():
    state = project(
        blank_state(),
        event(
            1,
            "ralph_iteration",
            {"phase": "iteration", "iteration": 3, "total": 50},
        ),
    )
    state = project(state, event(2, "swarm_phase", {"phase": "working"}))
    state = project(
        state,
        event(
            3,
            "ralph_iteration",
            {"phase": "reviewing", "iteration": 3, "total": 0},
        ),
    )

    assert state["phase"] == "reviewing"
    assert state["ralph"] == {
        "phase": "reviewing",
        "iteration": 3,
        "total": 50,
    }
