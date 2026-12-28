"""Native Studio launch and recovery use the same actor budget."""
import pytest

from zero_web.native_plan import native_studio_plan


@pytest.mark.parametrize(
    ("mode", "total", "pentesters", "validators"),
    [("a", 1, 0, 1), ("a", 500, 0, 500),
     ("c", 1, 0, 1), ("c", 2, 1, 1),
     ("c", 3, 1, 2), ("c", 4, 2, 2), ("c", 6, 3, 3),
     ("c", 9, 3, 6), ("c", 100, 33, 67), ("c", 500, 166, 334)],
)
def test_native_studio_budget_is_bounded_and_names_planned_actors(
    mode, total, pentesters, validators,
):
    plan = native_studio_plan({
        "execution_mode": mode, "max_total_subagents": total, "max_subagents": 2,
    })
    assert (plan.max_pentesters, plan.max_validations, plan.max_concurrent) == (
        pentesters, validators, 2,
    )
    assert plan.actor_ids == (
        "lead", *(f"pentester-{i}" for i in range(1, pentesters + 1)),
        *(f"finding-validator-{i}" for i in range(1, validators + 1)),
    )


@pytest.mark.parametrize("config", [
    {"execution_mode": "swarm", "max_subagents": 1},
    {"execution_mode": "swarm", "native_swarm_task_attempts": 0},
    {"execution_mode": "swarm", "native_swarm_children_per_task": -1},
    {"execution_mode": "swarm", "native_swarm_children_per_task": True},
    {"execution_mode": "c", "max_total_subagents": -1},
    {"execution_mode": "c", "max_total_subagents": 0},
    {"execution_mode": "c", "max_total_subagents": 501},
    {"execution_mode": "c", "max_subagents": 0},
    {"execution_mode": "c", "max_subagents": 101},
])
def test_native_studio_plan_rejects_invalid_limits(config):
    with pytest.raises(ValueError):
        native_studio_plan(config)


def test_swarm_studio_plan_is_opt_in_and_bounded():
    plan = native_studio_plan({"execution_mode": "swarm"})
    assert (plan.max_workers, plan.max_children_per_task, plan.max_task_attempts) == (20, None, 5)
    assert plan.actor_ids == ("lead",)


@pytest.mark.parametrize("limit", [None, 0, 11, 1000])
def test_swarm_plan_preserves_optional_child_limit(limit):
    plan = native_studio_plan({"execution_mode": "swarm", "native_swarm_children_per_task": limit})
    assert plan.max_children_per_task == limit


def test_orchestrated_plan_accepts_final_lead_within_bounded_actors():
    plan = native_studio_plan({"execution_mode": "c", "max_total_subagents": 6})
    assert plan.max_pentesters == 3
    assert plan.allows_actor_id("lead-final")
    assert plan.allows_actor_id("lead-review-1")
    assert plan.allows_actor_id("lead-review-2")
    assert not plan.allows_actor_id("lead-review-3")
    assert plan.allows_actor_id("pentester-3")
    assert not plan.allows_actor_id("pentester-4")
    assert not plan.allows_actor_id("pentester-09")
    assert not plan.allows_actor_id("lead-review")
