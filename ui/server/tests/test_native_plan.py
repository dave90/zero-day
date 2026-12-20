"""Native Studio launch and recovery use the same actor budget."""
import pytest

from zero_web.native_plan import native_studio_plan


@pytest.mark.parametrize(
    ("mode", "total", "pentesters", "validators"),
    [("a", 0, 0, 6), ("a", 1, 0, 1),
     ("c", 0, 3, 6), ("c", 1, 0, 1), ("c", 2, 1, 1),
     ("c", 3, 1, 2), ("c", 4, 2, 2), ("c", 6, 3, 3), ("c", 100, 3, 6)],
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
    {"execution_mode": "swarm"},
    {"execution_mode": "c", "max_total_subagents": -1},
    {"execution_mode": "c", "max_subagents": 0},
])
def test_native_studio_plan_rejects_invalid_limits(config):
    with pytest.raises(ValueError):
        native_studio_plan(config)
