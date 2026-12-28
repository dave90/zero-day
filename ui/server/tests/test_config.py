"""Studio stores only configuration used by native Codex execution."""
import shlex

import pytest
from click.testing import CliRunner

from zero.cli import main
from zero_web.config import RunConfig, SCHEMA, command_for, validate_config


def test_native_defaults_and_cli_command_match_runtime():
    cfg = RunConfig().model_dump()
    assert len(SCHEMA) == 18
    assert cfg["execution_mode"] == "c"
    assert cfg["model"] == ""
    assert cfg["native_lead_timeout"] is None
    assert cfg["native_pentester_timeout"] is None
    assert cfg["native_validator_timeout"] is None
    assert cfg["max_subagents"] == 100
    assert cfg["max_total_subagents"] == 500
    assert (cfg["native_swarm_max_workers"], cfg["native_swarm_children_per_task"],
            cfg["native_swarm_task_attempts"]) == (20, None, 5)
    args = shlex.split(command_for(cfg))
    assert args[:4] == ["uv", "run", "zero", "run"]
    assert args[args.index("--max-pentesters") + 1] == "166"
    assert args[args.index("--max-validations") + 1] == "334"
    assert args[args.index("--max-concurrent") + 1] == "100"
    assert args[args.index("--target-route") + 1] == "ORIGIN=IP:PORT"
    assert "--backend" not in args
    assert "--daybreak-blue" not in args
    assert CliRunner().invoke(main, ["run", "--help"]).exit_code == 0


@pytest.mark.parametrize("changes", [
    {"execution_mode": "b"},
    {"backend": "claude"},
    {"ralph": True},
    {"swarm_size": 2},
    {"container": False},
    {"native_lead_timeout": 0},
    {"native_pentester_timeout": -1},
    {"native_validator_timeout": True},
    {"max_subagents": 0},
    {"max_subagents": 101},
    {"max_total_subagents": 0},
    {"max_total_subagents": 501},
    {"native_swarm_children_per_task": -1},
    {"native_swarm_children_per_task": True},
    {"native_review_timeout": 0},
    {"container_image": ""},
    {"native_daybreak_blue": True},
    {"native_daybreak_blue": True, "model": "claude-opus"},
    {"files_root": "../secrets"},
    {"files_root": ".pentest"},
    {"extra": True},
])
def test_invalid_configuration_is_rejected(changes):
    with pytest.raises(ValueError):
        validate_config(changes)


@pytest.mark.parametrize("limit", [None, 0, 11, 1000])
def test_swarm_child_limit_has_no_upper_bound_and_blank_exports_as_unlimited(limit):
    cfg = validate_config({"execution_mode": "swarm", "native_swarm_children_per_task": limit})
    assert cfg["native_swarm_children_per_task"] == limit
    args = shlex.split(command_for(cfg))
    if limit is None:
        assert "--max-children-per-task" not in args
    else:
        assert args[args.index("--max-children-per-task") + 1] == str(limit)


def test_literal_goal_and_daybreak_survive_command_quoting():
    cfg = validate_config({
        "goal": "literal $(touch /tmp/nope); `echo x` 'value'",
        "model": "gpt-6-sol",
        "native_daybreak_blue": True,
        "native_lead_timeout": 3,
    })
    args = shlex.split(command_for(cfg))
    assert args[args.index("--goal") + 1] == cfg["goal"]
    assert args[args.index("--model") + 1] == "gpt-6-sol"
    assert args[args.index("--lead-timeout") + 1] == "3"
    assert "--daybreak-blue" in args


def test_all_timeouts_are_optional_and_export_only_explicit_seconds():
    defaults = validate_config({})
    keys = [field["key"] for field in SCHEMA if field["key"].endswith("_timeout")]
    assert len(keys) == 7
    assert all(defaults[key] is None for key in keys)
    assert "--lead-timeout" not in command_for(defaults)
    assert "--review-timeout" not in command_for(defaults)
    configured = validate_config({key: 120 for key in keys})
    command = shlex.split(command_for(configured))
    for field in SCHEMA:
        if field["key"] in keys:
            assert command[command.index(field["flag"]) + 1] == "120"
    cleared = validate_config({**configured, **{key: None for key in keys}})
    assert all(cleared[key] is None for key in keys)


def test_saved_turn_budgets_do_not_become_implicit_timeouts():
    cfg = validate_config({"native_lead_max_turns": 50, "llm_timeout": 900})
    assert cfg["native_lead_timeout"] is None
    assert "native_lead_max_turns" not in cfg
    assert "llm_timeout" not in cfg
