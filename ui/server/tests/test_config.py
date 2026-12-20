"""Studio stores only configuration used by native Codex execution."""
import shlex

import pytest
from click.testing import CliRunner

from zero.cli import main
from zero_web.config import RunConfig, SCHEMA, command_for, validate_config


def test_native_defaults_and_cli_command_match_runtime():
    cfg = RunConfig().model_dump()
    assert len(SCHEMA) == 12
    assert cfg["execution_mode"] == "c"
    assert cfg["model"] == ""
    assert cfg["max_subagents"] == 3
    assert cfg["max_total_subagents"] == 9
    args = shlex.split(command_for(cfg))
    assert args[:4] == ["uv", "run", "zero", "run"]
    assert args[args.index("--max-pentesters") + 1] == "3"
    assert args[args.index("--max-validations") + 1] == "6"
    assert args[args.index("--max-concurrent") + 1] == "3"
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
    {"native_lead_max_turns": 0},
    {"native_pentester_max_turns": 101},
    {"native_validator_max_turns": True},
    {"max_subagents": 0},
    {"max_subagents": 4},
    {"max_total_subagents": 0},
    {"max_total_subagents": 10},
    {"llm_timeout": 0},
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


def test_literal_goal_and_daybreak_survive_command_quoting():
    cfg = validate_config({
        "goal": "literal $(touch /tmp/nope); `echo x` 'value'",
        "model": "gpt-6-sol",
        "native_daybreak_blue": True,
        "native_lead_max_turns": 3,
    })
    args = shlex.split(command_for(cfg))
    assert args[args.index("--goal") + 1] == cfg["goal"]
    assert args[args.index("--model") + 1] == "gpt-6-sol"
    assert args[args.index("--lead-max-turns") + 1] == "3"
    assert "--daybreak-blue" in args
