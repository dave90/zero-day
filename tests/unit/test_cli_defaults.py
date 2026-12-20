"""User-facing CLI starts only the native Codex runtime."""

from click.testing import CliRunner

from zero.cli import main


def test_run_defaults_to_native_orchestration():
    run_command = main.commands["run"]
    options = {param.name: param for param in run_command.params}
    assert options["execution_mode"].default == "c"
    assert options["max_validations"].default == 6
    assert "backend" not in options
    assert "native-run" not in main.commands
    assert "replay" not in main.commands


def test_cli_reports_native_start_failure_without_traceback(tmp_path, monkeypatch):
    from zero.runtime.native_supervisor import NativeSessionError

    async def fail_start(_settings, *, operator):
        assert operator is not None
        raise NativeSessionError("synthetic sandbox failure")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", fail_start)
    result = CliRunner().invoke(main, [
        "run", "--goal", "fixture", "--target-route", "http://app:80=127.0.0.1:80",
    ])
    assert result.exit_code != 0
    assert "synthetic sandbox failure" in result.output
    assert "Traceback" not in result.output


def test_init_writes_native_scope_template(tmp_path, monkeypatch):
    from zero.orchestrator.frozen_scope import parse_scope

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["init"])
    assert result.exit_code == 0
    assert parse_scope((tmp_path / "pentest.md").read_text()).allowed
