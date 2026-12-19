"""User-facing CLI defaults that must stay aligned with production config."""

from zero.cli import main


def test_run_backend_defaults_to_codex():
    run_command = main.commands["run"]
    backend_option = next(param for param in run_command.params if param.name == "backend")

    assert backend_option.default == "codex"


def test_cli_reports_sandbox_start_failure_without_traceback(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from zero.container.manager import ContainerError
    from zero.orchestrator.orchestrator import Orchestrator

    async def fail_start(_self):
        raise ContainerError("synthetic sandbox failure")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Orchestrator, "run_interactive", fail_start)
    result = CliRunner().invoke(main, ["run", "--goal", "fixture", "--backend", "codex"])
    assert result.exit_code != 0
    assert "synthetic sandbox failure" in result.output
    assert "Traceback" not in result.output
