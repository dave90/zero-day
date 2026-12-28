"""User-facing CLI starts only the native Codex runtime."""

from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

from zero.cli import main
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import RuntimeEvent


def test_run_defaults_to_native_orchestration(monkeypatch):
    run_command = main.commands["run"]
    options = {param.name: param for param in run_command.params}
    assert options["execution_mode"].default == "c"
    assert options["max_concurrent"].default == 100
    assert options["max_validations"].default is None
    assert (options["max_workers"].default,
            options["max_children_per_task"].default,
            options["max_task_attempts"].default) == (20, None, 5)
    assert "backend" not in options
    assert "native-run" not in main.commands
    assert "replay" not in main.commands
    calls = []
    monkeypatch.setattr("zero.cli._execute_native", calls.append)
    for mode in ("c", "a", "swarm"):
        result = CliRunner().invoke(main, [
            "run", "--execution-mode", mode, "--goal", "fixture",
            "--target-route", "http://app:80=127.0.0.1:80",
        ])
        assert result.exit_code == 0, result.output
    assert [(call.max_pentesters, call.max_validations, call.max_concurrent,
             call.lead_timeout, call.pentester_timeout, call.validator_timeout)
            for call in calls] == [
                (166, 334, 100, None, None, None),
                (0, 500, 100, None, None, None),
                (0, 500, 100, None, None, None),
            ]
    assert (calls[2].max_workers, calls[2].max_children_per_task,
            calls[2].max_task_attempts) == (20, None, 5)


def test_cli_accepts_swarm_child_limits_above_ten(monkeypatch):
    calls = []
    monkeypatch.setattr("zero.cli._execute_native", calls.append)
    for limit in (0, 11, 1000):
        result = CliRunner().invoke(main, [
            "run", "--execution-mode", "swarm", "--goal", "fixture",
            "--max-children-per-task", str(limit),
            "--target-route", "http://app:80=127.0.0.1:80",
        ])
        assert result.exit_code == 0, result.output
        assert calls[-1].max_children_per_task == limit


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


def test_cli_accepts_custom_answers_and_action_guidance(tmp_path, monkeypatch):
    from zero.runtime.command_review import OperatorGuidance
    from zero.runtime.native_cli import NativeRunReport
    from zero.runtime.native_single_flow import NativeSingleFlowResult

    received = []

    async def run(settings, *, operator):
        received.append(await settings.operator_question("pentester-1", {
            "question": "Which account?", "options": ["Reader", "Writer"],
        }))
        received.append(await operator(SimpleNamespace(tool="Bash", actor_id="pentester-1"),
                                       SimpleNamespace(reason="ambiguous action")))
        return NativeRunReport("run", tmp_path / "journal.sqlite3", "a" * 64,
                               NativeSingleFlowResult("no_candidates", "completed"))

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    result = CliRunner().invoke(main, [
        "run", "--execution-mode", "a", "--goal", "fixture",
        "--target-route", "http://app:80=127.0.0.1:80",
    ], input="Auditor account\nUse a read-only request instead\n")
    assert result.exit_code == 0, result.output
    assert "Suggested answers: Reader; Writer" in result.output
    assert received == [{"answer": "Auditor account"},
                        OperatorGuidance("Use a read-only request instead")]


def test_init_writes_native_scope_template(tmp_path, monkeypatch):
    from zero.runtime.frozen_scope import parse_scope

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["init"])
    assert result.exit_code == 0
    assert parse_scope((tmp_path / "pentest.md").read_text()).allowed


def test_interactive_follow_up_starts_new_native_run_with_prior_context(tmp_path, monkeypatch):
    calls = []

    def execute(settings):
        calls.append(settings)
        return SimpleNamespace(
            run_id=f"run-{len(calls)}", journal_path=Path(tmp_path / "missing.sqlite3"),
            result=SimpleNamespace(records=()),
        )

    monkeypatch.setattr("zero.cli._execute_native", execute)
    result = CliRunner().invoke(main, [
        "run", "--execution-mode", "a", "--goal", "First goal", "--target-route", "http://app:80=127.0.0.1:80",
        "--interactive",
    ], input="Check the other route\n/exit\n")
    assert result.exit_code == 0, result.output
    assert len(calls) == 2
    assert calls[0].goal == "First goal"
    assert calls[1].goal == "Check the other route"
    assert calls[1].run_root != calls[0].run_root
    assert calls[1].run_id is None
    assert "Previous goal: First goal" in calls[1].continuation_context


def test_interactive_orchestrator_retains_one_native_run(monkeypatch):
    calls = []
    monkeypatch.setattr("zero.cli._execute_native", calls.append)
    monkeypatch.setattr("zero.cli._follow_up_native", lambda *_: (_ for _ in ()).throw(
        AssertionError("persistent orchestrator must retain its native session"),
    ))
    result = CliRunner().invoke(main, [
        "run", "--goal", "Assess fixture", "--interactive",
        "--target-route", "http://app:80=127.0.0.1:80",
    ])
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    assert calls[0].persistent_orchestrator is True


def test_audit_reads_exact_native_run_and_filters_events(tmp_path):
    path = tmp_path / "run-1.sqlite3"
    with RuntimeJournal(path) as journal:
        for sequence, actor in enumerate(("lead", "worker", "lead"), start=1):
            journal.append_runtime(RuntimeEvent(
                session_id="session-1", run_id="run-1", event_id=f"event-{sequence}",
                sequence=sequence, actor_id=actor, turn_id="turn-1",
                kind="agent_text_end", payload={"text": f"result-{sequence}"},
            ))
    result = CliRunner().invoke(main, [
        "audit", "--journal", str(path), "--actor", "lead", "--last", "1",
    ])
    assert result.exit_code == 0, result.output
    assert "result-3" in result.output
    assert "result-1" not in result.output
    assert "result-2" not in result.output


def test_interactive_cli_sends_stdin_into_one_running_native_flow(tmp_path, monkeypatch):
    import asyncio
    import os

    from zero.cli import _execute_native
    from zero.runtime.native_cli import NativeRunSettings

    read_fd, write_fd = os.pipe()
    with os.fdopen(write_fd, "w") as writer:
        writer.write("Prioritize settings\nExplain the results\n/exit\n")
    calls = []

    async def run(settings, *, operator, plan_checkpoint=None):
        calls.append(settings)
        path = tmp_path / "host.sqlite3"
        with RuntimeJournal(path):
            await settings.on_ready("run-1", path, {"lead": "native-lead"})
            assert await asyncio.wait_for(settings.operator_messages.get(), 2) == "Prioritize settings"
            await settings.operator_reply("First goal finished")
            assert await asyncio.wait_for(settings.operator_messages.get(), 2) == "Explain the results"
            await settings.operator_reply("Same lead answered")
            await asyncio.wait_for(settings.cancel_event.wait(), 2)
        return SimpleNamespace(run_id="run-1", scope_digest="a" * 64, journal_path=path,
                               result=SimpleNamespace(records=(), outcome="cancelled", error=""))

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    with os.fdopen(read_fd) as reader:
        monkeypatch.setattr("zero.cli.sys.stdin", reader)
        _execute_native(NativeRunSettings(
            engagement_dir=tmp_path, run_root=tmp_path / "native", auth_source=tmp_path / "auth",
            image="unused", goal="Inspect fixture", execution_mode="c", target_routes=(),
            persistent_orchestrator=True,
        ))
    assert len(calls) == 1


def test_interactive_cli_suspends_message_reader_for_agent_answers(tmp_path, monkeypatch):
    import asyncio
    import os
    import select
    import threading

    from zero.cli import _execute_native
    from zero.runtime.native_cli import NativeRunSettings

    read_fd, write_fd = os.pipe()
    polling = threading.Event()
    release_poll = threading.Event()
    native_select = select.select
    first_poll = True

    def controlled_select(*args):
        nonlocal first_poll
        if first_poll:
            first_poll = False
            polling.set()
            release_poll.wait(2)
        return native_select(*args)

    def answer_prompt(_question, **_kwargs):
        ready, _, _ = native_select([read_fd], [], [], 1)
        assert ready, "the message reader consumed the agent's answer"
        return stdin.readline().strip()

    async def run(settings, *, operator, plan_checkpoint=None):
        path = tmp_path / "host.sqlite3"
        with RuntimeJournal(path):
            await settings.on_ready("run-1", path, {"lead": "native-lead"})
            assert await asyncio.to_thread(polling.wait, 1)
            answer_task = asyncio.create_task(settings.operator_question("pentester-7", {
                "question": "Which fixture account should I use?",
            }))
            # Let ask_user suspend the message reader while its select is in flight.
            await asyncio.sleep(0)
            os.write(write_fd, b"Reader account\n")
            release_poll.set()
            assert await asyncio.wait_for(answer_task, 2) == {"answer": "Reader account"}
            os.write(write_fd, b"Next scoped goal\n")
            assert await asyncio.wait_for(settings.operator_messages.get(), 2) == "Next scoped goal"
            os.write(write_fd, b"/exit\n")
            await asyncio.wait_for(settings.cancel_event.wait(), 2)
        return SimpleNamespace(run_id="run-1", scope_digest="a" * 64, journal_path=path,
                               result=SimpleNamespace(records=(), outcome="cancelled", error=""))

    monkeypatch.setattr("zero.cli.select.select", controlled_select)
    monkeypatch.setattr("zero.cli.click.prompt", answer_prompt)
    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    try:
        with os.fdopen(read_fd) as stdin:
            monkeypatch.setattr("zero.cli.sys.stdin", stdin)
            _execute_native(NativeRunSettings(
                engagement_dir=tmp_path, run_root=tmp_path / "native", auth_source=tmp_path / "auth",
                image="unused", goal="Inspect fixture", execution_mode="c", target_routes=(),
                persistent_orchestrator=True,
            ))
    finally:
        release_poll.set()
        os.close(write_fd)


def test_cli_plan_timeout_releases_stdin_for_the_next_question(tmp_path, monkeypatch):
    import asyncio
    import os
    import select
    import threading

    from zero.cli import _execute_native
    from zero.runtime.native_cli import NativeRunSettings
    from zero.runtime.native_swarm_flow import NativeSwarmResult

    read_fd, write_fd = os.pipe()
    polling = threading.Event()
    native_select = select.select

    def observe_select(*args):
        polling.set()
        return native_select(*args)

    async def run(settings, *, operator, plan_checkpoint):
        path = tmp_path / "host.sqlite3"
        with RuntimeJournal(path):
            await settings.on_ready("run-1", path, {"lead": "native-lead"})
            pending = asyncio.create_task(plan_checkpoint({
                "revision": 1, "plan": {}, "review_feedback": "Mapped",
            }))
            assert await asyncio.to_thread(polling.wait, 1)
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
            os.write(write_fd, b"Reader account\n")
            assert await asyncio.wait_for(settings.operator_question("pentester-1", {
                "question": "Which account?",
            }), 2) == {"answer": "Reader account"}
        return SimpleNamespace(run_id="run-1", scope_digest="a" * 64, journal_path=path,
                               result=NativeSwarmResult("complete", "completed", {"areas": []}))

    monkeypatch.setattr("zero.cli.select.select", observe_select)
    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    try:
        with os.fdopen(read_fd) as reader:
            monkeypatch.setattr("zero.cli.sys.stdin", reader)
            _execute_native(NativeRunSettings(
                engagement_dir=tmp_path, run_root=tmp_path / "native", auth_source=tmp_path / "auth",
                image="unused", goal="Inspect fixture", execution_mode="swarm", target_routes=(),
            ))
    finally:
        os.close(write_fd)


def test_cli_records_plan_response_before_revision_feedback(tmp_path, monkeypatch):
    import asyncio
    import os

    from zero.cli import _execute_native
    from zero.runtime.native_cli import NativeRunSettings
    from zero.runtime.native_swarm_flow import NativeSwarmResult

    read_fd, write_fd = os.pipe()

    async def run(settings, *, operator, plan_checkpoint):
        responded = asyncio.Event()
        pending = asyncio.create_task(plan_checkpoint({
            "revision": 1, "plan": {}, "review_feedback": "Mapped",
            "on_response": responded.set,
        }))
        try:
            os.write(write_fd, b"revise\n")
            await asyncio.wait_for(responded.wait(), 1)
            assert not pending.done()
            os.write(write_fd, b"Cover both roles\n")
            assert await asyncio.wait_for(pending, 1) == {
                "decision": "revise", "feedback": "Cover both roles",
            }
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        return SimpleNamespace(run_id="run-1", scope_digest="a" * 64,
                               journal_path=tmp_path / "host.sqlite3",
                               result=NativeSwarmResult("incomplete", "completed", {"areas": []}))

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    try:
        with os.fdopen(read_fd) as reader:
            monkeypatch.setattr("zero.cli.sys.stdin", reader)
            _execute_native(NativeRunSettings(
                engagement_dir=tmp_path, run_root=tmp_path / "native", auth_source=tmp_path / "auth",
                image="unused", goal="Inspect fixture", execution_mode="swarm", target_routes=(),
            ))
    finally:
        os.close(write_fd)


def test_cli_exposes_optional_seconds_for_every_role_without_turn_limits(monkeypatch):
    calls = []
    monkeypatch.setattr("zero.cli._execute_native", calls.append)
    result = CliRunner().invoke(main, [
        "run", "--goal", "Fixture", "--target-route", "http://app:80=127.0.0.1:80",
        "--lead-timeout", "120", "--pentester-timeout", "240",
        "--validator-timeout", "60", "--swarm-worker-timeout", "300",
        "--task-reviewer-timeout", "45", "--plan-reviewer-timeout", "30",
        "--review-timeout", "15",
    ])
    assert result.exit_code == 0, result.output
    settings = calls[0]
    assert (settings.lead_timeout, settings.pentester_timeout, settings.validator_timeout,
            settings.swarm_worker_timeout, settings.task_reviewer_timeout,
            settings.plan_reviewer_timeout, settings.review_timeout) == (120, 240, 60, 300, 45, 30, 15)
    help_text = CliRunner().invoke(main, ["run", "--help"]).output
    assert "max-turns" not in help_text
    assert "--turn-timeout" not in help_text
    assert "--startup-timeout" in help_text


def test_cli_reports_final_actor_elapsed_seconds(tmp_path, monkeypatch):
    from zero.runtime.protocol import HostEvent

    async def run(settings, *, operator):
        path = tmp_path / "host.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready("run-1", path, {"lead": "native-lead"})
            journal.append_host(HostEvent(
                session_id="native-lead", run_id="run-1", actor_id="lead", event_id="timer",
                origin="supervisor", kind="actor_timer", payload={
                    "role": "lead", "started_at": 1000, "finished_at": 1042,
                    "timeout_seconds": None, "timed_out": False,
                },
            ))
        return SimpleNamespace(run_id="run-1", scope_digest="a" * 64, journal_path=path,
                               result=SimpleNamespace(records=(), outcome="no_candidates", error=""))

    monkeypatch.setattr("zero.runtime.native_cli.run_native_codex", run)
    result = CliRunner().invoke(main, [
        "run", "--goal", "Fixture", "--target-route", "http://app:80=127.0.0.1:80",
    ])
    assert result.exit_code == 0, result.output
    assert "lead: 42 s / No timeout" in result.output
