"""Top-level CLI for `zero`."""
from __future__ import annotations

import asyncio
import difflib
import json
import os
import select
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import replace
from pathlib import Path

import click


DEFAULT_PENTEST_MD = """\
# pentest.md

Describe the engagement, credentials, and goals here. Replace the example
origin with the exact target origin before running Zero. Add excluded origins
or use zero-scope version 2 for path restrictions.

```zero-scope
{"version": 1, "allow": ["https://example.com:443"], "exclude": []}
```

## Credentials

## Goal
"""


@click.group()
@click.version_option()
def main() -> None:
    """zero: autonomous web-app pentesting agent."""


@main.command()
@click.option("--goal", required=True, help="Goal for this Codex assessment.")
@click.option("--execution-mode", type=click.Choice(["a", "c", "swarm"]), default="c",
              show_default=True, help="Single agent, orchestrated, or opt-in swarm run.")
@click.option(
    "--engagement-dir", type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".", show_default=True, help="Directory containing the scoped pentest.md.",
)
@click.option(
    "--run-root", type=click.Path(file_okay=False, path_type=Path),
    help="Fresh private host path for actor containers and evidence. Created automatically.",
)
@click.option(
    "--target-route", multiple=True, required=True, metavar="ORIGIN=IP:PORT",
    help="Pinned host dial address for each allowed origin in zero-scope. Repeat per origin.",
)
@click.option(
    "--auth-source", type=click.Path(dir_okay=False, path_type=Path),
    default=lambda: Path.home() / ".codex" / "auth.json",
    help="Existing Codex login file on the host.",
)
@click.option("--image", default="zero-sandbox:latest", show_default=True)
@click.option("--model", default=None,
              help="Codex model for native actors and the Command Validator.")
@click.option("--daybreak-blue", is_flag=True,
              help="Use Daybreak Blue on every native Codex and Command Validator turn.")
@click.option("--max-pentesters", type=click.IntRange(0, 500), default=None,
              help="Maximum lead-dispatched pentesters in mode c. Default 166.")
@click.option("--max-concurrent", type=click.IntRange(1, 100), default=100, show_default=True,
              help="Maximum concurrent native actors in mode c.")
@click.option("--max-validations", type=click.IntRange(1, 500), default=None,
              help="Maximum Finding Validators. Default 334 in mode c, 500 otherwise.")
@click.option("--lead-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Seconds allowed for the lead; the orchestrator pauses while waiting. Omit for no timeout.")
@click.option("--pentester-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Elapsed seconds per pentester; omitted means no timeout.")
@click.option("--validator-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Elapsed seconds per Finding Validator; omitted means no timeout.")
@click.option("--task-reviewer-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Elapsed seconds per Swarm Task Reviewer; omitted means no timeout.")
@click.option("--plan-reviewer-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Elapsed seconds per Swarm planning reviewer; omitted means no timeout.")
@click.option("--max-workers", type=click.IntRange(1, 100), default=20, show_default=True,
              help="Maximum concurrent Swarm worker orchestrators.")
@click.option("--max-children-per-task", type=click.IntRange(min=0), default=None,
              help="Optional Pentester child limit per Swarm task. Omit for no per-task limit; 0 disables children.")
@click.option("--max-task-attempts", type=click.IntRange(1, 20), default=5,
              show_default=True, help="Maximum worker attempts per Swarm task.")
@click.option("--swarm-worker-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Elapsed seconds per Swarm worker; omitted means no timeout.")
@click.option("--startup-timeout", "actor_timeout", type=click.FloatRange(min=1), default=60,
              show_default=True, help="Container startup timeout in seconds.")
@click.option("--review-timeout", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Seconds per Command Validator review; omitted means no timeout.")
@click.option("--interactive", is_flag=True,
              help="Keep the orchestrator available for messages and follow-up goals.")
def run(goal: str, execution_mode: str, engagement_dir: Path, run_root: Path | None,
        target_route: tuple[str, ...], auth_source: Path, image: str,
        model: str | None, daybreak_blue: bool,
        max_pentesters: int | None, max_concurrent: int, max_validations: int | None,
        lead_timeout: float | None, pentester_timeout: float | None, validator_timeout: float | None,
        task_reviewer_timeout: float | None, plan_reviewer_timeout: float | None,
        max_workers: int, max_children_per_task: int | None, max_task_attempts: int,
        swarm_worker_timeout: float | None,
        actor_timeout: float, review_timeout: float | None, interactive: bool) -> None:
    """Run Codex lead, pentesters, and independent validators inside Kali.

    Scope uses a zero-scope block in pentest.md. Target routes must pin every
    allowed origin to a host-reachable IP and port.
    """
    from zero.runtime.native_cli import (
        DAYBREAK_BLUE_MODEL, NativeRunSettings, split_specialist_budget,
    )

    default_pentesters, default_validations = split_specialist_budget(500)

    settings = NativeRunSettings(
        engagement_dir=engagement_dir,
        run_root=run_root or Path(tempfile.gettempdir()) / f"zero-run-{uuid.uuid4().hex}",
        auth_source=auth_source,
        image=image, goal=goal, target_routes=target_route,
        model=(model or DAYBREAK_BLUE_MODEL) if daybreak_blue else model,
        cyber_access_program="daybreakBlue" if daybreak_blue else None,
        execution_mode=execution_mode,
        max_pentesters=(max_pentesters if max_pentesters is not None else
                        default_pentesters if execution_mode == "c" else 0),
        max_concurrent=max_concurrent,
        max_validations=(max_validations if max_validations is not None else
                         default_validations if execution_mode == "c" else 500),
        lead_timeout=lead_timeout,
        pentester_timeout=pentester_timeout,
        validator_timeout=validator_timeout, actor_timeout=actor_timeout,
        review_timeout=review_timeout,
        task_reviewer_timeout=task_reviewer_timeout, plan_reviewer_timeout=plan_reviewer_timeout,
        max_workers=max_workers, max_children_per_task=max_children_per_task,
        max_task_attempts=max_task_attempts,
        swarm_worker_timeout=swarm_worker_timeout,
        persistent_orchestrator=interactive and execution_mode == "c",
    )
    report = _execute_native(settings)
    if interactive and execution_mode != "c":
        _follow_up_native(settings, report)


def _follow_up_native(settings, report) -> None:
    from zero.runtime.native_continuation import continuation_context, findings_readout_request

    while True:
        try:
            goal = click.prompt("Next goal (/exit to finish)", type=str).strip()
        except (click.Abort, EOFError):
            return
        if goal == "/exit":
            return
        if goal == "/audit":
            _print_native_audit(report.journal_path, last=20)
            continue
        if not goal:
            continue
        files = []
        root = settings.engagement_dir / ".pentest" / "findings"
        for record in report.result.records:
            verdict = record.validation.verdict if record.validation else "pending"
            relative = f"{verdict}/{record.id}.md"
            path = root / relative
            if (path.is_file() and not path.is_symlink()
                    and path.resolve().is_relative_to(root.resolve())):
                files.append({"path": relative, "content": path.read_text(encoding="utf-8")})
        context = continuation_context(
            report.journal_path, report.run_id, settings.goal,
            include_conclusions=not files,
        )
        settings = replace(
            settings, goal=goal,
            run_root=Path(tempfile.gettempdir()) / f"zero-run-{uuid.uuid4().hex}",
            run_id=None, resume_journal_path=None, continuation_context=context,
            findings_readout=bool(files) and findings_readout_request(goal),
            prior_findings=tuple(files),
        )
        report = _execute_native(settings)


def _execute_native(settings):
    from zero.runtime.command_review import OperatorAnswer, OperatorGuidance
    from zero.runtime.frozen_scope import ScopeError
    from zero.runtime.native_cli import NativeCLIError, run_native_codex
    from zero.runtime.native_supervisor import NativeSessionError

    terminal_lock = threading.Lock()
    terminal_stop = threading.Event()
    terminal_prompt = threading.Event()
    pending_prompts = 0
    terminal_thread: threading.Thread | None = None
    loop: asyncio.AbstractEventLoop | None = None
    operator_messages: asyncio.Queue[str] = asyncio.Queue(maxsize=20)
    cancel_event = asyncio.Event()
    monitor_stop = asyncio.Event()
    monitor_task: asyncio.Task | None = None

    async def prompt_operator(prompt):
        nonlocal pending_prompts
        pending_prompts += 1
        terminal_prompt.set()
        try:
            return await asyncio.to_thread(prompt)
        finally:
            pending_prompts -= 1
            if not pending_prompts:
                terminal_prompt.clear()

    def queue_message(message: str) -> None:
        if settings.persistent_orchestrator and message == "/exit":
            cancel_event.set()
            return
        try:
            operator_messages.put_nowait(message)
        except asyncio.QueueFull:
            click.echo("Operator message queue is full; try again shortly.")

    def read_operator_messages() -> None:
        assert loop is not None
        while not terminal_stop.is_set():
            if terminal_prompt.is_set():
                terminal_stop.wait(0.05)
                continue
            with terminal_lock:
                if terminal_prompt.is_set():
                    continue
                readable, _, _ = select.select([sys.stdin], [], [], 0.2)
                if terminal_prompt.is_set():
                    continue
                line = sys.stdin.readline() if readable else ""
            if readable and not line:
                if settings.persistent_orchestrator:
                    loop.call_soon_threadsafe(cancel_event.set)
                return
            if line.strip():
                try:
                    loop.call_soon_threadsafe(queue_message, line.strip())
                except RuntimeError:
                    return

    def start_operator_messages() -> None:
        nonlocal terminal_thread
        if terminal_thread is None and (sys.stdin.isatty() or settings.persistent_orchestrator):
            click.echo("Type a message to the lead, then Enter; /exit ends the session."
                       if settings.persistent_orchestrator else
                       "Swarm is running. Type /status or a message to the lead, then Enter.")
            terminal_thread = threading.Thread(target=read_operator_messages, daemon=True)
            terminal_thread.start()

    def prompt_answer(question: str, *, default: str | None = None) -> str:
        def validate(value: str) -> str:
            if not value.strip() or len(value) > 8000:
                raise click.BadParameter("Enter nonempty text up to 8,000 characters")
            return value

        return click.prompt(question, default=default, value_proc=validate)

    async def ask_ambiguous(proposal, verdict) -> OperatorAnswer:
        question = (f"Ambiguous {proposal.tool} action by {proposal.actor_id}: "
                    f"{verdict.reason}. Approve this one action?")
        def prompt() -> OperatorAnswer:
            with terminal_lock:
                answer = prompt_answer(question + " [yes/no, or type guidance]", default="no")
                if answer.strip().lower() in {"y", "yes"}:
                    return True
                if answer.strip().lower() in {"n", "no"}:
                    return False
                return OperatorGuidance(answer)

        return await prompt_operator(prompt)

    async def ask_agent_question(actor_id: str, arguments: dict) -> dict:
        def prompt() -> dict:
            with terminal_lock:
                choices = arguments.get("options")
                if choices:
                    click.echo("Suggested answers: " + "; ".join(choices))
                answer = prompt_answer(f"{actor_id}: {arguments['question']}")
                return {"answer": answer}
        return await prompt_operator(prompt)

    async def plan_checkpoint(request: dict) -> dict[str, str]:
        prompt_stop = threading.Event()

        def record_response() -> None:
            on_response = request.get("on_response")
            if on_response is not None:
                loop.call_soon_threadsafe(on_response)

        def read_answer(question: str) -> str | None:
            click.echo(question, nl=False)
            try:
                input_fd = sys.stdin.fileno()
            except (AttributeError, OSError):
                # Click also supports in-memory input streams without an OS fd.
                answer = sys.stdin.readline()
                if answer:
                    record_response()
                    return answer.strip()
                prompt_stop.wait()
                return None
            line = bytearray()
            # The host can approve this revision while stdin is idle. Polling
            # releases the terminal lock when its checkpoint is cancelled.
            while not prompt_stop.is_set() and not terminal_stop.is_set():
                readable, _, _ = select.select([sys.stdin], [], [], 0.2)
                if prompt_stop.is_set() or terminal_stop.is_set():
                    return None
                if readable:
                    char = os.read(input_fd, 1)
                    if not char:
                        # An unattended CLI still receives the host's deadline.
                        prompt_stop.wait()
                        return None
                    if char == b"\n":
                        record_response()
                        return line.decode(sys.stdin.encoding or "utf-8", errors="replace").strip()
                    line.extend(char)
            return None

        def prompt() -> dict[str, str]:
            with terminal_lock:
                plan = json.dumps(request["plan"], indent=2, ensure_ascii=False)
                previous = request.get("previous_plan")
                click.echo(f"\nSwarm plan revision {request['revision']}")
                click.echo(f"Planning review: {request['review_feedback']}")
                if previous:
                    prior = json.dumps(previous, indent=2, ensure_ascii=False)
                    diff = "\n".join(difflib.unified_diff(
                        prior.splitlines(), plan.splitlines(),
                        fromfile="approved plan", tofile="proposed revision", lineterm="",
                    ))
                    click.echo(diff or "No structural changes")
                else:
                    click.echo(plan)
                click.echo("This revision automatically approves after 5 minutes without a response.")
                decision = read_answer("Plan decision [approve/revise/abort] (revise): ")
                if decision == "":
                    decision = "revise"
                while decision not in {None, "approve", "revise", "abort"}:
                    decision = read_answer("Enter approve, revise, or abort: ")
                if decision is None:
                    return {"decision": "abort", "feedback": "Plan prompt closed"}
                feedback = ""
                if decision == "revise":
                    feedback = read_answer("Revision feedback: ")
                    while feedback == "":
                        feedback = read_answer("Enter nonempty revision feedback: ")
                    if feedback is None:
                        return {"decision": "abort", "feedback": "Plan prompt closed"}
                return {"decision": decision, "feedback": feedback}

        try:
            answer = await prompt_operator(prompt)
        finally:
            prompt_stop.set()
        if answer["decision"] == "approve":
            start_operator_messages()
        return answer

    async def on_reply(message: str) -> None:
        click.echo(f"Lead: {message}")

    async def monitor_board(run_id: str, path: Path) -> None:
        from zero.runtime.journal import RuntimeJournal
        from zero.runtime.native_swarm_board import board_state_from_event

        cursor = 0
        state = None
        timers = {}
        last_display = 0.0
        with RuntimeJournal(path) as journal:
            if settings.resume_journal_path is not None:
                previous = journal.events_after(f"board-{run_id}")
                if previous:
                    cursor = previous[-1]["position"]
                    for row in previous:
                        state = board_state_from_event(row["event"]["payload"], state)
                    closed = sum(task["status"] == "closed" for task in state["tasks"].values())
                    click.echo(f"Recovered board: {closed}/{len(state['tasks'])} tasks closed")
            while True:
                for row in journal.events_for_run_after(run_id, cursor):
                    cursor = row["position"]
                    event = row["event"]
                    if row["origin"] == "supervisor" and event["kind"] == "actor_timer":
                        timers[event["actor_id"]] = event["payload"]
                        if event["payload"]["finished_at"] is not None:
                            click.echo(_actor_timer_text(event["actor_id"], event["payload"]))
                    if row["origin"] != "swarm_board" or event["kind"] != "board_snapshot":
                        continue
                    state = board_state_from_event(event["payload"], state)
                    detail = event["payload"].get("detail", {})
                    if event["payload"]["operation"] == "plan_approved":
                        start_operator_messages()
                    closed = sum(task["status"] == "closed" for task in state["tasks"].values())
                    click.echo(f"Board: {event['payload']['operation']} "
                               f"{detail.get('task_id', detail.get('epic_id', ''))} "
                               f"· {closed}/{len(state['tasks'])} tasks closed")
                now = time.time()
                if sys.stdout.isatty() and now - last_display >= 1:
                    active = [_actor_timer_text(actor_id, timer) for actor_id, timer in timers.items()
                              if timer["finished_at"] is None]
                    if active:
                        click.echo("\r\033[K" + " | ".join(active), nl=False)
                    last_display = now
                if monitor_stop.is_set():
                    if sys.stdout.isatty() and timers:
                        click.echo()
                    return
                try:
                    await asyncio.wait_for(monitor_stop.wait(), 0.25)
                except TimeoutError:
                    pass

    async def on_ready(run_id: str, path: Path, _actors: dict[str, str]) -> None:
        nonlocal monitor_task
        monitor_task = asyncio.create_task(monitor_board(run_id, path))
        if settings.resume_journal_path is not None or settings.persistent_orchestrator:
            start_operator_messages()

    async def run_swarm():
        nonlocal loop
        loop = asyncio.get_running_loop()
        configured = replace(settings, on_ready=on_ready, operator_messages=operator_messages,
                             operator_reply=on_reply, operator_question=ask_agent_question,
                             cancel_event=cancel_event)
        try:
            options = {"operator": ask_ambiguous}
            if settings.execution_mode == "swarm":
                options["plan_checkpoint"] = plan_checkpoint
            return await run_native_codex(configured, **options)
        finally:
            monitor_stop.set()
            if monitor_task is not None:
                await monitor_task
            terminal_stop.set()
            if terminal_thread is not None:
                terminal_thread.join(timeout=1)

    try:
        report = asyncio.run(run_swarm())
    except (NativeCLIError, NativeSessionError, ScopeError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Run: {report.run_id}")
    click.echo(f"Scope SHA-256: {report.scope_digest}")
    click.echo(f"Host journal: {report.journal_path}")
    click.echo(f"Execution mode: {settings.execution_mode}")
    click.echo(f"Outcome: {report.result.outcome}")
    if settings.execution_mode == "swarm":
        for area in report.result.board["areas"]:
            click.echo(f"Area: {area['title']} · {area['closed_tasks']} closed · "
                       f"{area['incomplete_tasks']} incomplete · {area['untested_tasks']} untested")
            for task in area["tasks"]:
                click.echo(f"  Task: {task['id']} {task['status']} "
                           f"{task['blocker'] or ''}".rstrip())
    for turn in getattr(report.result, "pentesters", ()):
        click.echo(f"Pentester: {turn.actor_id} {turn.status} {turn.coverage}")
    for record in report.result.records:
        verdict = record.validation.verdict if record.validation is not None else "pending"
        click.echo(f"Finding: {record.id} {verdict} {record.finding.title}")
    if getattr(report.result, "summary", ""):
        click.echo(f"Lead report:\n{report.result.summary}")
    if report.result.error and report.result.outcome != "failed":
        click.echo(f"Warning: {report.result.error}")
    if report.result.outcome == "failed":
        raise click.ClickException(report.result.error or "native run failed")
    return report


def _actor_timer_text(actor_id: str, timer: dict) -> str:
    elapsed = timer.get("elapsed_seconds")
    if elapsed is None:
        elapsed = (timer["finished_at"] or time.time()) - timer["started_at"]
    elif timer["finished_at"] is None and not timer.get("paused"):
        elapsed += max(0, time.time() - timer["observed_at"])
    elapsed = int(max(0, elapsed))
    limit = timer["timeout_seconds"]
    budget = "No timeout" if limit is None else f"{limit:g} s"
    status = " · timed out" if timer["timed_out"] else ""
    if timer.get("paused"):
        status += " · waiting"
    return f"{actor_id}: {elapsed} s / {budget}{status}"


def _print_native_audit(journal_path: Path, *, last: int,
                        actor: str = "", kind: str = "") -> None:
    if journal_path.is_symlink() or not journal_path.is_file():
        raise click.ClickException("Native host journal is missing or redirected")
    try:
        db = sqlite3.connect(f"{journal_path.resolve().as_uri()}?mode=ro",
                             uri=True, timeout=2)
        try:
            rows = []
            for position, origin, body in db.execute(
                "SELECT position, origin, body FROM events WHERE run_id=? "
                "ORDER BY position DESC", (journal_path.stem,),
            ):
                event = json.loads(body)
                if actor and event.get("actor_id") != actor:
                    continue
                if kind and event.get("kind") != kind:
                    continue
                rows.append({"position": position, "origin": origin, **event})
                if len(rows) >= last:
                    break
        finally:
            db.close()
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise click.ClickException(f"Cannot read native audit journal: {exc}") from exc
    for row in reversed(rows):
        click.echo(json.dumps(row, ensure_ascii=False))


@main.command()
@click.option("--journal", "journal_path", required=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Host SQLite journal from a native run.")
@click.option("--last", type=click.IntRange(1, 1000), default=100, show_default=True,
              help="Maximum recent matching events to print.")
@click.option("--actor", default="", help="Exact actor ID filter.")
@click.option("--kind", default="", help="Exact event kind filter.")
def audit(journal_path: Path, last: int, actor: str, kind: str) -> None:
    """Read committed native audit events without starting actors."""
    _print_native_audit(journal_path, last=last, actor=actor, kind=kind)


@main.command()
@click.option("--journal", "journal_path", required=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Host journal from an interrupted native Swarm run.")
@click.option("--run-root", type=click.Path(file_okay=False, path_type=Path),
              help="Fresh private host path for resumed actors. Created automatically.")
@click.option("--auth-source", type=click.Path(dir_okay=False, path_type=Path),
              default=lambda: Path.home() / ".codex" / "auth.json",
              help="Existing Codex login file on the host.")
def resume(journal_path: Path, run_root: Path | None, auth_source: Path) -> None:
    """Resume an interrupted Swarm board with fresh, isolated Kali actors."""
    from zero.runtime.native_cli import NativeRunSettings, read_swarm_manifest

    try:
        saved = read_swarm_manifest(journal_path)
        settings = NativeRunSettings(
            engagement_dir=Path(saved["engagement_dir"]),
            run_root=run_root or Path(tempfile.gettempdir()) / f"zero-resume-{uuid.uuid4().hex}",
            auth_source=auth_source, image=saved["image"], goal=saved["goal"],
            target_routes=tuple(saved["target_routes"]), model=saved["model"],
            cyber_access_program=saved["cyber_access_program"],
            execution_mode="swarm", run_id=saved["run_id"],
            resume_journal_path=journal_path,
            continuation_context=saved.get("continuation_context", ""),
            **{key: saved[key] for key in (
                "max_pentesters", "max_concurrent", "max_validations",
                "lead_timeout", "pentester_timeout", "validator_timeout",
                "max_workers", "max_children_per_task", "max_task_attempts",
                "swarm_worker_timeout", "task_reviewer_timeout",
                "plan_reviewer_timeout", "actor_timeout",
                "review_timeout",
            ) if key in saved},
        )
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise click.ClickException(f"Invalid Swarm resume manifest: {exc}") from exc
    _execute_native(settings)


@main.command()
@click.option("--journal", "journal_path", required=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Host journal from a native Swarm run.")
@click.option("--task", "task_id", help="Show one task's dossier and transition history.")
def board(journal_path: Path, task_id: str | None) -> None:
    """Read the latest native Swarm board without starting actors."""
    from zero.runtime.journal import RuntimeJournal
    from zero.runtime.native_cli import read_swarm_manifest
    from zero.runtime.native_swarm_board import (
        NativeSwarmBoard, SwarmBoardError, board_report,
    )

    try:
        manifest = read_swarm_manifest(journal_path)
        run_id = str(manifest["run_id"])
        with RuntimeJournal(journal_path) as journal:
            state = NativeSwarmBoard(
                journal, run_id, str(manifest["scope_digest"]),
            ).snapshot()
            if task_id is None:
                report = (board_report(state) if state["plan"] is not None else {
                    "run_id": run_id, "phase": state["phase"],
                    "revision": state["revision"], "pending_plan": state["pending_plan"],
                    "plan_review": state["plan_review"],
                })
            else:
                task = state["tasks"].get(task_id) or state["retired_tasks"].get(task_id)
                if task is None:
                    raise click.ClickException(f"Unknown Swarm task: {task_id}")
                history = [
                    {"position": row["position"],
                     "operation": row["event"]["payload"]["operation"],
                     "detail": row["event"]["payload"].get("detail", {})}
                    for row in journal.events_after(f"board-{run_id}")
                    if row["event"]["payload"].get("detail", {}).get("task_id") == task_id
                ]
                report = {"task": task, "history": history}
        click.echo(json.dumps(report, indent=2, ensure_ascii=False))
    except (OSError, ValueError, SwarmBoardError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
def init() -> None:
    """Scaffold ./pentest.md and ./.pentest/ in the current directory."""
    cwd = Path.cwd()
    pentest_md = cwd / "pentest.md"
    if pentest_md.exists():
        click.echo(f"{pentest_md} already exists; leaving it alone.")
    else:
        pentest_md.write_text(DEFAULT_PENTEST_MD, encoding="utf-8")
        click.echo(f"wrote {pentest_md}")

    pdir = cwd / ".pentest"
    for sub in ("findings/confirmed", "findings/rejected", "findings/pending"):
        (pdir / sub).mkdir(parents=True, exist_ok=True)
    click.echo(f"scaffolded {pdir}/")

@main.command()
@click.confirmation_option(prompt="Delete ./.pentest/ ?")
def reset() -> None:
    """Remove ./.pentest/ in the current directory."""
    import shutil

    pdir = Path.cwd() / ".pentest"
    if pdir.exists():
        shutil.rmtree(pdir)
        click.echo(f"removed {pdir}")
    else:
        click.echo(f"{pdir} does not exist")


if __name__ == "__main__":
    main()
