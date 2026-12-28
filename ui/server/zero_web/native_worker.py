"""Codex native worker using Studio's versioned child-process IPC."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

from zero.runtime.codex_model import codex_model
from zero.runtime.ownership import WorkspaceOwnership
from zero.runtime.command_review import (
    OPERATOR_REVIEW_TIMEOUT_SECONDS, ActionProposal, OperatorAnswer, OperatorGuidance,
    ReviewVerdict,
)
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_cli import NativeRunSettings, run_native_codex
from zero_web.native_plan import native_studio_plan
from zero_web.stdio import CommandReader


PROTOCOL = sys.stdout
sys.stdout = sys.stderr


def send(data: dict) -> None:
    PROTOCOL.write(json.dumps({"version": 1, **data}, default=str) + "\n")
    PROTOCOL.flush()


async def main() -> int:
    reader = CommandReader(sys.stdin.fileno())
    first = json.loads(await reader.readline())
    if first.get("version") != 1 or first.get("action") != "init":
        raise ValueError("Expected versioned native initialization")
    cfg = first["config"]
    run_id = first["run_id"]
    run_root = Path(first["native_run_root"])
    run_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent_pid = int(os.environ.get("ZERO_STUDIO_PARENT_PID", str(os.getppid())))
    if os.getppid() != parent_pid:
        raise RuntimeError("Native Studio supervisor exited before worker startup")
    cancel = asyncio.Event()
    bound = asyncio.Event()
    journal_path: Path | None = None
    actor_sessions: dict[str, str] = {}
    acknowledged = False
    operator_questions: dict[str, tuple[str, asyncio.Future[OperatorAnswer]]] = {}
    agent_questions: dict[str, tuple[str, asyncio.Future[dict]]] = {}
    plan_questions: dict[str, tuple[int, asyncio.Future[dict[str, str]]]] = {}
    operator_messages: asyncio.Queue[str] = asyncio.Queue(maxsize=20)
    reply_position = 0

    async def operator_reply(text: str) -> None:
        nonlocal reply_position
        # Provider answers are already streamed from the durable lead journal.
        # A host-only finalize summary still needs an explicit conversation entry.
        if plan.execution_mode == "c" and journal_path is not None:
            with RuntimeJournal(journal_path) as journal:
                rows = journal.events_after(actor_sessions["lead"], reply_position)
                if rows:
                    reply_position = rows[-1]["position"]
                if any(row["origin"] == "runtime" and
                       row["event"]["kind"] == "agent_text_end" and
                       row["event"]["payload"].get("text") == text for row in rows):
                    return
        message_id = uuid.uuid4().hex
        send({"type": "event", "run_id": run_id, "message_id": message_id,
              "payload": {"kind": "agent_text_delta", "actor_id": "lead", "text": text}})
        send({"type": "event", "run_id": run_id, "message_id": message_id,
              "payload": {"kind": "agent_text_end", "actor_id": "lead"}})

    async def on_ready(actual_run_id: str, path: Path, actors: dict[str, str]) -> None:
        nonlocal journal_path, actor_sessions
        if actual_run_id != run_id or "lead" not in actors:
            raise ValueError("Native runner returned a mismatched Studio binding")
        journal_path = path
        actor_sessions = actors
        send({"type": "native_binding", "run_id": run_id,
              "journal_path": str(path), "actors": actors})
        bound.set()

    async def ask_operator(proposal: ActionProposal, verdict: ReviewVerdict) -> OperatorAnswer:
        """Bind one ambiguous reviewed call to one short-lived Studio answer."""
        if cancel.is_set():
            return False
        request_id = uuid.uuid4().hex
        reply: asyncio.Future[OperatorAnswer] = asyncio.get_running_loop().create_future()
        operator_questions[request_id] = (proposal.call_id, reply)
        send({"type": "event", "run_id": run_id, "payload": {
            "kind": "ask_user", "ask_id": request_id, "actor_id": proposal.actor_id,
            "question": "This action needs operator review. "
                        "Approve only the exact action shown below?",
            "options": ["Deny action", "Approve this action"], "free_form": True,
            "blocking": True, "tool": proposal.tool, "args": proposal.arguments,
            "call_id": proposal.call_id, "cwd": proposal.cwd,
            "scope_digest": proposal.scope_digest, "reason": verdict.reason,
            "execution_location": "container",
            "expires_at": time.time() + OPERATOR_REVIEW_TIMEOUT_SECONDS,
        }})
        try:
            return await reply
        finally:
            operator_questions.pop(request_id, None)
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "interaction_resolved", "request_id": request_id,
            }})

    async def review_plan(request: dict) -> dict[str, str]:
        if cancel.is_set():
            return {"decision": "abort", "feedback": "Run cancelled"}
        request_id = uuid.uuid4().hex
        revision = request["revision"]
        reply: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()
        plan_questions[request_id] = (revision, reply)
        send({"type": "event", "run_id": run_id, "payload": {
            "kind": "plan_checkpoint", "request_id": request_id,
            "actor_id": "lead", "revision": revision,
            "plan": request["plan"], "previous_plan": request["previous_plan"],
            "review_feedback": request["review_feedback"],
            "expires_at": request.get("expires_at"),
        }})
        try:
            return await reply
        finally:
            plan_questions.pop(request_id, None)
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "interaction_resolved", "request_id": request_id,
            }})

    async def ask_agent_question(actor_id: str, arguments: dict) -> dict:
        if cancel.is_set():
            return {"cancelled": True}
        request_id = uuid.uuid4().hex
        options = arguments.get("options", [])
        reply = asyncio.get_running_loop().create_future()
        agent_questions[request_id] = (actor_id, reply)
        send({"type": "event", "run_id": run_id, "payload": {
            "kind": "ask_user", "ask_id": request_id, "actor_id": actor_id,
            "question": arguments["question"], "options": options,
            "free_form": True, "blocking": True,
        }})
        try:
            return await reply
        finally:
            agent_questions.pop(request_id, None)
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "interaction_resolved", "request_id": request_id,
            }})

    def deny_pending_questions() -> None:
        for _actor_id, reply in agent_questions.values():
            if not reply.done():
                reply.set_result({"cancelled": True})
        for _call_id, reply in operator_questions.values():
            if not reply.done():
                reply.set_result(False)
        for _revision, reply in plan_questions.values():
            if not reply.done():
                reply.set_result({"decision": "abort", "feedback": "Run cancelled"})

    async def watch_parent() -> None:
        while not cancel.is_set():
            if os.getppid() != parent_pid:
                cancel.set()
                deny_pending_questions()
                return
            await asyncio.sleep(0.25)

    async def commands() -> None:
        try:
            while line := await reader.readline():
                req: dict = {}
                try:
                    req = json.loads(line)
                    if req.get("version") != 1:
                        raise ValueError("Unsupported worker protocol")
                    action = req.get("action")
                    if action in {"cancel", "close"}:
                        cancel.set()
                        deny_pending_questions()
                        result = {"cancelled": True} if action == "cancel" else {}
                    elif action == "answer":
                        body = req.get("body")
                        if not isinstance(body, dict):
                            raise ValueError("Native operator answer is malformed")
                        answer = body.get("answer")
                        custom = body.get("custom", False)
                        if (not isinstance(answer, str) or not answer.strip()
                                or len(answer) > 8000 or type(custom) is not bool):
                            raise ValueError("Native operator answer is invalid")
                        request_id = body.get("request_id")
                        agent_question = agent_questions.get(request_id)
                        if agent_question is not None:
                            actor_id, reply = agent_question
                            if reply.done() or body.get("actor_id") != actor_id:
                                raise ValueError("Native agent question answer is invalid")
                            reply.set_result({"answer": answer})
                            send({"type": "ack", "command_id": req["command_id"],
                                  "result": {"answered": True}})
                            continue
                        pending = operator_questions.get(request_id)
                        if (pending is None or pending[1].done()
                                or body.get("call_id") != pending[0]):
                            raise ValueError("Native operator question expired or answer is invalid")
                        pending[1].set_result(
                            OperatorGuidance(answer) if custom or answer not in {
                                "Deny action", "Approve this action",
                            } else answer == "Approve this action"
                        )
                        result = {"answered": True}
                    elif action == "plan":
                        body = req.get("body")
                        if not isinstance(body, dict):
                            raise ValueError("Native plan answer is malformed")
                        pending_plan = plan_questions.get(body.get("request_id"))
                        if (pending_plan is None or pending_plan[1].done()
                                or body.get("revision") != pending_plan[0]
                                or body.get("decision") not in {"approve", "revise", "abort"}
                                or not isinstance(body.get("feedback", ""), str)
                                or (body["decision"] == "revise"
                                    and not body.get("feedback", "").strip())):
                            raise ValueError("Native plan checkpoint expired or answer is invalid")
                        pending_plan[1].set_result({
                            "decision": body["decision"],
                            "feedback": body.get("feedback", ""),
                        })
                        result = {"answered": True}
                    elif action == "message":
                        body = req.get("body")
                        if (plan.execution_mode not in {"c", "swarm"} or cancel.is_set()
                                or not isinstance(body, dict) or body.get("run_id") != run_id
                                or not isinstance(body.get("text"), str)
                                or not body["text"].strip() or len(body["text"]) > 8000
                                or not isinstance(body.get("message_id"), str)
                                or re.fullmatch(r"[0-9a-f]{32}", body["message_id"]) is None
                                or operator_messages.full()):
                            raise ValueError("Native message is invalid or the run ended")
                        operator_messages.put_nowait(body["text"].strip())
                        send({"type": "event", "run_id": run_id,
                              "message_id": body["message_id"], "payload": {
                                  "kind": "user_text", "actor_id": "operator",
                                  "text": body["text"].strip(),
                              }})
                        result = {"outcome": "queued"}
                    else:
                        raise ValueError("Unsupported native session command")
                    send({"type": "ack", "command_id": req["command_id"], "result": result})
                except Exception as exc:
                    send({"type": "ack", "command_id": req.get("command_id", ""),
                          "error": str(exc)})
        finally:
            # The service disappeared. Cancel the model and tear down Docker actors.
            cancel.set()
            deny_pending_questions()

    plan = native_studio_plan(cfg)
    resume_message = first.get("resume_message", "")
    if not isinstance(resume_message, str) or len(resume_message) > 8000:
        raise ValueError("Native resume message is invalid")
    if resume_message.strip():
        if plan.execution_mode != "swarm" or not first.get("resume_journal_path"):
            raise ValueError("Resume guidance requires a saved Swarm board")
        send({"type": "event", "run_id": run_id,
              "message_id": uuid.uuid4().hex, "payload": {
                  "kind": "user_text", "actor_id": "operator",
                  "text": resume_message.strip(),
              }})
    settings = NativeRunSettings(
        engagement_dir=Path.cwd(), run_root=run_root,
        auth_source=Path.home() / ".codex" / "auth.json",
        image=cfg["container_image"], goal=cfg["goal"],
        continuation_context=first.get("continuation_context", ""),
        findings_readout=first.get("findings_readout", False),
        prior_findings=tuple(first.get("prior_findings", ())),
        model=codex_model(cfg.get("model")) or None,
        cyber_access_program="daybreakBlue" if cfg.get("native_daybreak_blue") else None,
        target_routes=tuple(first["target_routes"]),
        execution_mode=plan.execution_mode,
        max_pentesters=plan.max_pentesters,
        max_validations=plan.max_validations,
        max_concurrent=plan.max_concurrent,
        lead_timeout=plan.lead_timeout,
        pentester_timeout=plan.pentester_timeout,
        validator_timeout=plan.validator_timeout,
        max_workers=plan.max_workers,
        max_children_per_task=plan.max_children_per_task,
        max_task_attempts=plan.max_task_attempts,
        swarm_worker_timeout=plan.swarm_worker_timeout,
        task_reviewer_timeout=plan.task_reviewer_timeout,
        plan_reviewer_timeout=plan.plan_reviewer_timeout,
        actor_timeout=60, review_timeout=cfg.get("native_review_timeout"),
        run_id=run_id, on_ready=on_ready, cancel_event=cancel,
        resume_journal_path=(Path(first["resume_journal_path"])
                             if first.get("resume_journal_path") else None),
        operator_messages=operator_messages if plan.execution_mode in {"c", "swarm"} else None,
        operator_reply=operator_reply if plan.execution_mode in {"c", "swarm"} else None,
        persistent_orchestrator=plan.execution_mode == "c",
        operator_question=ask_agent_question,
        reviewer_recovery_question=ask_agent_question,
    )
    owner = WorkspaceOwnership(run_root.parent / f"{run_root.name}-owner")
    owner.__enter__()
    fence = owner.path.parent / "fenced"
    if fence.exists() or fence.is_symlink() or os.getppid() != parent_pid:
        owner.__exit__(None, None, None)
        raise RuntimeError("Native Studio run was fenced during startup")
    if plan.execution_mode == "swarm":
        run_task = asyncio.create_task(run_native_codex(
            settings, operator=ask_operator, plan_checkpoint=review_plan,
        ))
    else:
        run_task = asyncio.create_task(run_native_codex(settings, operator=ask_operator))
    command_task = asyncio.create_task(commands())
    parent_task = asyncio.create_task(watch_parent())
    actor_watch: asyncio.Task | None = None

    async def watch_actors() -> None:
        assert journal_path is not None
        seen = set(actor_sessions.values())
        position = 0
        with RuntimeJournal(journal_path) as journal:
            while True:
                for row in journal.events_for_run_after(run_id, position):
                    position = row["position"]
                    event = row["event"]
                    native_sid = event["session_id"]
                    if (row["origin"] == "supervisor"
                            and event["kind"] == "session_started"
                            and native_sid not in seen):
                        seen.add(native_sid)
                        send({"type": "native_actor", "run_id": run_id,
                              "actor_id": event["actor_id"], "session_id": native_sid})
                if run_task.done():
                    return
                await asyncio.sleep(0.2)

    try:
        # A binding only means host setup succeeded. Wait for the lead's
        # journaled container start before acknowledging Studio startup.
        while not bound.is_set():
            if run_task.done():
                await run_task
                raise RuntimeError("Native run stopped before its journal was ready")
            await asyncio.sleep(0.05)
        assert journal_path is not None
        actor_watch = asyncio.create_task(watch_actors())
        with RuntimeJournal(journal_path) as journal:
            while True:
                rows = journal.events_after(actor_sessions["lead"])
                board_ready = (plan.execution_mode == "swarm"
                               and bool(journal.events_after(f"board-{run_id}")))
                if board_ready or any(row["origin"] == "supervisor"
                                      and row["event"]["kind"] == "session_started"
                                      for row in rows):
                    send({"type": "event", "run_id": run_id, "payload": {
                        "kind": "runtime_state", "lifecycle": "active", "activity": "running",
                        "backend": "codex", "execution_location": "container",
                        "runtime": "native_codex",
                    }})
                    send({"type": "ack", "command_id": first["command_id"],
                          "result": {"ready": True}})
                    acknowledged = True
                    break
                if run_task.done():
                    await run_task
                    raise RuntimeError("Native run stopped before its container started")
                await asyncio.sleep(0.05)
        report = await run_task
        if actor_watch is not None:
            await actor_watch
        for record in report.result.records:
            validation = record.validation
            verdict = validation.verdict if validation is not None else "pending"
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "finding", "finding_id": record.id, "verdict": verdict,
                "actor_id": record.submitted_by,
                "title": record.finding.title, "endpoint": record.finding.endpoint,
                "method": record.finding.method, "cwe": (
                    validation.cwe if validation and validation.cwe else record.finding.cwe
                ),
                "cvss_score": validation.cvss40_score if validation else None,
                "cvss_vector": validation.cvss40_vector if validation else "",
                "rationale": validation.rationale if validation else "Awaiting independent validation",
                "reproducer": validation.reproducer if validation else "",
                "file_path": f".pentest/findings/{verdict}/{record.id}.md",
                "duplicate_of": record.duplicate_of,
            }})
        if report.result.outcome == "failed":
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "runtime_error", "error": report.result.error or
                f"Native lead ended with {report.result.lead_status}",
            }})
        elif report.result.outcome == "incomplete":
            warning = (report.result.board.get("incomplete_reason") or
                       "Swarm finished with open tasks") if plan.execution_mode == "swarm" else (
                           report.result.error or "Orchestrated run has unfinished checks"
                       )
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "runtime_warning", "warning": warning,
            }})
        elif report.result.outcome in {"candidates", "no_candidates"} and report.result.error:
            send({"type": "event", "run_id": run_id, "payload": {
                "kind": "runtime_warning", "warning": report.result.error,
            }})
        send({"type": "event", "run_id": run_id, "payload": {
            "kind": "runtime_state", "lifecycle": (
                "failed" if report.result.outcome == "failed" else "closed"
            ), "activity": "idle", "runtime": "native_codex",
            "scope_digest": report.scope_digest,
        }})
        return 1 if report.result.outcome == "failed" else 0
    except Exception as exc:
        if not acknowledged:
            send({"type": "ack", "command_id": first["command_id"], "error": str(exc)})
        send({"type": "event", "run_id": run_id,
              "payload": {"kind": "runtime_error", "error": f"{type(exc).__name__}: {exc}"}})
        send({"type": "event", "run_id": run_id,
              "payload": {"kind": "runtime_state", "lifecycle": "failed", "activity": "idle"}})
        return 1
    finally:
        cancel.set()
        deny_pending_questions()
        command_task.cancel()
        await asyncio.gather(command_task, return_exceptions=True)
        if not run_task.done():
            await asyncio.gather(run_task, return_exceptions=True)
        parent_task.cancel()
        await asyncio.gather(parent_task, return_exceptions=True)
        if actor_watch is not None and not actor_watch.done():
            actor_watch.cancel()
            await asyncio.gather(actor_watch, return_exceptions=True)
        owner.__exit__(None, None, None)


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except BaseException as exc:
        if not isinstance(exc, SystemExit):
            send({"type": "event", "payload": {
                "kind": "runtime_error", "error": f"{type(exc).__name__}: {exc}",
            }})
        raise
