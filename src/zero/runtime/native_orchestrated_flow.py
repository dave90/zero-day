"""Persistent native lead with bounded host-owned specialist dispatch.

The original lead thread chooses work through native control tools. Only completed
independent Finding Validators can promote journaled candidate claims.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, replace
from typing import Any, Awaitable, Callable, Literal

from zero.findings.schema import FindingRecord
from zero.runtime.native_worker_report import (
    WorkerReportError, parse_worker_report, validate_worker_report,
)
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.native_validation_flow import (
    CONTINUE_MARKER, NativeValidationAttempt, NativeValidationOutputError,
    NativeTurnTimeout, completed_actor_message, run_actor_turns,
    validate_candidate, wait_or_cancel_turn,
)
from zero.runtime.protocol import HostEvent
from zero.runtime.native_supervisor import NativeSessionTimeout

OrchestratedOutcome = Literal["no_candidates", "candidates", "incomplete", "cancelled", "failed"]
MAX_GOAL_CHARS = 8_000
MAX_FINDING_CATALOG_BYTES = 180_000


@dataclass(frozen=True, slots=True)
class NativePentesterReport:
    coverage: Literal["complete", "blocked", "unfinished"]
    summary: str
    remaining: tuple[str, ...] = ()


def parse_native_pentester_report(text: str) -> NativePentesterReport:
    """Parse a bounded coverage report; it has no authority over findings."""
    try:
        report = parse_worker_report(text)
    except WorkerReportError as error:
        if error.errors[0]["code"] in {"json", "duplicate_key"}:
            raise ValueError(f"pentester report must be exact JSON: {error}") from error
        raise
    return NativePentesterReport(report.coverage, report.summary, report.remaining)


@dataclass(frozen=True, slots=True)
class NativePentesterTurn:
    actor_id: str
    status: str
    error: str = ""
    delegated_goal: str = ""
    coverage: str = "unfinished"
    summary: str = ""
    remaining: tuple[str, ...] = ()
    blocker: str = ""
    fatal: bool = False


@dataclass(frozen=True, slots=True)
class NativeOrchestratedResult:
    outcome: OrchestratedOutcome
    lead_status: str
    pentesters: tuple[NativePentesterTurn, ...] = ()
    records: tuple[FindingRecord, ...] = ()
    attempts: tuple[NativeValidationAttempt, ...] = ()
    error: str = ""
    summary: str = ""
    remaining_goals: tuple[str, ...] = ()


@dataclass(slots=True)
class _Subagent:
    actor_id: str
    role: str
    goal: str
    task: asyncio.Task | None = None
    status: str = "queued"
    result: Any = None
    text: str = ""
    error: str = ""
    cancel_reason: str = ""
    cancel_task: asyncio.Task | None = None


class NativeOrchestratedFlow:
    """One lead conversation; host executes its bounded native control requests."""

    def __init__(self, manager: NativeActorManager, *, lead_actor_id: str = "lead",
                 max_pentesters: int = 3, max_validations: int = 6,
                 actor_timeout: float = 30,
                 operator_messages: asyncio.Queue[str] | None = None,
                 operator_reply: Callable[[str], Awaitable[None]] | None = None,
                 operator_question: Callable[[str, dict], Awaitable[dict]] | None = None,
                 keep_alive: bool = False) -> None:
        if type(max_pentesters) is not int or max_pentesters < 0:
            raise ValueError("max_pentesters must be nonnegative")
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        if actor_timeout <= 0:
            raise ValueError("native flow timeouts must be positive")
        self.manager = manager
        self.lead_actor_id = lead_actor_id
        self.max_pentesters = max_pentesters
        self.max_validations = max_validations
        self.actor_timeout = actor_timeout
        self.operator_messages = operator_messages or asyncio.Queue()
        self.operator_reply = operator_reply
        self.operator_question = operator_question
        self.keep_alive = keep_alive
        self._cancel = asyncio.Event()
        self._changed = asyncio.Event()
        self._slots = asyncio.Semaphore(manager.max_concurrent)
        self._subagents: dict[str, _Subagent] = {}
        self._candidate_actor_ids = [lead_actor_id]
        self._candidate_validators: dict[str, str] = {}
        self._pending_verdicts: dict[str, tuple[FindingRecord, NativeValidationAttempt]] = {}
        self._pentester_count = 0
        self._validator_count = 0
        self._requests: dict[tuple[str, str], tuple[str, dict, dict]] = {}
        self._request_lock = asyncio.Lock()
        self._used = False
        self._finalized = False
        self._summary = ""
        self._remaining: tuple[str, ...] = ()
        self._goal = ""
        self._lead_status = "not_started"
        self._last_operator_event_id = ""
        self._control_store: Any = None

    def request_cancel(self) -> None:
        self._cancel.set()
        self._changed.set()

    def _event(self, kind: str, payload: dict) -> str:
        event_id = f"orchestrator-{uuid.uuid4().hex}"
        self.manager.journal.append_host(HostEvent(
            session_id=self.manager.planned_session_id(self.lead_actor_id),
            run_id=self.manager.run_id, event_id=event_id,
            origin="orchestrator", actor_id=self.lead_actor_id,
            kind=kind, payload=payload,
        ))
        return event_id

    async def run(self, goal: str) -> NativeOrchestratedResult:
        if self._used:
            raise RuntimeError("native orchestrated flow is one-shot")
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError("native orchestrated goal must be nonempty")
        self._used = True
        self._goal = goal
        self._control_store = self.manager.control_store
        self.manager.reserve_lead_capacity()
        self.manager.set_control_handler(self.control)
        result = NativeOrchestratedResult("failed", "unknown", error="native flow interrupted")
        try:
            result = await self._run_lead(goal)
        except asyncio.CancelledError:
            self.request_cancel()
            raise
        except Exception as exc:  # noqa: BLE001
            result = self._result("failed", f"{type(exc).__name__}: {exc}")
        finally:
            # No queued child can start after manager teardown. Shield cleanup
            # even when the caller cancels the session a second time.
            cleanup = asyncio.create_task(self._cleanup())
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    self.request_cancel()
                except Exception:  # Cleanup failures become a failed result below.
                    break
            try:
                cleanup.result()
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed", error="; ".join(filter(None, (
                    result.error, f"native actor cleanup failed: {type(exc).__name__}: {exc}",
                ))))
            try:
                result = replace(result, pentesters=self._pentesters(), attempts=self._attempts(),
                                 records=self._records())
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed", error="; ".join(filter(None, (
                    result.error, f"candidate projection failed: {type(exc).__name__}: {exc}",
                ))))
        return result

    async def _cleanup(self) -> None:
        self.request_cancel()
        tasks = [task for item in self._subagents.values()
                 for task in (item.task, item.cancel_task) if task is not None]
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            self._commit_pending_verdicts()
        finally:
            await self.manager.close()

    async def _run_lead(self, goal: str) -> NativeOrchestratedResult:
        if self._cancel.is_set():
            return self._result("cancelled")
        lead = await self.manager.start_actor("lead", self.lead_actor_id,
                                              timeout=self.actor_timeout)
        prompt = self._lead_prompt(goal)
        number, goal_number = 0, 1
        while True:
            number += 1
            if self._cancel.is_set():
                return self._result("cancelled")
            self._event("orchestration_state", {"phase": "running", "summary": "",
                                                "goal_number": goal_number, "goal": self._goal})
            turn_id = f"lead-{number}"
            phase = "start"
            try:
                await asyncio.wait_for(self.manager.start_turn(
                    lead.actor_id, prompt, turn_id=turn_id,
                ), self.manager.remaining_seconds(lead.actor_id))
                phase = "wait"
                terminal = await wait_or_cancel_turn(
                    self.manager, self._cancel, lead.actor_id, turn_id,
                )
            except (TimeoutError, NativeSessionTimeout):
                self._lead_status = "timed_out"
                await self.manager.close_actor(lead.actor_id)
                if self._cancel.is_set():
                    return self._result("cancelled")
                # Only manager.wait_turn records a trustworthy timeout cutoff.
                # Start timeouts have no eligible source command handoff.
                if phase == "wait":
                    self.manager.seal_timeout_handoff(lead.actor_id, turn_id, max_candidates=100)
                return self._result("failed", "lead turn timed out")
            self._lead_status = terminal["payload"]["status"]
            if self._cancel.is_set():
                return self._result("cancelled")
            if self._lead_status != "completed":
                return self._result("failed", self._actor_error(lead.actor_id, turn_id))
            try:
                text = completed_actor_message(self.manager, lead.session_id,
                                               lead.actor_id, turn_id)
            except NativeValidationOutputError:
                text = ""
            if text and text != CONTINUE_MARKER:
                self._summary = text
            reply = text if text and text != CONTINUE_MARKER else (
                self._summary if self._finalized else ""
            )
            if reply and self.operator_reply is not None:
                await self.operator_reply(reply)
            if self._finalized:
                if not self.keep_alive:
                    with self.manager.pause_orchestrator_timer(lead.actor_id):
                        await asyncio.gather(
                            *(item.task for item in self._subagents.values() if item.task is not None),
                            return_exceptions=True,
                        )
                    return self._result()
                with self.manager.pause_orchestrator_timer(lead.actor_id):
                    incoming = await self._next_message()
                if incoming is None:
                    if self.manager.remaining_seconds(lead.actor_id) == 0:
                        self._lead_status = "timed_out"
                        return self._result("incomplete", "lead time budget exhausted")
                    return self._result("cancelled")
                goal_number += 1
                self._finalized = False
                self._remaining = ()
                self._goal = incoming
                prompt = "Continue this conversation for the operator's message:\n" + incoming
            else:
                incoming = self._take_message()
                prompt = ("Operator message:\n" + incoming if incoming is not None else
                          "Continue coordinating the goal with native control tools. Read worker "
                          "results and independent verdicts as needed. Use finalize when ready.")

    def _take_message(self) -> str | None:
        try:
            message = self.operator_messages.get_nowait()
        except asyncio.QueueEmpty:
            return None
        self._last_operator_event_id = self._event("operator_message", {"text": message})
        return message

    async def _next_message(self) -> str | None:
        message = self._take_message()
        if message is not None:
            return message
        getter = asyncio.create_task(self.operator_messages.get())
        stop = asyncio.create_task(self._cancel.wait())
        expired = asyncio.create_task(self.manager.wait_actor_timeout(self.lead_actor_id))
        try:
            await asyncio.wait({getter, stop, expired}, return_when=asyncio.FIRST_COMPLETED)
            if getter.done():
                message = getter.result()
                self._last_operator_event_id = self._event("operator_message", {"text": message})
                return message
            return None
        finally:
            for task in (getter, stop, expired):
                if not task.done():
                    task.cancel()
            await asyncio.gather(getter, stop, expired, return_exceptions=True)

    async def control(self, actor_id: str, tool: str, arguments: dict,
                      request_id: str, *, turn_id: str | None = None) -> dict:
        """Actor identity is bound by the supervisor, never accepted in arguments."""
        actor = self.manager.actor(actor_id)
        if not isinstance(arguments, dict):
            raise ValueError("native control arguments must be an object")
        if len(json.dumps(arguments, allow_nan=False).encode()) > 65_536:
            raise ValueError("native control arguments exceed the bounded request size")
        # Dispatch and state mutations must not duplicate after transport retries.
        # Long waits/questions run outside the mutation lock so children can use state.
        if tool in {"await_subagents", "ask_user"}:
            return await self._control(actor_id, actor.role, tool, arguments, turn_id=turn_id)
        async with self._request_lock:
            key = (actor_id, request_id)
            previous = self._requests.get(key)
            if previous is not None:
                prior_tool, prior_arguments, response = previous
                if prior_tool != tool or prior_arguments != arguments:
                    raise ValueError("control request ID reused with different arguments")
                return response
            result = await self._control(actor_id, actor.role, tool, arguments, turn_id=turn_id)
            self._requests[key] = (tool, dict(arguments), result)
            return result

    async def _control(self, actor_id: str, role: str, tool: str, args: dict, *,
                       turn_id: str | None = None) -> dict:
        if self._cancel.is_set():
            return {"status": "cancelled"}
        if tool == "ask_user":
            question = args.get("question")
            options = args.get("options", [])
            if (set(args) - {"question", "options"} or not isinstance(question, str)
                    or not question.strip() or len(question) > MAX_GOAL_CHARS
                    or not isinstance(options, list) or len(options) > 20
                    or any(not isinstance(option, str) or len(option) > 1_000
                           for option in options)):
                raise ValueError("ask_user requires a bounded question and options")
            if self.operator_question is None:
                return {"status": "unavailable", "reason": "operator questions unavailable"}
            with self.manager.pause_orchestrator_timer(actor_id):
                return await self.operator_question(actor_id, args)
        lead_tools = {"dispatch_pentester", "dispatch_validator", "list_subagents",
                      "await_subagents", "read_subagent_result", "finalize",
                      "list_findings", "read_finding", "cancel_subagent"}
        if tool in lead_tools:
            if actor_id != self.lead_actor_id or role != "lead":
                raise ValueError("orchestration tools require the original lead")
            allowed = {
                "dispatch_pentester": {"goal"}, "dispatch_validator": {"candidate_id"},
                "list_subagents": set(), "await_subagents": {"actor_ids", "timeout"},
                "read_subagent_result": {"actor_id", "result_ref", "offset", "limit"},
                "list_findings": {"offset", "limit"}, "read_finding": {"finding_id"},
                "finalize": {"summary", "remaining"},
                "cancel_subagent": {"actor_id", "reason"},
            }
            if set(args) - allowed[tool]:
                raise ValueError("unknown orchestration arguments")
            if self._finalized and tool in {"dispatch_pentester", "dispatch_validator"}:
                return {"status": "goal_closed", "reason": "current goal is finalized"}
            if tool == "dispatch_pentester":
                return self._dispatch_pentester(args)
            if tool == "dispatch_validator":
                return self._dispatch_validator(args)
            if tool == "list_subagents":
                return {"subagents": [self._subagent_view(item)
                                      for item in self._subagents.values()]}
            if tool == "cancel_subagent":
                return await self._cancel_subagent(actor_id, args)
            if tool == "await_subagents":
                return await self._await_subagents(actor_id, args)
            if tool == "read_subagent_result":
                return self._read_result(args)
            if tool == "list_findings":
                return self._list_findings(args)
            if tool == "read_finding":
                return self._candidate(args.get("finding_id")).model_dump(mode="json")
            return self._finalize(args)
        if tool == "submit_worker_report" and (
            turn_id is None or turn_id != self.manager.active_turn_id(actor_id)
        ):
            return {"error": "worker report requires its current host-bound turn"}
        return await self._control_store.call(actor_id, role, tool, args, turn_id=turn_id)

    def _dispatch_pentester(self, args: dict) -> dict:
        goal = args.get("goal")
        if not isinstance(goal, str) or not goal.strip() or len(goal) > MAX_GOAL_CHARS:
            raise ValueError("pentester goal must be bounded nonempty text")
        if self._pentester_count >= self.max_pentesters:
            return {"status": "budget_exhausted", "reason": "pentester budget exhausted"}
        self._pentester_count += 1
        actor_id = f"pentester-{self._pentester_count}"
        item = _Subagent(actor_id, "pentester", goal.strip())
        self._subagents[actor_id] = item
        self._candidate_actor_ids.append(actor_id)
        item.task = asyncio.create_task(self._run_pentester(item))
        self._publish_subagent(item)
        return self._subagent_view(item)

    def _candidate(self, candidate_id: Any) -> FindingRecord:
        if not isinstance(candidate_id, str) or not candidate_id:
            raise ValueError("candidate_id must reference an acknowledged candidate")
        for record in self._records():
            if candidate_id in {record.id, record.source_event_id}:
                return record
        raise ValueError("unknown journaled candidate ID")

    def _child_container_open(self, item: _Subagent) -> bool:
        try:
            return not self.manager.is_actor_closed(item.actor_id)
        except NativeActorManagerError:
            # A queued child may be stopped before it acquires an actor slot.
            return False

    async def _cancel_subagent(self, actor_id: str, args: dict) -> dict:
        child_id, reason = args.get("actor_id"), args.get("reason")
        if not isinstance(child_id, str) or child_id not in self._subagents:
            raise ValueError("cancel_subagent requires one of this lead's dispatched children")
        if (not isinstance(reason, str) or not reason.strip() or len(reason) > 2_000
                or any(ord(char) < 32 and char not in "\n\t" for char in reason)):
            raise ValueError("cancel_subagent requires a bounded nonempty reason")
        item = self._subagents[child_id]
        if item.cancel_task is None or item.cancel_task.done():
            if ((item.task is None or item.task.done()) and not self._child_container_open(item)):
                return self._subagent_view(item)
            if not item.cancel_reason:
                item.cancel_reason = reason.strip()
            # Seal only acknowledged claims before stopping the actor. This
            # preserves evidence without granting cancelled work a verdict.
            if item.role == "pentester" and self._child_container_open(item):
                turn_id = self.manager.active_turn_id(child_id)
                session_id = self.manager.actor(child_id).session_id
                candidates = [row["event"]["event_id"]
                              for row in self.manager.journal.events_after(session_id)
                              if row["origin"] == "runtime"
                              and row["event"]["kind"] == "candidate_finding"
                              and row["event"]["actor_id"] == child_id
                              and row["event"]["turn_id"] == turn_id]
                for candidate_id in candidates[:100]:
                    self.manager.seal_candidate_handoff(child_id, candidate_id)
            item.status = "cancelling"
            self._publish_subagent(item)
            if item.task is not None and not item.task.done():
                item.task.cancel()
            item.cancel_task = asyncio.create_task(self._stop_subagent(item))
        # A disconnected tool caller must not interrupt container teardown.
        with self.manager.pause_orchestrator_timer(actor_id):
            return await asyncio.shield(item.cancel_task)

    async def _stop_subagent(self, item: _Subagent) -> dict:
        if item.task is not None:
            await asyncio.gather(item.task, return_exceptions=True)
        if item.result is None:
            item.status = "cancelled"
            reason = f"Cancelled by lead: {item.cancel_reason}"
            if item.role == "pentester":
                item.result = NativePentesterTurn(
                    item.actor_id, "cancelled", delegated_goal=item.goal,
                    summary=reason, remaining=(item.goal,),
                )
            else:
                record = self._candidate(item.goal)
                item.result = NativeValidationAttempt(
                    record.source_event_id, record.id, item.actor_id, "unvalidated", reason,
                )
        if self._child_container_open(item):
            try:
                await self.manager.close_actor(item.actor_id)
            except Exception as exc:  # noqa: BLE001
                item.status = "failed"
                item.error = f"container cleanup failed: {type(exc).__name__}: {exc}"
                self._publish_subagent(item)
                return {"status": "cleanup_failed", "error": item.error,
                        "subagent": self._subagent_view(item)}
        if item.status == "cancelling":
            item.status = (item.result.status if isinstance(item.result, NativePentesterTurn)
                           else "failed")
        if item.status == "cancelled":
            item.text = f"Cancelled by lead: {item.cancel_reason}. Assigned work remains incomplete."
        self._publish_subagent(item)
        return self._subagent_view(item)

    def _dispatch_validator(self, args: dict) -> dict:
        record = self._candidate(args.get("candidate_id"))
        if record.validation is not None:
            return {"status": "settled", "finding_id": record.id,
                    "verdict": record.validation.verdict}
        previous = self._candidate_validators.get(record.source_event_id)
        if previous is not None and not self._subagents[previous].task.done():
            return self._subagent_view(self._subagents[previous])
        if self._validator_count >= self.max_validations:
            return {"status": "budget_exhausted", "reason": "validator budget exhausted"}
        self.manager.seal_candidate_handoff(record.submitted_by, record.source_event_id)
        self._validator_count += 1
        index = self._validator_count
        actor_id = f"finding-validator-{index}"
        item = _Subagent(actor_id, "finding_validator", record.source_event_id)
        self._subagents[actor_id] = item
        self._candidate_validators[record.source_event_id] = actor_id
        item.task = asyncio.create_task(self._run_validator(item, index, record))
        self._publish_subagent(item)
        return self._subagent_view(item)

    async def _run_validator(self, item: _Subagent, index: int,
                             record: FindingRecord) -> None:
        try:
            async with self._slots:
                if self._cancel.is_set():
                    item.status = "cancelled"
                    return
                item.status = "running"
                self._publish_subagent(item)
                attempt = await validate_candidate(
                    self.manager, self._cancel, index, record, record.submitted_by,
                    actor_timeout=self.actor_timeout,
                    defer_pending=True,
                )
                if attempt.outcome == "pending":
                    self._pending_verdicts[record.source_event_id] = (record, attempt)
                elif attempt.outcome in {"confirmed", "rejected"}:
                    self._pending_verdicts.pop(record.source_event_id, None)
                item.result = attempt
                item.status = "completed" if attempt.outcome != "unvalidated" else "failed"
                item.error = attempt.reason
                item.text = json.dumps({"finding_id": record.id, "outcome": attempt.outcome,
                                        "reason": attempt.reason,
                                        "validation": (attempt.validation.model_dump(mode="json")
                                                       if attempt.validation else None)})
        except asyncio.CancelledError:
            item.status = "cancelled"
            item.result = NativeValidationAttempt(
                record.source_event_id, record.id, item.actor_id, "unvalidated",
                f"Cancelled by lead: {item.cancel_reason}",
            )
        except Exception as exc:  # noqa: BLE001
            item.status = "failed"
            item.error = f"{type(exc).__name__}: {exc}"
            item.result = NativeValidationAttempt(record.source_event_id, record.id,
                                                  item.actor_id, "unvalidated", item.error)
        finally:
            self._publish_subagent(item)

    async def _run_pentester(self, item: _Subagent) -> None:
        turn_id = item.actor_id + "-turn"
        report = NativePentesterTurn(item.actor_id, "not_started", delegated_goal=item.goal)
        try:
            async with self._slots:
                if self._cancel.is_set():
                    item.status = "cancelled"
                    return
                item.status = "running"
                self._publish_subagent(item)
                handle = await self.manager.start_actor(
                    "pentester", item.actor_id, timeout=self.actor_timeout,
                    parent_id=self.lead_actor_id,
                )
                try:
                    status, turn_id = await run_actor_turns(
                        self.manager, self._cancel, actor_id=item.actor_id,
                        session_id=handle.session_id, first_turn_id=turn_id,
                        first_prompt=self._pentester_prompt(item.goal),
                        # An accepted coverage report ends this assignment even
                        # if the model also asks to continue. Provenance is
                        # checked below before the report can supply coverage.
                        stop_after_completed_turn=lambda completed_turn: (
                            self._control_store.report_for(item.actor_id, completed_turn) is not None
                        ),
                    )
                    item.status = status
                    if status == "completed":
                        try:
                            submitted = self._completed_worker_report(
                                handle.session_id, item.actor_id, turn_id,
                            )
                            try:
                                item.text = completed_actor_message(
                                    self.manager, handle.session_id, item.actor_id, turn_id,
                                )
                            except NativeValidationOutputError:
                                if submitted is None:
                                    raise
                            coverage = (validate_worker_report(submitted) if submitted is not None
                                        else parse_native_pentester_report(item.text))
                            report = NativePentesterTurn(
                                item.actor_id, status, delegated_goal=item.goal,
                                coverage=coverage.coverage, summary=coverage.summary,
                                remaining=coverage.remaining,
                            )
                        except (ValueError, NativeValidationOutputError) as exc:
                            item.error = f"coverage report unavailable: {exc}"
                    else:
                        item.error = self._actor_error(item.actor_id, turn_id)
                finally:
                    try:
                        await self.manager.close_actor(item.actor_id)
                    except Exception as exc:  # noqa: BLE001
                        report = replace(report, fatal=True)
                        raise RuntimeError(f"container removal failed: {exc}") from exc
                if item.status == "failed" and not self._cancel.is_set():
                    self.manager.seal_failed_handoff(item.actor_id, turn_id, max_candidates=100)
        except asyncio.CancelledError:
            item.status = "cancelled"
            report = replace(report, status="cancelled", coverage="unfinished",
                             summary=f"Cancelled by lead: {item.cancel_reason}",
                             remaining=(item.goal,))
        except NativeTurnTimeout as exc:
            item.status = "timed_out"
            item.error = str(exc)
            if exc.phase == "wait" and not self._cancel.is_set():
                try:
                    self.manager.seal_timeout_handoff(item.actor_id, exc.turn_id,
                                                      max_candidates=100)
                except Exception as handoff_exc:  # noqa: BLE001
                    report = replace(report, fatal=True)
                    item.error += f"; timeout handoff failed: {handoff_exc}"
        except Exception as exc:  # noqa: BLE001
            item.status = "failed"
            item.error = f"{type(exc).__name__}: {exc}"
        finally:
            if report.status == "not_started":
                report = replace(report, status=item.status, error=item.error,
                                 remaining=(item.goal,))
            item.result = report
            self._publish_subagent(item)

    def _completed_worker_report(self, session_id: str, actor_id: str,
                                 turn_id: str) -> dict | None:
        report = self._control_store.report_for(actor_id, turn_id)
        if report is None:
            return None
        rows = [row for row in self.manager.journal.events_after(session_id)
                if row["event"]["actor_id"] == actor_id
                and row["event"]["run_id"] == self.manager.run_id
                and row["event"]["turn_id"] == turn_id]
        submissions = [row for row in rows if row["origin"] == "native_control"
                       and row["event"]["kind"] == "worker_report_submitted"]
        terminals = [row for row in rows if row["origin"] == "runtime"
                     and row["event"]["kind"] == "actor_finished"]
        if (len(submissions) != 1 or len(terminals) != 1
                or submissions[0]["position"] >= terminals[0]["position"]
                or terminals[0]["event"]["payload"].get("status") != "completed"
                or submissions[0]["event"]["payload"] != report):
            raise ValueError("worker report has no matching completed-turn provenance")
        return report

    def _subagent_view(self, item: _Subagent) -> dict:
        return {"actor_id": item.actor_id, "role": item.role, "status": item.status,
                "goal": item.goal, "result_ref": item.actor_id, "actor_error": item.error,
                "cancel_reason": item.cancel_reason}

    def _publish_subagent(self, item: _Subagent) -> None:
        state = self._subagent_view(item)
        # Journal projections keep their error field; MCP reserves it for a failed call.
        state["error"] = state.pop("actor_error")
        self._event("subagent_state", state)
        self._changed.set()

    async def _await_subagents(self, actor_id: str, args: dict) -> dict:
        actor_ids = args.get("actor_ids", [
            actor_id for actor_id, item in self._subagents.items()
            if item.task is not None and not item.task.done()
        ])
        if not isinstance(actor_ids, list) or any(
            not isinstance(actor_id, str) or actor_id not in self._subagents
            for actor_id in actor_ids
        ):
            raise ValueError("await_subagents needs known actor IDs")
        timeout = args.get("timeout", 30)
        if (type(timeout) not in {int, float} or not 0 <= timeout <= 86_400):
            raise ValueError("invalid subagent wait timeout")
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            self._changed.clear()
            message = self._take_message()
            views = [self._subagent_view(self._subagents[key]) for key in actor_ids]
            if message is not None:
                return {"status": "operator_message", "message": message, "subagents": views}
            if self._cancel.is_set():
                return {"status": "cancelled", "subagents": views}
            if any(self._subagents[key].task is None or self._subagents[key].task.done()
                   for key in actor_ids) or not actor_ids:
                return {"status": "ready", "subagents": views}
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return {"status": "timeout", "subagents": views}
            changed = asyncio.create_task(self._changed.wait())
            message_task = asyncio.create_task(self.operator_messages.get())
            try:
                with self.manager.pause_orchestrator_timer(actor_id):
                    await asyncio.wait({changed, message_task}, timeout=remaining,
                                       return_when=asyncio.FIRST_COMPLETED)
                if message_task.done():
                    message = message_task.result()
                    self._last_operator_event_id = self._event("operator_message", {"text": message})
                    return {"status": "operator_message", "message": message,
                            "subagents": [self._subagent_view(self._subagents[key])
                                          for key in actor_ids]}
            finally:
                for task in (changed, message_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(changed, message_task, return_exceptions=True)

    def _read_result(self, args: dict) -> dict:
        actor_id = args.get("actor_id", args.get("result_ref"))
        if "result_ref" in args and args["result_ref"] != actor_id:
            raise ValueError("result reference does not match actor")
        if not isinstance(actor_id, str) or actor_id not in self._subagents:
            raise ValueError("unknown subagent result reference")
        item = self._subagents[actor_id]
        offset, limit = args.get("offset", 0), args.get("limit", 16_384)
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 32_768:
            raise ValueError("invalid result page")
        text = item.text or item.error
        return {**self._subagent_view(item), "text": text[offset:offset + limit],
                "offset": offset, "total_chars": len(text),
                "next_offset": offset + limit if offset + limit < len(text) else None,
                "candidate_ids": [record.source_event_id for record in self._records()
                                  if record.submitted_by == actor_id]}

    def _list_findings(self, args: dict) -> dict:
        offset, limit = args.get("offset", 0), args.get("limit", 20)
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid finding catalog page")
        records = self._records()
        page: list[dict] = []
        size = 512  # Leave room for the page envelope and array punctuation.
        for record in records[offset:offset + limit]:
            finding = record.finding
            metadata = {
                "id": record.id,
                "finding": {"title": finding.title[:256], "endpoint": finding.endpoint[:512],
                            "method": finding.method[:16], "cwe": finding.cwe[:64],
                            "severity_hint": finding.severity_hint[:32]},
                "validation": {"verdict": record.validation.verdict} if record.validation else None,
                "submitted_by": record.submitted_by,
                "source_event_id": record.source_event_id,
                "validated_by": record.validated_by,
            }
            item_size = len(json.dumps(metadata, allow_nan=False).encode())
            # Metadata can contain escaped Unicode. Count serialized bytes as
            # well as records so the control transport always carries this page.
            if page and size + item_size > MAX_FINDING_CATALOG_BYTES:
                break
            page.append(metadata)
            size += item_size + 2
        next_offset = offset + len(page)
        return {"findings": page, "offset": offset, "limit": limit, "total": len(records),
                "next_offset": next_offset if next_offset < len(records) else None}

    def _commit_pending_verdicts(self) -> None:
        for candidate_event_id, (record, attempt) in tuple(self._pending_verdicts.items()):
            latest = self._subagents[self._candidate_validators[candidate_event_id]]
            if latest.task is not None and not latest.task.done():
                continue
            assert attempt.validation is not None
            self.manager.commit_finding_verdict(
                candidate_actor_id=record.submitted_by,
                candidate_event_id=candidate_event_id,
                validator_actor_id=attempt.validator_actor_id,
                validator_turn_id=attempt.validator_turn_id,
                validation=attempt.validation,
            )
            del self._pending_verdicts[candidate_event_id]

    def _finalize(self, args: dict) -> dict:
        summary = args.get("summary", "")
        remaining = args.get("remaining", [])
        if not isinstance(summary, str) or not summary.strip() or len(summary) > 32_768:
            raise ValueError("finalize needs a bounded nonempty summary")
        if (not isinstance(remaining, list) or len(remaining) > 100
                or any(not isinstance(goal, str) or not goal.strip() or len(goal) > MAX_GOAL_CHARS
                       for goal in remaining)):
            raise ValueError("finalize remaining goals are invalid")
        active = [self._subagent_view(item) for item in self._subagents.values()
                  if any(task is not None and not task.done()
                         for task in (item.task, item.cancel_task))
                  or self._child_container_open(item)]
        if active:
            return {"status": "blocked", "reason": "subagents_active", "subagents": active,
                    "message": "Wait with await_subagents or cancel_subagent, then retry finalize after cleanup."}
        self._summary = summary
        self._remaining = tuple(remaining)
        # A goal can idle while the same conversation later receives missing
        # evidence. Keep independent pending attempts provisional until this
        # persistent session ends so another completed validator can settle them.
        if not self.keep_alive:
            self._commit_pending_verdicts()
        result = self._result()
        # Preserve unresolved work at the point the lead chose to finalize.
        self._remaining = result.remaining_goals
        self._finalized = True
        pending = list(result.remaining_goals)
        self._event("orchestration_state", {"phase": "idle", "summary": summary,
                                            "outcome": result.outcome, "pending": pending})
        return {"status": "idle", "outcome": result.outcome, "pending": pending}

    def _records(self) -> tuple[FindingRecord, ...]:
        records: dict[str, FindingRecord] = {}
        for actor_id in self._candidate_actor_ids:
            try:
                self.manager.actor(actor_id)
            except NativeActorManagerError:
                continue
            for record in self.manager.project_candidate_findings(actor_id).records:
                records[record.id] = record
        return tuple(records.values())

    def _pentesters(self) -> tuple[NativePentesterTurn, ...]:
        return tuple(item.result for item in self._subagents.values()
                     if isinstance(item.result, NativePentesterTurn))

    def _attempts(self) -> tuple[NativeValidationAttempt, ...]:
        return tuple(item.result for item in self._subagents.values()
                     if isinstance(item.result, NativeValidationAttempt))

    def _result(self, outcome: OrchestratedOutcome | None = None,
                error: str = "") -> NativeOrchestratedResult:
        errors = [error] if error else []
        try:
            records = self._records()
        except Exception as exc:  # noqa: BLE001
            records = ()
            outcome = "failed"
            errors.append(f"candidate projection failed: {type(exc).__name__}: {exc}")
        remaining = list(self._remaining)
        latest_workers = {item.goal: item.actor_id for item in self._subagents.values()
                          if item.role == "pentester"}
        for item in self._subagents.values():
            latest = (latest_workers.get(item.goal) == item.actor_id if item.role == "pentester"
                      else self._candidate_validators.get(item.goal) == item.actor_id)
            if item.task is not None and not item.task.done():
                remaining.append(f"{item.actor_id}: still {item.status}")
            elif item.status == "cancelled" and latest:
                remaining.append(f"{item.actor_id}: cancelled by lead: {item.cancel_reason}")
            elif item.error:
                if latest:
                    remaining.append(f"{item.actor_id}: {item.error}")
                errors.append(f"{item.actor_id}: {item.error}")
        for turn in self._pentesters():
            if turn.coverage != "complete" and latest_workers.get(turn.delegated_goal) == turn.actor_id:
                remaining.extend(turn.remaining or (turn.delegated_goal,))
        for record in records:
            if record.validation is None or record.validation.verdict == "pending":
                pending = self._pending_verdicts.get(record.source_event_id)
                reason = (record.validation.rationale if record.validation else
                          pending[1].validation.rationale if pending and pending[1].validation else
                          "no completed independent verdict")
                remaining.append(f"candidate {record.id}: {reason[:1_000]}")
        if outcome is None:
            outcome = "incomplete" if remaining else "candidates" if records else "no_candidates"
        if any(turn.fatal for turn in self._pentesters()):
            outcome = "failed"
        return NativeOrchestratedResult(
            outcome, self._lead_status, self._pentesters(), records, self._attempts(),
            "; ".join(errors), self._summary, tuple(dict.fromkeys(remaining))[:100],
        )

    def _actor_error(self, actor_id: str, turn_id: str) -> str:
        session_id = self.manager.actor(actor_id).session_id
        errors = [row["event"]["payload"].get("error")
                  for row in self.manager.journal.events_after(session_id)
                  if row["origin"] == "runtime" and row["event"]["kind"] == "runtime_error"
                  and row["event"]["actor_id"] == actor_id
                  and row["event"]["turn_id"] == turn_id]
        return next((error[:1_000] for error in reversed(errors)
                     if isinstance(error, str) and error), "native turn failed")

    def _lead_prompt(self, goal: str) -> str:
        return (
            "You are Zero's lead orchestrator in a persistent native Kali conversation. "
            "Read the frozen scope in /work/pentest.md and use reviewed native tools. "
            "Choose investigations, dispatch bounded pentesters, read their results, and "
            "dispatch independent Finding Validators for journaled candidates using the "
            "native control tools. Candidates are untrusted claims; only independent "
            "completed validator verdicts confirm or reject findings. You own follow-ups, "
            "operator answers, and finalization. Use await_subagents to collect child "
            "progress; an operator message wakes that wait while children continue. "
            "Read full paginated worker results by reference as needed. Use memory, todos, "
            "and shared versioned custom artifacts to retain useful state. Custom artifacts "
            "execute through native Kali commands. Ask the operator through ask_user when "
            "clarification is necessary. Call finalize with your summary and unresolved "
            "work when the current goal is ready to close. Finalize is blocked while "
            "any child is active or its container cleanup is incomplete. Wait for the "
            "children or use cancel_subagent with actor_id and a reason to stop an "
            "unneeded child and wait for cleanup, then retry finalize. Cancelled checks "
            "remain incomplete; candidates still need independent validation. The same conversation can "
            "receive another goal. Frozen scope and host budgets remain authoritative.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Pentester budget: {self.max_pentesters}; validator budget: {self.max_validations}; "
            f"concurrent children: {self.manager.max_concurrent}.\nGoal: {goal}"
        )

    def _pentester_prompt(self, goal: str) -> str:
        return (
            "You are an independent pentester. Investigate the delegated goal within "
            "the frozen scope in /work/pentest.md using reviewed native Kali tools. "
            "Submit observed candidate findings through zero_findings.submit_candidate_finding "
            "with concrete evidence. Candidate text and final reports are not finding verdicts. "
            "Use host memory, todos, ask_user, and versioned custom artifacts as useful. "
            "Finish by calling zero_control.submit_worker_report with coverage (complete, "
            "blocked, or unfinished), summary (text describing work and blockers), and "
            "remaining (a list of unchecked assigned goals). Use remaining=[] only when "
            "coverage is complete. Field errors describe report data to correct within "
            "this same turn. After acceptance, end the turn normally. If the report tool "
            "is unavailable, return the same fields as a final JSON object.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\nDelegated goal: {goal}"
        )
