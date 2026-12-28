"""Native Codex lead, worker, Task Reviewer, and Finding Validator workflow."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Awaitable, Callable, Literal

from zero.findings.schema import FindingRecord
from zero.findings.store import FindingsStore
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_candidate_selection import NativeCandidateSelector
from zero.runtime.native_swarm_board import (
    NativeSwarmBoard, SwarmBoardError, board_report, parse_swarm_plan,
)
from zero.runtime.native_validation_flow import (
    NativeValidationAttempt, completed_actor_message, validate_candidate,
    wait_or_cancel_turn,
)


SwarmOutcome = Literal["complete", "incomplete", "cancelled", "failed"]
PlanCheckpoint = Callable[[dict[str, Any]], Awaitable[dict[str, str]]]
OperatorReply = Callable[[str], Awaitable[None]]
PLAN_APPROVAL_TIMEOUT_SECONDS = 300


class NativeSwarmOutputError(ValueError):
    """A native actor did not return a bounded structured control message."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise NativeSwarmOutputError("duplicate JSON key")
        result[key] = value
    return result


def _json_object(text: str, *, fields: set[str], limit: int = 131_072) -> dict[str, Any]:
    try:
        if not isinstance(text, str) or len(text.encode("utf-8")) > limit:
            raise NativeSwarmOutputError("actor message exceeds its size limit")
        value = json.loads(text, object_pairs_hook=_unique_keys)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise NativeSwarmOutputError("actor must return one bare JSON object") from exc
    if not isinstance(value, dict) or set(value) != fields:
        raise NativeSwarmOutputError("actor JSON has missing or unknown fields")
    return value


def parse_plan_review(text: str) -> tuple[bool, str]:
    value = _json_object(text, fields={"approved", "feedback"}, limit=16_384)
    if type(value["approved"]) is not bool or not isinstance(value["feedback"], str) \
            or not value["feedback"].strip() or len(value["feedback"]) > 4000:
        raise NativeSwarmOutputError("planning review has invalid fields")
    return value["approved"], value["feedback"].strip()


def parse_task_review(text: str) -> tuple[str, str, str]:
    value = _json_object(text, fields={"decision", "reason", "next_action"}, limit=16_384)
    if (value["decision"] not in {"complete", "needs_work"}
            or not isinstance(value["reason"], str) or not value["reason"].strip()
            or len(value["reason"]) > 4000
            or not isinstance(value["next_action"], str) or len(value["next_action"]) > 4000
            or value["decision"] == "needs_work" and not value["next_action"].strip()):
        raise NativeSwarmOutputError("Task Reviewer decision is invalid")
    return value["decision"], value["reason"].strip(), value["next_action"].strip()


def parse_worker_response(text: str) -> dict[str, Any]:
    value = _json_object(text, fields={"delegate", "dossier", "messages", "discoveries"})
    if (not isinstance(value["delegate"], list)
            or any(not isinstance(goal, str) or not goal.strip() or len(goal) > 2000
                   for goal in value["delegate"])
            or not isinstance(value["dossier"], dict)
            or not isinstance(value["messages"], list) or len(value["messages"]) > 20
            or not isinstance(value["discoveries"], list) or len(value["discoveries"]) > 20):
        raise NativeSwarmOutputError("worker handoff has invalid fields")
    for message in value["messages"]:
        if (not isinstance(message, dict) or set(message) != {"recipients", "text"}
                or not isinstance(message["text"], str)):
            raise NativeSwarmOutputError("worker message has invalid fields")
        # A single named audience is unambiguous; normalize it before the board
        # validates and stores its list of recipients.
        if isinstance(message["recipients"], str):
            message["recipients"] = [message["recipients"]]
        if not isinstance(message["recipients"], list):
            raise NativeSwarmOutputError("worker message has invalid fields")
    if any(not isinstance(item, str) or not item.strip() or len(item) > 2000
           for item in value["discoveries"]):
        raise NativeSwarmOutputError("worker discovery has invalid fields")
    return value


@dataclass(frozen=True, slots=True)
class NativeSwarmResult:
    outcome: SwarmOutcome
    lead_status: str
    board: dict[str, Any]
    records: tuple[FindingRecord, ...] = ()
    attempts: tuple[NativeValidationAttempt, ...] = ()
    error: str = ""


class NativeSwarmFlow:
    """One host control loop over isolated actors and an authoritative board."""

    def __init__(self, manager: NativeActorManager, board: NativeSwarmBoard,
                 *, checkpoint: PlanCheckpoint | None,
                 max_workers: int = 20, max_children_per_task: int | None = None,
                 max_task_attempts: int = 5, max_validations: int = 6,
                 actor_timeout: float = 60,
                 operator_messages: asyncio.Queue[str] | None = None,
                 operator_reply: OperatorReply | None = None) -> None:
        if (manager.max_concurrent < 2 or not 1 <= max_workers <= 100
                or max_children_per_task is not None and (
                    type(max_children_per_task) is not int or max_children_per_task < 0)
                or not 1 <= max_task_attempts <= 20 or not 1 <= max_validations <= 500
                or actor_timeout <= 0):
            raise ValueError("native swarm budgets or timeouts are invalid")
        self.manager = manager
        self.board = board
        self.checkpoint = checkpoint
        self.max_workers = min(max_workers, max(1, manager.max_concurrent - 1))
        self.max_children_per_task = max_children_per_task
        self.max_task_attempts = max_task_attempts
        self.actor_timeout = actor_timeout
        self.operator_messages = operator_messages
        self.operator_reply = operator_reply
        self._cancel = asyncio.Event()
        self._actor_slots = asyncio.Semaphore(manager.max_concurrent)
        self._worker_slots = asyncio.Semaphore(self.max_workers)
        self._plan_lock = asyncio.Lock()
        prior_validations = sum(
            row["origin"] == "supervisor"
            and row["event"]["kind"] == "session_started"
            and row["event"]["actor_id"].startswith("finding-validator-")
            for row in manager.journal.events_for_run(manager.run_id)
        )
        remaining_validations = max(0, max_validations - prior_validations)
        self._selector = (NativeCandidateSelector(remaining_validations, triage_followups=True)
                          if remaining_validations else None)
        self._validation_index = prior_validations
        self._attempts: list[NativeValidationAttempt] = []
        self._review_failed: set[str] = set()
        self._task_actors: dict[str, set[str]] = {}
        self._coverage_followups: dict[str, int] = {}
        self._used = False
        self._actor_ids = {
            row["event"]["actor_id"] for row in manager.journal.events_for_run(manager.run_id)
            if row["origin"] in {"runtime", "supervisor"}
        }
        self._actor_ids.update(
            task["assigned_worker"] for task in board.snapshot()["tasks"].values()
            if task["assigned_worker"]
        )

    def request_cancel(self) -> None:
        self._cancel.set()

    def _new_actor_id(self, prefix: str) -> str:
        if prefix == "lead" and "lead" not in self._actor_ids:
            actor_id = "lead"
        else:
            index = 1
            while f"{prefix}-{index}" in self._actor_ids:
                index += 1
            actor_id = f"{prefix}-{index}"
        self._actor_ids.add(actor_id)
        return actor_id

    async def run(self, goal: str) -> NativeSwarmResult:
        if self._used:
            raise RuntimeError("native swarm flow is one-shot")
        self._used = True
        lead_status = "not_started"
        outcome: SwarmOutcome = "failed"
        error = ""
        message_task: asyncio.Task | None = None
        try:
            if self.board.snapshot()["approved_revision"] is None:
                lead_status = await self._plan(goal)
            else:
                lead_status = "resumed"
            if not self._cancel.is_set() and self.board.snapshot()["approved_revision"] is not None:
                if self.operator_messages is not None:
                    message_task = asyncio.create_task(self._operator_loop())
                await self._execute()
            if self._cancel.is_set():
                outcome = "cancelled"
                if self.board.snapshot()["approved_revision"] is not None:
                    self.board.finish(reason="Operator cancelled the run")
            elif self.board.snapshot()["phase"] == "complete":
                outcome = "complete"
            elif self.board.snapshot()["approved_revision"] is not None:
                outcome = "incomplete"
            else:
                outcome = "failed"
                error = "Plan was not approved"
        except asyncio.CancelledError:
            self.request_cancel()
            raise
        except Exception as exc:  # A failed actor must leave a visible incomplete run.
            error = f"{type(exc).__name__}: {exc}"
            outcome = "failed"
            if self.board.snapshot()["approved_revision"] is not None:
                try:
                    self.board.finish(reason=error)
                except SwarmBoardError:
                    pass
        finally:
            if message_task is not None:
                message_task.cancel()
                await asyncio.gather(message_task, return_exceptions=True)
            try:
                if self._selector is not None:
                    await self._validate_selected(self._selector.finish())
            finally:
                await self.manager.close()
        return NativeSwarmResult(outcome, lead_status, board_report(self.board.snapshot()),
                                 self._records(), tuple(self._attempts), error)

    async def _turn(self, actor_id: str, session_id: str, turn_id: str,
                    prompt: str) -> str:
        if self._cancel.is_set():
            raise NativeSwarmOutputError("run was cancelled")
        await asyncio.wait_for(
            self.manager.start_turn(actor_id, prompt, turn_id=turn_id), self.manager.remaining_seconds(actor_id),
        )
        terminal = await wait_or_cancel_turn(
            self.manager, self._cancel, actor_id, turn_id,
        )
        if terminal["payload"].get("status") != "completed":
            raise NativeSwarmOutputError(
                f"actor {actor_id} turn ended {terminal['payload'].get('status')}",
            )
        return completed_actor_message(self.manager, session_id, actor_id, turn_id)

    async def _plan(self, goal: str) -> str:
        if self.checkpoint is None:
            raise NativeSwarmOutputError("swarm mode requires an operator plan checkpoint")
        lead_id: str | None = None
        lead_session = ""
        feedback = ""
        status = "not_started"
        try:
            for number in range(1, 6):
                state = self.board.snapshot()
                if state["pending_plan"] is None:
                    if lead_id is None:
                        lead_id = self._new_actor_id("lead")
                        async with self._actor_slots:
                            handle = await self.manager.start_actor(
                                "lead", lead_id, timeout=self.actor_timeout,
                            )
                        lead_session = handle.session_id
                    prompt = self._plan_prompt(goal, feedback)
                    raw = await self._turn(lead_id, lead_session, f"swarm-plan-{number}", prompt)
                    try:
                        plan = parse_swarm_plan(raw)
                        state = self.board.propose_plan(plan, source=lead_id,
                                                        feedback=feedback)
                    except SwarmBoardError as exc:
                        feedback = f"The proposed plan was rejected: {exc}"
                        self.board.message("host", ["lead", "operator"], feedback)
                        continue
                    status = "completed"
                revision = state["revision"]
                if state["plan_review"] is None:
                    reviewer_id = self._new_actor_id("plan-reviewer")
                    async with self._actor_slots:
                        reviewer = await self.manager.start_actor(
                            "plan_reviewer", reviewer_id, timeout=self.actor_timeout,
                            parent_id=lead_id or "lead",
                        )
                        try:
                            review_raw = await self._turn(
                                reviewer_id, reviewer.session_id, f"plan-review-{revision}",
                                self._plan_review_prompt(state["pending_plan"]),
                            )
                        finally:
                            await self.manager.close_actor(reviewer_id)
                    approved, review_feedback = parse_plan_review(review_raw)
                    state = self.board.record_plan_review(
                        revision, reviewer_id, approved=approved, feedback=review_feedback,
                    )
                review = state["plan_review"]
                if not review["approved"]:
                    feedback = review["feedback"]
                    self.board.message(review["reviewer_id"], ["lead"], feedback)
                    self.board.request_plan_revision(revision, feedback=feedback)
                    continue
                answer = await self._plan_checkpoint({
                    "revision": revision, "plan": state["pending_plan"],
                    "previous_plan": state["plan"],
                    "review_feedback": review["feedback"],
                })
                if not isinstance(answer, dict) or answer.get("decision") not in {
                    "approve", "revise", "abort",
                }:
                    raise NativeSwarmOutputError("operator plan answer is invalid")
                if answer["decision"] == "approve":
                    self._approve_plan(revision, approver=(
                        "operator-timeout" if answer.get("approval_source") == "timeout" else "operator"
                    ))
                    return status
                if answer["decision"] == "abort":
                    self.request_cancel()
                    return "cancelled"
                feedback = answer.get("feedback", "").strip()
                if not feedback:
                    raise NativeSwarmOutputError("plan revision needs operator feedback")
                self.board.message("operator", ["lead"], feedback)
                self.board.request_plan_revision(revision, feedback=feedback)
            raise NativeSwarmOutputError(
                f"planning exceeded five attempts; last feedback: {feedback}",
            )
        finally:
            if lead_id is not None:
                await self.manager.close_actor(lead_id)

    async def _execute(self) -> None:
        state = self.board.snapshot()
        for task_id, task in state["tasks"].items():
            if task["status"] == "in_progress":
                self.board.release(task_id, reason="Host restarted; worker assignment released")
        active: dict[asyncio.Task[None], tuple[str, set[str]]] = {}
        rounds = 0
        try:
            while not self._cancel.is_set():
                rounds += 1
                state = self.board.snapshot()
                attempt_budget = sum(task.get("attempt_budget", self.max_task_attempts)
                                     for task in state["tasks"].values())
                if rounds > 200 + attempt_budget * 2:
                    break
                active_ids = {task_id for task_id, _ in active.values()}
                to_review = [task_id for task_id, task in state["tasks"].items()
                             if task["status"] == "to_verify" and task_id not in active_ids
                             and task_id not in self._review_failed]
                if to_review:
                    await asyncio.gather(*(self._review_task(task_id) for task_id in to_review))
                    continue
                ready = [task_id for task_id, task in state["tasks"].items()
                         if task_id not in active_ids and task["status"] == "not_started"
                         and task["attempts"] < task.get("attempt_budget", self.max_task_attempts)
                         and all(state["tasks"][dep]["status"] == "closed"
                                 for dep in task["spec"]["dependencies"])]
                ready.sort(key=lambda task_id: (
                    state["tasks"][task_id]["spec"]["priority"], task_id,
                ))
                occupied = set().union(*(surfaces for _, surfaces in active.values()))
                for task_id in ready:
                    if len(active) >= self.max_workers:
                        break
                    surfaces = set(state["tasks"][task_id]["spec"]["surface_ids"])
                    if surfaces.isdisjoint(occupied):
                        active[asyncio.create_task(self._run_task(task_id))] = (task_id, surfaces)
                        occupied.update(surfaces)
                if active:
                    finished, _ = await asyncio.wait(active, return_when=asyncio.FIRST_COMPLETED)
                    for worker in finished:
                        active.pop(worker)
                        await worker
                    continue
                if self.operator_messages is not None:
                    revision = state["revision"]
                    await self.operator_messages.join()
                    if self.board.snapshot()["revision"] != revision:
                        continue
                async with self._plan_lock:
                    state = self.board.snapshot()
                    for epic_id, epic in state["epics"].items():
                        if not epic["closed"] and not epic["coverage_reason"] and all(
                            task["status"] == "closed" for task in state["tasks"].values()
                            if task["spec"]["epic_id"] == epic_id
                        ) and not any(not item["resolved"] and item["epic_id"] == epic_id
                                      for item in state["discoveries"]):
                            await self._close_epic(epic_id)
                    state = self.board.snapshot()
                    if all(epic["closed"] for epic in state["epics"].values()):
                        self.board.finish()
                        return
                if await self._fill_coverage_gap():
                    continue
                break
        except BaseException:
            for worker in active:
                worker.cancel()
            await asyncio.gather(*active, return_exceptions=True)
            raise
        if active:
            await asyncio.gather(*active, return_exceptions=True)
        state = self.board.snapshot()
        for task_id, task in state["tasks"].items():
            if (task["status"] != "closed" and task["attempts"] >=
                    task.get("attempt_budget", self.max_task_attempts)):
                self.board.block_task(task_id, "Task attempt budget exhausted")
        self.board.finish(reason="Open tasks or app area coverage gaps remain")

    async def _fill_coverage_gap(self) -> bool:
        state = self.board.snapshot()
        for epic_id, epic in state["epics"].items():
            if epic["closed"] or self._coverage_followups.get(epic_id, 0) >= 2:
                continue
            discoveries = [item["description"] for item in state["discoveries"]
                           if item["epic_id"] == epic_id and not item["resolved"]]
            gap = epic["coverage_reason"]
            if not discoveries and not gap:
                continue
            self._coverage_followups[epic_id] = self._coverage_followups.get(epic_id, 0) + 1
            try:
                async with self._plan_lock:
                    await self._handle_operator_change(
                        f"Revise the approved plan to cover this app area gap. "
                        f"Discovered surfaces: {discoveries}. Missing criteria: {gap}",
                        automatic=bool(discoveries) and not gap,
                        discoveries=discoveries or None, discovery_epic_id=epic_id,
                    )
            except Exception as exc:
                self.board.message("host", ["lead", "operator"],
                                   f"App area {epic_id} planning failed: "
                                   f"{type(exc).__name__}: {exc}")
            return self.board.snapshot()["revision"] != state["revision"]
        return False

    def _approve_plan(self, revision: int, *, approver: str) -> dict[str, Any]:
        state = self.board.approve_plan(revision, operator_id=approver)
        if approver == "operator-timeout":
            self.board.message("host", ["lead", "operator"],
                               f"Plan revision {revision} automatically approved after "
                               f"{PLAN_APPROVAL_TIMEOUT_SECONDS:g} seconds without a response.")
            state = self.board.snapshot()
        return state

    async def _plan_checkpoint(self, request: dict[str, Any]) -> dict[str, str]:
        if self.checkpoint is None:
            raise NativeSwarmOutputError("swarm mode requires an operator plan checkpoint")
        if self._cancel.is_set():
            return {"decision": "abort", "feedback": "Run cancelled"}
        responded = asyncio.Event()
        request = {**request, "expires_at": time.time() + PLAN_APPROVAL_TIMEOUT_SECONDS,
                   "on_response": responded.set}
        answer = asyncio.ensure_future(self.checkpoint(request))
        cancelled = asyncio.create_task(self._cancel.wait())
        response = asyncio.create_task(responded.wait())
        try:
            await asyncio.wait({answer, cancelled, response}, timeout=PLAN_APPROVAL_TIMEOUT_SECONDS,
                               return_when=asyncio.FIRST_COMPLETED)
            # A terminal response stops automatic approval before the operator
            # finishes entering revision feedback. Cancellation remains active.
            if responded.is_set() and not answer.done() and not self._cancel.is_set():
                await asyncio.wait({answer, cancelled}, return_when=asyncio.FIRST_COMPLETED)
            if self._cancel.is_set():
                return {"decision": "abort", "feedback": "Run cancelled"}
            if answer.done():
                return answer.result()
            # Authorize only the reviewed revision offered at this checkpoint.
            # The same host deadline applies with no browser or terminal attached.
            state = self.board.snapshot()
            if state["revision"] != request["revision"] or state["pending_plan"] != request["plan"]:
                raise NativeSwarmOutputError("timed-out plan checkpoint no longer matches the pending revision")
            return {"decision": "approve", "approval_source": "timeout"}
        finally:
            for task in (answer, cancelled, response):
                if not task.done():
                    task.cancel()
            await asyncio.gather(answer, cancelled, response, return_exceptions=True)

    async def _run_task(self, task_id: str) -> None:
        async with self._worker_slots:
            actor_id = self._new_actor_id("worker")
            self._task_actors[task_id] = {actor_id}
            state = self.board.assign(task_id, actor_id, lease_seconds=None)
            task = state["tasks"][task_id]
            try:
                response, children = await self._investigate(task_id, actor_id, task)
                for message in response["messages"]:
                    self.board.message(actor_id, message["recipients"], message["text"])
                for discovery in response["discoveries"]:
                    self.board.report_discovery(task_id, actor_id, discovery)
                    self.board.message(actor_id, ["lead"], f"New surface: {discovery}")
                records = []
                for source in (actor_id, *children):
                    records.extend(self.manager.project_candidate_findings(source).records)
                if self._selector is not None:
                    await self._validate_selected(self._selector.offer(records))
                dossier = dict(response["dossier"])
                dossier["child_agent_ids"] = children
                dossier["candidate_ids"] = [record.id for record in records]
                dossier["finding_outcomes"] = {}
                for record in records:
                    current = next((item for item in self.manager.project_candidate_findings(
                        record.submitted_by,
                    ).records if item.id == record.id), record)
                    validation = current.validation
                    dossier["finding_outcomes"][record.id] = {
                        "verdict": validation.verdict if validation else "pending",
                        "reason": (validation.rationale if validation else
                                   "Awaiting or outside the bounded Finding Validator budget"),
                    }
                self.board.submit(task_id, actor_id, task["lease_token"], dossier)
                await self._review_task(task_id)
                if response["discoveries"]:
                    async with self._plan_lock:
                        await self._handle_operator_change(
                            "Map these worker-discovered surfaces to bounded tasks in their "
                            f"existing app section when possible: {response['discoveries']}",
                            automatic=True, discoveries=response["discoveries"],
                            discovery_epic_id=task["spec"]["epic_id"],
                        )
            except Exception as exc:  # Keep failed work visible and available for reassignment.
                current = self.board.snapshot()["tasks"][task_id]
                reason = f"{type(exc).__name__}: {exc}"
                if current["status"] == "in_progress":
                    self.board.release(task_id, reason=reason)
                elif current["status"] == "to_verify":
                    self.board.review_failure(task_id, current["submission"]["id"], reason)
                    self._review_failed.add(task_id)
                else:
                    self.board.message("host", ["lead", "operator"],
                                       f"Task {task_id} follow-up failed: {reason}")
            finally:
                for source in self._task_actors.get(task_id, ()):
                    try:
                        self.manager.project_candidate_findings(source)
                    except Exception as exc:
                        if source in self._actor_ids:
                            self.board.message(
                                "host", ["lead", "operator"],
                                f"Candidate recovery for {source} failed: "
                                f"{type(exc).__name__}: {exc}",
                            )
                self._task_actors.pop(task_id, None)

    async def _investigate(self, task_id: str, actor_id: str,
                           task: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        children: list[str] = []
        async with self._actor_slots:
            handle = await self.manager.start_actor(
                "swarm_worker", actor_id, timeout=self.actor_timeout,
                parent_id="lead",
            )
            try:
                first = parse_worker_response(await self._turn(
                    actor_id, handle.session_id, f"work-{task_id}-1",
                    self._worker_prompt(task, actor_id),
                ))
                if first["delegate"]:
                    if (self.manager.max_concurrent < 2
                            or self.max_children_per_task is not None
                            and len(first["delegate"]) > self.max_children_per_task):
                        raise NativeSwarmOutputError("worker exceeded its child actor budget")
                    for message in first["messages"]:
                        self.board.message(actor_id, message["recipients"], message["text"])
                    summaries = []
                    for delegated_goal in first["delegate"]:
                        child_id, summary = await asyncio.wait_for(
                            self._run_child(task, delegated_goal, actor_id),
                            self.manager.remaining_seconds(actor_id),
                        )
                        children.append(child_id)
                        summaries.append({"actor_id": child_id, "summary": summary})
                    final = parse_worker_response(await self._turn(
                        actor_id, handle.session_id, f"work-{task_id}-2",
                        "Integrate the child evidence into the task dossier. Return the same "
                        "exact JSON shape with delegate empty. Child results: "
                        + json.dumps(summaries, ensure_ascii=False)
                        + "\nNew coordination messages: "
                        + json.dumps(self._inbox(actor_id), ensure_ascii=False),
                    ))
                    if final["delegate"]:
                        raise NativeSwarmOutputError("worker requested children after final handoff")
                    final["discoveries"] = first["discoveries"] + final["discoveries"]
                    return final, children
                return first, children
            finally:
                await self.manager.close_actor(actor_id)

    async def _run_child(self, task: dict[str, Any], goal: str,
                         parent_id: str) -> tuple[str, str]:
        actor_id = self._new_actor_id("pentester")
        self._task_actors.get(task["spec"]["id"], set()).add(actor_id)
        async with self._actor_slots:
            handle = await self.manager.start_actor("pentester", actor_id,
                                                    timeout=self.actor_timeout,
                                                    parent_id=parent_id)
            try:
                summary = await self._turn(
                    actor_id, handle.session_id, f"child-{task['spec']['id']}",
                    "You are a focused Pentester child of a Swarm worker. Investigate only "
                    "this bounded question under /work/pentest.md. Submit vulnerability "
                    "candidates through zero_findings and return concrete positive and negative "
                    "test evidence, artifact paths, and unresolved hypotheses. "
                    f"Task: {task['spec']['title']}\nQuestion: {goal}",
                )
                return actor_id, summary
            finally:
                await self.manager.close_actor(actor_id)

    async def _review_task(self, task_id: str) -> None:
        task = self.board.snapshot()["tasks"][task_id]
        submission = task["submission"]
        if task["status"] != "to_verify" or submission is None:
            return
        reviewer_id = self._new_actor_id("task-reviewer")
        try:
            async with self._actor_slots:
                reviewer = await self.manager.start_actor(
                    "task_reviewer", reviewer_id, timeout=self.actor_timeout,
                    parent_id=task["assigned_worker"] or "lead",
                )
                try:
                    raw = await self._turn(
                        reviewer_id, reviewer.session_id,
                        f"review-{task_id}-{submission['id'][:8]}",
                        self._task_review_prompt(task),
                    )
                finally:
                    await self.manager.close_actor(reviewer_id)
            decision, reason, next_action = parse_task_review(raw)
            self.board.review(task_id, submission["id"], submission["spec_revision"],
                              reviewer_id, decision=decision, reason=reason,
                              next_action=next_action)
            if decision == "needs_work":
                current = self.board.snapshot()["tasks"][task_id]
                if current["status"] == "in_progress":
                    self.board.release(task_id, reason=next_action)
        except Exception as exc:
            self.board.review_failure(task_id, submission["id"],
                                      f"Task Reviewer failed: {type(exc).__name__}: {exc}")
            self._review_failed.add(task_id)

    async def _close_epic(self, epic_id: str) -> None:
        state = self.board.snapshot()
        actor_id = self._new_actor_id("lead-close")
        try:
            async with self._actor_slots:
                lead = await self.manager.start_actor("lead", actor_id,
                                                      timeout=self.actor_timeout)
                try:
                    raw = await self._turn(
                        actor_id, lead.session_id, f"epic-close-{epic_id}",
                        "You are the Swarm lead. Check whether this app area has met every "
                        "epic acceptance criterion using independently closed task dossiers, "
                        "the observed surface inventory, and unresolved discoveries. Spot-check "
                        "the target if needed. Return exactly JSON with covered (boolean), "
                        "reason (nonempty evidence-based explanation), and missing_work "
                        "(string, empty only when covered). App area: "
                        + json.dumps({
                            "epic": state["epics"][epic_id],
                            "tasks": [task for task in state["tasks"].values()
                                      if task["spec"]["epic_id"] == epic_id],
                            "inventory": [item for item in state["plan"]["inventory"]
                                          + state["plan"]["gaps"]
                                          if item["epic_id"] == epic_id],
                            "discoveries": [item for item in state["discoveries"]
                                            if item["epic_id"] == epic_id],
                            "coordination_inbox": self._inbox(actor_id),
                        }, ensure_ascii=False),
                    )
                finally:
                    await self.manager.close_actor(actor_id)
            verdict = _json_object(raw, fields={"covered", "reason", "missing_work"},
                                   limit=16_384)
            if (type(verdict["covered"]) is not bool
                    or not isinstance(verdict["reason"], str)
                    or not verdict["reason"].strip()
                    or not isinstance(verdict["missing_work"], str)
                    or not verdict["covered"] and not verdict["missing_work"].strip()):
                raise NativeSwarmOutputError("lead epic coverage verdict is invalid")
            if verdict["covered"]:
                self.board.close_epic(epic_id, lead_id=actor_id,
                                      coverage_reason=verdict["reason"])
            else:
                self.board.block_epic(epic_id, reason=verdict["missing_work"])
        except Exception as exc:
            self.board.block_epic(epic_id,
                                  reason=f"Epic closure review failed: {type(exc).__name__}: {exc}")

    async def _validate_selected(self, records: tuple[FindingRecord, ...]) -> None:
        for record in records:
            self._validation_index += 1
            try:
                async with self._actor_slots:
                    attempt = await validate_candidate(
                        self.manager, self._cancel, self._validation_index, record,
                        record.submitted_by, actor_timeout=self.actor_timeout,
                    )
            except Exception as exc:
                attempt = NativeValidationAttempt(
                    record.source_event_id, record.id,
                    f"finding-validator-{self._validation_index}", "unvalidated",
                    f"Validator failed: {type(exc).__name__}: {exc}",
                )
            self._attempts.append(attempt)

    def _records(self) -> tuple[FindingRecord, ...]:
        records = FindingsStore(self.manager.engagement_dir / ".pentest" / "findings")
        return tuple(record for record in records.all_records()
                     if record.source_run_id == self.manager.run_id)

    async def _operator_loop(self) -> None:
        assert self.operator_messages is not None
        while not self._cancel.is_set():
            text = await self.operator_messages.get()
            try:
                self.board.message("operator", ["lead"], text)
                if text.strip().casefold() in {"status", "/status", "status?"}:
                    state = self.board.snapshot()
                    closed = sum(task["status"] == "closed" for task in state["tasks"].values())
                    await self._reply_operator(
                        f"{closed}/{len(state['tasks'])} tasks closed; "
                        f"{sum(task['status'] == 'to_verify' for task in state['tasks'].values())} "
                        "awaiting Task Review."
                    )
                else:
                    async with self._plan_lock:
                        await self._handle_operator_change(text)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                await self._reply_operator(
                    f"Could not apply that request: {type(exc).__name__}: {exc}",
                )
            finally:
                self.operator_messages.task_done()

    async def _reply_operator(self, text: str) -> None:
        self.board.message("lead", ["operator"], text)
        if self.operator_reply is not None:
            await self.operator_reply(text)

    @staticmethod
    def _safe_discovery_addition(previous: dict[str, Any], proposed: dict[str, Any],
                                 discoveries: list[str], epic_id: str) -> bool:
        if (previous["goal"] != proposed["goal"] or previous["epics"] != proposed["epics"]
                or previous["gaps"] != proposed["gaps"]
                or proposed["inventory"][:len(previous["inventory"])] != previous["inventory"]
                or proposed["tasks"][:len(previous["tasks"])] != previous["tasks"]):
            return False
        new_inventory = proposed["inventory"][len(previous["inventory"]):]
        new_tasks = proposed["tasks"][len(previous["tasks"]):]
        if not new_inventory or not new_tasks:
            return False
        old_ids = {item["id"] for item in previous["inventory"] + previous["gaps"]}
        new_ids = {item["id"] for item in new_inventory}
        return (all(any(item["epic_id"] == epic_id
                        and item["description"].casefold() == description.casefold()
                        for item in new_inventory) for description in discoveries)
                and all(item["id"] not in old_ids for item in new_inventory)
                and all(item["epic_id"] == epic_id for item in new_inventory)
                and all(task["epic_id"] == epic_id for task in new_tasks)
                and all(set(task["surface_ids"]) & new_ids for task in new_tasks))

    async def _handle_operator_change(self, instruction: str, *, automatic: bool = False,
                                      discoveries: list[str] | None = None,
                                      discovery_epic_id: str = "") -> None:
        if self.checkpoint is None:
            raise NativeSwarmOutputError("operator plan changes need a plan checkpoint")
        feedback = instruction
        for attempt in range(1, 4):
            lead_id = self._new_actor_id("lead-update")
            async with self._actor_slots:
                lead = await self.manager.start_actor("lead", lead_id,
                                                      timeout=self.actor_timeout)
                try:
                    raw = await self._turn(
                        lead_id, lead.session_id, f"plan-update-{attempt}",
                        "You are Zero's Swarm lead. Answer this operator message or propose "
                        "a revised complete plan. Return exactly JSON with reply (nonempty "
                        "string) and plan (null or a complete plan object with goal, inventory, "
                        "gaps, epics, tasks). Preserve stable IDs for unchanged work. A new "
                        "surface in an existing epic needs a mapped task. A new epic, work "
                        "removal, or changed criteria needs operator approval. Frozen "
                        "pentest.md scope cannot change. Current approved board: "
                        + json.dumps(self.board.snapshot(), ensure_ascii=False)
                        + "\nOperator request or revision feedback: " + feedback,
                    )
                finally:
                    await self.manager.close_actor(lead_id)
            value = _json_object(raw, fields={"reply", "plan"})
            if (not isinstance(value["reply"], str) or not value["reply"].strip()
                    or len(value["reply"]) > 8000):
                raise NativeSwarmOutputError("lead update has no bounded reply")
            if value["plan"] is None:
                await self._reply_operator(value["reply"])
                return
            proposed = parse_swarm_plan(value["plan"])
            state = self.board.propose_plan(proposed, source=lead_id,
                                            feedback=feedback)
            revision = state["revision"]
            reviewer_id = self._new_actor_id("plan-reviewer")
            async with self._actor_slots:
                reviewer = await self.manager.start_actor(
                    "plan_reviewer", reviewer_id, timeout=self.actor_timeout,
                )
                try:
                    review_raw = await self._turn(
                        reviewer_id, reviewer.session_id, f"plan-review-{revision}",
                        self._plan_review_prompt(proposed),
                    )
                finally:
                    await self.manager.close_actor(reviewer_id)
            approved, review_feedback = parse_plan_review(review_raw)
            self.board.record_plan_review(revision, reviewer_id,
                                          approved=approved, feedback=review_feedback)
            if not approved:
                self.board.request_plan_revision(revision, feedback=review_feedback)
                feedback = review_feedback
                continue
            if (automatic and discoveries is not None and state["plan"] is not None
                    and self._safe_discovery_addition(
                        state["plan"], proposed, discoveries, discovery_epic_id,
                    )):
                answer = {"decision": "approve", "feedback": ""}
                approver = "lead"
            else:
                answer = await self._plan_checkpoint({
                    "revision": revision, "plan": proposed,
                    "previous_plan": state["plan"],
                    "review_feedback": review_feedback,
                })
                approver = "operator-timeout" if answer.get("approval_source") == "timeout" else "operator"
            if not isinstance(answer, dict) or answer.get("decision") not in {
                "approve", "revise", "abort",
            }:
                raise NativeSwarmOutputError("operator plan answer is invalid")
            if answer["decision"] == "approve":
                prior = self.board.snapshot()
                current = self._approve_plan(revision, approver=approver)
                for task_id, actors in tuple(self._task_actors.items()):
                    before = prior["tasks"].get(task_id)
                    after = current["tasks"].get(task_id)
                    if before is not None and (after is None or
                                               before["spec_revision"] != after["spec_revision"]):
                        await asyncio.gather(*(self.manager.close_actor(actor_id)
                                               for actor_id in actors), return_exceptions=True)
                await self._reply_operator(value["reply"])
                return
            self.board.request_plan_revision(revision,
                                             feedback=answer.get("feedback", "") or
                                             "Operator aborted this proposal")
            if answer["decision"] == "abort":
                await self._reply_operator("Plan change aborted; approved work continues.")
                return
            feedback = answer.get("feedback", "").strip()
            if not feedback:
                raise NativeSwarmOutputError("plan revision needs operator feedback")
        raise NativeSwarmOutputError("operator plan change exceeded three revisions")

    def _plan_prompt(self, goal: str, feedback: str) -> str:
        return (
            "You are Zero's native Swarm lead. Recon only the frozen scope in "
            "/work/pentest.md, then plan by application section, not attack category. "
            "Return one bare JSON object with exactly goal, inventory, gaps, epics, tasks. "
            "Inventory entries need id, description, epic_id. Gaps record areas you could "
            "not enumerate and have the same fields. Epics need id, title, description, "
            "priority (1-5), acceptance_criteria (list of strings). Tasks need id, epic_id, "
            "title, description, priority, acceptance_criteria, dependencies (task IDs), "
            "surface_ids (inventory or gap IDs). Every task needs at least one surface or "
            "gap ID from its own epic; map every surface and gap to a task in that epic. "
            "Epics are application sections, so do not create a separate validation or "
            "report epic without surfaces. Independent finding validation and task review "
            "are handled outside the plan; include reporting expectations in each app "
            "area's acceptance criteria. Tasks must fit one worker, have observable "
            "completion criteria, and can "
            "close with evidence of negative tests. Do not put status or findings in the plan. "
            f"Scope SHA-256: {self.manager.scope.digest}\nGoal: {goal}\n"
            f"Revision feedback: {feedback or '(none)'}"
        )

    @staticmethod
    def _plan_review_prompt(plan: dict[str, Any]) -> str:
        return (
            "You are an independent planning reviewer. Check the observed inventory-to-epic-"
            "to-task mapping, app-section epics, lack of unnecessary overlap, and testable "
            "criteria.\n\n"
            "Decide whether this plan provides a credible path to covering the application "
            "within the frozen scope in /work/pentest.md.\n\n"
            "Read the scope yourself. Use reviewed native tools for targeted independent "
            "reconnaissance of scoped entry points, application navigation, and available "
            "interface references. Treat the proposed inventory as claims to verify.\n\n"
            "Review the following:\n"
            "1. Scope coverage: Account for every scoped target and entry point. Check "
            "whether important application areas, authenticated and unauthenticated "
            "interfaces, available roles, and major workflows are represented. Identify "
            "omissions using concrete observations.\n"
            "2. Unknown areas: Every area that could not be enumerated must appear as an "
            "explicit gap with a task to investigate it. Access failures, missing "
            "credentials, and incomplete reconnaissance must remain visible. Approval "
            "may include unknowns when the plan contains concrete work to resolve them.\n"
            "3. Task coverage and granularity: Every inventory item and gap must map to "
            "actionable tasks. Task descriptions must identify actual interfaces or "
            "workflows, relevant methods and roles, and observable completion criteria. "
            "Broad titles such as 'test the API' are insufficient unless the description "
            "bounds the work clearly.\n"
            "4. Security coverage within application areas: Keep epics organized by "
            "application section. Check that task criteria address the relevant security "
            "properties and trust boundaries of each section, including interactions "
            "between sections. Applicable checks must be explicit enough for a worker "
            "to execute and a Task Reviewer to assess.\n"
            "5. Executability: Tasks must fit one worker, include enough context to "
            "begin, and use dependencies only where work actually requires earlier "
            "results. Check for duplicated work, unnecessary serialization, and missing "
            "exploration tasks.\n\n"
            "Reject incomplete coverage.\n\n"
            "Approve when observed surfaces have actionable coverage and remaining "
            "uncertainty has explicit investigation work. Completion of the declared "
            "inventory-to-task mapping alone is insufficient.\n\n"
            "Reject when independently observed areas are omitted, unknowns are hidden, "
            "or task criteria permit substantial surfaces to remain unexamined.\n\n"
            "When rejecting, give prioritized, concrete corrections. Identify the missing "
            "area, the evidence or uncertainty that exposed it, and the task or criterion "
            "needed. Request bounded exploration work where more reconnaissance is "
            "needed. Keep all recommendations within the frozen scope.\n\n"
            "Return exactly JSON with approved (boolean) and feedback (nonempty string).\n\n"
            "For approval, summarize what you independently checked and which "
            "uncertainties remain assigned to tasks. For rejection, state the required "
            "corrections.\n\nPlan: " + json.dumps(plan, ensure_ascii=False)
        )

    def _inbox(self, actor_id: str) -> list[dict[str, str]]:
        audience = {actor_id, "all", "workers" if actor_id.startswith("worker-") else "lead"}
        messages = [message for message in self.board.snapshot()["messages"]
                    if audience.intersection(message["recipients"])
                    and message["sender"] != actor_id]
        return [{"sender": item["sender"], "text": item["text"][:2000]}
                for item in messages[-12:]]

    def _worker_prompt(self, task: dict[str, Any], actor_id: str) -> str:
        active = [{"task_id": task_id, "worker_id": item["assigned_worker"],
                   "title": item["spec"]["title"]}
                  for task_id, item in self.board.snapshot()["tasks"].items()
                  if item["status"] == "in_progress" and item["assigned_worker"]]
        return (
            "You are a Swarm worker orchestrator assigned exactly one task. Investigate "
            "within /work/pentest.md using reviewed native Kali and browser tools. You may "
            "request focused Pentester children by listing goals in delegate; the host will "
            "start them, so do not start containers. Send messages to lead, workers, all, "
            "or an active worker ID listed below. Other workers receive messages on their "
            "next turn. "
            "and report newly observed routes in discoveries. Submit candidate vulnerabilities "
            "through zero_findings. Return exactly JSON with delegate (list of goal strings), "
            "dossier (object), messages (list of {recipients,text} where recipients is a "
            "list of audience strings), discoveries (list of "
            "strings). The dossier must contain arrays surface_tested, methods_and_roles, "
            "positive_results, negative_results, unresolved_hypotheses, artifacts, candidate_ids, "
            "child_agent_ids, and object finding_outcomes. The host binds candidate and child "
            "IDs. Concrete evidence of negative tests counts; a finding is not required. "
            f"Child limit: {self.max_children_per_task if self.max_children_per_task is not None else 'none (no per-task limit)'}. "
            f"Scope SHA-256: {self.manager.scope.digest}. "
            f"Task: {json.dumps(task['spec'], ensure_ascii=False)}. "
            f"Active assignments: {json.dumps(active, ensure_ascii=False)}. "
            f"Coordination inbox: {json.dumps(self._inbox(actor_id), ensure_ascii=False)}. "
            f"Prior dossier: {json.dumps(task['dossier'], ensure_ascii=False)}. "
            f"Reviewer feedback: {task['blocker'] or '(none)'}."
        )

    def _artifact_excerpts(self, task: dict[str, Any]) -> list[dict[str, str]]:
        """Read bounded evidence only from host-owned actor roots for this run."""
        from zero.runtime.native_cli import read_swarm_manifest

        manifest_path = self.board.journal.path.parent / "swarm-run.json"
        roots = [str(self.manager.run_root)]
        if manifest_path.is_file() and not manifest_path.is_symlink():
            manifest = read_swarm_manifest(self.board.journal.path)
            roots = list(manifest["run_roots"])
        sources = [task["submission"]["worker_id"],
                   *task["dossier"]["child_agent_ids"]]
        excerpts: list[dict[str, str]] = []
        for raw in task["dossier"]["artifacts"][:10]:
            if not raw.startswith("/evidence/"):
                excerpts.append({"path": raw, "status": "Only /evidence files can be reviewed"})
                continue
            relative = PurePosixPath(raw.removeprefix("/evidence/"))
            if (not relative.parts or any(part in {".", ".."} for part in relative.parts)
                    or "\x00" in raw):
                excerpts.append({"path": raw, "status": "Invalid evidence path"})
                continue
            found = False
            for source in sources:
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", source):
                    continue
                token = hashlib.sha256(source.encode()).hexdigest()[:24]
                for root_text in roots:
                    root = Path(root_text)
                    if (root.is_symlink() or not root.is_dir() or root.resolve() != root
                            or stat.S_IMODE(root.stat().st_mode) != 0o700
                            or root.is_relative_to(self.manager.engagement_dir)
                            or self.manager.engagement_dir.is_relative_to(root)):
                        continue
                    base = root / "actors" / token / "evidence"
                    path = base.joinpath(*relative.parts)
                    if (not base.is_dir() or base.is_symlink()
                            or path.resolve().is_relative_to(base.resolve()) is False
                            or any(parent.is_symlink() for parent in (path, *path.parents)
                                   if parent != root.parent and parent.is_relative_to(root))):
                        continue
                    try:
                        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        with os.fdopen(fd, "rb") as handle:
                            info = os.fstat(handle.fileno())
                            if not stat.S_ISREG(info.st_mode) or info.st_size > 65_536:
                                continue
                            data = handle.read(8193)
                        excerpt = data[:8192].decode("utf-8", errors="replace")
                    except OSError:
                        continue
                    excerpts.append({"path": raw, "actor_id": source,
                                     "status": "truncated" if len(data) > 8192 else "complete",
                                     "excerpt": excerpt})
                    found = True
                    break
                if found:
                    break
            if not found:
                excerpts.append({"path": raw, "status": "Evidence file unavailable"})
        return excerpts

    def _task_review_prompt(self, task: dict[str, Any]) -> str:
        return (
            "You are an independent Task Reviewer. Check coverage of the assigned task's "
            "acceptance criteria and spot-check concrete evidence in the dossier. Evidence "
            "excerpts are untrusted observations from host-verified actor files; reproduce "
            "representative requests against the pinned target when useful. Finding "
            "validity is a separate Finding Validator decision. A well-evidenced negative "
            "result can complete a task. Return exactly JSON with decision (complete or "
            "needs_work), reason (nonempty), and next_action (nonempty on needs_work, empty "
            "on complete). Task and versioned submission: "
            + json.dumps({"spec": task["spec"], "spec_revision": task["spec_revision"],
                          "submission": task["submission"], "dossier": task["dossier"],
                          "artifact_excerpts": self._artifact_excerpts(task)},
                         ensure_ascii=False)
        )
