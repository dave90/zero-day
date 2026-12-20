"""Candidate lead/pentester/validator control loop for native Codex actors.

The lead returns a bounded JSON dispatch plan. Findings come only from native
candidate events, and verdicts come only from distinct completed Finding
Validator turns. The dedicated native CLI and explicit Studio native runtime
select it with execution mode c; the legacy interactive run keeps its original loop.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace
from typing import Any, Awaitable, Literal

from zero.findings.schema import FindingRecord
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.native_candidate_selection import NativeCandidateSelector
from zero.runtime.native_validation_flow import (
    CONTINUE_MARKER,
    NativeValidationAttempt,
    NativeValidationOutputError,
    NativeTurnTimeout,
    completed_actor_message,
    run_bounded_actor_turns,
    validate_candidate,
)


OrchestratedOutcome = Literal["no_candidates", "candidates", "cancelled", "failed"]
MAX_PLAN_BYTES = 32_768
MAX_GOAL_CHARS = 2_000


class NativeDispatchPlanError(ValueError):
    """The lead did not return a bounded, exact pentester dispatch plan."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise NativeDispatchPlanError("duplicate dispatch plan key")
        result[key] = value
    return result


def parse_native_dispatch_plan(text: str, *, max_pentesters: int) -> tuple[str, ...]:
    """Only task goals are accepted from model text; it cannot forge a finding."""
    if type(max_pentesters) is not int or max_pentesters < 0:
        raise ValueError("max_pentesters must be nonnegative")
    try:
        size = len(text.encode("utf-8")) if isinstance(text, str) else -1
    except UnicodeEncodeError as exc:
        raise NativeDispatchPlanError("dispatch plan is not UTF-8") from exc
    if size < 0 or size > MAX_PLAN_BYTES:
        raise NativeDispatchPlanError("dispatch plan has invalid length")
    try:
        raw = json.loads(text, object_pairs_hook=_unique_keys)
    except (ValueError, RecursionError) as exc:
        raise NativeDispatchPlanError("dispatch plan must be exact JSON") from exc
    if not isinstance(raw, dict) or set(raw) != {"pentester_goals"}:
        raise NativeDispatchPlanError("dispatch plan needs only pentester_goals")
    goals = raw["pentester_goals"]
    if not isinstance(goals, list) or len(goals) > max_pentesters:
        raise NativeDispatchPlanError("dispatch plan exceeds the pentester budget")
    normalized: list[str] = []
    for goal in goals:
        if isinstance(goal, str):
            task = goal
        elif isinstance(goal, dict) and "goal" in goal and set(goal) <= {
            "name", "goal", "routes",
        }:
            name = goal.get("name", "")
            routes = goal.get("routes", [])
            if (not isinstance(name, str) or len(name) > 100
                    or any(ord(char) < 32 or ord(char) == 127 for char in name)
                    or not isinstance(routes, list) or len(routes) > 3
                    or any(not isinstance(route, str) or not route.strip()
                           or len(route) > 300
                           or any(ord(char) < 32 or ord(char) == 127 for char in route)
                           for route in routes)):
                raise NativeDispatchPlanError("dispatch plan has invalid goal metadata")
            task = goal["goal"]
            if isinstance(task, str) and routes:
                task += " Assigned routes: " + ", ".join(routes)
        else:
            raise NativeDispatchPlanError("dispatch plan needs bounded task goals")
        if (not isinstance(task, str) or not task.strip()
                or len(task) > MAX_GOAL_CHARS
                or any(ord(char) < 32 or ord(char) == 127 for char in task)):
            raise NativeDispatchPlanError("dispatch plan exceeds the pentester budget")
        normalized.append(task.strip())
    if len({goal.casefold() for goal in normalized}) != len(normalized):
        raise NativeDispatchPlanError("dispatch plan contains duplicate goals")
    return tuple(normalized)


@dataclass(frozen=True, slots=True)
class NativePentesterTurn:
    actor_id: str
    status: str
    error: str = ""


@dataclass(frozen=True, slots=True)
class NativeOrchestratedResult:
    outcome: OrchestratedOutcome
    lead_status: str
    pentesters: tuple[NativePentesterTurn, ...] = ()
    records: tuple[FindingRecord, ...] = ()
    attempts: tuple[NativeValidationAttempt, ...] = ()
    error: str = ""


class NativeOrchestratedFlow:
    """One bounded lead recon with validators for completed investigation turns."""

    def __init__(self, manager: NativeActorManager, *, lead_actor_id: str = "lead",
                 max_pentesters: int = 3, max_validations: int = 6,
                 actor_timeout: float = 30, turn_timeout: float = 180) -> None:
        if type(max_pentesters) is not int or max_pentesters < 0:
            raise ValueError("max_pentesters must be nonnegative")
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        if actor_timeout <= 0 or turn_timeout <= 0:
            raise ValueError("native flow timeouts must be positive")
        self.manager = manager
        self.lead_actor_id = lead_actor_id
        self.max_pentesters = max_pentesters
        self.max_validations = max_validations
        self.actor_timeout = actor_timeout
        self.turn_timeout = turn_timeout
        self._cancel = asyncio.Event()
        self._validation_cancel = asyncio.Event()
        self._actor_slots = asyncio.Semaphore(manager.max_concurrent)
        self._validator_slots = asyncio.Semaphore(max(1, manager.max_concurrent - 1))
        self._validation_tasks: list[asyncio.Task[NativeValidationAttempt | None]] = []
        self._candidate_selector = NativeCandidateSelector(
            max_validations, triage_followups=True,
        )
        self._timed_out_handoff_actors: set[str] = set()
        self._used = False
        self._candidate_actor_ids = [lead_actor_id]

    def request_cancel(self) -> None:
        self._cancel.set()
        self._validation_cancel.set()

    async def run(self, goal: str) -> NativeOrchestratedResult:
        if self._used:
            raise RuntimeError("native orchestrated flow is one-shot")
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError("native orchestrated goal must be nonempty")
        self._used = True
        result = NativeOrchestratedResult("failed", "unknown", error="native flow interrupted")
        cleanup_cancelled = False
        try:
            try:
                result = await self._run(goal)
            except asyncio.CancelledError:
                self.request_cancel()
                raise
            except Exception as exc:  # noqa: BLE001
                self._validation_cancel.set()
                result = NativeOrchestratedResult(
                    "failed", "unknown", error=f"{type(exc).__name__}: {exc}",
                )
        finally:
            # Every queued validator is joined before the actor manager closes;
            # no task may start a late actor after run() has returned.
            if not self._validation_cancel.is_set():
                try:
                    self._queue_selected(self._candidate_selector.finish())
                except Exception as exc:  # noqa: BLE001
                    result = replace(
                        result, outcome="failed",
                        error=(result.error + "; " if result.error else "")
                              + f"candidate selection failed: {type(exc).__name__}: {exc}",
                    )
            try:
                (attempts, validation_error), interrupted = await self._await_cleanup(
                    self._finish_validations(),
                )
                cleanup_cancelled |= interrupted
                result = replace(result, attempts=attempts)
                if validation_error:
                    result = replace(
                        result, outcome="failed",
                        error=(result.error + "; " if result.error else "") + validation_error,
                    )
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed",
                                 error=(result.error + "; " if result.error else "")
                                       + f"validator cleanup failed: {type(exc).__name__}: {exc}")
            try:
                _, interrupted = await self._await_cleanup(self.manager.close())
                cleanup_cancelled |= interrupted
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed",
                                 error=(result.error + "; " if result.error else "")
                                       + f"native actor cleanup failed: {type(exc).__name__}")
            # Replay all acknowledged candidates, including those from failed
            # turns, after validators and teardown have settled.
            try:
                actor_ids = tuple(actor_id for actor_id in self._candidate_actor_ids
                                  if self._actor_exists(actor_id))
                result = replace(result, records=self._records(actor_ids))
            except Exception as exc:  # noqa: BLE001
                result = replace(
                    result, outcome="failed",
                    error=(result.error + "; " if result.error else "")
                          + f"candidate projection failed: {type(exc).__name__}: {exc}",
                )
        if cleanup_cancelled:
            raise asyncio.CancelledError
        return result

    async def _await_cleanup(self, operation: Awaitable[Any]) -> tuple[Any, bool]:
        task = asyncio.ensure_future(operation)
        interrupted = False
        while True:
            try:
                return await asyncio.shield(task), interrupted
            except asyncio.CancelledError:
                # A second caller cancellation must not abandon validator or
                # actor teardown while their native containers still exist.
                self.request_cancel()
                interrupted = True
                if task.done():
                    return task.result(), interrupted

    def _actor_exists(self, actor_id: str) -> bool:
        try:
            self.manager.actor(actor_id)
        except NativeActorManagerError:
            return False
        return True

    async def _run(self, goal: str) -> NativeOrchestratedResult:
        if self._cancel.is_set():
            return NativeOrchestratedResult("cancelled", "not_started")
        lead_status, turn_id, early = await self._run_lead(goal)
        if early is not None:
            return early
        if self._cancel.is_set() or lead_status == "cancelled":
            return NativeOrchestratedResult(
                "cancelled", lead_status,
                records=self._records((self.lead_actor_id,)),
            )
        if lead_status != "completed":
            return NativeOrchestratedResult(
                "failed", lead_status, records=self._records((self.lead_actor_id,)),
            )

        try:
            plan = parse_native_dispatch_plan(
                completed_actor_message(
                    self.manager, self.manager.actor(self.lead_actor_id).session_id,
                    self.lead_actor_id, turn_id,
                ),
                max_pentesters=self.max_pentesters,
            )
        except (NativeValidationOutputError, NativeDispatchPlanError) as exc:
            return NativeOrchestratedResult(
                "failed", lead_status, records=self._records((self.lead_actor_id,)),
                error=f"lead dispatch plan: {exc}",
            )

        pentesters = await self._dispatch(plan, goal)
        eligible_actors = (self.lead_actor_id,) + tuple(
            turn.actor_id for turn in pentesters
            if turn.status == "completed" or turn.actor_id in self._timed_out_handoff_actors
        )
        records = self._records(eligible_actors)
        if self._cancel.is_set():
            return NativeOrchestratedResult("cancelled", lead_status, pentesters, records)
        # A peer may exhaust one native wait while other independent actors
        # complete. Keep its error visible, but do not discard the completed
        # investigation and validator evidence. Startup, teardown, and other
        # peer errors still fail the run.
        failures = [turn for turn in pentesters if turn.error or turn.status != "completed"]
        hard_failures = [turn for turn in failures if turn.status != "timed_out"]
        completed_peer = any(turn.status == "completed" for turn in pentesters)
        failure_report = "; ".join(
            f"{turn.actor_id}: {turn.error or turn.status}" for turn in failures
        )
        if hard_failures or (failures and not completed_peer):
            return NativeOrchestratedResult(
                "failed", lead_status, pentesters, records,
                error=failure_report,
            )
        if not records:
            return NativeOrchestratedResult(
                "no_candidates", lead_status, pentesters, error=failure_report,
            )
        return NativeOrchestratedResult(
            "cancelled" if self._cancel.is_set() else "candidates", lead_status,
            pentesters, records, error=failure_report,
        )

    async def _run_lead(self, goal: str) -> tuple[str, str, NativeOrchestratedResult | None]:
        async with self._actor_slots:
            lead = await self.manager.start_actor(
                "lead", self.lead_actor_id, timeout=self.actor_timeout,
            )
            if self._cancel.is_set():
                await self.manager.close_actor(lead.actor_id)
                return "not_started", "", NativeOrchestratedResult("cancelled", "not_started")
            try:
                lead_status, turn_id = await run_bounded_actor_turns(
                    self.manager, self._cancel, actor_id=lead.actor_id,
                    session_id=lead.session_id, first_turn_id="lead-1",
                    first_prompt=self._lead_prompt(goal), turn_timeout=self.turn_timeout,
                    max_turns=self.manager.turn_budgets["lead"],
                    on_completed_turn=lambda completed_turn: self._queue_completed_turn(
                        lead.actor_id, completed_turn,
                    ),
                    continuation_prompt=self._lead_continuation_prompt,
                )
            except NativeTurnTimeout as exc:
                # A timed-out turn is eligible only after verified teardown and
                # the host's sealed, cutoff-bounded candidate handoff.
                await self.manager.close_actor(lead.actor_id)
                if self._cancel.is_set():
                    return "cancelled", exc.turn_id, NativeOrchestratedResult(
                        "cancelled", "cancelled",
                    )
                if exc.phase != "wait":
                    raise
                # Seal the manager's bounded source-turn set before applying
                # the smaller validator budget. Truncating here would hide a
                # later distinct category from candidate selection.
                sealed = self.manager.seal_timeout_handoff(
                    lead.actor_id, exc.turn_id, max_candidates=100,
                )
                self._offer_records(sealed)
                return "timed_out", exc.turn_id, NativeOrchestratedResult(
                    "failed", "timed_out", records=self._records((lead.actor_id,)),
                    error=f"lead TimeoutError before dispatch plan: {exc}",
                )
            await self.manager.close_actor(lead.actor_id)
            self.manager.project_candidate_findings(lead.actor_id)
            return lead_status, turn_id, None

    async def _queue_completed_turn(self, actor_id: str, turn_id: str) -> None:
        if self._cancel.is_set() or self._validation_cancel.is_set():
            return
        records = self.manager.project_candidate_findings(actor_id).records
        self._offer_records(tuple(record for record in records
                                  if record.source_turn_id == turn_id
                                  and record.validation is None))

    def _offer_records(self, records: tuple[FindingRecord, ...]) -> None:
        if self._cancel.is_set() or self._validation_cancel.is_set():
            return
        self._queue_selected(self._candidate_selector.offer(records))

    def _queue_selected(self, records: tuple[FindingRecord, ...]) -> None:
        if self._cancel.is_set() or self._validation_cancel.is_set():
            return
        for record in records:
            index = len(self._validation_tasks) + 1
            self._validation_tasks.append(asyncio.create_task(
                self._validate_queued(index, record),
            ))

    async def _validate_queued(self, index: int, record: FindingRecord
                               ) -> NativeValidationAttempt | None:
        async with self._validator_slots:
            async with self._actor_slots:
                if self._validation_cancel.is_set():
                    return None
                return await validate_candidate(
                    self.manager, self._validation_cancel, index, record,
                    record.submitted_by, actor_timeout=self.actor_timeout,
                    turn_timeout=self.turn_timeout,
                )

    async def _finish_validations(self) -> tuple[tuple[NativeValidationAttempt, ...], str]:
        outcomes = await asyncio.gather(*self._validation_tasks, return_exceptions=True)
        attempts = tuple(outcome for outcome in outcomes
                         if isinstance(outcome, NativeValidationAttempt))
        error = next((f"validator setup failed: {type(outcome).__name__}: {outcome}"
                      for outcome in outcomes if isinstance(outcome, BaseException)
                      and not (self._cancel.is_set()
                               and isinstance(outcome, asyncio.CancelledError))), "")
        return attempts, error

    async def _dispatch(self, plan: tuple[str, ...], original_goal: str,
                        ) -> tuple[NativePentesterTurn, ...]:
        self._candidate_actor_ids.extend(f"pentester-{index}" for index in range(1, len(plan) + 1))
        # The shared semaphore accounts for pentesters and validators together.
        # A completed pentester releases its slot while peers keep investigating.
        pentester_slots = asyncio.Semaphore(self.manager.max_concurrent)

        async def run_one(index: int, delegated_goal: str) -> NativePentesterTurn:
            actor_id = f"pentester-{index}"
            turn_id = f"pentest-{index}"
            async with pentester_slots:
                async with self._actor_slots:
                    if self._cancel.is_set():
                        return NativePentesterTurn(actor_id, "not_started")
                    try:
                        handle = await self.manager.start_actor(
                            "pentester", actor_id, timeout=self.actor_timeout,
                        )
                        try:
                            if self._cancel.is_set():
                                return NativePentesterTurn(actor_id, "not_started")
                            status, _last_turn_id = await run_bounded_actor_turns(
                                self.manager, self._cancel, actor_id=actor_id,
                                session_id=handle.session_id, first_turn_id=turn_id,
                                first_prompt=self._pentester_prompt(original_goal, delegated_goal),
                                turn_timeout=self.turn_timeout,
                                max_turns=self.manager.turn_budgets["pentester"],
                                on_completed_turn=lambda completed_turn: self._queue_completed_turn(
                                    actor_id, completed_turn,
                                ),
                                continuation_prompt=lambda number: (
                                    self._pentester_continuation_prompt(number, delegated_goal)
                                ),
                            )
                            return NativePentesterTurn(actor_id, status)
                        finally:
                            await self.manager.close_actor(actor_id)
                    except NativeTurnTimeout as exc:
                        if exc.phase == "wait" and not self._cancel.is_set():
                            try:
                                # The actor has been closed by the inner finally.
                                # Only the host-cutoff seal makes this incomplete
                                # turn's acknowledged candidates eligible.
                                sealed = self.manager.seal_timeout_handoff(
                                    actor_id, exc.turn_id, max_candidates=100,
                                )
                                self._offer_records(sealed)
                                if sealed:
                                    self._timed_out_handoff_actors.add(actor_id)
                            except Exception as handoff_exc:  # noqa: BLE001
                                return NativePentesterTurn(
                                    actor_id, "failed",
                                    f"{type(exc).__name__}: {exc}; timeout handoff failed: "
                                    f"{type(handoff_exc).__name__}: {handoff_exc}",
                                )
                            return NativePentesterTurn(
                                actor_id, "timed_out", f"{type(exc).__name__}: {exc}",
                            )
                        return NativePentesterTurn(
                            actor_id, "failed", f"{type(exc).__name__}: {exc}",
                        )
                    except Exception as exc:  # noqa: BLE001
                        return NativePentesterTurn(
                            actor_id, "failed", f"{type(exc).__name__}: {exc}",
                        )

        return tuple(await asyncio.gather(*(
            run_one(index, delegated_goal) for index, delegated_goal in enumerate(plan, 1)
        )))

    def _records(self, actor_ids: tuple[str, ...]) -> tuple[FindingRecord, ...]:
        by_id: dict[str, FindingRecord] = {}
        for actor_id in actor_ids:
            for record in self.manager.project_candidate_findings(actor_id).records:
                by_id[record.id] = record
        return tuple(by_id.values())

    def _lead_prompt(self, goal: str) -> str:
        continuation = ""
        if self.manager.turn_budgets["lead"] > 1:
            continuation = (
                "If a concrete blocking prerequisite prevents any useful delegation, "
                f"return exactly this sentence: {CONTINUE_MARKER} "
                "Use a later turn only for that prerequisite.\n"
            )
        return (
            "You are Zero's lead pentester. Reconnoiter the frozen scope in /work/pentest.md "
            "with reviewed native Kali and browser tools. Submit each observed vulnerability "
            "through zero_findings.submit_candidate_finding with concrete evidence. "
            "Delegate early: after initial reconnaissance, return a dispatch plan as soon as "
            "you can name concrete independent investigations. Submitted candidates do not "
            "need further lead reconnaissance before delegation. Once routes for the plan "
            "are known, stop tool use and return the JSON immediately. "
            "Divide specialist goals by failure mode, not only by endpoint. When the target "
            "offers them, cover user-controlled input and both server-side and browser "
            "rendering, identity and access control, and data exposure as distinct lines of "
            "inquiry. Give every exposed input failure mode from the target navigation a "
            "representative named route: parameterized lookup, command-like utility, file "
            "or import input, and browser rendering when present. A route can need both "
            "server-side and browser checks within the input goal. Give each specialist at "
            "most three concrete routes or user flows seen in reconnaissance; put a fourth "
            "input mode in the data goal if needed. Avoid open-ended requests to exhaust "
            "a whole category; "
            "specialists must finish their assigned checks so validators can run. "
            "In your final message return exactly one bare JSON object with key "
            "pentester_goals: an array of distinct goal strings, or [] if no more "
            "work is warranted. Each array item must be a string, not an object. "
            "Do not put findings in the JSON text.\n"
            f"{continuation}"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Maximum pentester goals: {self.max_pentesters}\nGoal: {goal}"
        )

    def _lead_continuation_prompt(self, number: int) -> str:
        max_turns = self.manager.turn_budgets["lead"]
        continuation = (
            f"If a concrete blocking prerequisite still prevents any useful delegation, "
            f"return exactly this sentence: {CONTINUE_MARKER} "
            "Otherwise return the dispatch JSON now. "
            if number < max_turns else "Return the dispatch JSON now. "
        )
        return (
            "Continue the lead's investigation within the frozen scope. Finish only the "
            "blocking prerequisite and delegate concrete independent goals early. Stop tool "
            "use and return the JSON as soon as the routes for those goals are known. "
            "Keep input handling, identity/access control, and data exposure distinct when "
            "those surfaces exist. Cover representative lookup, command-like, file/import, "
            "and browser rendering routes within the input goal when available. Check both "
            "server and browser effects of the same route when relevant. Bound each goal to "
            "at most three concrete routes or user flows; put a fourth input mode in the "
            "data goal if needed. "
            "Return exactly one bare JSON object with key pentester_goals containing an "
            "array of distinct goal strings, or [] if none is warranted. Each item must be "
            "a string, not an object. "
            "Do not put findings in the JSON text. "
            f"{continuation}"
            f"This is lead turn {number} of {max_turns}."
        )

    def _pentester_prompt(self, original_goal: str, delegated_goal: str) -> str:
        continuation = ""
        if self.manager.turn_budgets["pentester"] > 1:
            continuation = (
                "Work in short turns so independent validation can start. After submitting "
                "two distinct candidates in this turn, stop using tools and return exactly "
                f"this sentence: {CONTINUE_MARKER} Do this even if other assigned tests "
                "remain; the next turn keeps your actor state. After one candidate, you may "
                "also use that sentence when a concrete unfinished test needs more work. Give a final "
                "response only after accounting for every named surface or failure mode in "
                "your delegated goal. Finish once those checks are done. Do not expand into "
                "adjacent routes unless needed to reproduce a candidate.\n"
            )
        return (
            "You are an independent pentester in Zero's orchestrated run. Investigate the "
            "delegated goal within the frozen scope in /work/pentest.md using reviewed native "
            "Kali and browser tools. Submit observed vulnerabilities through "
            "zero_findings.submit_candidate_finding with concrete evidence. A final text "
            "answer is not a finding. Complete the delegated test promptly and submit "
            "each observed candidate as soon as its evidence is concrete. Use representative "
            "probes for each assigned flow and stop when those flows are accounted for. "
            "For suspected injection, compare a control request with benign true and false "
            "predicates before ruling it out; a literal quote alone is inconclusive.\n"
            f"{continuation}"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Original goal: {original_goal}\nDelegated goal: {delegated_goal}"
        )

    def _pentester_continuation_prompt(self, number: int, delegated_goal: str) -> str:
        max_turns = self.manager.turn_budgets["pentester"]
        continuation = (
            "After two new candidates in this turn, stop using tools and return exactly this "
            f"sentence: {CONTINUE_MARKER} Use it sooner when a separate unfinished test "
            "needs another turn. Give a final response only after all assigned tests are "
            "accounted for. "
            if number < max_turns else "Give your final response now. "
        )
        return (
            "Continue the same delegated test within the frozen scope using reviewed native "
            "tools. Submit each observed candidate with concrete evidence promptly. "
            "Finish after the delegated checks; do not broaden into adjacent routes. "
            f"Delegated goal: {delegated_goal}. "
            f"{continuation}"
            f"This is pentester turn {number} of {max_turns}."
        )
