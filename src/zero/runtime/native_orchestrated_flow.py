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
from typing import Any, Literal

from zero.findings.schema import FindingRecord
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.native_validation_flow import (
    NativeValidationAttempt,
    NativeValidationOutputError,
    completed_actor_message,
    validate_candidate,
    wait_or_cancel_turn,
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
    if (not isinstance(goals, list) or len(goals) > max_pentesters
            or any(not isinstance(goal, str) or not goal.strip()
                   or len(goal) > MAX_GOAL_CHARS
                   or any(ord(char) < 32 or ord(char) == 127 for char in goal)
                   for goal in goals)):
        raise NativeDispatchPlanError("dispatch plan exceeds the pentester budget")
    normalized = tuple(goal.strip() for goal in goals)
    if len({goal.casefold() for goal in normalized}) != len(normalized):
        raise NativeDispatchPlanError("dispatch plan contains duplicate goals")
    return normalized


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
    """One lead recon turn, concurrent bounded pentesters, then validators."""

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
        self._used = False
        self._candidate_actor_ids = [lead_actor_id]

    def request_cancel(self) -> None:
        self._cancel.set()

    async def run(self, goal: str) -> NativeOrchestratedResult:
        if self._used:
            raise RuntimeError("native orchestrated flow is one-shot")
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError("native orchestrated goal must be nonempty")
        self._used = True
        result = NativeOrchestratedResult("failed", "unknown", error="native flow interrupted")
        try:
            try:
                result = await self._run(goal)
            except Exception as exc:  # noqa: BLE001
                result = NativeOrchestratedResult(
                    "failed", "unknown", error=f"{type(exc).__name__}: {exc}",
                )
        finally:
            try:
                await self.manager.close()
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed",
                                 error=(result.error + "; " if result.error else "")
                                       + f"native actor cleanup failed: {type(exc).__name__}")
            if result.outcome in {"failed", "cancelled"}:
                # Failed actors can still have journal-acknowledged candidate
                # evidence. Replay after teardown but leave it pending.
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
        return result

    def _actor_exists(self, actor_id: str) -> bool:
        try:
            self.manager.actor(actor_id)
        except NativeActorManagerError:
            return False
        return True

    async def _run(self, goal: str) -> NativeOrchestratedResult:
        if self._cancel.is_set():
            return NativeOrchestratedResult("cancelled", "not_started")
        lead = await self.manager.start_actor("lead", self.lead_actor_id,
                                              timeout=self.actor_timeout)
        if self._cancel.is_set():
            return NativeOrchestratedResult("cancelled", "not_started")
        turn_id = "lead-1"
        await asyncio.wait_for(
            self.manager.start_turn(lead.actor_id, self._lead_prompt(goal), turn_id=turn_id),
            self.turn_timeout,
        )
        terminal = await wait_or_cancel_turn(
            self.manager, self._cancel, lead.actor_id, turn_id, self.turn_timeout,
        )
        lead_status = terminal["payload"]["status"]
        await self.manager.close_actor(lead.actor_id)
        self.manager.project_candidate_findings(lead.actor_id)
        if self._cancel.is_set() or lead_status == "cancelled":
            return NativeOrchestratedResult(
                "cancelled", lead_status,
                records=self._records((lead.actor_id,)),
            )
        if lead_status != "completed":
            return NativeOrchestratedResult(
                "failed", lead_status, records=self._records((lead.actor_id,)),
            )

        try:
            plan = parse_native_dispatch_plan(
                completed_actor_message(self.manager, lead.session_id, lead.actor_id, turn_id),
                max_pentesters=self.max_pentesters,
            )
        except (NativeValidationOutputError, NativeDispatchPlanError) as exc:
            return NativeOrchestratedResult(
                "failed", lead_status, records=self._records((lead.actor_id,)),
                error=f"lead dispatch plan: {exc}",
            )

        pentesters = await self._dispatch(plan, goal)
        completed_actors = (lead.actor_id,) + tuple(
            turn.actor_id for turn in pentesters if turn.status == "completed"
        )
        records = self._records(completed_actors)
        if self._cancel.is_set():
            return NativeOrchestratedResult("cancelled", lead_status, pentesters, records)
        failures = [turn for turn in pentesters if turn.error or turn.status != "completed"]
        if failures:
            first = failures[0]
            return NativeOrchestratedResult(
                "failed", lead_status, pentesters, records,
                error=f"{first.actor_id}: {first.error or first.status}",
            )
        if not records:
            return NativeOrchestratedResult("no_candidates", lead_status, pentesters)

        attempts: list[NativeValidationAttempt] = []
        for index, record in enumerate(records[:self.max_validations], start=1):
            if self._cancel.is_set():
                break
            try:
                attempts.append(await validate_candidate(
                    self.manager, self._cancel, index, record, record.submitted_by,
                    actor_timeout=self.actor_timeout, turn_timeout=self.turn_timeout,
                ))
            except Exception as exc:  # noqa: BLE001
                return NativeOrchestratedResult(
                    "failed", lead_status, pentesters, self._records(completed_actors),
                    tuple(attempts), f"validator setup failed: {type(exc).__name__}: {exc}",
                )
        return NativeOrchestratedResult(
            "cancelled" if self._cancel.is_set() else "candidates", lead_status,
            pentesters, self._records(completed_actors), tuple(attempts),
        )

    async def _dispatch(self, plan: tuple[str, ...], original_goal: str,
                        ) -> tuple[NativePentesterTurn, ...]:
        self._candidate_actor_ids.extend(f"pentester-{index}" for index in range(1, len(plan) + 1))
        slots = asyncio.Semaphore(self.manager.max_concurrent)

        async def run_one(index: int, delegated_goal: str) -> NativePentesterTurn:
            actor_id = f"pentester-{index}"
            turn_id = f"pentest-{index}"
            async with slots:
                if self._cancel.is_set():
                    return NativePentesterTurn(actor_id, "not_started")
                try:
                    handle = await self.manager.start_actor(
                        "pentester", actor_id, timeout=self.actor_timeout,
                    )
                    try:
                        if self._cancel.is_set():
                            return NativePentesterTurn(actor_id, "not_started")
                        await asyncio.wait_for(
                            self.manager.start_turn(
                                actor_id, self._pentester_prompt(original_goal, delegated_goal),
                                turn_id=turn_id,
                            ),
                            self.turn_timeout,
                        )
                        terminal = await wait_or_cancel_turn(
                            self.manager, self._cancel, handle.actor_id, turn_id,
                            self.turn_timeout,
                        )
                        return NativePentesterTurn(actor_id, terminal["payload"]["status"])
                    finally:
                        await self.manager.close_actor(actor_id)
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
        return (
            "You are Zero's lead pentester. Reconnoiter the frozen scope in /work/pentest.md "
            "with reviewed native Kali and browser tools. Submit each observed vulnerability "
            "through zero_findings.submit_candidate_finding with concrete evidence. "
            "In your final message return exactly one bare JSON object with key "
            "pentester_goals: an array of distinct investigation goals, or [] if no more "
            "work is warranted. Do not put findings in the JSON text.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Maximum pentester goals: {self.max_pentesters}\nGoal: {goal}"
        )

    def _pentester_prompt(self, original_goal: str, delegated_goal: str) -> str:
        return (
            "You are an independent pentester in Zero's orchestrated run. Investigate the "
            "delegated goal within the frozen scope in /work/pentest.md using reviewed native "
            "Kali and browser tools. Submit observed vulnerabilities through "
            "zero_findings.submit_candidate_finding with concrete evidence. A final text "
            "answer is not a finding.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Original goal: {original_goal}\nDelegated goal: {delegated_goal}"
        )
