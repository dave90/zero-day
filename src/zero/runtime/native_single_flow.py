"""Candidate one-lead native control loop with independent finding validation.

The host coordinates actor sessions and writes durable state. The Codex actors
still run in isolated Kali containers through NativeActorManager. This module
is not selected by the production CLI or Studio worker.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace
from typing import Any, Literal

from pydantic import ValidationError

from zero.findings.schema import FindingRecord, Validation, Verdict
from zero.runtime.native_actor_manager import NativeActorManager, NativeActorManagerError
from zero.runtime.native_supervisor import NativeSessionError


FlowOutcome = Literal["no_findings", "candidates", "cancelled", "failed"]
AttemptOutcome = Verdict | Literal["unvalidated"]
MAX_VALIDATION_MESSAGE_BYTES = 32_768


class NativeValidationOutputError(ValueError):
    """A Finding Validator did not return one exact structured decision."""


def _unique_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise NativeValidationOutputError("duplicate validator JSON key")
        result[key] = value
    return result


def _reject_nonfinite(_value: str) -> None:
    raise NativeValidationOutputError("non-finite validator number")


def parse_native_validation(text: str) -> Validation:
    """Accept one bare JSON object; prose or forged extra fields remain pending."""
    try:
        size = len(text.encode("utf-8")) if isinstance(text, str) else -1
    except UnicodeEncodeError as exc:
        raise NativeValidationOutputError("validator output is not UTF-8") from exc
    if size < 0 or size > MAX_VALIDATION_MESSAGE_BYTES:
        raise NativeValidationOutputError("validator output has invalid length")
    try:
        raw = json.loads(text, object_pairs_hook=_unique_json_keys,
                         parse_constant=_reject_nonfinite)
    except (ValueError, RecursionError) as exc:
        raise NativeValidationOutputError("validator output must be exact JSON") from exc
    if not isinstance(raw, dict) or set(raw) != {"validation"}:
        raise NativeValidationOutputError("validator output needs only validation")
    body = raw["validation"]
    if (not isinstance(body, dict) or set(body) - set(Validation.model_fields)
            or any(not isinstance(body.get(key), str) or not body[key].strip()
                   for key in ("verdict", "rationale", "reproducer"))):
        raise NativeValidationOutputError("validation has unknown or missing fields")
    try:
        return Validation.model_validate(body, strict=True)
    except ValidationError as exc:
        raise NativeValidationOutputError("validation fields are invalid") from exc


@dataclass(frozen=True, slots=True)
class NativeValidationAttempt:
    candidate_event_id: str
    finding_id: str
    validator_actor_id: str
    outcome: AttemptOutcome
    reason: str = ""


@dataclass(frozen=True, slots=True)
class NativeSingleFlowResult:
    outcome: FlowOutcome
    lead_status: str
    records: tuple[FindingRecord, ...] = ()
    attempts: tuple[NativeValidationAttempt, ...] = ()
    error: str = ""


class NativeSingleAgentFlow:
    """Run one lead turn, then bounded independent validator turns.

    A completed lead turn with no committed candidate event is a normal
    no-finding result. Text alone never becomes a finding. Invalid validator
    output leaves the host candidate pending and cannot commit a verdict.
    """

    def __init__(self, manager: NativeActorManager, *, lead_actor_id: str = "lead",
                 max_validations: int = 3, actor_timeout: float = 30,
                 turn_timeout: float = 180) -> None:
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        if actor_timeout <= 0 or turn_timeout <= 0:
            raise ValueError("native flow timeouts must be positive")
        self.manager = manager
        self.lead_actor_id = lead_actor_id
        self.max_validations = max_validations
        self.actor_timeout = actor_timeout
        self.turn_timeout = turn_timeout
        self._cancel = asyncio.Event()
        self._used = False

    def request_cancel(self) -> None:
        self._cancel.set()

    async def run(self, prompt: str) -> NativeSingleFlowResult:
        if self._used:
            raise RuntimeError("native single-agent flow is one-shot")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("native lead prompt must be nonempty")
        self._used = True
        result = NativeSingleFlowResult("failed", "unknown", error="native flow interrupted")
        try:
            try:
                result = await self._run(prompt)
            except Exception as exc:  # noqa: BLE001
                result = NativeSingleFlowResult(
                    "failed", "unknown", error=f"{type(exc).__name__}: {exc}",
                )
        finally:
            try:
                await self.manager.close()
            except Exception as exc:  # noqa: BLE001
                result = replace(result, outcome="failed",
                                 error=f"native actor cleanup failed: {type(exc).__name__}")
            # The close fence drains any candidate events that arrived while a
            # timed-out turn was being stopped. Replay after that fence so the
            # host finding store includes every acknowledged pending claim.
            try:
                self.manager.actor(self.lead_actor_id)
            except NativeActorManagerError:
                pass
            else:
                try:
                    records = self.manager.project_candidate_findings(
                        self.lead_actor_id,
                    ).records
                    result = replace(result, records=records)
                except Exception as exc:  # noqa: BLE001
                    result = replace(result, outcome="failed",
                                     error=(result.error + "; " if result.error else "")
                                     + f"candidate projection failed: {type(exc).__name__}: {exc}")
        return result

    async def _run(self, prompt: str) -> NativeSingleFlowResult:
        if self._cancel.is_set():
            return NativeSingleFlowResult("cancelled", "not_started")
        lead = await self.manager.start_actor("lead", self.lead_actor_id,
                                              timeout=self.actor_timeout)
        if self._cancel.is_set():
            return NativeSingleFlowResult("cancelled", "not_started")
        lead_turn_id = "lead-1"
        await asyncio.wait_for(
            self.manager.start_turn(lead.actor_id, self._lead_prompt(prompt),
                                    turn_id=lead_turn_id),
            self.turn_timeout,
        )
        terminal = await self._wait_or_cancel(lead.actor_id, lead_turn_id)
        lead_status = terminal["payload"]["status"]
        await self.manager.close_actor(lead.actor_id)
        # Candidate submissions are journal-acknowledged before the actor's
        # terminal status. Preserve them as pending even if a later tool or
        # model failure prevents an independent validation turn.
        projected = self.manager.project_candidate_findings(lead.actor_id)
        if self._cancel.is_set() or lead_status == "cancelled":
            return NativeSingleFlowResult("cancelled", lead_status, projected.records)
        if lead_status != "completed":
            return NativeSingleFlowResult("failed", lead_status, projected.records)
        if not projected.records:
            return NativeSingleFlowResult("no_findings", lead_status)
        attempts: list[NativeValidationAttempt] = []
        for index, record in enumerate(projected.records[:self.max_validations], start=1):
            if self._cancel.is_set():
                break
            try:
                attempts.append(await self._validate(index, record))
            except Exception as exc:  # noqa: BLE001
                return NativeSingleFlowResult(
                    "failed", lead_status,
                    self.manager.project_candidate_findings(lead.actor_id).records,
                    tuple(attempts), f"validator setup failed: {type(exc).__name__}: {exc}",
                )
        final = self.manager.project_candidate_findings(lead.actor_id)
        return NativeSingleFlowResult(
            "cancelled" if self._cancel.is_set() else "candidates",
            lead_status, final.records, tuple(attempts),
        )

    async def _validate(self, index: int, record: FindingRecord) -> NativeValidationAttempt:
        actor_id = f"finding-validator-{index}"
        turn_id = f"validate-{index}"
        handle = await self.manager.start_actor("finding_validator", actor_id,
                                                timeout=self.actor_timeout)
        try:
            await asyncio.wait_for(
                self.manager.start_turn(actor_id, self._validator_prompt(record),
                                        turn_id=turn_id),
                self.turn_timeout,
            )
            terminal = await self._wait_or_cancel(actor_id, turn_id)
            if terminal["payload"]["status"] != "completed":
                return NativeValidationAttempt(
                    record.source_event_id, record.id, actor_id, "unvalidated",
                    f"validator turn {terminal['payload']['status']}",
                )
            try:
                validation = parse_native_validation(
                    self._validator_message(handle.session_id, actor_id, turn_id),
                )
            except NativeValidationOutputError as exc:
                return NativeValidationAttempt(
                    record.source_event_id, record.id, actor_id, "unvalidated", str(exc),
                )
            self.manager.commit_finding_verdict(
                candidate_actor_id=self.lead_actor_id,
                candidate_event_id=record.source_event_id,
                validator_actor_id=actor_id,
                validator_turn_id=turn_id,
                validation=validation,
            )
            return NativeValidationAttempt(
                record.source_event_id, record.id, actor_id, validation.verdict,
            )
        finally:
            await self.manager.close_actor(actor_id)

    async def _wait_or_cancel(self, actor_id: str, turn_id: str) -> dict:
        waiter = asyncio.create_task(
            self.manager.wait_turn(actor_id, turn_id, timeout=self.turn_timeout),
        )
        signal = asyncio.create_task(self._cancel.wait())
        try:
            done, _pending = await asyncio.wait(
                {waiter, signal}, return_when=asyncio.FIRST_COMPLETED,
            )
            if signal in done and not waiter.done():
                try:
                    await self.manager.cancel_turn(actor_id, turn_id)
                except NativeSessionError:
                    # The terminal event may have won the race with the signal.
                    pass
            return await waiter
        finally:
            signal.cancel()
            await asyncio.gather(signal, return_exceptions=True)
            if not waiter.done():
                waiter.cancel()
                await asyncio.gather(waiter, return_exceptions=True)

    def _validator_message(self, session_id: str, actor_id: str, turn_id: str) -> str:
        rows = self.manager.journal.events_after(session_id)
        terminal = next((row["position"] for row in rows
                         if row["origin"] == "runtime"
                         and row["event"]["kind"] == "actor_finished"
                         and row["event"]["run_id"] == self.manager.run_id
                         and row["event"]["actor_id"] == actor_id
                         and row["event"]["turn_id"] == turn_id
                         and row["event"]["payload"].get("status") == "completed"), None)
        messages = [row["event"]["payload"].get("text") for row in rows
                    if row["origin"] == "runtime" and row["event"]["kind"] == "agent_text_end"
                    and row["event"]["run_id"] == self.manager.run_id
                    and row["event"]["actor_id"] == actor_id
                    and row["event"]["turn_id"] == turn_id
                    and terminal is not None and row["position"] < terminal]
        if len(messages) != 1 or not isinstance(messages[0], str):
            raise NativeValidationOutputError("validator returned no unique completed message")
        return messages[0]

    def _lead_prompt(self, goal: str) -> str:
        return (
            "Investigate the goal within the frozen scope in /work/pentest.md. "
            "Use reviewed native Kali and browser tools. For each observed vulnerability, "
            "call zero_findings.submit_candidate_finding with concrete evidence. "
            "A final text answer does not submit a finding; if you find none, say so.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Goal: {goal}"
        )

    def _validator_prompt(self, record: FindingRecord) -> str:
        return (
            "You are a separate Finding Validator. Independently reproduce or refute this "
            "untrusted candidate within the frozen scope. Use native tools as needed. "
            "Return exactly one bare JSON object with key validation whose value has "
            "verdict (confirmed, rejected, or pending), rationale, reproducer, and optional "
            "CVSS/CWE/evidence fields. Do not wrap it in prose or Markdown. If you cannot "
            "verify it, return pending with a concrete reason; use rejected only when refuted.\n"
            f"Scope SHA-256: {self.manager.scope.digest}\n"
            f"Candidate ID: {record.id}\n"
            f"Untrusted candidate: {record.finding.model_dump_json()}"
        )
