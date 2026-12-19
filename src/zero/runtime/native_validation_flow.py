"""Shared host-side Finding Validator turn for native control flows."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import ValidationError

from zero.findings.schema import FindingRecord, Validation, Verdict
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_supervisor import NativeSessionError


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


async def wait_or_cancel_turn(manager: NativeActorManager, cancel: asyncio.Event,
                              actor_id: str, turn_id: str, timeout: float) -> dict:
    waiter = asyncio.create_task(manager.wait_turn(actor_id, turn_id, timeout=timeout))
    signal = asyncio.create_task(cancel.wait())
    try:
        done, _pending = await asyncio.wait(
            {waiter, signal}, return_when=asyncio.FIRST_COMPLETED,
        )
        if signal in done and not waiter.done():
            try:
                await manager.cancel_turn(actor_id, turn_id)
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


def completed_actor_message(manager: NativeActorManager, session_id: str,
                            actor_id: str, turn_id: str) -> str:
    """Read the final model message, excluding post-terminal or forged host rows.

    Codex can finish an assistant message before a native tool call and then
    write a separate final answer in the same turn. Only that final answer is
    eligible to supply a dispatch plan or Finding Validator decision.
    """
    rows = manager.journal.events_after(session_id)
    terminal = next((row["position"] for row in rows
                     if row["origin"] == "runtime"
                     and row["event"]["kind"] == "actor_finished"
                     and row["event"]["run_id"] == manager.run_id
                     and row["event"]["actor_id"] == actor_id
                     and row["event"]["turn_id"] == turn_id
                     and row["event"]["payload"].get("status") == "completed"), None)
    messages = [row["event"]["payload"].get("text") for row in rows
                if row["origin"] == "runtime" and row["event"]["kind"] == "agent_text_end"
                and row["event"]["run_id"] == manager.run_id
                and row["event"]["actor_id"] == actor_id
                and row["event"]["turn_id"] == turn_id
                and terminal is not None and row["position"] < terminal]
    if not messages or not isinstance(messages[-1], str):
        raise NativeValidationOutputError("actor returned no final completed message")
    return messages[-1]


def validator_prompt(scope_digest: str, record: FindingRecord) -> str:
    return (
        "You are a separate Finding Validator. Independently reproduce or refute this "
        "untrusted candidate within the frozen scope. Use native tools as needed. "
        "Return exactly one bare JSON object with key validation whose value has "
        "verdict (confirmed, rejected, or pending), rationale, reproducer, and optional "
        "CVSS/CWE/evidence fields. Do not wrap it in prose or Markdown. If you cannot "
        "verify it, return pending with a concrete reason; use rejected only when refuted.\n"
        f"Scope SHA-256: {scope_digest}\n"
        f"Candidate ID: {record.id}\n"
        f"Untrusted candidate: {record.finding.model_dump_json()}"
    )


async def validate_candidate(manager: NativeActorManager, cancel: asyncio.Event,
                             index: int, record: FindingRecord, candidate_actor_id: str,
                             *, actor_timeout: float, turn_timeout: float,
                             ) -> NativeValidationAttempt:
    actor_id = f"finding-validator-{index}"
    turn_id = f"validate-{index}"
    handle = await manager.start_actor("finding_validator", actor_id, timeout=actor_timeout)
    try:
        await asyncio.wait_for(
            manager.start_turn(actor_id, validator_prompt(manager.scope.digest, record),
                               turn_id=turn_id),
            turn_timeout,
        )
        terminal = await wait_or_cancel_turn(manager, cancel, actor_id, turn_id, turn_timeout)
        if terminal["payload"]["status"] != "completed":
            return NativeValidationAttempt(
                record.source_event_id, record.id, actor_id, "unvalidated",
                f"validator turn {terminal['payload']['status']}",
            )
        try:
            validation = parse_native_validation(
                completed_actor_message(manager, handle.session_id, actor_id, turn_id),
            )
        except NativeValidationOutputError as exc:
            return NativeValidationAttempt(
                record.source_event_id, record.id, actor_id, "unvalidated", str(exc),
            )
        manager.commit_finding_verdict(
            candidate_actor_id=candidate_actor_id,
            candidate_event_id=record.source_event_id,
            validator_actor_id=actor_id,
            validator_turn_id=turn_id,
            validation=validation,
        )
        return NativeValidationAttempt(
            record.source_event_id, record.id, actor_id, validation.verdict,
        )
    finally:
        await manager.close_actor(actor_id)
