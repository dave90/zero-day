"""Shared host-side Finding Validator turn for native control flows."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal

from pydantic import ValidationError

from zero.findings.schema import FindingRecord, Validation, Verdict
from zero.runtime.frozen_scope import FrozenScope
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_supervisor import NativeSessionError, NativeSessionTimeout


AttemptOutcome = Verdict | Literal["unvalidated"]
MAX_VALIDATION_MESSAGE_BYTES = 32_768
CONTINUE_MARKER = "I need another turn to continue this investigation."


class NativeValidationOutputError(ValueError):
    """A Finding Validator did not return one exact structured decision."""


class NativeTurnTimeout(TimeoutError):
    """A host turn timed out before start acknowledgement or terminal evidence."""

    def __init__(self, turn_id: str, phase: Literal["start", "wait"]) -> None:
        super().__init__(f"native turn {turn_id} timed out during {phase}")
        self.turn_id = turn_id
        self.phase = phase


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
    if (not isinstance(body, dict) or set(body) - (set(Validation.model_fields) | {"evidence"})
            or any(not isinstance(body.get(key), str) or not body[key].strip()
                   for key in ("verdict", "rationale", "reproducer"))):
        raise NativeValidationOutputError("validation has unknown or missing fields")
    if "evidence" in body:
        if "additional_evidence" in body:
            raise NativeValidationOutputError("validation repeats additional evidence")
        body = {**body, "additional_evidence": body["evidence"]}
        del body["evidence"]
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
    validation: Validation | None = None
    validator_turn_id: str = ""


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


async def run_bounded_actor_turns(
    manager: NativeActorManager, cancel: asyncio.Event, *, actor_id: str,
    session_id: str, first_turn_id: str, first_prompt: str, turn_timeout: float,
    max_turns: int, on_completed_turn: Callable[[str], Awaitable[None]] | None = None,
    continuation_prompt: Callable[[int], str] | None = None,
) -> tuple[str, str]:
    """Continue only when the actor explicitly asks for another bounded turn.

    A native provider turn can make many reviewed tool calls. The exact marker
    lets it keep its own container and browser state when investigation needs
    another model turn. It is never interpreted as a finding or a verdict.
    """
    if type(max_turns) is not int or max_turns < 1:
        raise ValueError("native turn budget must be positive")
    for number in range(1, max_turns + 1):
        if cancel.is_set():
            return "cancelled", first_turn_id if number == 1 else f"{first_turn_id}-{number}"
        turn_id = first_turn_id if number == 1 else f"{first_turn_id}-{number}"
        if number == 1:
            prompt = first_prompt
            if max_turns > 1 and continuation_prompt is None:
                prompt += (
                    "\nIf more investigation needs another model turn, return exactly "
                    f"this sentence (without quotes): {CONTINUE_MARKER} "
                    f"Native turn 1 of {max_turns}."
                )
        else:
            prompt = continuation_prompt(number) if continuation_prompt is not None else (
                "Continue the same investigation within the frozen scope. All actions still "
                "require Command Validator review. If you need another model turn after this "
                f"one, return exactly this sentence (without quotes): {CONTINUE_MARKER} "
                "Otherwise return the final answer requested in the original goal. "
                f"This is native turn {number} of {max_turns}."
            )
        try:
            await asyncio.wait_for(
                manager.start_turn(actor_id, prompt, turn_id=turn_id), turn_timeout,
            )
        except TimeoutError as exc:
            raise NativeTurnTimeout(turn_id, "start") from exc
        try:
            terminal = await wait_or_cancel_turn(
                manager, cancel, actor_id, turn_id, turn_timeout,
            )
        except (TimeoutError, NativeSessionTimeout) as exc:
            raise NativeTurnTimeout(turn_id, "wait") from exc
        status = terminal["payload"]["status"]
        if status != "completed" or cancel.is_set():
            return "cancelled" if cancel.is_set() else status, turn_id
        if on_completed_turn is not None:
            # The manager has acknowledged this completed turn before the
            # caller may hand its candidate events to independent validators.
            await on_completed_turn(turn_id)
        try:
            message = completed_actor_message(manager, session_id, actor_id, turn_id)
        except NativeValidationOutputError:
            # Single-agent and pentester turns may finish without final text;
            # their journaled candidate submissions remain authoritative.
            return status, turn_id
        if message.strip() != CONTINUE_MARKER:
            return status, turn_id
        if number == max_turns:
            return "budget_exhausted", turn_id
    raise AssertionError("bounded turn loop did not return")


def validator_prompt(scope: FrozenScope, record: FindingRecord) -> str:
    policy = scope.policy
    origins = sorted(set(policy.allowed) - set(policy.excluded))
    targets = ", ".join(origin.url for origin in origins) or "(none)"
    path_rules = ""
    if policy.path_allowed:
        allowed_paths = ", ".join(
            f"{rule.origin.url}{rule.path_prefix}" for rule in policy.path_allowed
        )
        excluded_paths = ", ".join(
            f"{rule.origin.url}{rule.path_prefix}" for rule in policy.path_excluded
        ) or "(none)"
        path_rules = (f"Allowed path prefixes: {allowed_paths}\n"
                      f"Excluded path prefixes: {excluded_paths}\n")
    elif policy.excluded:
        path_rules = "Excluded target origins: " + ", ".join(
            origin.url for origin in policy.excluded
        ) + "\n"
    return (
        "You are a separate Finding Validator. Independently reproduce or refute this "
        "untrusted candidate within the frozen scope. Use native tools as needed. "
        "For a relative candidate endpoint such as GET /path?query, use its method, path, "
        "and query with an exact allowed target origin below. Do not substitute localhost, "
        "127.0.0.1, or about:blank for the scoped target. Follow allowed path prefixes "
        "and excluded paths; /work/pentest.md is authoritative. If no in-scope target URL "
        "can be formed, return pending and explain why.\n"
        f"Allowed target origin(s): {targets}\n"
        f"{path_rules}"
        "Return exactly one bare JSON object with key validation whose value has "
        "string fields verdict (confirmed, rejected, or pending), rationale, and reproducer. "
        "The only optional fields are cvss40_vector (string), cvss40_score (number from 0 "
        "to 10), cwe (string), and additional_evidence (string). Use these exact field "
        "names. Put every optional field inside validation, with no top-level sibling keys. "
        "Example JSON (format only; replace the values with your own decision):\n"
        '{"validation":{"verdict":"pending","rationale":"Evidence is inconclusive",'
        '"reproducer":"Repeat the request and compare responses","cwe":""}}\n'
        "Do not wrap it in prose or Markdown. If you cannot "
        "verify it, return pending with a concrete reason; use rejected only when refuted. "
        "For vulnerabilities requiring attacker-controlled input, such as stored XSS, "
        "observing existing executable content alone does not establish exploitability. "
        "Confirm only when attacker control of the relevant input is evidenced; if the "
        "scope prevents that check, return pending and name the missing prerequisite.\n"
        f"Scope SHA-256: {scope.digest}\n"
        f"Candidate ID: {record.id}\n"
        f"Untrusted candidate: {record.finding.model_dump_json()}"
    )


async def validate_candidate(manager: NativeActorManager, cancel: asyncio.Event,
                             index: int, record: FindingRecord, candidate_actor_id: str,
                             *, actor_timeout: float, turn_timeout: float,
                             defer_pending: bool = False,
                             ) -> NativeValidationAttempt:
    actor_id = f"finding-validator-{index}"
    turn_id = f"validate-{index}"
    handle = await manager.start_actor("finding_validator", actor_id, timeout=actor_timeout)
    try:
        status, turn_id = await run_bounded_actor_turns(
            manager, cancel, actor_id=actor_id, session_id=handle.session_id,
            first_turn_id=turn_id,
            first_prompt=validator_prompt(manager.scope, record),
            turn_timeout=turn_timeout,
            max_turns=manager.turn_budgets["finding_validator"],
        )
        if status != "completed":
            return NativeValidationAttempt(
                record.source_event_id, record.id, actor_id, "unvalidated",
                f"validator turn {status}",
            )
        try:
            validation = parse_native_validation(
                completed_actor_message(manager, handle.session_id, actor_id, turn_id),
            )
        except NativeValidationOutputError as exc:
            return NativeValidationAttempt(
                record.source_event_id, record.id, actor_id, "unvalidated", str(exc),
            )
        if not (defer_pending and validation.verdict == "pending"):
            manager.commit_finding_verdict(
                candidate_actor_id=candidate_actor_id,
                candidate_event_id=record.source_event_id,
                validator_actor_id=actor_id,
                validator_turn_id=turn_id,
                validation=validation,
            )
        return NativeValidationAttempt(
            record.source_event_id, record.id, actor_id, validation.verdict,
            validation=validation, validator_turn_id=turn_id,
        )
    finally:
        await manager.close_actor(actor_id)
