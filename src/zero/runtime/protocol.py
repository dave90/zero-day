"""Versioned messages at the native runtime's host/container boundary.

These are transport records, separate from the Studio event journal. The host may accept *observations* from the
container; approvals, cancellation, and finding verdicts originate on the host.
The transport must authenticate its sender before invoking the host-only APIs.
"""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from zero.runtime.native_worker_report import WorkerReportError, validate_worker_report


SCHEMA_VERSION = 1
RUNTIME_KINDS = frozenset({
    "actor_started", "actor_finished", "agent_text_delta", "agent_text_end",
    "action_proposed", "action_started", "action_result", "candidate_finding",
    "runtime_error", "agent_tool_observation", "control_request",
})
HOST_KINDS = {
    "supervisor": frozenset({"session_started", "actor_parent", "turn_cancelled",
                             "session_closed", "runtime_interrupted", "candidate_handoff",
                             "actor_budget_renewed", "actor_timer"}),
    "scope_guard": frozenset({"scope_decision"}),
    "command_validator": frozenset({"review_decision"}),
    "operator": frozenset({"operator_decision", "reviewer_recovery"}),
    "finding_validator": frozenset({"finding_verdict"}),
    "hook_observation": frozenset({"action_proposed"}),
    "swarm_board": frozenset({"board_snapshot"}),
    "native_control": frozenset({"control_response", "memory_updated", "todo_updated",
                                  "custom_tool_updated", "worker_report_submitted"}),
    "orchestrator": frozenset({"orchestration_state", "subagent_state",
                                "operator_message", "operator_answer"}),
}
COMMAND_KINDS = frozenset({
    "start_turn", "follow_up_goal", "answer_user", "review_decision",
    "cancel_turn", "stop_session",
})
CALL_KINDS = frozenset({"action_proposed", "action_started", "action_result"})
TURN_KINDS = CALL_KINDS | {
    "agent_text_delta", "agent_text_end", "agent_tool_observation", "candidate_finding",
    "control_request",
}


class ProtocolError(ValueError):
    """Reject an invalid or unsafe message without changing journal state."""


def _identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 160 or any(
        ord(char) < 33 or ord(char) > 126 for char in value
    ):
        raise ProtocolError(f"{name} must be a nonempty printable ASCII identifier")


def _optional_identifier(value: str | None, name: str) -> None:
    if value is not None:
        _identifier(value, name)


def _json_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload, dict):
        raise ProtocolError("payload must be an object")
    def check(value: Any) -> None:
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise ProtocolError("payload keys must be strings")
            for item in value.values():
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            raise ProtocolError("payload must contain only JSON values")
    try:
        check(payload)
    except RecursionError as exc:
        raise ProtocolError("payload nesting is too deep") from exc
    try:
        encoded = json.dumps(payload, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProtocolError("payload must contain only JSON values") from exc
    if len(encoded.encode("utf-8")) > 1024 * 1024:
        raise ProtocolError("payload exceeds the one-megabyte event limit")


@dataclass(frozen=True)
class RuntimeEvent:
    """One ordered observation from the container, with a stable replay identity."""

    session_id: str
    run_id: str
    event_id: str
    sequence: int
    actor_id: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    turn_id: str | None = None
    call_id: str | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("session_id", "run_id", "event_id", "actor_id"):
            _identifier(getattr(self, name), name)
        _optional_identifier(self.turn_id, "turn_id")
        _optional_identifier(self.call_id, "call_id")
        if type(self.sequence) is not int or self.sequence < 1:
            raise ProtocolError("runtime sequence must be a positive integer")
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise ProtocolError("unsupported runtime event schema version")
        if self.kind not in RUNTIME_KINDS:
            raise ProtocolError(f"runtime cannot emit {self.kind!r}")
        if self.kind in TURN_KINDS and self.turn_id is None:
            raise ProtocolError(f"{self.kind} requires turn_id")
        if self.kind in CALL_KINDS and self.call_id is None:
            raise ProtocolError(f"{self.kind} requires call_id")
        _json_payload(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HostEvent:
    """A host-committed event; hook proposals remain untrusted observations."""

    session_id: str
    run_id: str
    event_id: str
    origin: Literal["supervisor", "scope_guard", "command_validator", "operator",
                    "finding_validator", "hook_observation", "swarm_board", "native_control",
                    "orchestrator"]
    actor_id: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    turn_id: str | None = None
    call_id: str | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("session_id", "run_id", "event_id", "actor_id"):
            _identifier(getattr(self, name), name)
        _optional_identifier(self.turn_id, "turn_id")
        _optional_identifier(self.call_id, "call_id")
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise ProtocolError("unsupported host event schema version")
        if self.kind not in HOST_KINDS.get(self.origin, ()):
            raise ProtocolError(f"{self.origin!r} cannot emit {self.kind!r}")
        _json_payload(self.payload)
        if self.kind == "reviewer_recovery":
            if (set(self.payload) != {"failure_id", "scope_digest", "choice", "category", "duration_ms"}
                    or not isinstance(self.payload["choice"], str)
                    or self.payload["choice"] not in {"restart", "keep_stopped"}
                    or not isinstance(self.payload["category"], str)
                    or self.payload["category"] not in {
                        "timeout", "cancelled", "invalid_response", "session_failure",
                        "transport_failure", "internal_error",
                    }
                    or type(self.payload["duration_ms"]) is not int
                    or self.payload["duration_ms"] < 0):
                raise ProtocolError("reviewer recovery requires a bounded host operator choice")
            _identifier(self.payload["failure_id"], "failure_id")
            _identifier(self.payload["scope_digest"], "scope_digest")
        if self.kind == "worker_report_submitted":
            try:
                report = validate_worker_report(self.payload).to_dict()
            except WorkerReportError as exc:
                raise ProtocolError("host worker report requires valid normalized data") from exc
            if self.turn_id is None or set(self.payload) != {"coverage", "summary", "remaining"} or report != self.payload:
                raise ProtocolError("host worker report requires exact normalized data and turn")
        if self.kind in {"scope_decision", "review_decision", "operator_decision"}:
            if self.turn_id is None or self.call_id is None:
                raise ProtocolError(f"{self.kind} requires turn_id and call_id")
            _identifier(self.payload.get("proposal_event_id"), "proposal_event_id")
            if not isinstance(self.payload.get("reason"), str):
                raise ProtocolError(f"{self.kind} requires a reason")
        if self.kind == "action_proposed":
            if self.turn_id is None or self.call_id is None:
                raise ProtocolError("hook action_proposed requires turn_id and call_id")
            if (set(self.payload) != {"provider", "tool", "arguments", "cwd", "scope_digest"}
                    or self.payload["provider"] != "codex"
                    or not isinstance(self.payload["tool"], str) or not self.payload["tool"]
                    or not isinstance(self.payload["arguments"], dict)
                    or not isinstance(self.payload["cwd"], str) or not self.payload["cwd"]):
                raise ProtocolError("hook action_proposed has invalid exact arguments")
            _identifier(self.payload["scope_digest"], "scope_digest")
        if self.kind == "scope_decision":
            if self.payload.get("decision") not in {"allow", "exclude", "ambiguous"}:
                raise ProtocolError("scope_decision has an invalid decision")
            _identifier(self.payload.get("scope_digest"), "scope_digest")
        if self.kind == "review_decision":
            if self.payload.get("decision") not in {"approve", "reject", "ask_user"}:
                raise ProtocolError("review_decision has an invalid decision")
        if self.kind == "operator_decision":
            if self.payload.get("decision") not in {"approve", "reject"}:
                raise ProtocolError("operator_decision has an invalid decision")
        if self.kind == "turn_cancelled" and self.turn_id is None:
            raise ProtocolError("turn_cancelled requires turn_id")
        if self.kind == "actor_timer":
            base_fields = {"role", "started_at", "finished_at", "timeout_seconds", "timed_out"}
            clock_fields = {"elapsed_seconds", "observed_at", "paused"}
            if (set(self.payload) not in (base_fields, base_fields | clock_fields)
                    or self.payload["role"] not in {"lead", "pentester", "finding_validator",
                                                    "swarm_worker", "task_reviewer", "plan_reviewer"}
                    or type(self.payload["timed_out"]) is not bool):
                raise ProtocolError("actor timer requires exact host-owned timing data")
            for key in ("started_at", "finished_at", "timeout_seconds"):
                value = self.payload[key]
                if value is None and key != "started_at":
                    continue
                if type(value) not in {int, float} or not math.isfinite(value) or value <= 0:
                    raise ProtocolError("actor timer values must be positive finite seconds")
            if (self.payload["finished_at"] is not None
                    and self.payload["finished_at"] < self.payload["started_at"]):
                raise ProtocolError("actor timer cannot finish before it starts")
            if clock_fields <= set(self.payload):
                elapsed, observed = self.payload["elapsed_seconds"], self.payload["observed_at"]
                if (type(elapsed) not in {int, float} or not math.isfinite(elapsed) or elapsed < 0
                        or type(observed) not in {int, float} or not math.isfinite(observed) or observed <= 0
                        or type(self.payload["paused"]) is not bool):
                    raise ProtocolError("actor timer needs finite elapsed seconds and a pause state")
        if self.kind == "actor_budget_renewed":
            if (self.turn_id is None or set(self.payload) != {
                "operator_message_event_id", "previous_turns_started", "turn_limit", "reason",
            } or self.payload.get("reason") != "operator_followup"
                    or type(self.payload.get("previous_turns_started")) is not int
                    or type(self.payload.get("turn_limit")) is not int
                    or not 1 <= self.payload["previous_turns_started"] <= self.payload["turn_limit"]):
                raise ProtocolError("actor budget renewal needs a bounded completed goal")
            _identifier(self.payload["operator_message_event_id"], "operator_message_event_id")
        if self.kind == "candidate_handoff":
            candidates = self.payload.get("candidate_event_ids")
            reason = self.payload.get("reason")
            cutoff_key = ("failure_cutoff_position" if reason in {
                "lead_failed", "pentester_failed", "swarm_worker_failed",
            } else "submission_cutoff_position" if reason in {
                "lead_submitted", "pentester_submitted", "swarm_worker_submitted",
            } else "timeout_cutoff_position")
            if (self.turn_id is None
                    or set(self.payload) != {
                        "candidate_event_ids", "source_command_id",
                        cutoff_key, "reason",
                    }
                    or reason not in {
                        "lead_timeout", "pentester_timeout", "swarm_worker_timeout",
                        "lead_failed", "pentester_failed", "swarm_worker_failed",
                        "lead_submitted", "pentester_submitted", "swarm_worker_submitted",
                    }
                    or type(self.payload[cutoff_key]) is not int
                    or self.payload[cutoff_key] < 0
                    or not isinstance(candidates, list) or not candidates
                    or len(candidates) > 100
                    or (cutoff_key == "submission_cutoff_position" and len(candidates) != 1)
                    or any(not isinstance(candidate, str) for candidate in candidates)
                    or len(set(candidates)) != len(candidates)):
                raise ProtocolError("candidate handoff needs bounded source provenance")
            _identifier(self.payload["source_command_id"], "source_command_id")
            for candidate in candidates:
                _identifier(candidate, "candidate_event_id")
        if self.kind == "finding_verdict":
            if self.payload.get("verdict") not in {"confirmed", "rejected", "pending"}:
                raise ProtocolError("finding_verdict has an invalid verdict")
            _identifier(self.payload.get("finding_id"), "finding_id")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HostCommand:
    """A host request with a stable ID for retry after transport loss.

    A runtime must de-duplicate command_id itself: host delivery is at least
    once, and a delivery acknowledgement alone does not prove execution.
    """

    session_id: str
    run_id: str
    command_id: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    actor_id: str | None = None
    turn_id: str | None = None
    call_id: str | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _identifier(self.session_id, "session_id")
        _identifier(self.run_id, "run_id")
        _identifier(self.command_id, "command_id")
        _optional_identifier(self.actor_id, "actor_id")
        _optional_identifier(self.turn_id, "turn_id")
        _optional_identifier(self.call_id, "call_id")
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise ProtocolError("unsupported host command schema version")
        if self.kind not in COMMAND_KINDS:
            raise ProtocolError(f"unsupported host command {self.kind!r}")
        if self.kind in {"cancel_turn", "review_decision", "answer_user"} and self.turn_id is None:
            raise ProtocolError(f"{self.kind} requires turn_id")
        if self.kind == "review_decision" and self.call_id is None:
            raise ProtocolError("review_decision requires call_id")
        _json_payload(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
