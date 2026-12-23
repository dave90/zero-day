"""Versioned messages at the native runtime's host/container boundary.

These are transport records, separate from the Studio event journal. The host may accept *observations* from the
container; approvals, cancellation, and finding verdicts originate on the host.
The transport must authenticate its sender before invoking the host-only APIs.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal


SCHEMA_VERSION = 1
RUNTIME_KINDS = frozenset({
    "actor_started", "actor_finished", "agent_text_delta", "agent_text_end",
    "action_proposed", "action_started", "action_result", "candidate_finding",
    "runtime_error", "agent_tool_observation",
})
HOST_KINDS = {
    "supervisor": frozenset({"session_started", "actor_parent", "turn_cancelled",
                             "session_closed", "runtime_interrupted", "candidate_handoff"}),
    "scope_guard": frozenset({"scope_decision"}),
    "command_validator": frozenset({"review_decision"}),
    "operator": frozenset({"operator_decision"}),
    "finding_validator": frozenset({"finding_verdict"}),
    "hook_observation": frozenset({"action_proposed"}),
    "swarm_board": frozenset({"board_snapshot"}),
}
COMMAND_KINDS = frozenset({
    "start_turn", "follow_up_goal", "answer_user", "review_decision",
    "cancel_turn", "stop_session",
})
CALL_KINDS = frozenset({"action_proposed", "action_started", "action_result"})
TURN_KINDS = CALL_KINDS | {
    "agent_text_delta", "agent_text_end", "agent_tool_observation", "candidate_finding",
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
                    "finding_validator", "hook_observation", "swarm_board"]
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
        if self.kind == "candidate_handoff":
            candidates = self.payload.get("candidate_event_ids")
            if (self.turn_id is None
                    or set(self.payload) != {
                        "candidate_event_ids", "source_command_id",
                        "timeout_cutoff_position", "reason",
                    }
                    or self.payload["reason"] not in {
                        "lead_timeout", "pentester_timeout", "swarm_worker_timeout",
                    }
                    or type(self.payload["timeout_cutoff_position"]) is not int
                    or self.payload["timeout_cutoff_position"] < 0
                    or not isinstance(candidates, list) or not candidates
                    or len(candidates) > 100
                    or any(not isinstance(candidate, str) for candidate in candidates)
                    or len(set(candidates)) != len(candidates)):
                raise ProtocolError("candidate handoff needs bounded timeout provenance")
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
