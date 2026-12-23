"""Events projected from committed native journal rows for Studio consumers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


@dataclass
class AgentTextDelta:
    kind: Literal["agent_text_delta"] = "agent_text_delta"
    agent: str = "pentest"
    text: str = ""
    actor_id: str = ""
    turn_id: str = ""


@dataclass
class AgentTextEnd:
    kind: Literal["agent_text_end"] = "agent_text_end"
    agent: str = "pentest"
    actor_id: str = ""
    turn_id: str = ""


@dataclass
class ActivityLine:
    kind: Literal["activity_line"] = "activity_line"
    text: str = ""
    actor_id: str = ""
    turn_id: str = ""


@dataclass
class TurnCancelled:
    kind: Literal["turn_cancelled"] = "turn_cancelled"
    reason: str = "interrupted_by_user"
    actor_id: str = ""
    turn_id: str = ""


@dataclass
class SessionEnd:
    kind: Literal["session_end"] = "session_end"
    actor_id: str = ""
    session_id: str = ""


@dataclass
class RuntimeFailure:
    kind: Literal["runtime_error"] = "runtime_error"
    error: str = ""
    actor_id: str = ""
    turn_id: str = ""


@dataclass
class NativeReviewEvent:
    """One hook observation or authoritative host decision for a native call."""

    kind: Literal["native_review"] = "native_review"
    stage: str = "proposal"
    authority: Literal["untrusted_observation", "host_decision"] = "untrusted_observation"
    actor_id: str = ""
    turn_id: str = ""
    call_id: str = ""
    proposal_event_id: str = ""
    tool: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    decision: str = ""
    reason: str = ""
    final: bool = False


@dataclass
class NativeProviderToolObservation:
    """Provider tool metadata observed after execution, never an approval."""

    kind: Literal["native_provider_tool_observation"] = "native_provider_tool_observation"
    actor_id: str = ""
    turn_id: str = ""
    call_id: None = None
    event: str = ""
    provider_turn_id: str = ""
    item_id: str = ""
    item_type: str = ""
    status: str = ""
    exit_code: int | None = None


UIEvent = (
    AgentTextDelta | AgentTextEnd | ActivityLine | TurnCancelled | SessionEnd
    | RuntimeFailure | NativeReviewEvent | NativeProviderToolObservation
)
