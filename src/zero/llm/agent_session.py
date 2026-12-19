"""Event-based provider session contract for the planned native runtime.

The current production LLMBackend still returns one envelope per turn. This
contract is separate while normal-path command review, scope networking, and
runtime callers are being connected.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Literal


AgentEventKind = Literal[
    "turn_started", "text_delta", "text_completed", "tool_started",
    "tool_output_delta", "tool_completed", "item_event", "server_request_denied",
    "turn_completed", "turn_cancelled", "turn_failed",
]


@dataclass(frozen=True)
class AgentEvent:
    """One provider event attributed to Zero's actor and logical turn.

    `provider_turn_id` and `item_id` preserve Codex's own correlation IDs.
    `payload` retains the provider's exact tool item on start/completion so the
    native review and audit paths can inspect arguments and final output.
    """

    kind: AgentEventKind
    actor_id: str
    turn_id: str
    provider_turn_id: str
    thread_id: str
    item_id: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)


class AgentSession(ABC):
    @property
    @abstractmethod
    def actor_id(self) -> str: ...

    @abstractmethod
    def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        """Start one turn and yield its events until terminal completion."""

    @abstractmethod
    async def cancel_turn(self, turn_id: str) -> None:
        """Ask the provider to interrupt the active turn, then observe completion."""

    @abstractmethod
    async def aclose(self) -> None:
        """Release the session and any child provider process."""
