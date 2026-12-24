"""Project committed native journal rows into frontend-neutral Zero UI events.

The journal is the source of order and host review authority. Hook proposals
and provider tool items remain observations, even when committed by the host.
Replay from position zero to rebuild this projector after a frontend restart.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from zero.ui.events import (
    ActivityLine,
    AgentTextDelta,
    AgentTextEnd,
    NativeProviderToolObservation,
    NativeReviewEvent,
    RuntimeFailure,
    SessionEnd,
    TurnCancelled,
    UIEvent,
)


class ProjectionError(ValueError):
    """The ordered journal projection contained an invalid row or identity."""


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


class NativeUIProjector:
    """Incremental single-actor projector with an idempotent journal cursor."""

    def __init__(self, *, session_id: str, run_id: str, actor_id: str) -> None:
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.position = 0
        self._text_chunks: dict[tuple[str, str], str] = {}
        self._tools: dict[str, str] = {}

    def project(self, rows: Iterable[dict[str, Any]]) -> list[UIEvent]:
        """Consume `RuntimeJournal.events_after` rows in position order.

        Replaying an overlapping page emits nothing twice. A malformed batch
        does not advance the cursor or partially commit projection state.
        """
        position = self.position
        previous = 0
        chunks = self._text_chunks.copy()
        tools = self._tools.copy()
        output: list[UIEvent] = []
        for row in rows:
            if not isinstance(row, dict):
                raise ProjectionError("journal row must be an object")
            row_position = row.get("position")
            if type(row_position) is not int or row_position < 1 or row_position < previous:
                raise ProjectionError("journal rows must have ordered positive positions")
            previous = row_position
            if row_position <= position:
                continue
            event = row.get("event")
            if (not isinstance(event, dict) or event.get("session_id") != self.session_id
                    or event.get("run_id") != self.run_id):
                raise ProjectionError("journal event belongs to another session or run")
            origin = row.get("origin")
            kind = event.get("kind")
            actor = event.get("actor_id")
            turn = event.get("turn_id")
            call = event.get("call_id")
            payload = event.get("payload")
            if not isinstance(payload, dict):
                raise ProjectionError("journal event payload must be an object")
            relevant = kind in {
                "actor_started", "session_started", "agent_text_delta", "agent_text_end",
                "action_proposed", "scope_decision", "review_decision", "operator_decision",
                "agent_tool_observation", "actor_finished", "runtime_error",
                "turn_cancelled", "runtime_interrupted", "session_closed",
                "reviewer_recovery",
            }
            if relevant and actor != self.actor_id:
                raise ProjectionError("journal event belongs to another actor")
            if origin == "runtime" and kind == "actor_started":
                output.append(ActivityLine(text=f"Native actor {actor} started", actor_id=actor))
            elif origin == "supervisor" and kind == "session_started":
                output.append(ActivityLine(text="Native session started", actor_id=actor))
            elif origin == "operator" and kind == "reviewer_recovery":
                text = ("Command Validator restart requested by operator"
                        if payload.get("choice") == "restart" else
                        "Command Validator kept stopped by operator")
                output.append(ActivityLine(text=text, actor_id=actor))
            elif origin == "runtime" and kind == "agent_text_delta":
                part = _text(payload.get("text"))
                key = (actor, _text(turn))
                chunks[key] = chunks.get(key, "") + part
                output.append(AgentTextDelta(agent=actor, text=part,
                                             actor_id=actor, turn_id=_text(turn)))
            elif origin == "runtime" and kind == "agent_text_end":
                key = (actor, _text(turn))
                streamed = chunks.pop(key, "")
                completed = _text(payload.get("text"))
                if completed and completed.startswith(streamed) and len(completed) > len(streamed):
                    output.append(AgentTextDelta(agent=actor, text=completed[len(streamed):],
                                                 actor_id=actor, turn_id=_text(turn)))
                output.append(AgentTextEnd(agent=actor, actor_id=actor, turn_id=_text(turn)))
            elif origin == "hook_observation" and kind == "action_proposed":
                tool = _text(payload.get("tool"))
                tools[_text(call)] = tool
                output.append(NativeReviewEvent(
                    stage="proposal", authority="untrusted_observation", actor_id=actor,
                    turn_id=_text(turn), call_id=_text(call),
                    proposal_event_id=_text(event.get("event_id")), tool=tool,
                    arguments=payload.get("arguments", {}) if isinstance(
                        payload.get("arguments"), dict,
                    ) else {},
                ))
            elif (origin, kind) in {
                ("scope_guard", "scope_decision"),
                ("command_validator", "review_decision"),
                ("operator", "operator_decision"),
            }:
                decision = _text(payload.get("decision"))
                stage = {"scope_decision": "scope", "review_decision": "reviewer",
                         "operator_decision": "operator"}[kind]
                output.append(NativeReviewEvent(
                    stage=stage, authority="host_decision", actor_id=actor,
                    turn_id=_text(turn), call_id=_text(call),
                    proposal_event_id=_text(payload.get("proposal_event_id")),
                    tool=tools.get(_text(call), ""), decision=decision,
                    reason=_text(payload.get("reason")),
                    final=(kind == "operator_decision" or decision in {
                        "exclude", "approve", "reject",
                    }),
                ))
            elif origin == "runtime" and kind == "agent_tool_observation":
                code = payload.get("exitCode")
                output.append(NativeProviderToolObservation(
                    actor_id=actor, turn_id=_text(turn), event=_text(payload.get("event")),
                    provider_turn_id=_text(payload.get("provider_turn_id")),
                    item_id=_text(payload.get("item_id")), item_type=_text(payload.get("type")),
                    status=_text(payload.get("status")),
                    exit_code=code if type(code) is int else None,
                ))
            elif origin == "runtime" and kind == "actor_finished":
                status = _text(payload.get("status")) or "unknown"
                if status == "cancelled":
                    output.append(TurnCancelled(reason="provider_cancelled", actor_id=actor,
                                                turn_id=_text(turn)))
                else:
                    output.append(ActivityLine(text=f"Native actor turn {status}",
                                               actor_id=actor, turn_id=_text(turn)))
            elif origin == "runtime" and kind == "runtime_error":
                output.append(RuntimeFailure(error=_text(payload.get("error")) or
                                             "native runtime error", actor_id=actor,
                                             turn_id=_text(turn)))
            elif origin == "supervisor" and kind == "turn_cancelled":
                output.append(ActivityLine(text="Native turn cancellation requested",
                                           actor_id=actor, turn_id=_text(turn)))
            elif origin == "supervisor" and kind == "runtime_interrupted":
                output.append(RuntimeFailure(error=_text(payload.get("reason")) or
                                             "native runtime interrupted", actor_id=actor,
                                             turn_id=_text(turn)))
            elif origin == "supervisor" and kind == "session_closed":
                output.append(SessionEnd(actor_id=actor, session_id=self.session_id))
            position = row_position
        self.position = position
        self._text_chunks = chunks
        self._tools = tools
        return output
