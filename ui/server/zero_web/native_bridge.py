"""Host-side adapter from the native journal to Studio's durable event stream.

Studio can keep serving its existing snapshots and SSE endpoint. The native
journal remains the source of truth; this adapter only projects committed rows.
"""
from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator
from dataclasses import asdict

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_swarm_board import board_state_from_event
from zero.runtime.ui_projector import NativeUIProjector, ProjectionError
from zero.ui.events import AgentTextDelta, AgentTextEnd, UIEvent

from zero_web.storage import Store


class NativeJournalStudioBridge:
    """Copy one native actor's committed rows into one Studio session."""

    def __init__(self, *, journal: RuntimeJournal, store: Store, studio_session_id: str,
                 native_session_id: str, run_id: str, actor_id: str,
                 lifecycle_owner: bool = False) -> None:
        self.journal = journal
        self.store = store
        self.studio_session_id = studio_session_id
        self.native_session_id = native_session_id
        self.run_id = run_id
        self.actor_id = actor_id
        # A native actor's session can end while other actors keep the Studio
        # run alive. Only a caller that owns the whole run may close its lifecycle.
        self.lifecycle_owner = lifecycle_owner
        if store.session(studio_session_id)["run_id"] != run_id:
            raise ValueError("native run does not match the Studio session")
        binding = store.native_binding(studio_session_id, native_session_id)
        if binding and (binding["run_id"] != run_id or binding["actor_id"] != actor_id):
            raise ValueError("native session binding changed identity")

    def _text_entries(self, events: list[UIEvent], position: int,
                      active_messages: dict[tuple[str, str], str]) -> list[tuple[dict, str]]:
        entries = []
        for event in events:
            message_id = ""
            if isinstance(event, (AgentTextDelta, AgentTextEnd)):
                key = (event.actor_id, event.turn_id)
                message_id = active_messages.get(key, "")
                if not message_id:
                    seed = f"{self.native_session_id}:{position}:{key[0]}:{key[1]}"
                    message_id = "native-" + hashlib.sha256(seed.encode()).hexdigest()[:24]
                    active_messages[key] = message_id
                if isinstance(event, AgentTextEnd):
                    active_messages.pop(key, None)
            entries.append((asdict(event), message_id))
        return entries

    def poll(self) -> list[dict]:
        """Project the journal through its latest committed row, exactly once in Studio.

        Replaying the full source rebuilds text and call context. The durable
        cursor guards writes, including a process crash during a row transaction.
        """
        binding = self.store.native_binding(self.studio_session_id, self.native_session_id)
        if binding and binding["failure"]:
            return []
        cursor = binding["position"] if binding else 0
        try:
            if cursor:
                # A cheap tail check avoids rebuilding the projector on idle polls.
                tail = self.journal.events_after(self.native_session_id, cursor - 1)
                if not tail or tail[0]["position"] != cursor:
                    return self.store.fail_native_projection(
                        self.studio_session_id, self.native_session_id, self.run_id,
                        self.actor_id, cursor + 1,
                    )
                if len(tail) == 1:
                    return []
                rows = self.journal.events_after(self.native_session_id)
            else:
                rows = self.journal.events_after(self.native_session_id)
        except (ValueError, TypeError, KeyError):
            return self.store.fail_native_projection(
                self.studio_session_id, self.native_session_id, self.run_id,
                self.actor_id, cursor + 1,
            )
        if cursor and not any(isinstance(row, dict) and row.get("position") == cursor
                              for row in rows):
            return self.store.fail_native_projection(
                self.studio_session_id, self.native_session_id, self.run_id,
                self.actor_id, cursor + 1,
            )

        projector = NativeUIProjector(
            session_id=self.native_session_id, run_id=self.run_id, actor_id=self.actor_id,
        )
        active_messages: dict[tuple[str, str], str] = {}
        # Insertion order identifies the last observed turn. A prior completed
        # turn cannot make a later interrupted turn look finished.
        observed_turns: dict[str, str | None] = {}
        orchestration_phase = None
        board_state = None
        output = []
        for row in rows:
            position = row.get("position", cursor + 1) if isinstance(row, dict) else cursor + 1
            try:
                projected = projector.project([row])
                entries = self._text_entries(projected, position, active_messages)
                event = row["event"]
                payload = event["payload"]
                if row["origin"] == "supervisor" and event["kind"] == "actor_timer":
                    if event["actor_id"] != self.actor_id:
                        raise ProjectionError("actor timer belongs to another actor")
                    entries.append(({
                        "kind": "actor_snapshot", "actor_id": self.actor_id,
                        "actors": [{"id": self.actor_id,
                                    "started_at": payload["started_at"],
                                    "finished_at": payload["finished_at"],
                                    "timeout_seconds": payload["timeout_seconds"],
                                    "timed_out": payload["timed_out"],
                                    **({"timer_elapsed_seconds": payload["elapsed_seconds"],
                                        "timer_observed_at": payload["observed_at"],
                                        "timer_paused": payload["paused"]}
                                       if "elapsed_seconds" in payload else {}),
                                    **({"state": "timed_out"} if payload["timed_out"] else {})}],
                    }, ""))
                if row["origin"] == "native_control" and event["kind"] in {
                    "memory_updated", "todo_updated",
                }:
                    if event["actor_id"] != self.actor_id or payload["actor_id"] != self.actor_id:
                        raise ProjectionError("native state belongs to another actor")
                    state = ({"memory": payload["content"], "memory_version": payload["version"]}
                             if event["kind"] == "memory_updated" else
                             {"todos": payload["items"], "todo_version": payload["version"]})
                    entries.append(({
                        "kind": "actor_snapshot", "actor_id": self.actor_id,
                        "actors": [{"id": self.actor_id, **state}],
                    }, ""))
                if row["origin"] == "orchestrator" and event["kind"] == "orchestration_state":
                    phase = payload["phase"]
                    orchestration_phase = phase
                    if (self.actor_id != "lead" or event["actor_id"] != "lead"
                            or phase not in {"running", "idle"}):
                        raise ProjectionError("invalid native orchestration state")
                    entries.append(({
                        "kind": "runtime_state", "lifecycle": "idle" if phase == "idle" else "active",
                        "activity": "idle" if phase == "idle" else "running",
                        "outcome": payload.get("outcome", ""),
                    }, ""))
                    entries.append(({
                        "kind": "actor_snapshot", "actor_id": "lead",
                        "actors": [{"id": "lead", "state": phase}],
                    }, ""))
                    if phase == "idle" and payload.get("outcome") == "incomplete":
                        entries.append(({"kind": "runtime_warning", "warning":
                                         "Assessment incomplete: some checks or findings remain unresolved. "
                                         "See the report above for details."}, ""))
                if row["origin"] == "orchestrator" and event["kind"] == "subagent_state":
                    if self.actor_id != "lead" or event["actor_id"] != "lead":
                        raise ProjectionError("subagent state is outside its lead stream")
                    entries.append(({
                        "kind": "actor_snapshot", "actor_id": payload["actor_id"],
                        "actors": [{"id": payload["actor_id"], "parent_id": "lead",
                                    "subkind": ("validator" if payload["role"] == "finding_validator"
                                                else payload["role"]), "state": (
                                        "done" if payload["status"] == "completed" else payload["status"]
                                    ),
                                    "idea": payload.get("goal", ""),
                                    "status_text": (payload.get("error")
                                                    or payload.get("cancel_reason", ""))}],
                    }, ""))
                    if payload.get("error"):
                        entries.append(({"kind": "runtime_warning", "warning":
                                         f"{payload['actor_id']}: {payload['error']}"}, ""))
                if (row["origin"] == "swarm_board"
                        and event.get("kind") == "board_snapshot"):
                    board_state = board_state_from_event(event["payload"], board_state)
                    entries.append(({
                        "kind": "swarm_board",
                        "board": board_state,
                        "operation": event["payload"].get("operation", ""),
                        "detail": event["payload"].get("detail", {}),
                    }, ""))
                if (row["origin"] == "runtime" and event.get("run_id") == self.run_id
                        and event.get("actor_id") == self.actor_id):
                    turn_id = event.get("turn_id")
                    if isinstance(turn_id, str) and turn_id:
                        observed_turns.setdefault(turn_id, None)
                    if event["kind"] == "actor_finished" and turn_id in observed_turns:
                        status = event["payload"].get("status")
                        if status in {"completed", "failed", "cancelled"}:
                            observed_turns[turn_id] = status
                            entries.append(({
                                "kind": "actor_snapshot", "actor_id": self.actor_id,
                                "actors": [{"id": self.actor_id,
                                            "state": ("idle" if orchestration_phase == "idle" else "done")
                                            if status == "completed" else status}],
                            }, ""))
                if (row["origin"] == "supervisor" and event["kind"] == "actor_parent"
                        and event.get("actor_id") == self.actor_id):
                    parent_id = event["payload"].get("parent_id")
                    if isinstance(parent_id, str) and parent_id:
                        entries.append(({
                            "kind": "actor_snapshot", "actor_id": self.actor_id,
                            "actors": [{"id": self.actor_id, "parent_id": parent_id}],
                        }, ""))
                if (self.lifecycle_owner and row["origin"] == "supervisor"
                        and event["kind"] == "session_started"):
                    entries.insert(0, ({
                        "kind": "runtime_state", "lifecycle": "active", "activity": "idle",
                        "backend": "codex", "execution_location": "container",
                        "actor_id": self.actor_id,
                    }, ""))
                elif (self.lifecycle_owner and row["origin"] == "supervisor"
                      and event["kind"] == "session_closed"):
                    entries.append(({
                        "kind": "runtime_state", "lifecycle": "closed", "activity": "idle",
                        "backend": "codex", "execution_location": "container",
                        "actor_id": self.actor_id,
                    }, ""))
                if (row["origin"] == "supervisor"
                        and event["kind"] in {"session_started", "session_closed"}):
                    config = self.store.session(self.studio_session_id)["config"]
                    subkind = ("validator" if self.actor_id.startswith("finding-validator-")
                               else "task_reviewer" if self.actor_id.startswith("task-reviewer-")
                               else "plan_reviewer" if self.actor_id.startswith("plan-reviewer-")
                               else "swarm_worker" if self.actor_id.startswith("worker-")
                               else "pentester" if self.actor_id.startswith("pentester-")
                               else "orchestrator" if config.get("execution_mode") in {"c", "swarm"}
                               else "pentest")
                    started = event["kind"] == "session_started"
                    final_status = next(reversed(observed_turns.values()), None)
                    entries.append(({
                        "kind": "actor_snapshot", "actor_id": self.actor_id,
                        "actors": [{
                            "id": self.actor_id, "subkind": subkind,
                            "state": ("running" if started else
                                      "done" if final_status == "completed" else
                                      final_status or "closed"),
                        }],
                    }, ""))
            except (ProjectionError, KeyError, TypeError, ValueError):
                return output + self.store.fail_native_projection(
                    self.studio_session_id, self.native_session_id, self.run_id,
                    self.actor_id, position if type(position) is int else cursor + 1,
                )
            if position > cursor:
                output.extend(self.store.append_native_row(
                    self.studio_session_id, self.native_session_id, self.run_id,
                    self.actor_id, position, entries,
                ))
        return output

    async def stream(self, stop: asyncio.Event, *, interval: float = 0.2
                     ) -> AsyncIterator[dict]:
        """Yield newly stored Studio events; existing Studio SSE handles replay."""
        while not stop.is_set():
            for event in self.poll():
                yield event
            binding = self.store.native_binding(self.studio_session_id, self.native_session_id)
            if binding and binding["failure"]:
                return
            if self.store.session(self.studio_session_id)["snapshot"]["lifecycle"] in {
                "closed", "failed", "interrupted",
            }:
                return
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                pass
