"""Host-owned, replay-safe journal for the planned container runtime.

The runtime stream has one contiguous sequence per session. Acknowledging a
sequence means its transaction committed; a reconnect replays from that number.
Host events share the same ordered projection but never consume runtime sequence
numbers. This is a storage contract, not authentication for the transport.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from zero.runtime.protocol import HostCommand, HostEvent, ProtocolError, RuntimeEvent


def _encode(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(",", ":"))


class RuntimeJournal:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                position INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                origin TEXT NOT NULL,
                runtime_sequence INTEGER,
                kind TEXT NOT NULL,
                body TEXT NOT NULL,
                UNIQUE(session_id, event_id),
                UNIQUE(session_id, runtime_sequence)
            );
            CREATE INDEX IF NOT EXISTS event_session_positions
                ON events(session_id, position);
            CREATE TABLE IF NOT EXISTS calls (
                session_id TEXT NOT NULL,
                call_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                proposal_event_id TEXT NOT NULL,
                scope_digest TEXT NOT NULL,
                scope_decision TEXT,
                review_decision TEXT,
                operator_decision TEXT,
                started INTEGER NOT NULL DEFAULT 0,
                finished INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(session_id, call_id)
            );
            CREATE TABLE IF NOT EXISTS cancelled_turns (
                session_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                PRIMARY KEY(session_id, turn_id)
            );
            CREATE TABLE IF NOT EXISTS finding_verdicts (
                session_id TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY(session_id, finding_id)
            );
            CREATE TABLE IF NOT EXISTS commands (
                session_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                body TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(session_id, command_id)
            );
        """)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> RuntimeJournal:
        return self

    def __exit__(self, _type: object, _value: object, _tb: object) -> None:
        self.close()

    def runtime_ack(self, session_id: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(MAX(runtime_sequence),0) AS ack FROM events WHERE session_id=?",
                (session_id,),
            ).fetchone()
            return int(row["ack"])

    def events_after(self, session_id: str, position: int = 0) -> list[dict[str, Any]]:
        """Read committed events in host journal order for an audit/UI projector."""
        with self._lock:
            rows = self._db.execute(
                "SELECT position, origin, body FROM events WHERE session_id=? AND position>? "
                "ORDER BY position", (session_id, position),
            )
            return [{"position": row["position"], "origin": row["origin"],
                     "event": json.loads(row["body"])} for row in rows]

    def events_for_run(self, run_id: str) -> list[dict[str, Any]]:
        """Read every actor's committed events for a multi-session run."""
        with self._lock:
            rows = self._db.execute(
                "SELECT position, origin, body FROM events WHERE run_id=? ORDER BY position",
                (run_id,),
            )
            return [{"position": row["position"], "origin": row["origin"],
                     "event": json.loads(row["body"])} for row in rows]

    def events_for_run_after(self, run_id: str, position: int) -> list[dict[str, Any]]:
        """Read newly committed run rows without rescanning earlier actors."""
        with self._lock:
            rows = self._db.execute(
                "SELECT position, origin, body FROM events WHERE run_id=? AND position>? "
                "ORDER BY position", (run_id, position),
            )
            return [{"position": row["position"], "origin": row["origin"],
                     "event": json.loads(row["body"])} for row in rows]

    def accept_control_request(self, event: RuntimeEvent) -> tuple[int, bool, dict | None]:
        """Atomically distinguish new requests from exact durable replays.

        A committed request without a response may already have changed external
        state. A new collector must never infer that it is safe to execute again.
        """
        if event.kind != "control_request":
            raise ProtocolError("control acceptance requires control_request")
        ack, fresh = self._append_runtime(event)
        return ack, fresh, self.control_response(event)

    def control_response(self, request: RuntimeEvent) -> dict | None:
        """Return only a host response bound to this exact committed request."""
        with self._lock:
            for row in self._db.execute(
                "SELECT body FROM events WHERE session_id=? AND origin='native_control' "
                "AND kind='control_response' ORDER BY position",
                (request.session_id,),
            ):
                response = json.loads(row["body"])
                payload = response["payload"]
                if payload.get("request_id") != request.payload["request_id"]:
                    continue
                if (response["run_id"] != request.run_id
                        or response["actor_id"] != request.actor_id
                        or response["turn_id"] != request.turn_id
                        or payload.get("tool") != request.payload["tool"]
                        or payload.get("request_event_id", request.event_id) != request.event_id
                        or payload.get("request_fingerprint",
                                       hashlib.sha256(_encode(request.to_dict()).encode()).hexdigest())
                        != hashlib.sha256(_encode(request.to_dict()).encode()).hexdigest()
                        or not isinstance(payload.get("result"), dict)):
                    raise ProtocolError("control response has conflicting request provenance")
                return payload["result"]
            return None

    def commit_control_response(self, request: RuntimeEvent, result: dict) -> dict:
        """Commit one response; an earlier uncertain response remains authoritative."""
        with self._lock:
            previous = self.control_response(request)
            if previous is not None:
                return previous
            self.append_host(HostEvent(
                session_id=request.session_id, run_id=request.run_id,
                event_id="control-response:" + hashlib.sha256(_encode(request.to_dict()).encode()).hexdigest(),
                origin="native_control", actor_id=request.actor_id, kind="control_response",
                turn_id=request.turn_id,
                payload={"request_id": request.payload["request_id"],
                         "request_event_id": request.event_id,
                         "request_fingerprint": hashlib.sha256(
                             _encode(request.to_dict()).encode()).hexdigest(),
                         "tool": request.payload["tool"],
                         "result": result},
            ))
            return result

    def append_runtime(self, event: RuntimeEvent) -> int:
        """Commit an observation and return the highest contiguous runtime sequence.

        Identical retries are harmless. A gap, an altered retry, or a privileged
        event on the runtime stream fails without modifying the database.
        """
        return self._append_runtime(event)[0]

    def _append_runtime(self, event: RuntimeEvent) -> tuple[int, bool]:
        """Return freshness inside the same SQLite write transaction as insertion."""
        if not isinstance(event, RuntimeEvent):
            raise ProtocolError("runtime stream accepts only RuntimeEvent")
        body = _encode(event.to_dict())
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            old = self._db.execute(
                "SELECT body, origin FROM events WHERE session_id=? AND event_id=?",
                (event.session_id, event.event_id),
            ).fetchone()
            if old is not None:
                if old["origin"] != "runtime" or old["body"] != body:
                    raise ProtocolError("event_id replay differs from committed event")
                return self.runtime_ack(event.session_id), False
            if event.kind == "control_request":
                for row in self._db.execute(
                    "SELECT body FROM events WHERE session_id=? AND kind='control_request'",
                    (event.session_id,),
                ):
                    previous = json.loads(row["body"])
                    if previous["payload"].get("request_id") == event.payload["request_id"]:
                        raise ProtocolError("control request ID replay differs from committed request")
            expected = self.runtime_ack(event.session_id) + 1
            if event.sequence != expected:
                raise ProtocolError(f"runtime sequence gap or conflicting retry; expected {expected}")
            if self._is_closed(event.session_id):
                raise ProtocolError("session is closed")
            if event.kind in {"action_proposed", "action_started"} and self._is_cancelled(
                event.session_id, event.turn_id
            ):
                raise ProtocolError("cancelled turn cannot start another action")
            if event.kind == "action_proposed":
                self._propose(event)
            elif event.kind == "action_started":
                self._start_action(event)
            elif event.kind == "action_result":
                self._finish_action(event)
            self._insert_event(event.session_id, event.run_id, event.event_id,
                               "runtime", event.sequence, event.kind, body)
            return event.sequence, True

    def append_host(self, event: HostEvent) -> int:
        """Commit a host-side event, including untrusted hook observations.

        This method must not be exposed through the container-facing endpoint.
        The endpoint may call append_runtime only, after transport authentication.
        """
        if not isinstance(event, HostEvent):
            raise ProtocolError("host events require HostEvent")
        body = _encode(event.to_dict())
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            old = self._db.execute(
                "SELECT position, origin, body FROM events WHERE session_id=? AND event_id=?",
                (event.session_id, event.event_id),
            ).fetchone()
            if old is not None:
                if old["origin"] != event.origin or old["body"] != body:
                    raise ProtocolError("event_id replay differs from committed event")
                if event.kind == "action_proposed" and event.origin == "hook_observation":
                    raise ProtocolError("hook call_id already belongs to a proposal")
                return int(old["position"])
            if event.kind == "action_proposed":
                if self._is_closed(event.session_id):
                    raise ProtocolError("session is closed")
                if self._is_cancelled(event.session_id, event.turn_id):
                    raise ProtocolError("cancelled turn cannot propose another action")
                self._propose(event)
            elif event.kind in {"scope_decision", "review_decision", "operator_decision"}:
                if self._is_closed(event.session_id):
                    raise ProtocolError("session is closed")
                self._record_call_decision(event)
            elif event.kind == "turn_cancelled":
                if self._is_cancelled(event.session_id, event.turn_id):
                    raise ProtocolError("turn was already cancelled")
                self._db.execute(
                    "INSERT INTO cancelled_turns(session_id,turn_id) VALUES (?,?)",
                    (event.session_id, event.turn_id),
                )
            elif event.kind == "finding_verdict":
                try:
                    self._db.execute(
                        "INSERT INTO finding_verdicts(session_id,finding_id,event_id) VALUES (?,?,?)",
                        (event.session_id, event.payload["finding_id"], event.event_id),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ProtocolError("finding already has a validator verdict") from exc
            return self._insert_event(event.session_id, event.run_id, event.event_id,
                                      event.origin, None, event.kind, body)

    def submit_command(self, command: HostCommand) -> bool:
        """Persist a command before delivery; identical retries keep their ID.

        `cancel_turn` also commits the cancellation fence in this transaction so
        an action-start event arriving after the command is queued is rejected.
        """
        if not isinstance(command, HostCommand):
            raise ProtocolError("host commands require HostCommand")
        body = _encode(command.to_dict())
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            old = self._db.execute(
                "SELECT body FROM commands WHERE session_id=? AND command_id=?",
                (command.session_id, command.command_id),
            ).fetchone()
            if old is not None:
                if old["body"] != body:
                    raise ProtocolError("command_id replay differs from committed command")
                return False
            if self._is_closed(command.session_id):
                raise ProtocolError("session is closed")
            if command.kind in {"answer_user", "review_decision"} and self._is_cancelled(
                command.session_id, command.turn_id
            ):
                raise ProtocolError("cancelled turn cannot receive an answer or decision")
            if command.kind == "review_decision":
                self._check_review_command(command)
            if command.kind == "cancel_turn":
                if command.actor_id is None or self._is_cancelled(
                    command.session_id, command.turn_id
                ):
                    raise ProtocolError("cancel_turn needs an actor and an active turn")
                event = HostEvent(
                    session_id=command.session_id, run_id=command.run_id,
                    event_id=f"cancel:{command.command_id}", origin="supervisor",
                    actor_id=command.actor_id, kind="turn_cancelled",
                    payload={"command_id": command.command_id}, turn_id=command.turn_id,
                )
                self._db.execute(
                    "INSERT INTO cancelled_turns(session_id,turn_id) VALUES (?,?)",
                    (command.session_id, command.turn_id),
                )
                self._insert_event(command.session_id, command.run_id, event.event_id,
                                   event.origin, None, event.kind, _encode(event.to_dict()))
            self._db.execute(
                "INSERT INTO commands(session_id,command_id,body) VALUES (?,?,?)",
                (command.session_id, command.command_id, body),
            )
            return True

    def pending_commands(self, session_id: str) -> list[HostCommand]:
        with self._lock:
            rows = self._db.execute(
                "SELECT body FROM commands WHERE session_id=? AND acknowledged=0 ORDER BY rowid",
                (session_id,),
            )
            return [HostCommand(**json.loads(row["body"])) for row in rows]

    def hook_decision(self, *, session_id: str, run_id: str, actor_id: str,
                      turn_id: str, call_id: str, proposal_event_id: str) -> str | None:
        """Read the committed decision and cancellation fence before a hook reply.

        The hook transport is outside this transaction; cancellation after this
        check but before delivery remains a transport-level race.
        """
        with self._lock:
            if self._is_closed(session_id) or self._is_cancelled(session_id, turn_id):
                raise ProtocolError("closed session or cancelled turn cannot be approved")
            row = self._call(session_id, call_id)
            if (row["run_id"], row["actor_id"], row["turn_id"],
                    row["proposal_event_id"]) != (
                run_id, actor_id, turn_id, proposal_event_id,
            ):
                raise ProtocolError("hook decision belongs to a different proposal")
            return self._final_decision(row)

    def acknowledge_command(self, session_id: str, command_id: str) -> None:
        """Record transport receipt; runtime execution still needs its own event."""
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            changed = self._db.execute(
                "UPDATE commands SET acknowledged=1 WHERE session_id=? AND command_id=?",
                (session_id, command_id),
            )
            if changed.rowcount != 1:
                raise ProtocolError("unknown command acknowledgement")

    def _insert_event(self, session_id: str, run_id: str, event_id: str,
                      origin: str, runtime_sequence: int | None, kind: str, body: str) -> int:
        cur = self._db.execute(
            "INSERT INTO events(session_id,run_id,event_id,origin,runtime_sequence,kind,body) "
            "VALUES (?,?,?,?,?,?,?)",
            (session_id, run_id, event_id, origin, runtime_sequence, kind, body),
        )
        return int(cur.lastrowid)

    def _is_closed(self, session_id: str) -> bool:
        return self._db.execute(
            "SELECT 1 FROM events WHERE session_id=? AND kind='session_closed' LIMIT 1",
            (session_id,),
        ).fetchone() is not None

    def _is_cancelled(self, session_id: str, turn_id: str | None) -> bool:
        if turn_id is None:
            return False
        return self._db.execute(
            "SELECT 1 FROM cancelled_turns WHERE session_id=? AND turn_id=?",
            (session_id, turn_id),
        ).fetchone() is not None

    def _propose(self, event: RuntimeEvent | HostEvent) -> None:
        payload = event.payload
        if payload.get("provider") != "codex":
            raise ProtocolError("action_proposed requires Codex provider")
        if not isinstance(payload.get("tool"), str) or not payload["tool"]:
            raise ProtocolError("action_proposed requires tool")
        if not isinstance(payload.get("arguments"), dict):
            raise ProtocolError("action_proposed requires exact arguments")
        if not isinstance(payload.get("cwd"), str):
            raise ProtocolError("action_proposed requires cwd")
        digest = payload.get("scope_digest")
        if not isinstance(digest, str) or not digest:
            raise ProtocolError("action_proposed requires scope_digest")
        try:
            self._db.execute(
                "INSERT INTO calls(session_id,call_id,run_id,actor_id,turn_id,"
                "proposal_event_id,scope_digest) VALUES (?,?,?,?,?,?,?)",
                (event.session_id, event.call_id, event.run_id, event.actor_id,
                 event.turn_id, event.event_id, digest),
            )
        except sqlite3.IntegrityError as exc:
            raise ProtocolError("call_id already belongs to another proposal") from exc

    def _call(self, session_id: str, call_id: str | None) -> sqlite3.Row:
        row = self._db.execute(
            "SELECT * FROM calls WHERE session_id=? AND call_id=?", (session_id, call_id),
        ).fetchone()
        if row is None:
            raise ProtocolError("unknown action proposal")
        return row

    @staticmethod
    def _same_call(row: sqlite3.Row, event: RuntimeEvent | HostEvent) -> None:
        if (row["run_id"], row["actor_id"], row["turn_id"]) != (
            event.run_id, event.actor_id, event.turn_id
        ):
            raise ProtocolError("action belongs to a different run, actor, or turn")

    def _record_call_decision(self, event: HostEvent) -> None:
        if self._is_cancelled(event.session_id, event.turn_id):
            raise ProtocolError("cancelled turn cannot receive a new decision")
        row = self._call(event.session_id, event.call_id)
        self._same_call(row, event)
        if event.payload["proposal_event_id"] != row["proposal_event_id"]:
            raise ProtocolError("decision refers to a different proposal")
        decision = event.payload["decision"]
        if event.kind == "scope_decision":
            if row["scope_decision"] is not None:
                raise ProtocolError("action already has a scope decision")
            if event.payload["scope_digest"] != row["scope_digest"]:
                raise ProtocolError("scope digest differs from the proposal")
            column = "scope_decision"
        elif event.kind == "review_decision":
            if row["scope_decision"] is None or row["scope_decision"] == "exclude":
                raise ProtocolError("review cannot bypass the scope guard")
            if row["review_decision"] is not None:
                raise ProtocolError("action already has a review decision")
            if ((decision == "approve" and row["scope_decision"] != "allow") or
                (decision == "ask_user" and row["scope_decision"] != "ambiguous")):
                raise ProtocolError("review decision conflicts with scope decision")
            column = "review_decision"
        else:
            if row["scope_decision"] != "ambiguous" or row["review_decision"] != "ask_user":
                raise ProtocolError("operator decision requires an ambiguous reviewed action")
            if row["operator_decision"] is not None:
                raise ProtocolError("action already has an operator decision")
            column = "operator_decision"
        self._db.execute(
            f"UPDATE calls SET {column}=? WHERE session_id=? AND call_id=?",
            (decision, event.session_id, event.call_id),
        )

    def _final_decision(self, row: sqlite3.Row) -> str | None:
        if row["scope_decision"] == "exclude" or row["review_decision"] == "reject":
            return "reject"
        if row["scope_decision"] == "allow" and row["review_decision"] == "approve":
            return "approve"
        if row["scope_decision"] == "ambiguous" and row["review_decision"] == "ask_user":
            return row["operator_decision"]
        return None

    def _start_action(self, event: RuntimeEvent) -> None:
        row = self._call(event.session_id, event.call_id)
        self._same_call(row, event)
        if self._final_decision(row) != "approve":
            raise ProtocolError("action has no final approval")
        if row["started"]:
            raise ProtocolError("action already started")
        self._db.execute(
            "UPDATE calls SET started=1 WHERE session_id=? AND call_id=?",
            (event.session_id, event.call_id),
        )

    def _finish_action(self, event: RuntimeEvent) -> None:
        row = self._call(event.session_id, event.call_id)
        self._same_call(row, event)
        if not row["started"] or row["finished"]:
            raise ProtocolError("action has no unfinished execution")
        self._db.execute(
            "UPDATE calls SET finished=1 WHERE session_id=? AND call_id=?",
            (event.session_id, event.call_id),
        )

    def _check_review_command(self, command: HostCommand) -> None:
        row = self._call(command.session_id, command.call_id)
        if (row["run_id"], row["actor_id"], row["turn_id"]) != (
            command.run_id, command.actor_id, command.turn_id
        ):
            raise ProtocolError("review command belongs to a different action")
        final = self._final_decision(row)
        if final is None or command.payload.get("decision") != final:
            raise ProtocolError("review command has no matching final host decision")
