"""Durable web journal; Zero artifacts remain authoritative for assessment evidence."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

TERMINAL = {"closed", "failed", "interrupted"}
NATIVE_EVENT_KINDS = {
    "activity_line", "actor_snapshot", "agent_text_delta", "agent_text_end", "native_review",
    "native_provider_tool_observation", "runtime_error", "turn_cancelled",
    "session_end", "runtime_state", "swarm_board", "runtime_warning",
}


def identity() -> str:
    return uuid.uuid4().hex


def blank_state() -> dict:
    return {
        "seq": 0,
        "lifecycle": "starting",
        "activity": "idle",
        "messages": [],
        "actors": {},
        "tools": {},
        "native_activity": [],
        "swarm_board": None,
        "swarm_history": [],
        "swarm_history_truncated": False,
        "interactions": {},
        "effective": {},
        "phase": "",
        "error": "",
        "warning": "",
        "findings": {},
        "run_id": "",
    }


def project(state: dict, event: dict) -> dict:
    """Deterministic projection replayed from the journal, including expired waits."""
    kind, p = event["kind"], event["payload"]
    state["seq"] = event["seq"]
    if kind == "user_text" or not state["run_id"]:
        state["run_id"] = event["run_id"]
    if kind == "runtime_state":
        if p.get("lifecycle") == "starting":
            state["error"] = ""
            state["warning"] = ""
        for key in ("lifecycle", "activity"):
            if p.get(key):
                state[key] = p[key]
        state["effective"].update({k: v for k, v in p.items() if v not in ("", None)})
    elif kind in {"user_text", "agent_text_delta"}:
        mid = event["message_id"]
        msg = next((m for m in state["messages"] if m["id"] == mid), None)
        if msg is None:
            msg = {
                "id": mid,
                "role": "user" if kind == "user_text" else "assistant",
                "actor": event["actor_id"],
                "text": "",
                "complete": kind == "user_text",
                "timestamp": event["timestamp"],
                "run_id": event["run_id"],
            }
            state["messages"].append(msg)
        msg["text"] += p.get("text", "")
    elif kind == "agent_text_end":
        for msg in state["messages"]:
            if msg["id"] == event["message_id"]:
                msg["complete"] = True
    elif kind in {"approval_prompt", "ask_user", "plan_checkpoint"}:
        # Native operator questions carry both IDs: ask_id routes the reply,
        # while call_id binds it to the exact reviewed action.
        rid = (p.get("ask_id") or p.get("request_id") or p.get("call_id")) if kind == "ask_user" \
            else (p.get("call_id") or p.get("ask_id") or p.get("request_id"))
        state["interactions"][rid] = {**p, "id": rid, "kind": kind, "actor_id": event["actor_id"]}
    elif kind == "interaction_resolved":
        state["interactions"].pop(p["request_id"], None)
    elif kind in {"tool_proposal", "tool_running", "tool_observation"}:
        rid = p["call_id"]
        state["tools"][rid] = {
            **state["tools"].get(rid, {}),
            **p,
            "actor_id": event["actor_id"],
            "state": kind,
        }
    elif kind in {"native_review", "native_provider_tool_observation"}:
        state.setdefault("native_activity", []).append({
            **p, "id": event["id"], "kind": kind,
            "actor_id": event["actor_id"], "timestamp": event["timestamp"],
        })
        state["native_activity"] = state["native_activity"][-200:]
    elif kind == "actor_snapshot":
        for actor in p["actors"]:
            aid = actor["id"]
            state["actors"][aid] = {**state["actors"].get(aid, {}), **actor}
    elif kind.startswith("subagent_"):
        aid = p.get("subagent_id", event["actor_id"])
        state["actors"][aid] = {
            **state["actors"].get(aid, {}),
            **p,
            "id": aid,
            "state": "done" if kind == "subagent_finished" else "running",
        }
    elif kind == "status":
        state["status"] = p
    elif kind in {"ralph_iteration", "swarm_phase"}:
        state["phase"] = p.get("phase", "")
    elif kind == "finding" and p.get("finding_id"):
        state["findings"][p["finding_id"]] = p
    elif kind == "swarm_board" and isinstance(p.get("board"), dict):
        state["swarm_board"] = p["board"]
        history = state.setdefault("swarm_history", [])
        history.append({
            "operation": p.get("operation", ""),
            "detail": p.get("detail", {}),
            "timestamp": event["timestamp"],
        })
        if len(history) > 200:
            state["swarm_history_truncated"] = True
            state["swarm_history"] = history[-200:]
    elif kind == "runtime_error":
        state["error"] = p["error"]
    elif kind == "runtime_warning":
        state["warning"] = p["warning"]
    if state["lifecycle"] in TERMINAL:
        state["interactions"] = {}
        for msg in state["messages"]:
            msg["complete"] = True
        for tool in state["tools"].values():
            if tool.get("state") == "tool_running":
                tool["state"] = "tool_interrupted"
        for actor in state["actors"].values():
            if actor.get("state") in {"active", "running", "queued"}:
                actor["state"] = state["lifecycle"]
    return state


class Store:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(self.root / "workspace.sqlite3", check_same_thread=False)
        # One connection serves HTTP handlers and candidate native journal pollers.
        # Every access must share this lock, including reads, so no thread can
        # observe another thread's uncommitted transaction on that connection.
        self._db_lock = threading.RLock()
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS engagements(id TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, engagement_id TEXT,
            data TEXT NOT NULL, state TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL, data TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS event_sessions ON events(session_id,seq);
          CREATE TABLE IF NOT EXISTS commands(key TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS templates(id TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS native_cursors(
            studio_session_id TEXT NOT NULL, native_session_id TEXT NOT NULL,
            run_id TEXT NOT NULL, actor_id TEXT NOT NULL,
            position INTEGER NOT NULL DEFAULT 0, failure TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(studio_session_id,native_session_id));
        """)
        self.db.commit()

    def work(self, eid: str) -> Path:
        self.engagement(eid)
        return self.root / "engagements" / eid / "work"

    def engagement(self, eid: str) -> dict:
        with self._db_lock:
            row = self.db.execute("SELECT data FROM engagements WHERE id=?", (eid,)).fetchone()
            if row is None:
                raise KeyError("Attack not found")
            return json.loads(row[0])

    def engagements(self) -> list[dict]:
        with self._db_lock:
            return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM engagements")]

    def save_engagement(self, data: dict):
        with self._db_lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO engagements VALUES (?,?)", (data["id"], json.dumps(data))
            )

    def create(self, name: str, target: str, context: str, *, config=None, draft="") -> dict:
        with self._db_lock:
            return self._create(name, target, context, config=config, draft=draft)

    def _create(self, name: str, target: str, context: str, *, config, draft: str) -> dict:
        data = {
            "id": identity(),
            "name": name,
            "target": target,
            "archived": False,
            "created_at": time.time(),
            "context_revision": 1,
            "session_id": None,
            "config": config or {},
            "draft": draft,
            "view": "conversation",
        }
        self.save_engagement(data)
        work = self.work(data["id"])
        work.mkdir(parents=True, mode=0o700)
        (work / "pentest.md").write_text(context, encoding="utf-8", newline="")
        (work / "zero_files").mkdir()
        return data

    def delete_engagement(self, eid: str):
        """Remove the journal and idempotency responses together, after worker teardown."""
        with self._db_lock, self.db:
            prefixes = [eid + ":", *(s["id"] + ":" for s in self.sessions(eid))]
            self.db.execute(
                "DELETE FROM events WHERE session_id IN "
                "(SELECT id FROM sessions WHERE engagement_id=?)", (eid,)
            )
            self.db.execute(
                "DELETE FROM native_cursors WHERE studio_session_id IN "
                "(SELECT id FROM sessions WHERE engagement_id=?)", (eid,)
            )
            self.db.execute("DELETE FROM sessions WHERE engagement_id=?", (eid,))
            for prefix in prefixes:
                self.db.execute("DELETE FROM commands WHERE substr(key,1,?)=?", (len(prefix), prefix))
            self.db.execute("DELETE FROM engagements WHERE id=?", (eid,))

    def templates(self) -> list[dict]:
        with self._db_lock:
            return [json.loads(r[0]) for r in self.db.execute(
                "SELECT data FROM templates ORDER BY rowid DESC"
            )]

    def template(self, tid: str) -> dict:
        with self._db_lock:
            row = self.db.execute("SELECT data FROM templates WHERE id=?", (tid,)).fetchone()
            if row is None:
                raise KeyError("Template not found")
            return json.loads(row[0])

    def save_template(self, data: dict):
        with self._db_lock, self.db:
            self.db.execute("INSERT INTO templates VALUES (?,?)", (data["id"], json.dumps(data)))

    def delete_template(self, tid: str):
        with self._db_lock, self.db:
            self.template(tid)
            self.db.execute("DELETE FROM templates WHERE id=?", (tid,))

    def session(self, sid: str) -> dict:
        with self._db_lock:
            row = self.db.execute("SELECT data,state FROM sessions WHERE id=?", (sid,)).fetchone()
            if row is None:
                raise KeyError("Session not found")
            return {**json.loads(row[0]), "snapshot": json.loads(row[1])}

    def sessions(self, eid: str) -> list[dict]:
        with self._db_lock:
            return [
                self.session(r[0])
                for r in self.db.execute(
                    "SELECT id FROM sessions WHERE engagement_id=? ORDER BY rowid DESC", (eid,)
                )
            ]

    def create_session(self, eid: str, config: dict) -> dict:
        with self._db_lock:
            return self._create_session(eid, config)

    def _create_session(self, eid: str, config: dict) -> dict:
        data = {
            "id": identity(),
            "engagement_id": eid,
            "config": config,
            "created_at": time.time(),
            "run_id": identity(),
            "history_path": None,
            "context_revision": self.engagement(eid)["context_revision"],
            "context": (self.work(eid) / "pentest.md").read_text(),
        }
        data["runs"] = [
            {
                "id": data["run_id"],
                "goal": config.get("goal"),
                "started_at": data["created_at"],
                "artifact_path": None,
            }
        ]
        state = blank_state()
        state["run_id"] = data["run_id"]
        with self.db:
            self.db.execute(
                "INSERT INTO sessions VALUES (?,?,?,?)",
                (data["id"], eid, json.dumps(data), json.dumps(state)),
            )
        engagement = self.engagement(eid)
        engagement["session_id"] = data["id"]
        self.save_engagement(engagement)
        return self.session(data["id"])

    def append(self, sid: str, payload: dict, *, message_id: str = "", run_id: str = "") -> dict:
        with self._db_lock:
            return self._append(sid, payload, message_id=message_id, run_id=run_id)

    def _append(self, sid: str, payload: dict, *, message_id: str, run_id: str) -> dict:
        session = self.session(sid)
        event = {
            "schema_version": 1,
            "id": identity(),
            "session_id": sid,
            "engagement_id": session["engagement_id"],
            "run_id": run_id or session["snapshot"]["run_id"] or session["run_id"],
            "timestamp": time.time(),
            "kind": payload["kind"],
            "payload": payload,
            "actor_id": payload.get("actor_id")
            or payload.get("agent")
            or payload.get("label")
            or payload.get("subagent_id")
            or "orchestrator",
            "message_id": message_id,
        }
        if payload["kind"] == "user_text" and not any(
            r["id"] == event["run_id"] for r in session.get("runs", [])
        ):
            runs = session.get("runs", []) + [
                {
                    "id": event["run_id"],
                    "goal": payload.get("text"),
                    "started_at": event["timestamp"],
                    "artifact_path": None,
                }
            ]
            self.annotate_session(sid, {"runs": runs})
        with self.db:
            cur = self.db.execute("INSERT INTO events(session_id,data) VALUES (?,?)", (sid, "{}"))
            event["seq"] = cur.lastrowid
            state = project(session["snapshot"], event)
            self.db.execute(
                "UPDATE events SET data=? WHERE seq=?", (json.dumps(event), event["seq"])
            )
            self.db.execute("UPDATE sessions SET state=? WHERE id=?", (json.dumps(state), sid))
        return event

    def native_binding(self, studio_sid: str, native_sid: str) -> dict | None:
        with self._db_lock:
            row = self.db.execute(
                "SELECT run_id,actor_id,position,failure FROM native_cursors "
                "WHERE studio_session_id=? AND native_session_id=?", (studio_sid, native_sid),
            ).fetchone()
            return dict(row) if row else None

    def _native_session(self, studio_sid: str, native_sid: str, run_id: str,
                        actor_id: str) -> tuple[dict, dict]:
        row = self.db.execute(
            "SELECT data,state FROM sessions WHERE id=?", (studio_sid,),
        ).fetchone()
        if row is None:
            raise KeyError("Session not found")
        session = json.loads(row["data"])
        if session["run_id"] != run_id:
            raise ValueError("native run does not match the Studio session")
        binding = self.native_binding(studio_sid, native_sid)
        if binding is None:
            self.db.execute(
                "INSERT INTO native_cursors VALUES (?,?,?,?,0,'')",
                (studio_sid, native_sid, run_id, actor_id),
            )
        elif binding["run_id"] != run_id or binding["actor_id"] != actor_id:
            raise ValueError("native session binding changed identity")
        return session, json.loads(row["state"])

    def _append_native_events(self, studio_sid: str, native_sid: str, position: int,
                              session: dict, state: dict,
                              entries: list[tuple[dict, str]]) -> list[dict]:
        output = []
        for payload, message_id in entries:
            if payload.get("kind") not in NATIVE_EVENT_KINDS:
                raise ValueError("native bridge emitted an unsupported Studio event")
            event = {
                "schema_version": 1, "id": identity(), "session_id": studio_sid,
                "engagement_id": session["engagement_id"], "run_id": session["run_id"],
                "timestamp": time.time(), "kind": payload["kind"], "payload": payload,
                "actor_id": payload.get("actor_id") or session["config"].get("actor_id")
                or "native", "message_id": message_id,
                "native_session_id": native_sid, "native_position": position,
            }
            cur = self.db.execute(
                "INSERT INTO events(session_id,data) VALUES (?,?)", (studio_sid, "{}"),
            )
            event["seq"] = cur.lastrowid
            state = project(state, event)
            self.db.execute(
                "UPDATE events SET data=? WHERE seq=?", (json.dumps(event), event["seq"]),
            )
            output.append(event)
        self.db.execute(
            "UPDATE sessions SET state=? WHERE id=?", (json.dumps(state), studio_sid),
        )
        return output

    def append_native_row(self, studio_sid: str, native_sid: str, run_id: str,
                          actor_id: str, position: int,
                          entries: list[tuple[dict, str]]) -> list[dict]:
        """Commit a journal row's Studio events and cursor in one transaction."""
        if type(position) is not int or position < 1:
            raise ValueError("native journal position must be positive")
        with self._db_lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            session, state = self._native_session(studio_sid, native_sid, run_id, actor_id)
            binding = self.native_binding(studio_sid, native_sid)
            if binding["failure"]:
                return []
            if position <= binding["position"]:
                return []
            output = self._append_native_events(
                studio_sid, native_sid, position, session, state, entries,
            )
            self.db.execute(
                "UPDATE native_cursors SET position=? "
                "WHERE studio_session_id=? AND native_session_id=?",
                (position, studio_sid, native_sid),
            )
            return output

    def fail_native_projection(self, studio_sid: str, native_sid: str, run_id: str,
                               actor_id: str, position: int) -> list[dict]:
        """Surface one terminal failure while retaining the last good source cursor."""
        with self._db_lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            session, state = self._native_session(studio_sid, native_sid, run_id, actor_id)
            if self.native_binding(studio_sid, native_sid)["failure"]:
                return []
            reason = f"Native UI projection failed at journal position {position}"
            output = self._append_native_events(studio_sid, native_sid, position, session, state, [
                ({"kind": "runtime_error", "error": reason, "actor_id": actor_id}, ""),
                ({"kind": "runtime_state", "lifecycle": "failed", "activity": "idle",
                  "execution_location": "container", "actor_id": actor_id}, ""),
            ])
            self.db.execute(
                "UPDATE native_cursors SET failure=? "
                "WHERE studio_session_id=? AND native_session_id=?",
                (reason, studio_sid, native_sid),
            )
            return output

    def events(self, sid: str, after: int = 0, limit: int = 500) -> list[dict]:
        with self._db_lock:
            return [
                json.loads(r[0])
                for r in self.db.execute(
                    "SELECT data FROM events WHERE session_id=? AND seq>? ORDER BY seq LIMIT ?",
                    (sid, after, limit),
                )
            ]

    def command(self, key: str):
        with self._db_lock:
            row = self.db.execute("SELECT data FROM commands WHERE key=?", (key,)).fetchone()
            return json.loads(row[0]) if row else None

    def remember(self, key: str, data: dict):
        with self._db_lock, self.db:
            self.db.execute("INSERT INTO commands VALUES (?,?)", (key, json.dumps(data)))

    def annotate_session(self, sid: str, metadata: dict):
        with self._db_lock, self.db:
            session = self.session(sid)
            session.pop("snapshot")
            session.update(metadata)
            self.db.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(session), sid))

    def seal_path(self, sid: str, relative: str):
        with self._db_lock, self.db:
            session = self.session(sid)
            session.pop("snapshot")
            snapshots = session.get("history_snapshots", [])
            if not any(item["path"] == relative for item in snapshots):
                snapshots.append({
                    "path": relative,
                    "resume_generation": session.get("resume_generation", 0),
                })
            session["history_snapshots"] = snapshots
            session["history_path"] = relative
            self.db.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(session), sid))

    def has_current_seal(self, session: dict) -> bool:
        """Only an existing archive for this resume generation completes recovery."""
        generation = session.get("resume_generation", 0)
        if type(generation) is not int or not 0 <= generation <= 100:
            return False
        name = session["id"] if generation == 0 else f"{session['id']}-resume-{generation}"
        relative = (Path("engagements") / session["engagement_id"]
                    / "history" / name).as_posix()
        if session.get("history_path") != relative:
            return False
        snapshots = session.get("history_snapshots", [])
        if not isinstance(snapshots, list):
            return False
        recorded = any(
            isinstance(item, dict) and item.get("path") == relative
            and item.get("resume_generation") == generation
            for item in snapshots
        )
        if not recorded and not (generation == 0 and not snapshots):
            return False
        history = self.root / "engagements" / session["engagement_id"] / "history"
        archive = history / name
        return not history.is_symlink() and not archive.is_symlink() and archive.is_dir()
