"""Read-only artifact inventory with explicit containment and inert previews."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

from zero_web.config import relative_name
from zero_web.storage import Store, TERMINAL

MAX_PREVIEW = 1_000_000


def contained(root: Path, path: Path) -> Path:
    root = root.resolve()
    resolved = path.resolve()
    if not resolved.is_relative_to(root) or path.is_symlink():
        raise ValueError("Artifact escapes its registered directory")
    # Reject symlinks even if their current destination happens to be in the jail.
    for parent in path.parents:
        if parent == root:
            break
        if parent.is_symlink():
            raise ValueError("Symlink artifacts are not supported")
    return resolved


def base_for(store: Store, eid: str, sid: str | None = None,
             history_snapshot: str | None = None) -> Path:
    work = store.work(eid)
    if history_snapshot and not sid:
        raise ValueError("A sealed snapshot requires its session ID")
    if sid:
        session = store.session(sid)
        if session["engagement_id"] != eid:
            raise ValueError("Session belongs to another engagement")
        if history_snapshot:
            paths = {item["path"] for item in session.get("history_snapshots", [])}
            if session.get("history_path"):
                paths.add(session["history_path"])
            if history_snapshot not in paths:
                raise ValueError("Sealed snapshot does not belong to this session")
            selected = contained(store.root, store.root / history_snapshot)
            history_root = work.parent / "history"
            if not selected.is_relative_to(history_root):
                raise ValueError("Sealed snapshot is outside engagement history")
            return selected
        if (store.engagement(eid)["session_id"] == sid
                and session["snapshot"]["lifecycle"] not in TERMINAL):
            return work
        if session["history_path"]:
            return contained(store.root, store.root / session["history_path"])
        if store.engagement(eid)["session_id"] != sid:
            raise ValueError("Historical artifacts are not sealed yet")
    return work


def inventory(store: Store, eid: str, sid: str | None = None,
              history_snapshot: str | None = None) -> list[dict]:
    root = base_for(store, eid, sid, history_snapshot)
    engagement = store.engagement(eid)
    config = store.session(sid)["config"] if sid else engagement["config"]
    files_root = relative_name(config.get("files_root", "zero_files"))
    out = []
    for name in (
        "pentest.md",
        ".pentest",
        ".ralph",
        ".ralph_logs",
        ".recordings",
        ".native_artifacts",
        "goals",
        files_root,
    ):
        path = root / name
        paths = path.rglob("*") if path.is_dir() and not path.is_symlink() else [path]
        for p in paths:
            if len(out) >= 5000:
                break
            try:
                safe = contained(root, p)
                if (
                    not safe.is_file()
                    or safe.suffix in {".sqlite3", ".db"}
                    or safe.name.endswith(("-wal", "-shm"))
                ):
                    continue
                rel = p.relative_to(root).as_posix()
                stat = safe.stat()
                item = {
                    "id": hashlib.sha256(rel.encode()).hexdigest()[:24],
                    "path": rel,
                    "size": stat.st_size,
                    "modified_at": stat.st_mtime,
                    "sealed": root != store.work(eid),
                    "session_id": sid,
                }
                if rel.startswith(".native_artifacts/"):
                    parts = rel.split("/", 4)
                    if len(parts) != 5 or parts[3] not in {"work", "evidence"}:
                        continue
                    if sid and parts[1] != sid:
                        continue
                    item["session_id"] = parts[1]
                    item["actor_id"] = parts[2]
                    item["actor_source"] = parts[3]
                out.append(item)
            except (OSError, ValueError):
                continue
    return sorted(out, key=lambda a: a["path"])


def artifact(store: Store, eid: str, aid: str, sid: str | None = None,
             history_snapshot: str | None = None):
    item = next((a for a in inventory(store, eid, sid, history_snapshot)
                 if a["id"] == aid), None)
    if item is None:
        raise KeyError("Artifact not found")
    root = base_for(store, eid, sid, history_snapshot)
    path = contained(root, root / item["path"])
    return item, path


def finding_artifact_bytes(item: dict, path: Path) -> bytes | None:
    """Correct legacy unscored exports without rewriting sealed evidence."""
    if (not re.fullmatch(r"\.pentest/findings/(confirmed|rejected|pending)/[^/]+\.md",
                         item["path"]) or path.stat().st_size > MAX_PREVIEW):
        return None
    from zero.findings.store import FindingsStore

    reader = object.__new__(FindingsStore)
    record = reader._read(path)
    if record is None or record.validation is None or record.validation.has_cvss40_score:
        return None
    score = record.validation.cvss40_score
    old = (f"**CVSS 4.0:** {score if score is not None else 0.0} "
           f"(`{record.validation.cvss40_vector}`)").encode()
    raw = path.read_bytes()
    return raw.replace(old, b"**CVSS 4.0:** Unscored", 1) if old in raw else None


def findings(store: Store, eid: str, sid: str | None = None,
             history_snapshot: str | None = None):
    from zero.findings.store import FindingsStore

    root = base_for(store, eid, sid, history_snapshot)
    session = store.session(sid) if sid else None
    run_ids = ({run["id"] for run in session.get("runs", [])}
               | {session["run_id"]}) if session else None
    snapshot_ids = set(session["snapshot"].get("findings", {})) if session else set()
    records = []
    # Use the core reader without constructing a store (which creates directories).
    reader = object.__new__(FindingsStore)
    for item in inventory(store, eid, sid, history_snapshot):
        if not item["path"].startswith(".pentest/findings/") or not item["path"].endswith(".md"):
            continue
        record = reader._read(contained(root, root / item["path"]))
        if record:
            # The engagement work directory persists between sessions. Its
            # findings files may belong to an earlier run until this one writes
            # its own records, so never attribute those files to the new session.
            if run_ids is not None and not (
                record.source_run_id in run_ids
                or (not record.source_run_id and record.id in snapshot_ids)
            ):
                continue
            verdict = item["path"].split("/")[2]
            records.append(
                {
                    **record.model_dump(mode="json"),
                    "verdict": verdict,
                    "artifact_id": item["id"],
                    "session_id": sid,
                }
            )
    return records


def swarm(store: Store, eid: str, sid: str | None = None):
    root = base_for(store, eid, sid)
    path = contained(root, root / ".pentest/swarm/state.sqlite3")
    if not path.exists():
        return {}
    db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        result = {}
        for table in ("workers", "work_items", "messages", "groups", "evidence", "events"):
            try:
                rows = db.execute(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT 200").fetchall()
                result[table] = [dict(r) for r in rows]
            except sqlite3.OperationalError:
                result[table] = []
        return result
    finally:
        db.close()


def logs(store: Store, eid: str, kind: str, *, sid=None, offset=0, query="", actor="", limit=100):
    if kind == "audit":
        selected_sid = sid or store.engagement(eid)["session_id"]
        if selected_sid:
            selected = store.session(selected_sid)
            if selected["engagement_id"] != eid:
                raise ValueError("Session belongs to another engagement")
            if selected.get("runtime") == "native_codex":
                return native_audit_logs(store, selected, offset=offset, query=query,
                                         actor=actor, limit=limit)
    root = base_for(store, eid, sid)
    names = {"audit": ".pentest/audit.jsonl", "reasoning": ".pentest/thinking.log"}
    paths = []
    if kind == "model":
        selected_sid = sid or store.engagement(eid)["session_id"]
        selected = store.session(selected_sid) if selected_sid else {}
        if selected.get("model_log_root") and not selected.get("history_path"):
            root = Path(selected["model_log_root"]).resolve()
            directory = root
        else:
            directory = contained(root, root / ".pentest/llm")
        if directory.is_dir():
            paths = list(directory.glob("*.log"))
    elif kind in names:
        paths = [root / names[kind]]
    result, matched, more = [], 0, False
    for path in paths:
        safe = contained(root, path)
        if not safe.is_file():
            continue
        with safe.open(errors="replace") as handle:
            for line in handle:
                if query.lower() not in line.lower() or (
                    actor and actor not in line and actor not in path.name
                ):
                    continue
                matched += 1
                if matched <= offset:
                    continue
                if len(result) >= limit:
                    more = True
                    break
                try:
                    record = json.loads(line) if kind == "audit" else None
                except json.JSONDecodeError:
                    record = {"malformed": True}
                result.append(
                    {
                        "line": line[:64000],
                        "record": record,
                        "source": path.relative_to(root).as_posix(),
                        "truncated": len(line) > 64000,
                    }
                )
        if more:
            break
    return {
        "items": result,
        "next_offset": offset + len(result) if more else None,
        "available": any(p.exists() for p in paths),
    }


def approval_history(store: Store, eid: str, *, sid: str | None = None,
                     decision: str = "all", offset: int = 0, limit: int = 50) -> dict:
    """Read complete native decisions from the durable Studio event journal."""
    if decision not in {"all", "approved", "denied"}:
        raise ValueError("Invalid approval filter")
    selected_sid = sid or store.engagement(eid)["session_id"]
    if not selected_sid:
        return {"items": [], "counts": {"approved": 0, "denied": 0},
                "next_offset": None}
    session = store.session(selected_sid)
    if session["engagement_id"] != eid:
        raise ValueError("Session belongs to another engagement")
    with store._db_lock:
        rows = store.db.execute(
            "SELECT data FROM events WHERE session_id=? AND "
            "json_extract(data, '$.kind') IN "
            "('native_review','native_provider_tool_observation','activity_line',"
            "'turn_cancelled') ORDER BY seq",
            (selected_sid,),
        ).fetchall()
    proposals: dict[str, dict] = {}
    observations: dict[tuple[str, str, str], dict] = {}
    terminal_turns: set[tuple[str, str]] = set()
    items: list[dict] = []
    counts = {"approved": 0, "denied": 0}
    for row in rows:
        event = json.loads(row[0])
        payload = event["payload"]
        kind = event["kind"]
        actor_turn = (event.get("actor_id", ""), payload.get("turn_id", ""))
        if kind == "native_provider_tool_observation":
            item_id = payload.get("item_id", "")
            if item_id:
                key = (actor_turn[0], actor_turn[1], item_id)
                if (payload.get("event") in {"tool_started", "tool_completed"} and
                        observations.get(key, {}).get("event") != "tool_completed"):
                    observations[key] = {
                        "event": payload.get("event", ""),
                        "status": payload.get("status", ""),
                        "exit_code": payload.get("exit_code"),
                        "seq": event["seq"],
                    }
            continue
        if (kind == "turn_cancelled" or (kind == "activity_line" and
                payload.get("text", "").startswith("Native actor turn "))):
            terminal_turns.add(actor_turn)
            continue
        if kind != "native_review":
            continue
        if payload.get("stage") == "proposal":
            proposals[payload.get("call_id", "")] = payload
            continue
        if not payload.get("final"):
            continue
        outcome = ("approved" if payload.get("decision") in {"allow", "approve"}
                   else "denied" if payload.get("decision") in {"exclude", "reject"}
                   else None)
        if not outcome:
            continue
        counts[outcome] += 1
        proposal = proposals.get(payload.get("call_id", ""), {})
        items.append({
            "id": event["id"], "timestamp": event["timestamp"],
            "actor_id": event["actor_id"], "outcome": outcome,
            "stage": payload.get("stage", ""), "decision": payload.get("decision", ""),
            "reason": payload.get("reason", ""), "tool": payload.get("tool") or proposal.get("tool", ""),
            "call_id": payload.get("call_id", ""), "turn_id": payload.get("turn_id", ""),
            "arguments": proposal.get("arguments", {}),
            "decision_seq": event["seq"],
        })
    session_terminal = session["snapshot"]["lifecycle"] in TERMINAL
    for item in items:
        if item["outcome"] == "denied":
            item["execution"] = "not_approved"
        else:
            key = (item["actor_id"], item["turn_id"], item["call_id"])
            observation = observations.get(key)
            if observation and observation["seq"] > item["decision_seq"]:
                if observation["event"] == "tool_completed":
                    item["execution"] = (
                        "provider_failed" if observation["status"] == "failed" or
                        (type(observation["exit_code"]) is int and
                         observation["exit_code"] != 0) else "provider_completed"
                    )
                else:
                    item["execution"] = "outcome_unknown" if (
                        (item["actor_id"], item["turn_id"]) in terminal_turns or
                        session_terminal) else "provider_started"
            else:
                item["execution"] = "unobserved" if (
                    (item["actor_id"], item["turn_id"]) in terminal_turns or
                    session_terminal) else "awaiting_observation"
        del item["decision_seq"]
    matching = [item for item in reversed(items)
                if decision == "all" or item["outcome"] == decision]
    page = matching[offset:offset + limit]
    return {"items": page, "counts": counts,
            "next_offset": offset + limit if offset + limit < len(matching) else None}


def actor_objectives(store: Store, eid: str, *, sid: str | None = None) -> dict[str, str]:
    """Expose bounded task descriptions from host-issued first turn commands."""
    selected_sid = sid or store.engagement(eid)["session_id"]
    if not selected_sid:
        return {}
    session = store.session(selected_sid)
    if session["engagement_id"] != eid:
        raise ValueError("Session belongs to another engagement")
    if session.get("runtime") != "native_codex":
        return {}
    path = contained(store.root, store.root / "native-runs" / f"{selected_sid}-host"
                     / f"{session['run_id']}.sqlite3")
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=2)
    try:
        for (body,) in db.execute("SELECT body FROM commands"):
            command = json.loads(body)
            if command.get("kind") != "start_turn" or command.get("run_id") != session["run_id"]:
                continue
            actor = command.get("actor_id", "")
            if actor in result or not isinstance(actor, str):
                continue
            prompt = command.get("payload", {}).get("prompt", "")
            if not isinstance(prompt, str):
                continue
            if actor.startswith("pentester-"):
                match = re.search(r"(?:^|\n)Delegated goal: ([^\n]+)", prompt)
                if match:
                    result[actor] = match.group(1)[:2000]
            elif actor.startswith("finding-validator-"):
                match = re.search(r"(?:^|\n)Untrusted candidate: (\{[^\n]+\})", prompt)
                if match:
                    try:
                        candidate = json.loads(match.group(1))
                    except json.JSONDecodeError:
                        continue
                    title = candidate.get("title")
                    endpoint = candidate.get("endpoint")
                    if isinstance(title, str) and isinstance(endpoint, str):
                        result[actor] = f"Independently validate: {title[:300]} · {endpoint[:300]}"
    finally:
        db.close()
    return result


def native_audit_logs(store: Store, session: dict, *, offset: int, query: str,
                      actor: str, limit: int) -> dict:
    """Expose committed host and actor events through the existing audit view."""
    sid, run_id = session["id"], session["run_id"]
    path = contained(store.root, store.root / "native-runs" / f"{sid}-host"
                     / f"{run_id}.sqlite3")
    if not path.is_file():
        return {"items": [], "next_offset": None, "available": False}
    result: list[dict] = []
    matched = 0
    more = False
    db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=2)
    try:
        for position, origin, body in db.execute(
            "SELECT position, origin, body FROM events WHERE run_id=? ORDER BY position",
            (run_id,),
        ):
            event = json.loads(body)
            record = {"position": position, "origin": origin,
                      "event": event.get("kind", ""), **event}
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            if query.casefold() not in line.casefold() or actor.casefold() not in str(
                event.get("actor_id", "")
            ).casefold():
                continue
            matched += 1
            if matched <= offset:
                continue
            if len(result) >= limit:
                more = True
                break
            truncated = len(line) > 64_000
            result.append({
                "line": line[:64_000],
                "record": record if not truncated else {
                    "position": position, "origin": origin,
                    "event": event.get("kind", ""), "preview": line[:64_000],
                },
                "source": "native host journal", "truncated": truncated,
            })
    finally:
        db.close()
    return {"items": result, "next_offset": offset + len(result) if more else None,
            "available": True}
