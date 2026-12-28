"""Host-owned actor state. Requests carry data, never host paths or execution."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any, Awaitable, Protocol

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_custom_artifacts import NativeCustomArtifacts
from zero.runtime.protocol import HostEvent, _identifier
from zero.runtime.native_worker_report import WorkerReportError, validate_worker_report

class ControlHandler(Protocol):
    def __call__(self, actor_id: str, tool: str, arguments: dict[str, Any],
                 request_id: str, *, turn_id: str | None = None
                 ) -> Awaitable[dict[str, Any]]: ...


STATE_TOOLS = frozenset({
    "memory_read", "memory_write", "todo_read", "todo_write", "custom_tool_list",
    "custom_tool_create", "custom_tool_modify", "custom_tool_delete",
    "list_memories", "read_subagent_memory", "burp_query", "submit_worker_report",
})
LEAD_TOOLS = frozenset({
    "custom_tool_delete", "dispatch_pentester", "dispatch_validator", "await_subagents",
    "list_subagents", "list_memories", "read_subagent_memory", "read_subagent_result", "finalize",
    "list_findings", "read_finding", "cancel_subagent",
})
ALL_TOOLS = STATE_TOOLS | LEAD_TOOLS | {"ask_user"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
MAX_STATE_BYTES = 65_536


class _PublicationUnavailable(RuntimeError):
    """A committed version is reserved but its immutable file needs recovery."""


class NativeControlStore:
    """Replay journaled bounded state; actor and role are supplied by the host."""

    def __init__(self, journal: RuntimeJournal, *, run_id: str,
                 session_id: str | None = None, artifact_root: Path | None = None,
                 imported_traffic: dict[str, dict] | None = None) -> None:
        self.journal = journal
        self.run_id = run_id
        self.session_id = session_id or run_id
        # Content is journaled rather than opening model-selected host paths.
        self.artifacts = NativeCustomArtifacts(
            artifact_root or journal.path.parent / ("custom-tools-" + hashlib.sha256(run_id.encode()).hexdigest()[:16]),
            run_id,
        )
        self.artifact_root = self.artifacts.root
        self._memory: dict[str, dict] = {}
        self._todos: dict[str, dict] = {}
        self._custom: dict[str, dict] = {}
        self._worker_reports: dict[tuple[str, str], dict] = {}
        self._pending_publications: dict[tuple[str, int], dict] = {}
        self._lock = asyncio.Lock()
        self._traffic = copy.deepcopy(imported_traffic or {})
        if len(json.dumps(self._traffic, allow_nan=False).encode()) > 4 * 1024 * 1024:
            raise ValueError("imported traffic exceeds the four-megabyte limit")
        for source_id, source in self._traffic.items():
            if (not isinstance(source_id, str) or not _NAME.fullmatch(source_id)
                    or not isinstance(source, dict) or set(source) != {"provenance", "records"}
                    or not isinstance(source["provenance"], str) or not source["provenance"]
                    or len(source["provenance"]) > 2000 or not isinstance(source["records"], list)
                    or len(source["records"]) > 5000
                    or any(not isinstance(record, dict) for record in source["records"])):
                raise ValueError("traffic imports require a source ID, provenance and bounded records")
        for row in journal.events_for_run(run_id):
            event = row["event"]
            if row["origin"] == "native_control":
                if event["kind"] == "worker_report_submitted":
                    self._worker_reports[(event["actor_id"], event["turn_id"])] = validate_worker_report(event["payload"]).to_dict()
                else:
                    self._apply(event["kind"], event["payload"])

    def _apply(self, kind: str, value: dict) -> None:
        if kind == "memory_updated":
            self._memory[value["actor_id"]] = copy.deepcopy(value)
        elif kind == "todo_updated":
            self._todos[value["actor_id"]] = copy.deepcopy(value)
        elif kind == "custom_tool_updated":
            # The journal already reserved this version. Publication failure
            # must never allow a later request to reuse it for different bytes.
            self._custom[value["name"]] = copy.deepcopy(value)
            self._pending_publications[(value["name"], value["version"])] = copy.deepcopy(value)
            self._recover_publications()

    def _recover_publications(self) -> None:
        for identity, value in list(self._pending_publications.items()):
            try:
                self.artifacts.publish(value)
            except (OSError, ValueError) as exc:
                raise _PublicationUnavailable(
                    "custom artifact publication unavailable; committed versions retained; "
                    "retry after storage recovers",
                ) from exc
            del self._pending_publications[identity]

    def _save(self, actor_id: str, kind: str, value: dict) -> dict:
        self.journal.append_host(HostEvent(
            session_id="native-" + hashlib.sha256(
                f"{self.run_id}:{actor_id}".encode()).hexdigest()[:24],
            run_id=self.run_id, event_id=uuid.uuid4().hex,
            origin="native_control", actor_id=actor_id, kind=kind, payload=value,
        ))
        self._apply(kind, value)
        return copy.deepcopy(value)

    async def call(self, actor_id: str, role: str, tool: str, arguments: dict, *,
                   turn_id: str | None = None) -> dict:
        async with self._lock:
            try:
                if tool == "submit_worker_report":
                    return self._submit_worker_report(actor_id, role, turn_id, arguments)
                if not isinstance(arguments, dict) or tool not in STATE_TOOLS:
                    raise ValueError("unknown state tool or invalid arguments")
                if tool in LEAD_TOOLS and role not in {"lead", "orchestrator"}:
                    raise ValueError("tool requires the orchestrator role")
                raw = json.dumps(arguments, allow_nan=False).encode()
                if len(raw) > MAX_STATE_BYTES:
                    raise ValueError("state exceeds the 65536-byte limit")
                if tool.startswith("custom_tool_"):
                    # No listing or mutation can acknowledge stale publication
                    # state while an earlier committed version is unavailable.
                    self._recover_publications()
                return self._call(actor_id, tool, arguments)
            except _PublicationUnavailable as exc:
                return {"error": str(exc), "status": "unavailable"}
            except (ValueError, TypeError, RecursionError) as exc:
                return {"error": str(exc)}

    def report_for(self, actor_id: str, turn_id: str) -> dict | None:
        """Read a copy; only the caller can check matching completed provenance."""
        report = self._worker_reports.get((actor_id, turn_id))
        return copy.deepcopy(report) if report is not None else None

    def _submit_worker_report(self, actor_id: str, role: str, turn_id: str | None,
                              arguments: dict) -> dict:
        if role != "pentester":
            return {"error": "worker reports require the pentester role"}
        if turn_id is None:
            return {"error": "worker report requires a host-bound active turn"}
        _identifier(actor_id, "actor_id")
        _identifier(turn_id, "turn_id")
        try:
            report = validate_worker_report(arguments).to_dict()
        except WorkerReportError as exc:
            return {"error": "worker report invalid", "status": "invalid", "recoverable": True,
                    "errors": copy.deepcopy(exc.errors)}
        old = self.report_for(actor_id, turn_id)
        if old is not None:
            if old != report:
                return {"error": "a different worker report is already accepted for this turn"}
            return {"status": "accepted", "report": old}
        self.journal.append_host(HostEvent(
            session_id="native-" + hashlib.sha256(f"{self.run_id}:{actor_id}".encode()).hexdigest()[:24],
            run_id=self.run_id, event_id=uuid.uuid4().hex, origin="native_control",
            actor_id=actor_id, turn_id=turn_id, kind="worker_report_submitted", payload=report,
        ))
        self._worker_reports[(actor_id, turn_id)] = report
        return {"status": "accepted", "report": copy.deepcopy(report)}

    def _call(self, actor_id: str, tool: str, args: dict) -> dict:
        if tool == "burp_query":
            self._keys(args, {"source_id", "contains", "offset", "limit"})
            if not self._traffic:
                return {"sources": [], "records": [], "message": "no imported traffic configured"}
            if "source_id" not in args:
                return {"sources": [{"source_id": key, "provenance": val["provenance"],
                                     "total": len(val["records"])}
                                    for key, val in sorted(self._traffic.items())]}
            source_id = args["source_id"]
            if not isinstance(source_id, str) or source_id not in self._traffic:
                raise ValueError("unknown imported traffic source ID")
            offset, limit = args.get("offset", 0), args.get("limit", 20)
            contains = args.get("contains", "")
            if (type(offset) is not int or offset < 0 or type(limit) is not int
                    or not 1 <= limit <= 100 or not isinstance(contains, str)
                    or len(contains) > 1000):
                raise ValueError("invalid imported traffic query range")
            source = self._traffic[source_id]
            matches = [item for item in source["records"]
                       if contains.casefold() in json.dumps(item).casefold()]
            records = []
            for item in matches[offset:offset + limit]:
                if len(json.dumps(records + [item]).encode()) > 120_000:
                    if not records:
                        raise ValueError("traffic record exceeds the bounded query response limit")
                    break
                records.append(item)
            end = offset + len(records)
            return {"source_id": source_id, "provenance": source["provenance"],
                    "records": copy.deepcopy(records), "total": len(matches),
                    "next_offset": end if end < len(matches) else None}
        if tool == "list_memories":
            self._keys(args, set())
            return {"memories": [{"actor_id": key, "version": val["version"]}
                                 for key, val in sorted(self._memory.items())]}
        if tool == "read_subagent_memory":
            self._keys(args, {"actor_id"}, {"actor_id"})
            return copy.deepcopy(self._memory.get(args["actor_id"],
                                                 {"actor_id": args["actor_id"],
                                                  "version": 0, "content": ""}))
        if tool.startswith("memory_") or tool.startswith("todo_"):
            memory = tool.startswith("memory_")
            values = self._memory if memory else self._todos
            field = "content" if memory else "items"
            old = values.get(actor_id, {"actor_id": actor_id, "version": 0,
                                        field: "" if memory else []})
            if tool.endswith("read"):
                self._keys(args, set())
                return copy.deepcopy(old)
            self._keys(args, {field, "expected_version"}, {field})
            self._version(args, old)
            value = args[field]
            if memory and not isinstance(value, str):
                raise ValueError("memory content must be text")
            if not memory:
                if not isinstance(value, list) or len(value) > 100:
                    raise ValueError("todo items must be a list of at most 100 items")
                ids = set()
                for item in value:
                    if (not isinstance(item, dict) or set(item) != {"id", "text", "status"}
                            or not isinstance(item["id"], str) or not _NAME.fullmatch(item["id"])
                            or item["id"] in ids or not isinstance(item["text"], str)
                            or len(item["text"]) > 2000
                            or item["status"] not in {"pending", "in_progress", "completed"}):
                        raise ValueError("todo items require unique id, text and valid status")
                    ids.add(item["id"])
            return self._save(actor_id, "memory_updated" if memory else "todo_updated",
                              {"actor_id": actor_id, "version": old["version"] + 1, field: value})
        if tool == "custom_tool_list":
            self._keys(args, set())
            return {"tools": [copy.deepcopy(value) for _, value in sorted(self._custom.items())
                              if not value.get("deleted")]}
        self._keys(args, {"name", "content", "expected_version", "description"}, {"name"})
        name = args["name"]
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise ValueError("custom tool name must be a simple artifact name")
        old = self._custom.get(name, {"version": 0})
        exists = bool(old["version"] and not old.get("deleted"))
        if tool == "custom_tool_create" and exists:
            raise ValueError("custom tool already exists")
        if tool != "custom_tool_create" and not exists:
            raise ValueError("custom tool does not exist")
        if tool != "custom_tool_create" and "expected_version" not in args:
            raise ValueError("custom tool changes require expected_version")
        self._version(args, old)
        if tool != "custom_tool_delete" and not isinstance(args.get("content"), str):
            raise ValueError("custom tool content must be text")
        if not isinstance(args.get("description", ""), str):
            raise ValueError("custom tool description must be text")
        if len(self._custom) >= 100 and name not in self._custom:
            raise ValueError("custom tool count limit reached")
        if tool != "custom_tool_delete":
            total = sum(len(json.dumps(item).encode())
                        for key, item in self._custom.items()
                        if key != name and not item.get("deleted"))
            if total + len(json.dumps(args).encode()) + 1000 > 120_000:
                raise ValueError("shared custom tool data exceeds the 120000-byte limit")
        return self._save(actor_id, "custom_tool_updated", {
            "name": name, "version": old["version"] + 1,
            "content": args.get("content", ""), "description": args.get("description", ""),
            "deleted": tool == "custom_tool_delete", "actor_id": actor_id,
            "path": f"/work/.zero-custom-tools/{name}/v{old['version'] + 1}",
        })

    @staticmethod
    def _keys(args: dict, allowed: set, required: set | None = None) -> None:
        if not set(args) <= allowed or not (required or set()) <= set(args):
            raise ValueError("invalid state tool arguments")

    @staticmethod
    def _version(args: dict, old: dict) -> None:
        if "expected_version" in args and (
                type(args["expected_version"]) is not int
                or args["expected_version"] != old["version"]):
            raise ValueError(f"version conflict; current version is {old['version']}")
