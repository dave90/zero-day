"""Native MCP catalog for bounded host coordination; execution stays in Kali."""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path
from typing import Any

from zero.runtime.native_control import ALL_TOOLS, LEAD_TOOLS
from zero.runtime.native_worker_report import WORKER_REPORT_SCHEMA

SOCKET_PATH = Path("/tmp/zero-control/control.sock")
MAX_CONTROL_BYTES = 262_144


def _schema(properties: dict | None = None, required: list | None = None) -> dict:
    return {"type": "object", "properties": properties or {},
            "required": required or [], "additionalProperties": False}


_TEXT = {"type": "string"}
_VERSION = {"type": "integer", "minimum": 0}
_SCHEMAS = {
    "submit_worker_report": WORKER_REPORT_SCHEMA,
    "burp_query": _schema({"source_id": _TEXT, "contains": _TEXT,
                            "offset": _VERSION, "limit": {"type": "integer", "minimum": 1,
                                                            "maximum": 100}}),
    "memory_read": _schema(),
    "memory_write": _schema({"content": _TEXT, "expected_version": _VERSION}, ["content"]),
    "todo_read": _schema(),
    "todo_write": _schema({"items": {"type": "array", "maxItems": 100, "items": _schema({
        "id": _TEXT, "text": _TEXT, "status": {"enum": ["pending", "in_progress", "completed"]},
    }, ["id", "text", "status"])}, "expected_version": _VERSION}, ["items"]),
    "ask_user": _schema({"question": _TEXT, "options": {"type": "array", "items": _TEXT}},
                        ["question"]),
    "custom_tool_list": _schema(),
    "custom_tool_create": _schema({"name": _TEXT, "content": _TEXT, "description": _TEXT},
                                   ["name", "content"]),
    "custom_tool_modify": _schema({"name": _TEXT, "content": _TEXT, "description": _TEXT,
                                   "expected_version": _VERSION},
                                  ["name", "content", "expected_version"]),
    "custom_tool_delete": _schema({"name": _TEXT, "expected_version": _VERSION},
                                  ["name", "expected_version"]),
    "dispatch_pentester": _schema({"goal": _TEXT}, ["goal"]),
    "dispatch_validator": _schema({"candidate_id": _TEXT}, ["candidate_id"]),
    "await_subagents": _schema({"actor_ids": {"type": "array", "items": _TEXT},
                                "timeout": {"type": "number", "minimum": 0}}),
    "list_subagents": _schema(),
    "cancel_subagent": _schema({"actor_id": _TEXT, "reason": _TEXT}, ["actor_id", "reason"]),
    "list_memories": _schema(),
    "read_subagent_memory": _schema({"actor_id": _TEXT}, ["actor_id"]),
    "read_subagent_result": _schema({"actor_id": _TEXT, "result_ref": _TEXT,
                                     "offset": _VERSION, "limit": _VERSION}, ["actor_id"]),
    "finalize": _schema({"summary": _TEXT, "remaining": {"type": "array", "items": _TEXT}},
                        ["summary"]),
    "list_findings": _schema({"offset": _VERSION,
                              "limit": {"type": "integer", "minimum": 1, "maximum": 100}}),
    "read_finding": _schema({"finding_id": _TEXT}, ["finding_id"]),
}
_DESCRIPTIONS = {
    "ask_user": "Ask the operator for information. Options are suggested answers; the operator can always type a different response.",
    "submit_worker_report": "Submit coverage, summary and remaining as data for this pentester turn. Field errors can be corrected by resubmitting in this same turn. This does not execute actions, retry work, end a turn, or submit findings or verdicts. After acceptance, end the turn normally.",
    "burp_query": "Query host-imported Burp traffic read-only. Omit source_id to list provenance-bound sources; contains filters imported records, never makes network requests.",
    "memory_write": "Persist this actor's working memory; expected_version prevents lost updates.",
    "todo_write": "Replace this actor's durable todo list with id, text and status items.",
    "custom_tool_list": "List shared versioned scripts mounted read-only at /work/.zero-custom-tools. Execute published paths with native shell tools.",
    "custom_tool_create": "Publish a shared script artifact. This stores text and returns a version-pinned native path; it never executes the script.",
    "custom_tool_modify": "Publish a new shared script version using expected_version. Existing versions remain immutable.",
    "list_findings": "List bounded finding metadata by offset and limit (default 20, maximum 100). Follow next_offset until null; use read_finding for full evidence.",
    "read_finding": "Read the full canonical finding record and evidence by finding_id from list_findings.",
    "dispatch_validator": "Dispatch an independent Finding Validator for a submitted candidate; only its verdict can confirm a finding.",
    "await_subagents": "Wait for child progress or an operator message without cancelling active children.",
    "cancel_subagent": "Stop one of your dispatched children and wait for its container cleanup. Requires actor_id and a reason. Cancelled work remains incomplete; acknowledged candidates retain independent validation requirements.",
    "finalize": "Complete the current goal with a summary only after every child has stopped and its container is closed. If children remain active, wait with await_subagents or explicitly cancel_subagent first. Unresolved work remains incomplete. A persistent session idles for another goal.",
}


def catalog(role: str) -> list[dict]:
    names = ALL_TOOLS if role in {"lead", "orchestrator"} else ALL_TOOLS - LEAD_TOOLS
    if role != "pentester":
        names = names - {"submit_worker_report"}
    return [{"name": name, "description": _DESCRIPTIONS.get(name, name.replace("_", " ")),
             "inputSchema": _SCHEMAS[name]} for name in sorted(names)]



def call_control(tool: str, arguments: dict, *, path: Path | None = None) -> dict:
    request = (json.dumps({"tool": tool, "arguments": arguments},
                          separators=(",", ":")) + "\n").encode()
    if len(request) > MAX_CONTROL_BYTES:
        return {"error": "control request is too large"}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            # Waiting for children or the operator may span an entire turn.
            connection.settimeout(86_400)
            connection.connect(str(path or SOCKET_PATH))
            connection.sendall(request)
            answer = bytearray()
            while len(answer) <= MAX_CONTROL_BYTES and not answer.endswith(b"\n"):
                chunk = connection.recv(65536)
                if not chunk:
                    break
                answer.extend(chunk)
        if not answer.endswith(b"\n") or len(answer) > MAX_CONTROL_BYTES:
            raise ValueError("invalid control response")
        result = json.loads(answer)
        if not isinstance(result, dict):
            raise ValueError("invalid control response")
        return result
    except (OSError, ValueError):
        return {"error": "native control coordinator or artifact is unavailable"}


def _reply(request: dict, *, role: str) -> dict | None:
    if request.get("id") is None:
        return None
    response: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
    method = request.get("method")
    if method == "initialize":
        params = request.get("params", {})
        response["result"] = {"protocolVersion": params.get("protocolVersion", "2025-03-26"),
                              "capabilities": {"tools": {}},
                              "serverInfo": {"name": "zero-control", "version": "0.1.0"}}
    elif method == "ping":
        response["result"] = {}
    elif method == "tools/list":
        response["result"] = {"tools": catalog(role)}
    elif method == "tools/call":
        params = request.get("params", {})
        name, arguments = params.get("name"), params.get("arguments", {})
        names = {item["name"] for item in catalog(role)}
        result = (call_control(name, arguments) if name in names and isinstance(arguments, dict)
                  else {"error": "unknown control tool or invalid arguments"})
        response["result"] = {"content": [{"type": "text", "text": json.dumps(result)}],
                              "isError": "error" in result}
    else:
        response["error"] = {"code": -32601, "message": "MCP method is unavailable"}
    return response


def main() -> None:
    role = os.environ.get("ZERO_CONTROL_ROLE", "pentester")
    while raw := sys.stdin.buffer.readline(MAX_CONTROL_BYTES + 1):
        if len(raw) > MAX_CONTROL_BYTES:
            break
        try:
            request = json.loads(raw)
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                continue
            response = _reply(request, role=role)
        except (ValueError, TypeError, AttributeError):
            continue
        if response is not None:
            print(json.dumps(response, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
