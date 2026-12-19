"""Local Codex MCP tool for submitting untrusted, pending finding candidates.

This process runs under the actor UID. It can only send a bounded finding to
the root coordinator's candidate socket; the coordinator binds actor and turn
identity and waits for the host journal acknowledgement before replying.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path
from typing import Any

from zero.findings.schema import Finding
from zero.runtime.candidate_submission import MAX_SUBMISSION_BYTES, SOCKET_PATH


_MAX_MCP_BYTES = 90_000
_TOOL = "submit_candidate_finding"


def submit_candidate(finding: dict[str, Any], *, path: Path | None = None) -> dict[str, str]:
    path = path or Path(os.environ.get("ZERO_FINDING_SOCKET", str(SOCKET_PATH)))
    request = (json.dumps({"finding": finding}, separators=(",", ":"),
                          ensure_ascii=False) + "\n").encode()
    if len(request) > MAX_SUBMISSION_BYTES:
        return {"error": "candidate finding is too large"}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(30)
            connection.connect(str(path))
            connection.sendall(request)
            answer = bytearray()
            while len(answer) <= 4096 and not answer.endswith(b"\n"):
                chunk = connection.recv(4096)
                if not chunk:
                    break
                answer.extend(chunk)
        if not answer.endswith(b"\n") or len(answer) > 4096:
            raise ValueError("invalid coordinator response")
        result = json.loads(answer)
        if (not isinstance(result, dict) or not (
                set(result) == {"error"} and isinstance(result["error"], str)
                or set(result) == {"status", "candidate_event_id", "finding_id"}
                and result["status"] == "pending"
                and all(isinstance(result[key], str) for key in result)
        )):
            raise ValueError("invalid coordinator response")
        return result
    except (OSError, ValueError, json.JSONDecodeError):
        return {"error": "candidate coordinator is unavailable"}


def _reply(request: dict[str, Any]) -> dict[str, Any] | None:
    request_id = request.get("id")
    method = request.get("method")
    if request_id is None:
        return None
    response: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id}
    if method == "initialize":
        params = request.get("params")
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        response["result"] = {
            "protocolVersion": version if isinstance(version, str) else "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "zero-findings", "version": "0.1.0"},
        }
    elif method == "ping":
        response["result"] = {}
    elif method == "tools/list":
        response["result"] = {"tools": [{
            "name": _TOOL,
            "description": (
                "Submit an observed vulnerability as an untrusted pending candidate. "
                "A separate Finding Validator decides its final verdict."
            ),
            "inputSchema": Finding.model_json_schema(),
        }]}
    elif method == "tools/call":
        params = request.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if name != _TOOL or not isinstance(arguments, dict):
            result = {"error": "unknown finding tool or invalid arguments"}
        else:
            result = submit_candidate(arguments)
        response["result"] = {
            "content": [{"type": "text", "text": json.dumps(result, separators=(",", ":"))}],
            "isError": "error" in result,
        }
    else:
        response["error"] = {"code": -32601, "message": "MCP method is unavailable"}
    return response


def main() -> None:
    # Codex speaks newline-delimited MCP JSON-RPC on this stdio process.
    while raw := sys.stdin.buffer.readline(_MAX_MCP_BYTES + 1):
        if len(raw) > _MAX_MCP_BYTES:
            break
        try:
            request = json.loads(raw)
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                continue
            response = _reply(request)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
