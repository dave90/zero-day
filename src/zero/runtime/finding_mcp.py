"""Local Codex MCP tool for submitting untrusted, pending finding candidates.

This process runs under the actor UID. It can only send a bounded finding to
the root coordinator's candidate socket; the coordinator binds actor and turn
identity and waits for the host journal acknowledgement before replying.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
from pathlib import Path
from typing import Any

from zero.findings.schema import Finding
from zero.runtime.candidate_submission import MAX_SUBMISSION_BYTES, SOCKET_PATH


_MAX_MCP_BYTES = 90_000
_TOOL = "submit_candidate_finding"
_LIST_TOOL = "list_prior_findings"
_READ_TOOL = "read_prior_finding"
_PRIOR_PATH = re.compile(r"(?:confirmed|rejected|pending)/[A-Za-z0-9_-]{1,100}\.md\Z")


def list_prior_findings(*, root: Path | None = None, offset: int = 0,
                        limit: int = 100) -> dict[str, Any]:
    root = root or Path(os.environ.get("ZERO_PRIOR_FINDINGS_DIR", "/prior-findings"))
    if (type(offset) is not int or offset < 0 or type(limit) is not int
            or not 1 <= limit <= 200):
        return {"error": "invalid finding list range"}
    if root.is_symlink() or not root.is_dir():
        return {"error": "prior finding files are unavailable"}
    files = []
    for verdict in ("confirmed", "rejected", "pending"):
        directory = root / verdict
        if directory.is_symlink():
            return {"error": "prior finding directory is invalid"}
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.md")):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file() or not _PRIOR_PATH.fullmatch(relative):
                continue
            files.append({"path": relative, "size": path.stat().st_size})
    return {"files": files[offset:offset + limit], "total": len(files),
            "next_offset": offset + limit if offset + limit < len(files) else None}


def read_prior_finding(path: str, *, root: Path | None = None,
                       offset: int = 0, limit: int = 12_000) -> dict[str, Any]:
    root = root or Path(os.environ.get("ZERO_PRIOR_FINDINGS_DIR", "/prior-findings"))
    if (not isinstance(path, str) or not _PRIOR_PATH.fullmatch(path)
            or type(offset) is not int or offset < 0 or type(limit) is not int
            or not 1 <= limit <= 16_000):
        return {"error": "invalid prior finding path or range"}
    source = root / path
    if (root.is_symlink() or not root.is_dir() or source.parent.is_symlink()
            or source.is_symlink() or not source.is_file()
            or not source.resolve().is_relative_to(root.resolve())):
        return {"error": "prior finding file is unavailable"}
    try:
        content = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {"error": "prior finding file could not be read"}
    return {"path": path, "content": content[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(content) else None}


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
        }, {
            "name": _LIST_TOOL,
            "description": "List saved finding files from the prior run, including verdict directories.",
            "inputSchema": {"type": "object", "properties": {
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            }, "additionalProperties": False},
        }, {
            "name": _READ_TOOL,
            "description": "Read one saved prior finding file. Use next_offset to read more chunks.",
            "inputSchema": {"type": "object", "properties": {
                "path": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 16000},
            }, "required": ["path"], "additionalProperties": False},
        }]}
    elif method == "tools/call":
        params = request.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(arguments, dict):
            result = {"error": "unknown finding tool or invalid arguments"}
        elif name == _LIST_TOOL and set(arguments) <= {"offset", "limit"}:
            result = list_prior_findings(
                offset=arguments.get("offset", 0), limit=arguments.get("limit", 100),
            )
        elif name == _READ_TOOL and set(arguments) <= {"path", "offset", "limit"}:
            result = read_prior_finding(
                arguments.get("path"), offset=arguments.get("offset", 0),
                limit=arguments.get("limit", 12_000),
            )
        elif name == _TOOL:
            result = submit_candidate(arguments)
        else:
            result = {"error": "unknown finding tool or invalid arguments"}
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
