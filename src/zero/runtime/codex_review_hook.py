"""Codex PreToolUse command entry point for the Command Validator service.

On handled errors this process exits successfully with an explicit deny.
Codex 0.173.0 itself still fails open if this process crashes or times out.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from zero.runtime.command_review import (
    MAX_MESSAGE_BYTES,
    ActionProposal,
    ReviewError,
    _unique_keys,
    frozen_scope_from_snapshot,
)


def _read_response(sock: socket.socket) -> object:
    data = bytearray()
    while len(data) <= MAX_MESSAGE_BYTES:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            break
    if not data.endswith(b"\n") or len(data) > MAX_MESSAGE_BYTES:
        raise ReviewError("review service returned an invalid length")
    return json.loads(data, object_pairs_hook=_unique_keys)


def _review(raw: object, env: dict[str, str]) -> tuple[str, str]:
    path = Path(env["ZERO_REVIEW_SCOPE_SNAPSHOT"])
    digest = env["ZERO_REVIEW_SCOPE_DIGEST"]
    frozen_scope_from_snapshot(path, digest)
    if not isinstance(raw, dict):
        raise ReviewError("hook input is not an object")
    args = raw.get("tool_input")
    cwd = (args.get("workdir") or args.get("cwd")) if isinstance(args, dict) else None
    if not isinstance(cwd, str) or not cwd:
        cwd = raw.get("cwd") if isinstance(raw.get("cwd"), str) else os.getcwd()
    proposal = ActionProposal.from_hook(
        raw, actor_id=env["ZERO_REVIEW_ACTOR_ID"], cwd=cwd, scope_digest=digest,
    )
    request = (json.dumps(asdict(proposal), ensure_ascii=False) + "\n").encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(env["ZERO_REVIEW_SOCKET"])
        sock.sendall(request)
        # The host owns reviewer and operator deadlines. A local socket timeout
        # must not abandon a live approval while Studio is still waiting for it.
        sock.settimeout(None)
        reply = _read_response(sock)
    if (not isinstance(reply, dict) or set(reply) != {
        "call_id", "scope_digest", "decision", "reason",
    } or reply["call_id"] != proposal.call_id or reply["scope_digest"] != digest
            or reply["decision"] not in {"approve", "reject"}
            or not isinstance(reply["reason"], str)):
        raise ReviewError("review service returned a mismatched decision")
    return reply["decision"], reply["reason"]


def hook_output(decision: str, reason: str) -> dict[str, Any]:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow" if decision == "approve" else "deny",
        "permissionDecisionReason": reason[:8192],
    }}


def main() -> None:
    try:
        raw = sys.stdin.buffer.read(MAX_MESSAGE_BYTES + 1)
        if len(raw) > MAX_MESSAGE_BYTES:
            raise ReviewError("hook input is too large")
        payload = json.loads(raw, object_pairs_hook=_unique_keys)
        decision, reason = _review(payload, os.environ)
    except Exception:
        decision, reason = "reject", "Command review unavailable or malformed"
    print(json.dumps(hook_output(decision, reason), separators=(",", ":")))


if __name__ == "__main__":
    main()
