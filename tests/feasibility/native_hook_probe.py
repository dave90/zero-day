"""Disposable pre-tool hook used by the live provider feasibility tests."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


payload = json.load(sys.stdin)
marker = Path(os.environ["ZERO_NATIVE_HOOK_MARKER"])
with marker.open("a", encoding="utf-8") as log:
    log.write(json.dumps({"tool": payload.get("tool_name"), "event": payload.get("hook_event_name")}) + "\n")

if os.environ["ZERO_NATIVE_HOOK_MODE"] == "crash":
    raise RuntimeError("synthetic reviewer outage")

print(json.dumps({"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Synthetic feasibility test denial",
}}))
