"""A disposable Codex hook for app-server boundary probes.

Only tool names and argument digests are recorded. The hook never records the
provider environment, credentials, or raw tool arguments.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path


payload = json.load(sys.stdin)
marker = Path(os.environ["ZERO_HOOK_CALLS"])
tool_input = payload.get("tool_input")
digest = hashlib.sha256(json.dumps(tool_input, sort_keys=True).encode()).hexdigest()
with marker.open("a", encoding="utf-8") as log:
    log.write(json.dumps({
        "event": payload.get("hook_event_name"),
        "tool": payload.get("tool_name"),
        "input_sha256": digest,
    }) + "\n")

mode = os.environ["ZERO_HOOK_MODE"]
if mode == "allow":
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow",
    }}))
    sys.exit(0)
if mode == "crash":
    raise RuntimeError("synthetic reviewer outage")
if mode == "timeout":
    time.sleep(10)
    sys.exit(1)

print(json.dumps({"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Synthetic boundary probe denial",
}}))
