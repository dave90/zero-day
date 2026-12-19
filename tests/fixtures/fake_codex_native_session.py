#!/usr/bin/python3
"""No-token app-server stand-in for the candidate Kali supervisor test."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def notification(method: str, params: dict) -> None:
    send({"method": method, "params": params})


def reviewed_action() -> None:
    turn_id = "fake-provider-turn"
    notification("turn/started", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "inProgress"},
    })
    proposal = {
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_use_id": "fake-hook-call-1",
        "tool_input": {"command": (
            "curl -sSL http://host.docker.internal:8080/start "
            "-o /work/allowed-response.txt"
        ), "workdir": "/work"},
    }
    hook = subprocess.run(
        ["python3", "-m", "zero.runtime.codex_review_hook"],
        input=json.dumps(proposal), capture_output=True, text=True, timeout=15,
        env=os.environ.copy(),
    )
    decision = json.loads(hook.stdout)["hookSpecificOutput"]["permissionDecision"]
    item = {"id": "fake-app-item-1", "type": "commandExecution",
            "command": proposal["tool_input"]["command"], "status": "inProgress"}
    notification("item/started", {"threadId": "fake-thread", "turnId": turn_id,
                                  "item": item})
    if hook.returncode == 0 and decision == "allow":
        Path("/work/reviewed-marker.txt").write_text("reviewed", encoding="utf-8")
        curl = subprocess.run(
            ["curl", "-sSL", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}",
             "http://host.docker.internal:8080/start"],
            capture_output=True, text=True, timeout=10, env=os.environ.copy(),
        )
        Path("/work/http-status.txt").write_text(curl.stdout, encoding="utf-8")
        status = "completed" if curl.returncode == 0 else "failed"
        exit_code = curl.returncode
    else:
        status = "failed"
        exit_code = 1
    notification("item/completed", {"threadId": "fake-thread", "turnId": turn_id,
                                    "item": {**item, "status": status,
                                             "exitCode": exit_code}})
    notification("turn/completed", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "completed"},
    })


pending_cancel = False
for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    request_id = message.get("id")
    if request_id is None:
        continue
    if method == "initialize":
        send({"id": request_id, "result": {"userAgent": "fake-codex"}})
    elif method == "hooks/list":
        send({"id": request_id, "result": {"data": [{"hooks": [{
            "eventName": "preToolUse", "sourcePath": "/codex-home/hooks.json",
            "key": "fake-hook", "currentHash": "synthetic-hash",
        }]}]}})
    elif method == "thread/start":
        send({"id": request_id, "result": {"thread": {"id": "fake-thread"}}})
    elif method == "turn/start":
        prompt = message["params"]["input"][0]["text"]
        if prompt == "wait for cancellation":
            pending_cancel = True
            send({"id": request_id, "result": {"turn": {"id": "fake-wait-turn"}}})
            notification("turn/started", {"threadId": "fake-thread",
                                           "turn": {"id": "fake-wait-turn"}})
            Path("/work/waiting-marker.txt").write_text("waiting", encoding="utf-8")
        else:
            send({"id": request_id, "result": {"turn": {"id": "fake-provider-turn"}}})
            reviewed_action()
    elif method == "turn/interrupt":
        send({"id": request_id, "result": {}})
        if pending_cancel:
            notification("turn/completed", {"threadId": "fake-thread",
                                             "turn": {"id": "fake-wait-turn",
                                                      "status": "interrupted"}})
            pending_cancel = False
    else:
        send({"id": request_id, "error": {"code": -32601, "message": "unsupported"}})
