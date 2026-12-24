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


def submit_candidate() -> None:
    turn_id = "fake-candidate-turn"
    notification("turn/started", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "inProgress"},
    })
    finding = {
        "title": "Synthetic cross-account order access",
        "summary": "A disposable fixture exposes another account's order",
        "endpoint": "/orders/1041", "method": "GET", "cwe": "CWE-639",
        "payload_shape": "numeric order ID", "evidence": "Synthetic fixture only",
        "verdict": "confirmed", "validation": {"verdict": "confirmed"},
    }
    proposal = {
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__zero_findings__submit_candidate_finding",
        "tool_use_id": "fake-candidate-call-1", "tool_input": finding,
    }
    hook = subprocess.run(
        ["python3", "-m", "zero.runtime.codex_review_hook"],
        input=json.dumps(proposal), capture_output=True, text=True, timeout=15,
        env=os.environ.copy(),
    )
    decision = json.loads(hook.stdout)["hookSpecificOutput"]["permissionDecision"]
    item = {"id": "fake-candidate-item-1", "type": "mcpToolCall",
            "server": "zero_findings", "tool": "submit_candidate_finding",
            "status": "inProgress"}
    notification("item/started", {"threadId": "fake-thread", "turnId": turn_id,
                                  "item": item})
    status = "failed"
    if hook.returncode == 0 and decision == "allow":
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "fake-codex", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "submit_candidate_finding", "arguments": finding}},
        ]
        mcp = subprocess.run(
            ["python3", "-m", "zero.runtime.finding_mcp"],
            input="".join(json.dumps(message) + "\n" for message in messages),
            capture_output=True, text=True, timeout=30, env=os.environ.copy(),
        )
        if mcp.returncode == 0:
            result = json.loads(mcp.stdout.splitlines()[-1])["result"]
            response = json.loads(result["content"][0]["text"])
            if not result["isError"] and response.get("status") == "pending":
                Path("/work/submitted-candidate.json").write_text(
                    json.dumps(response), encoding="utf-8",
                )
                status = "completed"
    notification("item/completed", {"threadId": "fake-thread", "turnId": turn_id,
                                    "item": {**item, "status": status}})
    notification("turn/completed", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "completed"},
    })



def exercise_control() -> None:
    turn_id = "fake-control-turn"
    notification("turn/started", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "inProgress"},
    })
    operations = [
        ("memory_write", {"content": "durable Kali observation", "expected_version": 0}),
        ("memory_read", {}),
        ("todo_write", {"items": [{"id": "inspect", "text": "inspect local fixture",
                                  "status": "completed"}]}),
        ("custom_tool_create", {"name": "fixture", "content": "#!/bin/sh\necho native-one\n"}),
        ("custom_tool_modify", {"name": "fixture", "content": "#!/bin/sh\necho native-two\n",
                                "expected_version": 1}),
        ("custom_tool_list", {}),
    ]
    results = []
    for index, (name, arguments) in enumerate(operations):
        hook = subprocess.run(
            ["python3", "-m", "zero.runtime.codex_review_hook"],
            input=json.dumps({"hook_event_name": "PreToolUse",
                              "tool_name": "mcp__zero_control__" + name,
                              "tool_use_id": f"control-{index}", "tool_input": arguments}),
            capture_output=True, text=True, timeout=15, env=os.environ.copy(),
        )
        assert json.loads(hook.stdout)["hookSpecificOutput"]["permissionDecision"] == "allow"
        messages = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": name, "arguments": arguments}}]
        mcp = subprocess.run(["python3", "-m", "zero.runtime.control_mcp"],
                             input="".join(json.dumps(item) + "\n" for item in messages),
                             capture_output=True, text=True, timeout=30, env=os.environ.copy())
        assert mcp.returncode == 0, mcp.stderr
        replies = [json.loads(line) for line in mcp.stdout.splitlines()]
        catalog = {item["name"] for item in replies[0]["result"]["tools"]}
        assert "custom_tool_modify" in catalog and "web_search" not in catalog
        assert "dispatch_pentester" not in catalog
        result = json.loads(replies[1]["result"]["content"][0]["text"])
        assert "error" not in result, result
        results.append(result)
    # These are ordinary actor shell executions of immutable published scripts.
    for version, expected in ((1, "native-one"), (2, "native-two")):
        path = f"/work/.zero-custom-tools/fixture/v{version}"
        result = subprocess.run(["/bin/sh", path], capture_output=True, text=True, timeout=5)
        assert result.returncode == 0 and result.stdout.strip() == expected
    Path("/work/control-results.json").write_text(json.dumps(results), encoding="utf-8")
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
        elif prompt == "exercise control":
            send({"id": request_id, "result": {"turn": {"id": "fake-control-turn"}}})
            exercise_control()
        elif prompt == "submit candidate":
            send({"id": request_id, "result": {"turn": {"id": "fake-candidate-turn"}}})
            submit_candidate()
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
