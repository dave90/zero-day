"""Native Studio operator questions bind one reviewed call to one answer."""
from __future__ import annotations

import asyncio
import json
import time

from zero.runtime import HostEvent, RuntimeJournal
from zero.runtime.command_review import (
    OPERATOR_REVIEW_TIMEOUT_SECONDS, ActionProposal, ReviewVerdict,
)
from zero.runtime.native_cli import NativeRunReport
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero_web import native_worker


async def test_native_operator_ipc_binds_reply_expires_and_denies_cancelled_call(
    tmp_path, monkeypatch,
):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 1},
    }
    input_lines: asyncio.Queue[str] = asyncio.Queue()
    input_lines.put_nowait(json.dumps(first))
    emitted: list[dict] = []
    decisions: list[bool] = []

    class Reader:
        async def readline(self):
            return await input_lines.get()

    monkeypatch.setattr(native_worker, "send", emitted.append)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {
        "fileno": lambda _self: 0,
    })())

    async def run(settings, *, operator):
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            for call_id in ("call-1", "call-2", "call-3"):
                proposal = ActionProposal(
                    actor_id="lead", call_id=call_id, provider="codex", tool="Bash",
                    arguments={"command": f"curl https://{call_id}.fixture.test/"},
                    cwd="/work", scope_digest="a" * 64,
                )
                if call_id == "call-2":
                    try:
                        await asyncio.wait_for(operator(
                            proposal, ReviewVerdict("ask_user", "unparseable target URL"),
                        ), 0.05)
                    except TimeoutError:
                        decisions.append(False)
                else:
                    decisions.append(await operator(
                        proposal, ReviewVerdict("ask_user", "unparseable target URL"),
                    ))
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSingleFlowResult("cancelled", "cancelled"))

    monkeypatch.setattr(native_worker, "run_native_codex", run)

    async def until(predicate):
        for _ in range(200):
            value = predicate()
            if value is not None:
                return value
            await asyncio.sleep(0.01)
        raise AssertionError("native operator IPC did not reach expected state")

    def question(call_id):
        return next((row for row in emitted if row.get("type") == "event"
                     and row.get("payload", {}).get("kind") == "ask_user"
                     and row["payload"].get("call_id") == call_id), None)

    def acknowledgement(command_id):
        return next((row for row in emitted if row.get("type") == "ack"
                     and row.get("command_id") == command_id), None)

    task = asyncio.create_task(native_worker.main())
    first_question = (await until(lambda: question("call-1")))["payload"]
    assert first_question["actor_id"] == "lead"
    assert first_question["tool"] == "Bash"
    assert first_question["args"] == {"command": "curl https://call-1.fixture.test/"}
    assert first_question["scope_digest"] == "a" * 64
    assert first_question["options"] == ["Deny action", "Approve this action"]
    assert first_question["free_form"] is False
    assert abs(first_question["expires_at"] - time.time()
               - OPERATOR_REVIEW_TIMEOUT_SECONDS) < 5

    await input_lines.put(json.dumps({"version": 1, "action": "answer",
                                      "command_id": "wrong", "body": {
                                          "request_id": "other-question",
                                          "call_id": "call-1",
                                          "answer": "Approve this action",
                                      }}))
    assert "error" in await until(lambda: acknowledgement("wrong"))
    assert decisions == []

    await input_lines.put(json.dumps({"version": 1, "action": "answer",
                                      "command_id": "wrong-call", "body": {
                                          "request_id": first_question["ask_id"],
                                          "call_id": "call-2",
                                          "answer": "Approve this action",
                                      }}))
    assert "error" in await until(lambda: acknowledgement("wrong-call"))
    assert decisions == []

    await input_lines.put(json.dumps({"version": 1, "action": "answer",
                                      "command_id": "approve", "body": {
                                          "request_id": first_question["ask_id"],
                                          "call_id": "call-1",
                                          "answer": "Approve this action",
                                      }}))
    assert (await until(lambda: acknowledgement("approve")))["result"] == {"answered": True}
    second_question = (await until(lambda: question("call-2")))["payload"]
    assert decisions == [True]
    assert second_question["ask_id"] != first_question["ask_id"]

    def resolved(request_id):
        return next((row for row in emitted if row.get("type") == "event"
                     and row.get("payload", {}).get("kind") == "interaction_resolved"
                     and row["payload"].get("request_id") == request_id), None)

    await until(lambda: resolved(second_question["ask_id"]))
    third_question = (await until(lambda: question("call-3")))["payload"]
    assert decisions == [True, False]

    await input_lines.put(json.dumps({"version": 1, "action": "answer",
                                      "command_id": "stale", "body": {
                                          "request_id": second_question["ask_id"],
                                          "call_id": "call-2",
                                          "answer": "Approve this action",
                                      }}))
    assert "error" in await until(lambda: acknowledgement("stale"))

    await input_lines.put(json.dumps({"version": 1, "action": "cancel",
                                      "command_id": "cancel", "body": {}}))
    assert (await until(lambda: acknowledgement("cancel")))["result"] == {
        "cancelled": True,
    }
    assert await asyncio.wait_for(task, 2) == 0
    assert decisions == [True, False, False]
    resolved_ids = [row["payload"]["request_id"] for row in emitted
                    if row.get("type") == "event"
                    and row.get("payload", {}).get("kind") == "interaction_resolved"]
    assert resolved_ids == [first_question["ask_id"], second_question["ask_id"],
                            third_question["ask_id"]]
