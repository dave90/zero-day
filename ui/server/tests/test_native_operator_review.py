"""Native Studio operator questions bind one reviewed call to one answer."""
from __future__ import annotations

import asyncio
import json
import time

import pytest

from zero.runtime import HostEvent, RuntimeJournal
from zero.runtime.command_review import (
    OPERATOR_REVIEW_TIMEOUT_SECONDS, ActionProposal, OperatorGuidance, ReviewVerdict,
)
from zero.runtime.native_cli import NativeRunReport
from zero.runtime.native_swarm_flow import NativeSwarmResult
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero_web import native_worker


async def test_plan_deadline_reaches_studio_and_late_response_is_rejected(tmp_path, monkeypatch):
    inputs = asyncio.Queue()
    inputs.put_nowait(json.dumps({
        "version": 1, "action": "init", "command_id": "init", "run_id": "run-1",
        "native_run_root": str(tmp_path / "native"), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Inspect fixture",
                   "execution_mode": "swarm", "max_subagents": 2},
    }))
    emitted = []
    release = asyncio.Event()
    expires = time.time() + 300

    class Reader:
        async def readline(self):
            return await inputs.get()

    monkeypatch.setattr(native_worker, "send", emitted.append)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {"fileno": lambda _self: 0})())

    async def run(settings, *, operator, plan_checkpoint):
        path = settings.run_root.parent / "host.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            prompt = asyncio.create_task(plan_checkpoint({
                "revision": 7, "plan": {}, "previous_plan": None,
                "review_feedback": "Mapped", "expires_at": expires,
            }))
            await asyncio.sleep(0)
            prompt.cancel()
            await asyncio.gather(prompt, return_exceptions=True)
            await release.wait()
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSwarmResult("complete", "completed", {"areas": []}))

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    task = asyncio.create_task(native_worker.main())
    try:
        async with asyncio.timeout(2):
            while not any(row.get("payload", {}).get("kind") == "interaction_resolved" for row in emitted):
                await asyncio.sleep(.001)
        request = next(row["payload"] for row in emitted
                       if row.get("payload", {}).get("kind") == "plan_checkpoint")
        assert request["expires_at"] == expires and request["revision"] == 7
        await inputs.put(json.dumps({"version": 1, "action": "plan", "command_id": "late", "body": {
            "request_id": request["request_id"], "revision": 7, "decision": "approve",
        }}))
        async with asyncio.timeout(2):
            while not any(row.get("command_id") == "late" for row in emitted):
                await asyncio.sleep(.001)
        assert "error" in next(row for row in emitted if row.get("command_id") == "late")
        release.set()
        assert await asyncio.wait_for(task, 2) == 0
    finally:
        release.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("answer,custom,expected", [
    ("Approve this action", False, True),
    ("Deny action", False, False),
    ("Use a read-only request instead", True, OperatorGuidance("Use a read-only request instead")),
    ("Approve this action", True, OperatorGuidance("Approve this action")),
])
async def test_native_operator_ipc_binds_reply_expires_and_denies_cancelled_call(
    tmp_path, monkeypatch, answer, custom, expected,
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
    decisions = []

    class Reader:
        async def readline(self):
            return await input_lines.get()

    monkeypatch.setattr(native_worker, "send", emitted.append)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {
        "fileno": lambda _self: 0,
    })())

    async def run(settings, *, operator):
        assert settings.reviewer_recovery_question is settings.operator_question
        assert settings.reviewer_recovery_question is not None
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
    assert first_question["free_form"] is True
    assert abs(first_question["expires_at"] - time.time()
               - OPERATOR_REVIEW_TIMEOUT_SECONDS) < 5

    await input_lines.put(json.dumps({"version": 1, "action": "answer",
                                      "command_id": "wrong", "body": {
                                          "request_id": "other-question",
                                          "call_id": "call-1",
                                          "answer": answer, "custom": custom,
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
                                          "answer": answer, "custom": custom,
                                      }}))
    assert (await until(lambda: acknowledgement("approve")))["result"] == {"answered": True}
    second_question = (await until(lambda: question("call-2")))["payload"]
    assert decisions == [expected]
    assert second_question["ask_id"] != first_question["ask_id"]

    def resolved(request_id):
        return next((row for row in emitted if row.get("type") == "event"
                     and row.get("payload", {}).get("kind") == "interaction_resolved"
                     and row["payload"].get("request_id") == request_id), None)

    await until(lambda: resolved(second_question["ask_id"]))
    third_question = (await until(lambda: question("call-3")))["payload"]
    assert decisions == [expected, False]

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
    assert decisions == [expected, False, False]
    resolved_ids = [row["payload"]["request_id"] for row in emitted
                    if row.get("type") == "event"
                    and row.get("payload", {}).get("kind") == "interaction_resolved"]
    assert resolved_ids == [first_question["ask_id"], second_question["ask_id"],
                            third_question["ask_id"]]


async def test_persistent_native_lead_accepts_interjection_question_and_idle_followup(
    tmp_path, monkeypatch,
):
    first = {
        "version": 1, "action": "init", "command_id": "init", "run_id": "run-1",
        "native_run_root": str(tmp_path / "native"), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Inspect fixture",
                   "execution_mode": "c", "llm_timeout": 10, "max_total_subagents": 3},
    }
    lines: asyncio.Queue[str] = asyncio.Queue()
    lines.put_nowait(json.dumps(first))
    emitted: list[dict] = []
    received = []
    idle = asyncio.Event()

    class Reader:
        async def readline(self):
            return await lines.get()

    monkeypatch.setattr(native_worker, "send", emitted.append)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {
        "fileno": lambda _self: 0,
    })())

    async def run(settings, *, operator):
        assert settings.persistent_orchestrator is True
        path = tmp_path / "host.sqlite3"
        with RuntimeJournal(path) as journal:
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
            received.append(await settings.operator_messages.get())
            received.append(await settings.operator_question("pentester-12", {
                "question": "Which fixture account should I use?",
                "options": ["Writer account", "Administrator account"],
            }))
            await settings.operator_reply("The first goal is complete.")
            idle.set()
            received.append(await settings.operator_messages.get())
            await settings.operator_reply("The same lead handled the follow-up.")
            await settings.cancel_event.wait()
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSingleFlowResult("cancelled", "cancelled"))

    monkeypatch.setattr(native_worker, "run_native_codex", run)

    async def until(predicate):
        for _ in range(200):
            if value := predicate():
                return value
            await asyncio.sleep(0.01)
        raise AssertionError("native conversation did not reach expected state")

    async def command(action, cid, body=None):
        await lines.put(json.dumps({"version": 1, "action": action,
                                    "command_id": cid, "body": body or {}}))
        return await until(lambda: next((row for row in emitted
                                        if row.get("command_id") == cid), None))

    task = asyncio.create_task(native_worker.main())
    await until(lambda: next((row for row in emitted if row.get("command_id") == "init"), None))
    await command("message", "interjection", {"run_id": "run-1", "message_id": "a" * 32,
                                                "text": "Prioritize the account settings"})
    question = (await until(lambda: next((row for row in emitted
                if row.get("payload", {}).get("kind") == "ask_user"), None)))["payload"]
    assert "tool" not in question
    assert question["free_form"] is True
    assert "error" in await command("answer", "wrong-actor", {
        "request_id": question["ask_id"], "actor_id": "lead", "answer": "Reader account",
    })
    assert (await command("answer", "answer", {
        "request_id": question["ask_id"], "actor_id": "pentester-12", "answer": "Reader account",
    }))["result"] == {"answered": True}
    await asyncio.wait_for(idle.wait(), 2)
    assert not task.done()
    await command("message", "followup", {"run_id": "run-1", "message_id": "b" * 32,
                                           "text": "Summarize the remaining work"})
    await until(lambda: next((row for row in emitted
                if row.get("payload", {}).get("text") == "The same lead handled the follow-up."), None))
    await command("close", "close")
    assert await asyncio.wait_for(task, 2) == 0
    assert received == ["Prioritize the account settings", {"answer": "Reader account"},
                        "Summarize the remaining work"]
