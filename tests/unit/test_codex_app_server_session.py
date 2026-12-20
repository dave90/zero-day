"""Scripted Codex app-server streams; these tests never run a model turn."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

from zero.llm import codex_app_server as app_server
from zero.llm.codex_app_server import (
    AppServerError,
    CodexAppServerSession,
    CodexStdioTransport,
    decode_codex_event,
)


class ScriptedTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.notifications: list[tuple[str, dict]] = []
        self.messages: asyncio.Queue[dict | Exception] = asyncio.Queue()
        self.turn_number = 0
        self.started = asyncio.Event()
        self.closed = False

    async def request(self, method: str, params: dict) -> dict:
        self.calls.append((method, params))
        if method == "model/list":
            return {"data": [{"model": "gpt-6-sol", "availableAccessPrograms": {
                "cyber": ["standard", "daybreakBlue"],
            }}], "nextCursor": None}
        if method == "thread/start":
            return {"thread": {"id": "codex-thread-1"}}
        if method == "thread/resume":
            return {"thread": {"id": params["threadId"]}}
        if method == "turn/start":
            self.turn_number += 1
            self.started.set()
            return {"turn": {"id": f"codex-turn-{self.turn_number}"}}
        if method == "turn/interrupt":
            await self.messages.put({"method": "turn/completed", "params": {
                "threadId": "codex-thread-1",
                "turn": {"id": params["turnId"], "status": "interrupted", "items": []},
            }})
        return {}

    async def notify(self, method: str, params: dict) -> None:
        self.notifications.append((method, params))

    async def next_message(self) -> dict:
        item = await self.messages.get()
        if isinstance(item, Exception):
            raise item
        return item

    async def aclose(self) -> None:
        self.closed = True


class ScriptedStdioTransport(ScriptedTransport, CodexStdioTransport):
    """Use scripted messages while exercising the real-transport opt-in guard."""


def msg(method: str, *, provider_turn: str = "codex-turn-1",
        item: dict | None = None, delta: str | None = None, status: str | None = None,
        thread: str = "codex-thread-1") -> dict:
    params: dict = {"threadId": thread, "turnId": provider_turn}
    if item is not None:
        params["item"] = item
    if delta is not None:
        params["delta"] = delta
        params["itemId"] = item["id"] if item else "item-1"
    if status is not None:
        params["turn"] = {"id": provider_turn, "status": status, "items": []}
    return {"method": method, "params": params}


async def test_scripted_stream_preserves_actor_turn_arguments_and_outputs(tmp_path: Path):
    transport = ScriptedTransport()
    shell_start = {"id": "shell-1", "type": "commandExecution", "command": "curl -I example.test",
                   "cwd": "/work", "status": "inProgress"}
    shell_end = {**shell_start, "status": "completed", "exitCode": 0,
                 "aggregatedOutput": "HTTP/1.1 200 OK\n"}
    mcp_start = {"id": "mcp-1", "type": "mcpToolCall", "server": "playwright",
                 "tool": "browser_navigate", "arguments": {"url": "http://example.test:8080"}}
    mcp_end = {**mcp_start, "status": "completed", "result": {"title": "Example"}}
    edit_start = {"id": "edit-1", "type": "fileChange",
                  "changes": [{"path": "/work/evidence.txt", "kind": "add"}]}
    edit_end = {**edit_start, "status": "completed"}
    for event in [
        msg("item/agentMessage/delta", delta="wrong", provider_turn="other-turn"),
        msg("turn/started", status="inProgress"),
        msg("item/agentMessage/delta", delta="Checking "),
        msg("item/started", item=shell_start),
        msg("item/commandExecution/outputDelta", item=shell_start, delta="HTTP/1.1 "),
        msg("item/completed", item=shell_end),
        msg("item/started", item=mcp_start),
        msg("item/completed", item=mcp_end),
        msg("item/started", item=edit_start),
        msg("item/completed", item=edit_end),
        msg("item/completed", item={"id": "message-1", "type": "agentMessage",
                                    "text": "Checking complete."}),
        msg("turn/completed", status="completed"),
    ]:
        await transport.messages.put(event)
    session = CodexAppServerSession(transport, actor_id="pentester-7", cwd=tmp_path)
    events = [event async for event in session.stream_turn("Inspect the fixture", turn_id="zero-9")]
    assert [event.kind for event in events] == [
        "turn_started", "text_delta", "tool_started", "tool_output_delta",
        "tool_completed", "tool_started", "tool_completed", "tool_started",
        "tool_completed", "text_completed", "turn_completed",
    ]
    assert {(event.actor_id, event.turn_id, event.provider_turn_id, event.thread_id)
            for event in events} == {("pentester-7", "zero-9", "codex-turn-1", "codex-thread-1")}
    assert events[2].item_id == "shell-1" and events[2].payload["item"] == shell_start
    assert events[4].payload["item"] == shell_end
    assert events[5].payload["item"] == mcp_start
    assert events[6].payload["item"] == mcp_end
    assert events[7].payload["item"] == edit_start
    assert events[8].payload["item"] == edit_end
    assert transport.calls == [
        ("initialize", {"clientInfo": {"name": "zero_native", "title": "Zero Native Runtime",
                                       "version": "0.1.0"}}),
        ("thread/start", {"cwd": str(tmp_path), "approvalPolicy": "never",
                          "sandbox": "read-only"}),
        ("turn/start", {"threadId": "codex-thread-1",
                        "input": [{"type": "text", "text": "Inspect the fixture"}]}),
    ]
    assert transport.notifications == [("initialized", {})]


async def test_follow_up_reuses_thread_and_resume_loads_existing_thread(tmp_path: Path):
    transport = ScriptedTransport()
    session = CodexAppServerSession(transport, actor_id="lead", cwd=tmp_path)
    await transport.messages.put(msg("turn/completed", status="completed"))
    assert [e.kind async for e in session.stream_turn("First", turn_id="zero-1")] == [
        "turn_completed",
    ]
    await transport.messages.put(msg("turn/completed", provider_turn="codex-turn-2",
                                     status="completed"))
    assert [e.kind async for e in session.stream_turn("Follow up", turn_id="zero-2")] == [
        "turn_completed",
    ]
    assert [method for method, _ in transport.calls].count("thread/start") == 1
    assert [method for method, _ in transport.calls].count("initialize") == 1

    resumed_transport = ScriptedTransport()
    resumed = CodexAppServerSession(resumed_transport, actor_id="lead", cwd=tmp_path,
                                    thread_id="codex-thread-1")
    await resumed_transport.messages.put(msg("turn/completed", status="completed"))
    assert [e.kind async for e in resumed.stream_turn("Continue", turn_id="zero-3")] == [
        "turn_completed",
    ]
    assert [method for method, _ in resumed_transport.calls] == [
        "initialize", "thread/resume", "turn/start",
    ]


async def test_daybreak_preflights_catalog_and_selects_program_on_every_turn(tmp_path: Path):
    transport = ScriptedTransport()
    session = CodexAppServerSession(
        transport, actor_id="lead", cwd=tmp_path, model="gpt-6-sol",
        cyber_access_program="daybreakBlue",
    )
    for index in (1, 2):
        await transport.messages.put(msg("turn/completed", provider_turn=f"codex-turn-{index}",
                                         status="completed"))
        assert [event.kind async for event in session.stream_turn(
            "Inspect", turn_id=f"zero-{index}",
        )] == ["turn_completed"]
    assert [method for method, _ in transport.calls] == [
        "initialize", "model/list", "thread/start", "turn/start", "turn/start",
    ]
    assert transport.calls[0][1]["capabilities"] == {"experimentalApi": True}
    assert transport.calls[2][1]["model"] == "gpt-6-sol"
    assert all(params["cyberAccessProgram"] == "daybreakBlue"
               for method, params in transport.calls if method == "turn/start")


async def test_daybreak_catalog_denial_stops_before_thread_or_turn(tmp_path: Path):
    class StandardOnly(ScriptedTransport):
        async def request(self, method: str, params: dict) -> dict:
            if method == "model/list":
                self.calls.append((method, params))
                return {"data": [{"model": "gpt-6-sol", "availableAccessPrograms": {
                    "cyber": ["standard"],
                }}], "nextCursor": None}
            return await super().request(method, params)

    transport = StandardOnly()
    session = CodexAppServerSession(
        transport, actor_id="lead", cwd=tmp_path, model="gpt-6-sol",
        cyber_access_program="daybreakBlue",
    )
    with pytest.raises(AppServerError, match="does not offer daybreakBlue"):
        await session._ensure_thread()
    assert [method for method, _ in transport.calls] == ["initialize", "model/list"]


def test_daybreak_requires_explicit_model(tmp_path: Path):
    with pytest.raises(ValueError, match="explicit Codex model"):
        CodexAppServerSession(ScriptedTransport(), actor_id="lead", cwd=tmp_path,
                              cyber_access_program="daybreakBlue")


async def test_daybreak_turn_rejection_never_retries_standard(tmp_path: Path):
    class RejectTurn(ScriptedTransport):
        async def request(self, method: str, params: dict) -> dict:
            if method == "turn/start":
                self.calls.append((method, params))
                raise AppServerError("Daybreak turn rejected")
            return await super().request(method, params)

    transport = RejectTurn()
    session = CodexAppServerSession(
        transport, actor_id="lead", cwd=tmp_path, model="gpt-6-sol",
        cyber_access_program="daybreakBlue",
    )
    events = [event async for event in session.stream_turn("Inspect", turn_id="zero-1")]
    assert [event.kind for event in events] == ["turn_failed"]
    assert "Daybreak turn rejected" in events[0].payload["error"]
    assert [(method, params.get("cyberAccessProgram")) for method, params in transport.calls
            if method == "turn/start"] == [("turn/start", "daybreakBlue")]


async def test_cancellation_uses_provider_turn_id_and_waits_for_terminal_event(tmp_path: Path):
    transport = ScriptedTransport()
    session = CodexAppServerSession(transport, actor_id="validator-1", cwd=tmp_path)

    async def collect():
        return [event async for event in session.stream_turn("Validate", turn_id="zero-turn")]

    task = asyncio.create_task(collect())
    await asyncio.wait_for(transport.started.wait(), 1)
    await session.cancel_turn("zero-turn")
    events = await task
    assert [event.kind for event in events] == ["turn_cancelled"]
    assert ("turn/interrupt", {"threadId": "codex-thread-1", "turnId": "codex-turn-1"}) \
        in transport.calls
    with pytest.raises(AppServerError, match="not active"):
        await session.cancel_turn("zero-turn")


async def test_provider_stream_failure_yields_attributed_failure(tmp_path: Path):
    transport = ScriptedTransport()
    await transport.messages.put(AppServerError("connection lost"))
    session = CodexAppServerSession(transport, actor_id="lead", cwd=tmp_path)
    events = [event async for event in session.stream_turn("Hello", turn_id="zero-1")]
    assert len(events) == 1 and events[0].kind == "turn_failed"
    assert events[0].actor_id == "lead" and events[0].turn_id == "zero-1"
    assert "connection lost" in events[0].payload["error"]


async def test_stdio_transport_starts_turn_without_feature_flag(tmp_path: Path):
    transport = ScriptedStdioTransport()
    await transport.messages.put(msg("turn/completed", status="completed"))
    session = CodexAppServerSession(transport, actor_id="lead", cwd=tmp_path)
    assert [event.kind async for event in session.stream_turn("Hello", turn_id="zero-1")] == [
        "turn_completed",
    ]


async def test_review_hook_preflight_runs_before_thread_start(tmp_path: Path):
    transport = ScriptedTransport()

    async def preflight(current):
        assert current is transport
        assert [method for method, _ in transport.calls] == ["initialize"]
        transport.calls.append(("review-hook-trusted", {}))

    await transport.messages.put(msg("turn/completed", status="completed"))
    session = CodexAppServerSession(transport, actor_id="lead", cwd=tmp_path,
                                    hook_preflight=preflight)
    assert [event.kind async for event in session.stream_turn("Check", turn_id="zero-1")] == [
        "turn_completed",
    ]
    assert [method for method, _ in transport.calls] == [
        "initialize", "review-hook-trusted", "thread/start", "turn/start",
    ]


async def test_failed_review_hook_preflight_stops_before_thread_start(tmp_path: Path):
    transport = ScriptedTransport()

    async def preflight(_current):
        raise ValueError("review hook is not trusted")

    session = CodexAppServerSession(transport, actor_id="lead", cwd=tmp_path,
                                    hook_preflight=preflight)
    events = [event async for event in session.stream_turn("Check", turn_id="zero-1")]
    assert len(events) == 1 and events[0].kind == "turn_failed"
    assert "review hook is not trusted" in events[0].payload["error"]
    assert [method for method, _ in transport.calls] == ["initialize"]


async def test_reviewed_stdio_start_enables_codex_hooks(tmp_path: Path, monkeypatch):
    seen = []

    class FakeProcess:
        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_eof()
            self.stdin = self
            self.returncode = 0

        def close(self):
            pass

        async def wait(self):
            return 0

    async def fake_spawn(*argv, **kwargs):
        seen.append((argv, kwargs))
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    transport = await CodexStdioTransport.start(tmp_path, enable_hooks=True)
    await transport.aclose()
    assert seen[0][0] == (
        "codex", "app-server", "--listen", "stdio://", "--enable", "hooks",
    )


async def test_isolated_stdio_requires_hooks_before_spawning(tmp_path: Path, monkeypatch):
    async def unexpected_spawn(*_args, **_kwargs):
        raise AssertionError("provider must not start without hooks")

    monkeypatch.setattr(app_server, "spawn_provider_process", unexpected_spawn)
    with pytest.raises(AppServerError, match="requires hooks enabled"):
        await CodexStdioTransport.start(tmp_path, isolated_provider=True)


async def test_isolated_stdio_uses_provider_process_group_teardown(tmp_path: Path, monkeypatch):
    seen = []

    class FakeProcess:
        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_eof()
            self.stdin = self
            self.returncode = None
            self.closed = False

        def close(self):
            self.closed = True

        def terminate(self):
            raise AssertionError("direct termination bypasses provider group teardown")

    class FakeProvider:
        def __init__(self):
            self.process = FakeProcess()
            self.reaped = False

        async def aclose(self):
            self.reaped = True
            self.process.returncode = 0

    provider = FakeProvider()

    async def fake_spawn(argv, **kwargs):
        seen.append((argv, kwargs))
        return provider

    monkeypatch.setattr(app_server, "spawn_provider_process", fake_spawn)
    transport = await CodexStdioTransport.start(
        tmp_path, env={"PATH": "/usr/bin"}, enable_hooks=True, isolated_provider=True,
    )
    assert transport.process is provider.process
    await transport.aclose()
    assert provider.process.closed and provider.reaped
    assert seen == [([
        "codex", "app-server", "--listen", "stdio://", "--enable", "hooks",
    ], {"cwd": tmp_path, "env": {"PATH": "/usr/bin"}, "limit": 4_000_000})]


def test_decoder_drops_other_turns_and_fails_unknown_terminal_status():
    kwargs = {"actor_id": "lead", "turn_id": "zero-1", "provider_turn_id": "codex-1",
              "thread_id": "thread-1"}
    assert decode_codex_event(msg("item/agentMessage/delta", provider_turn="other",
                                  thread="thread-1", delta="x"), **kwargs) is None
    terminal = decode_codex_event(msg("turn/completed", provider_turn="codex-1",
                                      thread="thread-1", status="new-status"), **kwargs)
    assert terminal is not None and terminal.kind == "turn_failed"


async def test_stdio_transport_declines_server_request_without_approving(tmp_path: Path):
    script = tmp_path / "fake_app_server.py"
    script.write_text(
        "import json,sys\n"
        "request=json.loads(sys.stdin.readline())\n"
        "print(json.dumps({'id': 99, 'method': 'item/commandExecution/requestApproval', "
        "'params': {'command': 'true'}}), flush=True)\n"
        "denial=json.loads(sys.stdin.readline())\n"
        "print(json.dumps({'id': request['id'], 'result': {'denied': denial}}), flush=True)\n",
        encoding="utf-8",
    )
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-u", str(script), stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    transport = CodexStdioTransport(process)
    try:
        result = await transport.request("initialize", {})
        assert result["denied"] == {"id": 99, "result": {"decision": "decline"}}
        event = await transport.next_message()
        assert event == {"method": "zero/serverRequestDenied",
                         "params": {"method": "item/commandExecution/requestApproval"}}
    finally:
        await transport.aclose()
