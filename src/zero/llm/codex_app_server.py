"""Codex app-server event adapter for the planned container-native runtime.

Real Codex app-server turns are available through this adapter. Current Codex
0.173.0 pre-tool hooks fail open on crash/timeout (tests/feasibility); this
adapter does not enforce engagement scope or network policy.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Literal, Protocol

from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.provider_process import ProviderProcess, spawn_provider_process


class AppServerError(RuntimeError):
    pass


class AppServerTransport(Protocol):
    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]: ...
    async def notify(self, method: str, params: dict[str, Any]) -> None: ...
    async def next_message(self) -> dict[str, Any]: ...
    async def aclose(self) -> None: ...


class CodexStdioTransport:
    """Multiplex app-server responses and notifications over one stdio channel.

    Server-initiated requests are denied immediately. Those conditional prompts
    do not constitute mandatory pre-tool interception, but leaving one pending
    must never imply approval.
    """

    def __init__(self, process: asyncio.subprocess.Process, *, timeout: float = 30.0,
                 provider_process: ProviderProcess | None = None) -> None:
        self.process = process
        self.timeout = timeout
        self._provider_process = provider_process
        self._next_id = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._notifications: asyncio.Queue[dict[str, Any] | BaseException] = asyncio.Queue()
        self._write_lock = asyncio.Lock()
        self._reader = asyncio.create_task(self._read_loop())

    @classmethod
    async def start(cls, cwd: Path, *, binary: str = "codex",
                    env: dict[str, str] | None = None, timeout: float = 30.0,
                    enable_hooks: bool = False,
                    isolated_provider: bool = False) -> CodexStdioTransport:
        if isolated_provider and not enable_hooks:
            raise AppServerError("isolated Codex provider requires hooks enabled")
        argv = [binary, "app-server", "--listen", "stdio://"]
        if enable_hooks:
            argv += ["--enable", "hooks"]
        if isolated_provider:
            provider = await spawn_provider_process(
                argv, cwd=cwd, env=env or os.environ.copy(), limit=4_000_000,
            )
            return cls(provider.process, timeout=timeout, provider_process=provider)
        process = await asyncio.create_subprocess_exec(
            *argv, cwd=cwd,
            env=env or os.environ.copy(), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            limit=4_000_000,
        )
        return cls(process, timeout=timeout)

    async def _send(self, message: dict[str, Any]) -> None:
        if self.process.stdin is None or self.process.returncode is not None:
            raise AppServerError("Codex app-server is closed")
        async with self._write_lock:
            self.process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
            await self.process.stdin.drain()

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            await self._send({"id": request_id, "method": method, "params": params})
            return await asyncio.wait_for(future, self.timeout)
        except TimeoutError as exc:
            raise AppServerError(f"Codex app-server {method} timed out") from exc
        finally:
            self._pending.pop(request_id, None)

    async def notify(self, method: str, params: dict[str, Any]) -> None:
        await self._send({"method": method, "params": params})

    async def next_message(self) -> dict[str, Any]:
        item = await self._notifications.get()
        if isinstance(item, BaseException):
            raise AppServerError("Codex app-server event stream closed") from item
        return item

    async def _read_loop(self) -> None:
        try:
            assert self.process.stdout is not None
            while line := await self.process.stdout.readline():
                message = json.loads(line)
                if not isinstance(message, dict):
                    raise AppServerError("Codex app-server sent a non-object message")
                if "id" in message and "method" in message:
                    # Approval requests are conditional; always decline. Unknown
                    # server requests receive an error, never a success response.
                    method = message["method"]
                    if method in {"item/commandExecution/requestApproval",
                                  "item/fileChange/requestApproval"}:
                        answer = {"id": message["id"], "result": {"decision": "decline"}}
                    else:
                        answer = {"id": message["id"], "error": {
                            "code": -32601, "message": "Native server request is disabled",
                        }}
                    await self._send(answer)
                    await self._notifications.put({
                        "method": "zero/serverRequestDenied",
                        "params": {"method": method},
                    })
                elif "id" in message:
                    future = self._pending.get(message["id"])
                    if future is not None and not future.done():
                        if "error" in message:
                            future.set_exception(AppServerError("Codex app-server rejected a request"))
                        elif isinstance(message.get("result"), dict):
                            future.set_result(message["result"])
                        else:
                            future.set_exception(AppServerError(
                                "Codex app-server returned an invalid response"
                            ))
                elif isinstance(message.get("method"), str):
                    await self._notifications.put(message)
                else:
                    raise AppServerError("Codex app-server sent an invalid message")
        except (OSError, ValueError, AppServerError) as exc:
            failure: BaseException = exc
        else:
            failure = AppServerError("Codex app-server exited")
        for future in self._pending.values():
            if not future.done():
                future.set_exception(failure)
        await self._notifications.put(failure)

    async def aclose(self) -> None:
        if self.process.stdin is not None:
            self.process.stdin.close()
        try:
            if self._provider_process is not None:
                await self._provider_process.aclose()
            else:
                if self.process.returncode is None:
                    self.process.terminate()
                try:
                    await asyncio.wait_for(self.process.wait(), 3)
                except TimeoutError:
                    self.process.kill()
                    await self.process.wait()
        finally:
            if not self._reader.done():
                self._reader.cancel()
            try:
                await self._reader
            except asyncio.CancelledError:
                pass


_TOOL_ITEMS = frozenset({
    "commandExecution", "fileChange", "mcpToolCall", "dynamicToolCall",
    "webSearch", "imageView", "imageGeneration",
})
_TERMINAL = {"turn_completed", "turn_cancelled", "turn_failed"}


def decode_codex_event(message: dict[str, Any], *, actor_id: str, turn_id: str,
                       provider_turn_id: str, thread_id: str) -> AgentEvent | None:
    """Map one v2 notification, retaining exact item arguments and output."""
    method = message.get("method")
    params = message.get("params")
    if not isinstance(method, str) or not isinstance(params, dict):
        return None
    if method == "zero/serverRequestDenied":
        return AgentEvent("server_request_denied", actor_id, turn_id,
                          provider_turn_id, thread_id, payload=dict(params))
    if params.get("threadId") != thread_id:
        return None
    turn = params.get("turn")
    message_turn = turn.get("id") if isinstance(turn, dict) else params.get("turnId")
    if message_turn != provider_turn_id:
        return None

    def event(kind: str, *, item_id: str | None = None,
              payload: dict[str, Any] | None = None) -> AgentEvent:
        return AgentEvent(kind, actor_id, turn_id, provider_turn_id, thread_id,
                          item_id=item_id, payload=payload or {})

    if method == "turn/started":
        return event("turn_started", payload={"turn": turn})
    if method == "turn/completed":
        status = turn.get("status") if isinstance(turn, dict) else None
        kind = {"completed": "turn_completed", "interrupted": "turn_cancelled",
                "failed": "turn_failed"}.get(status, "turn_failed")
        return event(kind, payload={"turn": turn})
    if method == "item/agentMessage/delta":
        delta = params.get("delta")
        if not isinstance(delta, str):
            raise AppServerError("Codex sent an invalid message delta")
        return event("text_delta", item_id=params.get("itemId"), payload={"delta": delta})
    if method in {"item/commandExecution/outputDelta", "item/fileChange/outputDelta"}:
        delta = params.get("delta")
        if not isinstance(delta, str):
            raise AppServerError("Codex sent an invalid tool output delta")
        return event("tool_output_delta", item_id=params.get("itemId"),
                     payload={"delta": delta, "method": method})
    if method in {"item/started", "item/completed"}:
        item = params.get("item")
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise AppServerError("Codex sent an invalid item")
        item_id = item["id"]
        if item.get("type") == "agentMessage":
            if method == "item/completed":
                return event("text_completed", item_id=item_id, payload={"item": item})
            return None
        if item.get("type") in _TOOL_ITEMS:
            kind = "tool_started" if method == "item/started" else "tool_completed"
            return event(kind, item_id=item_id, payload={"item": item})
        return event("item_event", item_id=item_id,
                     payload={"method": method, "item": item})
    if method.startswith("item/"):
        return event("item_event", item_id=params.get("itemId"),
                     payload={"method": method, "params": dict(params)})
    return None


class CodexAppServerSession(AgentSession):
    """One persistent Codex thread for one Zero actor.

    The caller owns scope and action enforcement; an app-server approval
    response or this parser does not supply it. Threads use read-only sandbox
    settings until native action scope and egress wiring are implemented.
    """

    def __init__(self, transport: AppServerTransport, *, actor_id: str, cwd: Path,
                 model: str | None = None, thread_id: str | None = None,
                 hook_preflight: Callable[[AppServerTransport], Awaitable[None]] | None = None,
                 sandbox: str = "read-only",
                 cyber_access_program: Literal["daybreakBlue"] | None = None) -> None:
        if cyber_access_program is not None and cyber_access_program != "daybreakBlue":
            raise ValueError("unsupported Codex cyber access program")
        if cyber_access_program and not model:
            raise ValueError("Daybreak requires an explicit Codex model")
        self._transport = transport
        self._actor_id = actor_id
        self.cwd = cwd
        self.model = model
        self.cyber_access_program = cyber_access_program
        self.thread_id = thread_id
        self._hook_preflight = hook_preflight
        self._hook_ready = False
        self.sandbox = sandbox
        self._initialized = False
        self._daybreak_checked = False
        self._thread_ready = False
        self._active_turn: str | None = None
        self._provider_turn: str | None = None
        self._turn_finished = asyncio.Event()

    @property
    def actor_id(self) -> str:
        return self._actor_id

    async def _ensure_thread(self) -> str:
        if not self._initialized:
            params: dict[str, Any] = {"clientInfo": {
                "name": "zero_native", "title": "Zero Native Runtime", "version": "0.1.0",
            }}
            if self.cyber_access_program:
                params["capabilities"] = {"experimentalApi": True}
            await self._transport.request("initialize", params)
            await self._transport.notify("initialized", {})
            self._initialized = True
        if self.cyber_access_program and not self._daybreak_checked:
            # App-server clients must explicitly select the access program on
            # each turn. First check that this account/model exposes it; never
            # silently fall back to standard refusals when it is unavailable.
            cursor: str | None = None
            seen: set[str] = set()
            for _ in range(25):
                page = await self._transport.request("model/list", {
                    "includeHidden": False, "limit": 100, "cursor": cursor,
                })
                rows = page.get("data")
                if not isinstance(rows, list):
                    raise AppServerError("Codex Daybreak catalog is unavailable")
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    programs = row.get("availableAccessPrograms")
                    cyber = programs.get("cyber") if isinstance(programs, dict) else None
                    if ((row.get("model") or row.get("slug") or row.get("id")) == self.model
                            and isinstance(cyber, list)
                            and self.cyber_access_program in cyber):
                        self._daybreak_checked = True
                        break
                if self._daybreak_checked:
                    break
                cursor = page.get("nextCursor")
                if cursor is None:
                    break
                if not isinstance(cursor, str) or cursor in seen:
                    raise AppServerError("Codex Daybreak catalog cursor is invalid")
                seen.add(cursor)
            if not self._daybreak_checked:
                raise AppServerError(
                    f"Codex model {self.model} does not offer {self.cyber_access_program}"
                )
        if self._hook_preflight is not None and not self._hook_ready:
            await self._hook_preflight(self._transport)
            self._hook_ready = True
        if self.thread_id is None:
            params: dict[str, Any] = {
                "cwd": str(self.cwd), "approvalPolicy": "never", "sandbox": self.sandbox,
            }
            if self.model:
                params["model"] = self.model
            reply = await self._transport.request("thread/start", params)
            thread = reply.get("thread")
            if not isinstance(thread, dict) or not isinstance(thread.get("id"), str):
                raise AppServerError("Codex did not return a thread ID")
            self.thread_id = thread["id"]
            self._thread_ready = True
        elif not self._thread_ready:
            reply = await self._transport.request("thread/resume", {
                "threadId": self.thread_id, "cwd": str(self.cwd),
                "approvalPolicy": "never", "sandbox": self.sandbox,
            })
            thread = reply.get("thread")
            if not isinstance(thread, dict) or thread.get("id") != self.thread_id:
                raise AppServerError("Codex did not resume the requested thread")
            self._thread_ready = True
        return self.thread_id

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        if self._active_turn is not None:
            raise AppServerError("this actor already has an active turn")
        self._active_turn = turn_id
        self._turn_finished.clear()
        provider_turn_id = ""
        try:
            thread_id = await self._ensure_thread()
            params: dict[str, Any] = {
                "threadId": thread_id, "input": [{"type": "text", "text": prompt}],
            }
            if self.cyber_access_program:
                params["cyberAccessProgram"] = self.cyber_access_program
            reply = await self._transport.request("turn/start", params)
            turn = reply.get("turn")
            if not isinstance(turn, dict) or not isinstance(turn.get("id"), str):
                raise AppServerError("Codex did not return a turn ID")
            provider_turn_id = turn["id"]
            self._provider_turn = provider_turn_id
            while True:
                raw = await self._transport.next_message()
                mapped = decode_codex_event(raw, actor_id=self.actor_id, turn_id=turn_id,
                                            provider_turn_id=provider_turn_id,
                                            thread_id=thread_id)
                if mapped is None:
                    continue
                yield mapped
                if mapped.kind in _TERMINAL:
                    return
        except (AppServerError, OSError, TimeoutError, ValueError) as exc:
            yield AgentEvent("turn_failed", self.actor_id, turn_id, provider_turn_id,
                             self.thread_id or "", payload={"error": str(exc)})
        finally:
            self._provider_turn = None
            self._active_turn = None
            self._turn_finished.set()

    async def cancel_turn(self, turn_id: str) -> None:
        if self._active_turn != turn_id or self.thread_id is None or self._provider_turn is None:
            raise AppServerError("turn is not active")
        try:
            await self._transport.request("turn/interrupt", {
                "threadId": self.thread_id, "turnId": self._provider_turn,
            })
            await asyncio.wait_for(self._turn_finished.wait(), 10)
        except (AppServerError, TimeoutError):
            await self._transport.aclose()
            raise

    async def aclose(self) -> None:
        await self._transport.aclose()
