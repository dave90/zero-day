"""One Kali-resident actor session over a Docker exec stdio channel.

Only observation events cross stdout. The host owns commands, decisions, the
journal and findings. This is a narrow session slice; CLI/Studio do not launch
it, and the scripted backend is for offline transport verification.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import AsyncIterator

from zero.findings.schema import Finding
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport
from zero.runtime.candidate_submission import (
    SOCKET_PATH as FINDING_SOCKET, CandidateSubmissionError, CandidateSubmissionServer,
)
from zero.runtime.control_mcp import SOCKET_PATH as CONTROL_SOCKET
from zero.runtime.control_submission import ControlSubmissionServer
from zero.runtime.codex_review_setup import CodexReviewHookSettings, trust_installed_hook
from zero.runtime.command_review import frozen_scope_from_snapshot
from zero.runtime.protocol import HostCommand, RuntimeEvent, SCHEMA_VERSION


class WorkerTransportError(RuntimeError):
    """The host connection closed or failed to acknowledge an event."""


class ScriptedAgentSession(AgentSession):
    """Deterministic no-token session with a cancellable wait between deltas."""

    def __init__(self, actor_id: str) -> None:
        self._actor_id = actor_id
        self._cancel = asyncio.Event()
        self.wait_seconds = 0.2

    @property
    def actor_id(self) -> str:
        return self._actor_id

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        base = dict(actor_id=self.actor_id, turn_id=turn_id,
                    provider_turn_id=f"scripted:{turn_id}", thread_id="scripted")
        yield AgentEvent("turn_started", **base)
        yield AgentEvent("text_delta", payload={"delta": prompt}, **base)
        try:
            await asyncio.wait_for(self._cancel.wait(), self.wait_seconds)
        except TimeoutError:
            yield AgentEvent("text_completed", payload={"item": {"text": prompt}}, **base)
            yield AgentEvent("turn_completed", **base)
        else:
            yield AgentEvent("turn_cancelled", **base)

    async def cancel_turn(self, turn_id: str) -> None:
        self._cancel.set()

    async def aclose(self) -> None:
        self._cancel.set()


class NativeSessionWorker:
    def __init__(self, *, session_id: str, run_id: str, actor_id: str,
                 agent: AgentSession, first_sequence: int = 1,
                 reviewed_tools: bool = False,
                 candidate_socket_path: Path | None = None,
                 control_socket_path: Path | None = None) -> None:
        self.session_id = session_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.agent = agent
        self.reviewed_tools = reviewed_tools
        self.candidate_socket_path = candidate_socket_path
        self.control_socket_path = control_socket_path
        self._control_waiters: dict[str, asyncio.Future[dict]] = {}
        self.sequence = first_sequence - 1
        self._acks: asyncio.Queue[dict] = asyncio.Queue()
        self._commands: asyncio.Queue[HostCommand | None] = asyncio.Queue()
        self._seen_commands: set[str] = set()
        self._last_event: RuntimeEvent | None = None
        self._turn_task: asyncio.Task[None] | None = None
        self._current_turn_id: str | None = None
        self._accepting_candidates = False
        self._emit_lock = asyncio.Lock()

    async def run(self) -> None:
        candidate_server = (CandidateSubmissionServer(self.candidate_socket_path,
                                                     self._submit_candidate)
                            if self.candidate_socket_path is not None else None)
        if candidate_server is not None:
            await candidate_server.start()
        control_server = (ControlSubmissionServer(self.control_socket_path, self._control_call)
                          if self.control_socket_path is not None else None)
        if control_server is not None:
            await control_server.start()
        reader = asyncio.create_task(self._read_stdin())
        try:
            await self._emit("actor_started", payload={"backend": type(self.agent).__name__})
            while True:
                command = await self._commands.get()
                if command is None or command.kind == "stop_session":
                    self._accepting_candidates = False
                    break
                if command.command_id in self._seen_commands:
                    continue
                self._seen_commands.add(command.command_id)
                if command.kind == "start_turn":
                    if self._turn_task is not None and not self._turn_task.done():
                        await self._emit("runtime_error", turn_id=command.turn_id,
                                         payload={"error": "actor turn already running"})
                        continue
                    if not isinstance(command.payload.get("prompt"), str):
                        await self._emit("runtime_error", turn_id=command.turn_id,
                                         payload={"error": "start_turn requires prompt"})
                        continue
                    if command.turn_id is None:
                        await self._emit("runtime_error", payload={"error": "start_turn needs turn_id"})
                        continue
                    if isinstance(self.agent, ScriptedAgentSession) and command.payload.get(
                        "_test_replay_last"
                    ) and self._last_event is not None:
                        await self._replay_last()
                    if isinstance(self.agent, ScriptedAgentSession):
                        wait = command.payload.get("_test_wait_seconds", 0.2)
                        if not isinstance(wait, (int, float)) or not 0 <= wait <= 30:
                            await self._emit("runtime_error", turn_id=command.turn_id,
                                             payload={"error": "invalid scripted wait"})
                            continue
                        self.agent.wait_seconds = wait
                        self.agent._cancel.clear()
                    self._current_turn_id = command.turn_id
                    self._accepting_candidates = True
                    self._turn_task = asyncio.create_task(self._turn(command))
                elif command.kind == "cancel_turn":
                    if command.turn_id != self._current_turn_id:
                        await self._emit("runtime_error", turn_id=command.turn_id,
                                         payload={"error": "cancel_turn targets another turn"})
                    elif self._turn_task is not None and not self._turn_task.done():
                        self._accepting_candidates = False
                        try:
                            await self.agent.cancel_turn(command.turn_id or "")
                            await self._turn_task
                        except WorkerTransportError:
                            raise
                        except Exception as exc:  # noqa: BLE001
                            await self._emit("runtime_error", turn_id=command.turn_id,
                                             payload={"error": type(exc).__name__})
                else:
                    await self._emit("runtime_error", turn_id=command.turn_id,
                                     payload={"error": "unsupported host command"})
        finally:
            self._accepting_candidates = False
            if self._turn_task is not None and not self._turn_task.done():
                self._turn_task.cancel()
            if self._turn_task is not None:
                try:
                    await self._turn_task
                except (asyncio.CancelledError, WorkerTransportError):
                    pass
            for waiter in self._control_waiters.values():
                if not waiter.done():
                    waiter.set_exception(WorkerTransportError("native session closed"))
            await self.agent.aclose()
            reader.cancel()
            try:
                await reader
            except asyncio.CancelledError:
                pass
            if candidate_server is not None:
                await candidate_server.aclose()
            if control_server is not None:
                await control_server.aclose()

    async def _control_call(self, tool: str, arguments: dict) -> dict:
        if (not self._accepting_candidates or self._current_turn_id is None
                or self._turn_task is None or self._turn_task.done()):
            raise WorkerTransportError("no active actor turn accepts control")
        request_id = uuid.uuid4().hex
        waiter = asyncio.get_running_loop().create_future()
        self._control_waiters[request_id] = waiter
        try:
            await self._emit("control_request", turn_id=self._current_turn_id,
                             payload={"tool": tool, "arguments": arguments,
                                      "request_id": request_id})
            return await waiter
        finally:
            self._control_waiters.pop(request_id, None)

    async def _submit_candidate(self, finding: Finding) -> RuntimeEvent:
        return await self._emit(
            "candidate_finding", payload={"finding": finding.model_dump(mode="json")},
            require_active_candidate=True,
        )

    async def _turn(self, command: HostCommand) -> None:
        turn_id = command.turn_id
        if turn_id is None:
            await self._emit("runtime_error", payload={"error": "start_turn needs turn_id"})
            return
        tool_interruption_requested = False
        try:
            async for item in self.agent.stream_turn(command.payload["prompt"], turn_id=turn_id):
                if item.kind == "text_delta":
                    await self._emit("agent_text_delta", turn_id=turn_id,
                                     payload={"text": item.payload["delta"],
                                              "provider_turn_id": item.provider_turn_id})
                elif item.kind == "text_completed":
                    message = item.payload.get("item", {})
                    await self._emit("agent_text_end", turn_id=turn_id,
                                     payload={"text": message.get("text", ""),
                                              "provider_turn_id": item.provider_turn_id})
                elif item.kind in {"turn_completed", "turn_cancelled", "turn_failed"}:
                    self._accepting_candidates = False
                    status = item.kind.removeprefix("turn_")
                    if tool_interruption_requested:
                        status = "failed"
                    if item.kind == "turn_failed" and not tool_interruption_requested:
                        reason = item.payload.get("error")
                        turn = item.payload.get("turn")
                        if not isinstance(reason, str) and isinstance(turn, dict):
                            provider_error = turn.get("error")
                            if isinstance(provider_error, dict):
                                reason = provider_error.get("message") or provider_error.get("code")
                            elif isinstance(provider_error, str):
                                reason = provider_error
                        detail = reason[:500] if isinstance(reason, str) and reason else "no diagnostic supplied"
                        await self._emit("runtime_error", turn_id=turn_id,
                                         payload={"error": f"Codex turn failed: {detail}"})
                    await self._emit("actor_finished", turn_id=turn_id,
                                     payload={"status": status, "command_id": command.command_id,
                                              "provider_turn_id": item.provider_turn_id})
                elif (item.kind.startswith("tool_")
                      or item.kind == "server_request_denied"):
                    # Tool items arrive after the provider has started execution;
                    # they cannot serve as pre-execution review proposals. The
                    # host hook stream is authoritative; these are untrusted
                    # provider observations without a fabricated call ID.
                    if self.reviewed_tools:
                        observed = {"event": item.kind,
                                    "provider_turn_id": item.provider_turn_id}
                        if item.item_id is not None:
                            observed["item_id"] = item.item_id
                        native_item = item.payload.get("item")
                        if isinstance(native_item, dict):
                            for key in ("type", "status", "exitCode", "server", "tool"):
                                value = native_item.get(key)
                                if isinstance(value, (str, int, bool)) and (
                                    not isinstance(value, str) or len(value) <= 128
                                ):
                                    observed[key] = value
                        await self._emit("agent_tool_observation", turn_id=turn_id,
                                         payload=observed)
                    elif item.kind.startswith("tool_") and not tool_interruption_requested:
                        tool_interruption_requested = True
                        await self._emit("runtime_error", turn_id=turn_id,
                                         payload={"error": "native tool event has no scope review"})
                        await self.agent.cancel_turn(turn_id)
        except WorkerTransportError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._accepting_candidates = False
            await self._emit("runtime_error", turn_id=turn_id,
                             payload={"error": type(exc).__name__})
            await self._emit("actor_finished", turn_id=turn_id,
                             payload={"status": "failed", "command_id": command.command_id})
        finally:
            self._accepting_candidates = False

    async def _read_stdin(self) -> None:
        reader = asyncio.StreamReader(limit=1_100_000)
        protocol = asyncio.StreamReaderProtocol(reader)
        transport, _ = await asyncio.get_running_loop().connect_read_pipe(
            lambda: protocol, sys.stdin.buffer,
        )
        try:
            while line := await reader.readline():
                message = json.loads(line)
                if not isinstance(message, dict):
                    raise ValueError("host frame must be an object")
                if message.get("type") == "ack":
                    await self._acks.put(message)
                elif message.get("type") == "control_response":
                    if (set(message) != {"type", "session_id", "run_id", "request_id", "result"}
                            or message["session_id"] != self.session_id
                            or message["run_id"] != self.run_id
                            or not isinstance(message["result"], dict)):
                        raise ValueError("invalid host control response")
                    waiter = self._control_waiters.get(message["request_id"])
                    if waiter is not None and not waiter.done():
                        waiter.set_result(message["result"])
                elif message.get("type") == "host_command":
                    command = HostCommand(**message["command"])
                    if command.session_id != self.session_id or command.run_id != self.run_id:
                        raise ValueError("host command belongs to another session")
                    if command.actor_id not in {None, self.actor_id}:
                        raise ValueError("host command belongs to another actor")
                    await self._commands.put(command)
                    if command.kind == "stop_session":
                        break
                else:
                    raise ValueError("unknown host frame")
        except (ValueError, TypeError, KeyError) as exc:
            print(f"native worker protocol error: {type(exc).__name__}", file=sys.stderr)
        finally:
            transport.close()
            await self._commands.put(None)
            await self._acks.put({"type": "closed"})

    async def _emit(self, kind: str, *, turn_id: str | None = None,
                    payload: dict | None = None,
                    require_active_candidate: bool = False) -> RuntimeEvent:
        async with self._emit_lock:
            if require_active_candidate:
                if (not self._accepting_candidates or self._current_turn_id is None
                        or self._turn_task is None or self._turn_task.done()):
                    raise CandidateSubmissionError("no active actor turn accepts candidates")
                turn_id = self._current_turn_id
            self.sequence += 1
            event = RuntimeEvent(
                session_id=self.session_id, run_id=self.run_id, actor_id=self.actor_id,
                event_id=uuid.uuid4().hex, sequence=self.sequence, kind=kind,
                turn_id=turn_id, payload=payload or {},
            )
            await self._send_event(event)
            self._last_event = event
            return event

    async def _replay_last(self) -> None:
        async with self._emit_lock:
            assert self._last_event is not None
            await self._send_event(self._last_event)

    async def _send_event(self, event: RuntimeEvent) -> None:
        frame = {"type": "runtime_event", "event": event.to_dict()}
        try:
            sys.stdout.buffer.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n")
            sys.stdout.buffer.flush()
        except OSError as exc:
            raise WorkerTransportError("host event pipe closed") from exc
        ack = await self._acks.get()
        if ack != {"type": "ack", "schema_version": SCHEMA_VERSION,
                   "session_id": self.session_id, "run_id": self.run_id,
                   "sequence": event.sequence}:
            raise WorkerTransportError("host did not acknowledge the persisted event")


async def _main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--actor-id", required=True)
    parser.add_argument("--backend", choices=("scripted", "codex"), required=True)
    parser.add_argument("--codex-binary", default="codex")
    parser.add_argument("--model")
    parser.add_argument("--cyber-access-program", choices=("daybreakBlue",))
    parser.add_argument("--first-sequence", type=int, default=1)
    args = parser.parse_args()
    if args.backend == "scripted":
        agent: AgentSession = ScriptedAgentSession(args.actor_id)
    else:
        if args.cyber_access_program and not args.model:
            raise WorkerTransportError("Daybreak requires an explicit Codex model")
        env = os.environ.copy()
        if (env.get("CODEX_HOME") != "/codex-home"
                or env.get("ZERO_REVIEW_SOCKET") != "/tmp/zero-review/review.sock"
                or env.get("ZERO_REVIEW_SCOPE_SNAPSHOT") != "/work/pentest.md"
                or env.get("ZERO_REVIEW_ACTOR_ID") != args.actor_id):
            raise WorkerTransportError("native Codex review environment is incomplete")
        digest = env.get("ZERO_REVIEW_SCOPE_DIGEST", "")
        frozen_scope_from_snapshot(Path("/work/pentest.md"), digest)
        settings = CodexReviewHookSettings(
            agent_home=Path("/codex-home"), reviewer_home=Path("/reviewer-home"),
            socket_path=Path("/tmp/zero-review/review.sock"),
            scope_snapshot=Path("/work/pentest.md"), scope_digest=digest,
            actor_id=args.actor_id,
        )
        transport = await CodexStdioTransport.start(
            Path("/work"), binary=args.codex_binary, env=env,
            enable_hooks=True, isolated_provider=True,
        )
        agent = CodexAppServerSession(
            transport, actor_id=args.actor_id, cwd=Path("/work"),
            model=args.model, cyber_access_program=args.cyber_access_program,
            sandbox="danger-full-access",
            hook_preflight=lambda current: trust_installed_hook(current, settings, Path("/work")),
        )
        try:
            # A session is not ready until Codex lists and trusts exactly the
            # configured hook. This starts a thread but spends no model tokens.
            await agent._ensure_thread()
        except BaseException:
            await agent.aclose()
            raise
    worker = NativeSessionWorker(session_id=args.session_id, run_id=args.run_id,
                                 actor_id=args.actor_id, agent=agent,
                                 first_sequence=args.first_sequence,
                                 reviewed_tools=args.backend == "codex",
                                 candidate_socket_path=FINDING_SOCKET if args.backend == "codex"
                                 else None,
                                 control_socket_path=CONTROL_SOCKET if args.backend == "codex"
                                 else None)
    await worker.run()


if __name__ == "__main__":
    asyncio.run(_main())
