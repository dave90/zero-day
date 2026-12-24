"""Host-side ingest of a native runtime's ordered stdio event stream.

The future supervisor can connect this to a container process through
``docker exec -i`` without publishing a collector port or mounting its journal.
The process and fd isolation still require a candidate-image Docker proof;
this parser alone cannot authenticate a compromised runtime process.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Callable

from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import ProtocolError, RuntimeEvent, SCHEMA_VERSION
from zero.runtime.native_control import ALL_TOOLS, ControlHandler


MAX_FRAME_BYTES = 1_100_000  # event payload limit plus protocol field names


class RuntimeStreamError(RuntimeError):
    """Stop the native session on malformed, crossed, or untrusted stream data."""


class RuntimeStdioCollector:
    def __init__(self, journal: RuntimeJournal, *, session_id: str, run_id: str,
                 write_lock: asyncio.Lock | None = None,
                 actor_id: str | None = None, control_handler: ControlHandler | None = None,
                 active_turn: Callable[[], str | None] | None = None) -> None:
        self.journal = journal
        self.session_id = session_id
        self.run_id = run_id
        self.write_lock = write_lock or asyncio.Lock()
        self.actor_id = actor_id
        self.control_handler = control_handler
        self.active_turn = active_turn
        self._control_tasks: dict[str, asyncio.Task] = {}
        self._control_requests: dict[str, dict] = {}
        self._control_events: dict[str, RuntimeEvent] = {}

    async def collect(self, reader: Any, writer: Any) -> int:
        """Persist each event before acknowledging it to the container.

        An EOF after a complete frame is a normal transport close. A partial
        frame, invalid event, or journal rejection is fatal and unacknowledged.
        A reconnect may replay the last event and receive the same ack.
        """
        try:
            return await self._collect(reader, writer)
        finally:
            tasks = list(self._control_tasks.values())
            try:
                # Persist before cancellation, including tasks not yet scheduled.
                for request_id, task in self._control_tasks.items():
                    if not task.done():
                        self.journal.commit_control_response(
                            self._control_events[request_id], self._uncertain(),
                        )
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

    async def _collect(self, reader: Any, writer: Any) -> int:
        pending = bytearray()
        while chunk := await reader.read(65536):
            pending.extend(chunk)
            while newline := pending.find(b"\n") + 1:
                frame = bytes(pending[:newline - 1])
                del pending[:newline]
                await self._accept(frame, writer)
            if len(pending) > MAX_FRAME_BYTES:
                raise RuntimeStreamError("runtime frame exceeds size limit")
        if pending:
            raise RuntimeStreamError("runtime stream ended with a partial frame")
        return self.journal.runtime_ack(self.session_id)

    async def _accept(self, frame: bytes, writer: Any) -> None:
        if len(frame) > MAX_FRAME_BYTES:
            raise RuntimeStreamError("runtime frame exceeds size limit")
        try:
            message = json.loads(frame)
            if not isinstance(message, dict) or set(message) != {"type", "event"}:
                raise RuntimeStreamError("runtime frame has an invalid envelope")
            if message["type"] != "runtime_event" or not isinstance(message["event"], dict):
                raise RuntimeStreamError("runtime stream may contain observations only")
            event = RuntimeEvent(**message["event"])
            if event.session_id != self.session_id or event.run_id != self.run_id:
                raise RuntimeStreamError("runtime event belongs to a different session or run")
            if self.actor_id is not None and event.actor_id != self.actor_id:
                raise RuntimeStreamError("runtime event belongs to another actor")
            fresh, saved = False, None
            if event.kind == "control_request":
                self._validate_control(event)
                ack, fresh, saved = self.journal.accept_control_request(event)
            else:
                ack = self.journal.append_runtime(event)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ProtocolError) as exc:
            raise RuntimeStreamError("invalid runtime event") from exc
        response = {
            "type": "ack", "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id, "run_id": self.run_id, "sequence": ack,
        }
        async with self.write_lock:
            writer.write(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
            await writer.drain()

        if event.kind == "control_request":
            request_id = event.payload["request_id"]
            task = self._control_tasks.get(request_id)
            if saved is not None:
                await self._write_control_response(event, saved, writer)
            elif task is not None and not task.done():
                # The original request still owns execution. Its durable result
                # is sent when it settles; collection and acks continue.
                pass
            elif not fresh:
                result = self.journal.commit_control_response(event, self._uncertain())
                await self._write_control_response(event, result, writer)
            else:
                # Never await handlers here: child/operator waits must not
                # prevent observation acknowledgements.
                self._control_events[request_id] = event
                self._control_tasks[request_id] = asyncio.create_task(self._control(event, writer))

    def _validate_control(self, event: RuntimeEvent) -> None:
        payload = event.payload
        if (set(payload) != {"tool", "arguments", "request_id"}
                or not isinstance(payload["tool"], str) or payload["tool"] not in ALL_TOOLS
                or not isinstance(payload["arguments"], dict)
                or not isinstance(payload["request_id"], str)
                or not payload["request_id"] or len(payload["request_id"]) > 160
                or any(ord(char) < 33 or ord(char) > 126 for char in payload["request_id"])
                or self.actor_id is None or self.control_handler is None
                or self.active_turn is None or event.turn_id != self.active_turn()):
            raise RuntimeStreamError("control request has invalid provenance or arguments")
        old = self._control_requests.get(payload["request_id"])
        if old is not None and old != event.to_dict():
            raise RuntimeStreamError("control request ID replay differs")
        if old is None and (len(self._control_requests) >= 10_000
                            or sum(not task.done() for task in self._control_tasks.values()) >= 128):
            raise RuntimeStreamError("actor control request budget exceeded")
        self._control_requests[payload["request_id"]] = event.to_dict()

    async def _control(self, event: RuntimeEvent, writer: Any) -> None:
        request_id = event.payload["request_id"]
        try:
            previous = self.journal.control_response(event)
            if previous is not None:
                await self._write_control_response(event, previous, writer)
                return
            assert self.control_handler is not None
            if event.payload["tool"] == "submit_worker_report":
                # A queued report may outlive its accepting turn. Bind it to
                # that host-validated turn, never whichever turn runs later.
                if (event.actor_id != self.actor_id or self.active_turn is None
                        or self.active_turn() != event.turn_id):
                    raise RuntimeStreamError("worker report no longer belongs to the active actor turn")
                result = await self.control_handler(
                    event.actor_id, event.payload["tool"], event.payload["arguments"], request_id,
                    turn_id=event.turn_id,
                )
            else:
                result = await self.control_handler(
                    event.actor_id, event.payload["tool"], event.payload["arguments"], request_id,
                )
            if not isinstance(result, dict):
                raise ValueError("control handler must return an object")
            # Bound before committing or writing a host frame.
            if len(json.dumps(result, allow_nan=False).encode()) > 250_000:
                raise ValueError("control response exceeds size limit")
        except asyncio.CancelledError:
            # Cancellation can arrive after dispatch or a persisted mutation.
            # Record uncertainty rather than permitting a future retry.
            self.journal.commit_control_response(event, self._uncertain())
            raise
        except Exception:
            result = {"error": "host control request failed"}
        result = self.journal.commit_control_response(event, result)
        await self._write_control_response(event, result, writer)

    @staticmethod
    def _uncertain() -> dict:
        return {"error": "host control request interrupted; outcome uncertain; request was not retried",
                "status": "interrupted", "outcome": "uncertain"}

    async def _write_control_response(self, event: RuntimeEvent, result: dict, writer: Any) -> None:
        response = {"type": "control_response", "session_id": self.session_id,
                    "run_id": self.run_id, "request_id": event.payload["request_id"], "result": result}
        try:
            async with self.write_lock:
                writer.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")
                await writer.drain()
        except (OSError, RuntimeError):
            # The durable response survives the supervised pipe ending.
            return
