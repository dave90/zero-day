"""Host-side ingest of a native runtime's ordered stdio event stream.

The future supervisor can connect this to a container process through
``docker exec -i`` without publishing a collector port or mounting its journal.
The process and fd isolation still require a candidate-image Docker proof;
this parser alone cannot authenticate a compromised runtime process.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import ProtocolError, RuntimeEvent, SCHEMA_VERSION


MAX_FRAME_BYTES = 1_100_000  # event payload limit plus protocol field names


class RuntimeStreamError(RuntimeError):
    """Stop the native session on malformed, crossed, or untrusted stream data."""


class RuntimeStdioCollector:
    def __init__(self, journal: RuntimeJournal, *, session_id: str, run_id: str,
                 write_lock: asyncio.Lock | None = None) -> None:
        self.journal = journal
        self.session_id = session_id
        self.run_id = run_id
        self.write_lock = write_lock or asyncio.Lock()

    async def collect(self, reader: Any, writer: Any) -> int:
        """Persist each event before acknowledging it to the container.

        An EOF after a complete frame is a normal transport close. A partial
        frame, invalid event, or journal rejection is fatal and unacknowledged.
        A reconnect may replay the last event and receive the same ack.
        """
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
