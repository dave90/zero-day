"""Actor-local control socket; the root worker supplies trusted turn identity."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Awaitable, Callable

from zero.runtime.candidate_submission import CandidateSubmissionServer
from zero.runtime.control_mcp import MAX_CONTROL_BYTES
from zero.runtime.native_control import ALL_TOOLS


class ControlSubmissionServer(CandidateSubmissionServer):
    def __init__(self, path: Path, call: Callable[[str, dict], Awaitable[dict]]) -> None:
        super().__init__(path, call, max_request_bytes=MAX_CONTROL_BYTES)  # type: ignore[arg-type]
        self.call = call

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), 10)
            if not raw.endswith(b"\n") or len(raw) > MAX_CONTROL_BYTES:
                raise ValueError("invalid control frame length")
            request = json.loads(raw)
            if (not isinstance(request, dict) or set(request) != {"tool", "arguments"}
                    or request["tool"] not in ALL_TOOLS
                    or not isinstance(request["arguments"], dict)):
                raise ValueError("invalid control request")
            response = await self.call(request["tool"], request["arguments"])
        except Exception:
            response = {"error": "control request is invalid or unavailable"}
        try:
            raw = (json.dumps(response, separators=(",", ":")) + "\n").encode()
            if len(raw) > MAX_CONTROL_BYTES:
                raw = b'{"error":"control response exceeds size limit"}\n'
            writer.write(raw)
            await writer.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
