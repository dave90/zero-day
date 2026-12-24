"""Bounded, untrusted finding submissions from a Kali actor to its coordinator.

The socket is owned by the root coordinator. The actor can call it directly,
but it has exactly one operation: emit a pending candidate on the coordinator's
ordered, host-acknowledged runtime stream. No caller-supplied identity, verdict,
or host event crosses this boundary.
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from typing import Awaitable, Callable

from pydantic import ValidationError

from zero.findings.schema import Finding
from zero.runtime.finding_projector import native_finding_id
from zero.runtime.protocol import RuntimeEvent


SOCKET_PATH = Path("/tmp/zero-findings/candidate.sock")
MAX_SUBMISSION_BYTES = 65_536
SubmitCandidate = Callable[[Finding], Awaitable[RuntimeEvent]]


class CandidateSubmissionError(ValueError):
    """The actor supplied an invalid candidate or the coordinator is closed."""


def parse_candidate_request(raw: bytes) -> Finding:
    if not raw.endswith(b"\n") or len(raw) > MAX_SUBMISSION_BYTES:
        raise CandidateSubmissionError("candidate request has invalid length")
    try:
        request = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CandidateSubmissionError("candidate request is not JSON") from exc
    if not isinstance(request, dict) or set(request) != {"finding"}:
        raise CandidateSubmissionError("candidate request must contain only finding")
    if not isinstance(request["finding"], dict):
        raise CandidateSubmissionError("finding must be an object")
    try:
        return Finding.model_validate(request["finding"])
    except ValidationError as exc:
        raise CandidateSubmissionError("finding fields are invalid") from exc


class CandidateSubmissionServer:
    def __init__(self, path: Path, submit: SubmitCandidate, *,
                 max_request_bytes: int = MAX_SUBMISSION_BYTES) -> None:
        self.path = path
        self.submit = submit
        self.max_request_bytes = max_request_bytes
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self._server is not None:
            raise CandidateSubmissionError("candidate socket is already open")
        parent = self.path.parent
        parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise CandidateSubmissionError("candidate socket directory is not coordinator-owned")
        if self.path.exists() or self.path.is_symlink():
            raise CandidateSubmissionError("candidate socket path is already occupied")
        self._server = await asyncio.start_unix_server(
            self._handle, path=str(self.path), limit=self.max_request_bytes + 1,
        )
        try:
            os.chmod(self.path, 0o666)
        except OSError:
            await self.aclose()
            raise

    async def aclose(self) -> None:
        if self._server is None:
            return
        self._server.close()
        await self._server.wait_closed()
        self._server = None
        self.path.unlink(missing_ok=True)
        self.path.parent.rmdir()

    async def _handle(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), 10)
            finding = parse_candidate_request(raw)
            event = await self.submit(finding)
            response = {
                "status": "pending", "candidate_event_id": event.event_id,
                "finding_id": native_finding_id(event.session_id, event.event_id),
            }
        except (CandidateSubmissionError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, TimeoutError, ValueError):
            response = {"error": "candidate submission is invalid or unavailable"}
        except Exception:  # No actor-controlled exception details cross back to the actor.
            response = {"error": "candidate submission is unavailable"}
        try:
            writer.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")
            await writer.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
