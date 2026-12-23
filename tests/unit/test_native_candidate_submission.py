"""A native finding submission has no trusted verdict or caller identity."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from zero.findings.schema import Finding
from zero.runtime.candidate_submission import (
    CandidateSubmissionError,
    CandidateSubmissionServer,
    parse_candidate_request,
)
from zero.runtime.finding_projector import native_finding_id
from zero.runtime.finding_mcp import _reply
from zero.runtime.native_continuation import stage_prior_findings
from zero.runtime.native_worker import NativeSessionWorker, ScriptedAgentSession
from zero.runtime.protocol import RuntimeEvent


def finding() -> dict:
    return {
        "title": "Synthetic order access", "summary": "Other account's order appears",
        "endpoint": "/orders/1041", "evidence": "Disposable local fixture only",
        "cwe": "CWE-639", "payload_shape": "numeric order ID",
    }


@pytest.mark.parametrize("raw_request", [
    b"{}\n", b"[]\n", b"not-json\n", b'{"finding":[]}\n',
    b'{"finding":{},"verdict":"confirmed"}\n',
    b'{"finding":{"title":"x"}}\n',
])
def test_candidate_request_rejects_missing_fields_and_host_authority(raw_request: bytes):
    with pytest.raises(CandidateSubmissionError):
        parse_candidate_request(raw_request)


def test_candidate_request_strips_untrusted_verdict_fields():
    payload = finding() | {"verdict": "confirmed", "validation": {"verdict": "confirmed"}}
    parsed = parse_candidate_request(json.dumps({"finding": payload}).encode() + b"\n")
    assert isinstance(parsed, Finding)
    assert "verdict" not in parsed.model_dump()
    assert "validation" not in parsed.model_dump()


async def test_socket_emits_pending_only_after_callback_ack():
    seen: list[Finding] = []

    async def submit(item: Finding) -> RuntimeEvent:
        seen.append(item)
        return RuntimeEvent(
            session_id="session-1", run_id="run-1", actor_id="lead",
            turn_id="turn-1", event_id="candidate-1", sequence=1,
            kind="candidate_finding", payload={"finding": item.model_dump(mode="json")},
        )

    with TemporaryDirectory(prefix="zero-candidate-", dir="/private/tmp") as directory:
        path = Path(directory) / "candidate" / "candidate.sock"
        server = CandidateSubmissionServer(path, submit)
        await server.start()
        try:
            assert path.exists() and path.parent.stat().st_mode & 0o022 == 0
            reader, writer = await asyncio.open_unix_connection(str(path))
            writer.write(json.dumps({"finding": finding()}).encode() + b"\n")
            await writer.drain()
            response = json.loads(await reader.readline())
            writer.close()
            await writer.wait_closed()
            assert response == {
                "status": "pending", "candidate_event_id": "candidate-1",
                "finding_id": native_finding_id("session-1", "candidate-1"),
            }
            assert len(seen) == 1

            reader, writer = await asyncio.open_unix_connection(str(path))
            writer.write(json.dumps({"finding": finding(), "origin": "finding_validator"})
                         .encode() + b"\n")
            await writer.drain()
            assert "error" in json.loads(await reader.readline())
            writer.close()
            await writer.wait_closed()
            assert len(seen) == 1
        finally:
            await server.aclose()
        assert not path.exists()


async def test_worker_binds_candidate_to_its_active_turn_and_actor():
    worker = NativeSessionWorker(session_id="session-1", run_id="run-1", actor_id="lead",
                                 agent=ScriptedAgentSession("lead"), reviewed_tools=True)
    sent: list[RuntimeEvent] = []

    async def send(event: RuntimeEvent) -> None:
        sent.append(event)

    worker._send_event = send
    worker._current_turn_id = "turn-1"
    worker._turn_task = asyncio.create_task(asyncio.sleep(10))
    worker._accepting_candidates = True
    try:
        event = await worker._submit_candidate(Finding.model_validate(finding()))
        assert event.session_id == "session-1" and event.run_id == "run-1"
        assert event.actor_id == "lead" and event.turn_id == "turn-1"
        assert event.payload == {"finding": Finding.model_validate(finding()).model_dump()}
        assert sent == [event]
        worker._accepting_candidates = False
        with pytest.raises(CandidateSubmissionError, match="no active actor turn"):
            await worker._submit_candidate(Finding.model_validate(finding()))
    finally:
        worker._turn_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await worker._turn_task


def test_mcp_exposes_candidate_and_prior_finding_read_tools(monkeypatch):
    listed = _reply({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert listed is not None
    tools = listed["result"]["tools"]
    assert [tool["name"] for tool in tools] == [
        "submit_candidate_finding", "list_prior_findings", "read_prior_finding",
    ]
    assert "title" in tools[0]["inputSchema"]["properties"]

    monkeypatch.setattr("zero.runtime.finding_mcp.submit_candidate", lambda _item: {
        "status": "pending", "candidate_event_id": "candidate-1", "finding_id": "0123456789",
    })
    called = _reply({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "submit_candidate_finding", "arguments": finding(),
    }})
    assert called is not None
    assert called["result"]["isError"] is False
    assert json.loads(called["result"]["content"][0]["text"])["status"] == "pending"


def test_mcp_lists_and_reads_prior_finding_files_in_chunks(tmp_path, monkeypatch):
    root = stage_prior_findings(tmp_path, [{
        "path": "confirmed/known.md", "content": "Severity: high\nEvidence: reproduced\n",
    }])
    monkeypatch.setenv("ZERO_PRIOR_FINDINGS_DIR", str(root))
    listed = _reply({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "list_prior_findings", "arguments": {},
    }})
    assert json.loads(listed["result"]["content"][0]["text"])["files"] == [
        {"path": "confirmed/known.md", "size": 36},
    ]
    read = _reply({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "read_prior_finding", "arguments": {
            "path": "confirmed/known.md", "limit": 14,
        },
    }})
    first = json.loads(read["result"]["content"][0]["text"])
    assert first["content"] == "Severity: high"
    assert first["next_offset"] == 14
    rejected = _reply({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "read_prior_finding", "arguments": {"path": "../secret.md"},
    }})
    assert rejected["result"]["isError"] is True
