"""Worker reports cross the real collector as turn-bound data, never execution."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_control import NativeControlStore
from zero.runtime.protocol import RuntimeEvent
from zero.runtime.stdio_collector import RuntimeStdioCollector, RuntimeStreamError


ACTOR = "pentester-1"
TURN = "worker-turn"
SESSION = "native-" + hashlib.sha256(f"run:{ACTOR}".encode()).hexdigest()[:24]
REPORT = {"coverage": "complete", "summary": "Scoped work described", "remaining": []}


class _Writer:
    def __init__(self) -> None:
        self.frames: list[dict] = []

    def write(self, raw: bytes) -> None:
        self.frames.append(json.loads(raw))

    async def drain(self) -> None:
        pass


def _frame(sequence: int, arguments: dict, *, actor: str = ACTOR,
           turn: str = TURN, tool: str = "submit_worker_report") -> bytes:
    event = RuntimeEvent(
        session_id=SESSION, run_id="run", event_id=f"event-{sequence}",
        sequence=sequence, actor_id=actor, turn_id=turn, kind="control_request",
        payload={"tool": tool, "arguments": arguments, "request_id": f"request-{sequence}"},
    )
    return json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode()


async def _call(collector: RuntimeStdioCollector, writer: _Writer,
                sequence: int, arguments: dict) -> dict:
    await collector._accept(_frame(sequence, arguments), writer)
    await collector._control_tasks[f"request-{sequence}"]
    return next(frame["result"] for frame in writer.frames
                if frame["type"] == "control_response"
                and frame["request_id"] == f"request-{sequence}")


async def test_collector_retains_invalid_report_then_accepts_correction_in_same_turn(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        calls = []

        async def handler(actor_id, tool, arguments, request_id, *, turn_id=None):
            calls.append((actor_id, tool, request_id, turn_id))
            return await store.call(actor_id, "pentester", tool, arguments, turn_id=turn_id)

        collector = RuntimeStdioCollector(
            journal, session_id=SESSION, run_id="run", actor_id=ACTOR,
            control_handler=handler, active_turn=lambda: TURN,
        )
        writer = _Writer()
        invalid = {**REPORT, "summary": {"work": "not text"}}
        rejected = await _call(collector, writer, 1, invalid)
        assert rejected.get("status") == "invalid", rejected
        assert rejected["recoverable"] is True
        assert any(error["path"] == "summary" and error["code"] == "type"
                   for error in rejected["errors"])
        assert store.report_for(ACTOR, TURN) is None
        raw = journal.events_for_run("run")[0]["event"]
        assert raw["payload"]["arguments"] == invalid
        assert raw["actor_id"] == ACTOR and raw["turn_id"] == TURN

        # This explicit second data submission does not start another model turn.
        corrected = {**REPORT, "actor_id": "lead", "turn_id": "spoofed",
                     "candidates": [{"verdict": "confirmed"}],
                     "validation": {"verdict": "confirmed"}}
        accepted = await _call(collector, writer, 2, corrected)
        assert accepted == {"status": "accepted", "report": REPORT}
        assert calls == [(ACTOR, "submit_worker_report", "request-1", TURN),
                         (ACTOR, "submit_worker_report", "request-2", TURN)]
        assert store.report_for(ACTOR, TURN) == REPORT
        assert store.report_for("lead", "spoofed") is None

        rows = journal.events_for_run("run")
        assert [row["event"]["kind"] for row in rows] == [
            "control_request", "control_response", "control_request",
            "worker_report_submitted", "control_response",
        ]
        report = rows[3]["event"]
        assert report["actor_id"] == ACTOR and report["turn_id"] == TURN
        assert report["payload"] == REPORT
        assert journal.pending_commands(SESSION) == []
        assert not any(row["event"]["kind"] in {
            "action_proposed", "action_started", "candidate_finding", "finding_verdict",
        } for row in rows)


async def test_queued_report_rechecks_active_turn_before_invoking_handler(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        active = [TURN]
        calls = []

        async def handler(actor_id, tool, arguments, request_id, *, turn_id=None):
            calls.append((actor_id, turn_id))
            return await store.call(actor_id, "pentester", tool, arguments, turn_id=turn_id)

        collector = RuntimeStdioCollector(
            journal, session_id=SESSION, run_id="run", actor_id=ACTOR,
            control_handler=handler, active_turn=lambda: active[0],
        )
        writer = _Writer()
        # _accept queues the handler; this writer does not yield during its ack.
        await collector._accept(_frame(1, REPORT), writer)
        active[0] = "next-worker-turn"
        await collector._control_tasks["request-1"]
        assert calls == []
        assert store.report_for(ACTOR, TURN) is None
        assert store.report_for(ACTOR, active[0]) is None
        response = next(frame for frame in writer.frames if frame["type"] == "control_response")
        assert "error" in response["result"]
        assert [row["event"]["kind"] for row in journal.events_for_run("run")] == [
            "control_request", "control_response",
        ]


@pytest.mark.parametrize(("actor", "turn"), [("pentester-2", TURN), (ACTOR, "stale-turn")])
async def test_report_rejects_cross_actor_or_stale_frame_before_ack(tmp_path: Path, actor, turn):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        async def handler(*_args, **_kwargs):
            pytest.fail("invalid report provenance reached the handler")

        collector = RuntimeStdioCollector(
            journal, session_id=SESSION, run_id="run", actor_id=ACTOR,
            control_handler=handler, active_turn=lambda: TURN,
        )
        writer = _Writer()
        with pytest.raises(RuntimeStreamError):
            await collector._accept(_frame(1, REPORT, actor=actor, turn=turn), writer)
        assert writer.frames == []
        assert journal.events_for_run("run") == []


async def test_other_tools_retain_four_argument_handler_contract(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        calls = []

        async def handler(actor_id, tool, arguments, request_id):
            calls.append((actor_id, tool, request_id))
            return await store.call(actor_id, "pentester", tool, arguments)

        collector = RuntimeStdioCollector(
            journal, session_id=SESSION, run_id="run", actor_id=ACTOR,
            control_handler=handler, active_turn=lambda: TURN,
        )
        writer = _Writer()
        await collector._accept(_frame(1, {"content": "remember"}, tool="memory_write"), writer)
        await collector._control_tasks["request-1"]
        assert calls == [(ACTOR, "memory_write", "request-1")]
        assert (await store.call(ACTOR, "pentester", "memory_read", {}))["content"] == "remember"
        response = next(frame for frame in writer.frames if frame["type"] == "control_response")
        assert "error" not in response["result"]
