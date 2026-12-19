"""The host acknowledges only committed runtime observations."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import RuntimeEvent
from zero.runtime.stdio_collector import RuntimeStdioCollector, RuntimeStreamError


class _Writer:
    def __init__(self) -> None:
        self.data = bytearray()

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        pass

    def responses(self) -> list[dict]:
        return [json.loads(line) for line in self.data.splitlines()]


def _reader(*chunks: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for chunk in chunks:
        reader.feed_data(chunk)
    reader.feed_eof()
    return reader


def _frame(event: RuntimeEvent) -> bytes:
    return json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode() + b"\n"


def _event(sequence: int, kind: str = "actor_started", **kwargs) -> RuntimeEvent:
    return RuntimeEvent(
        session_id="session-1", run_id="run-1", event_id=f"event-{sequence}",
        sequence=sequence, actor_id="lead", kind=kind, **kwargs,
    )


async def test_collector_commits_before_ack_and_reacks_replay(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session-1", run_id="run-1")
        first = _frame(_event(1))
        second = _frame(_event(2, "agent_text_end", turn_id="turn-1"))
        writer = _Writer()
        ack = await collector.collect(_reader(first[:7], first[7:] + second), writer)
        assert ack == 2
        assert [item["sequence"] for item in writer.responses()] == [1, 2]
        assert all(item["type"] == "ack" for item in writer.responses())
        assert len(journal.events_after("session-1")) == 2

        replay_writer = _Writer()
        assert await collector.collect(_reader(second), replay_writer) == 2
        assert replay_writer.responses()[0]["sequence"] == 2
        assert len(journal.events_after("session-1")) == 2


@pytest.mark.parametrize("invalid", [
    b'{"type":"host_event","event":{}}\n',
    b'{"type":"runtime_event","event":{"kind":"finding_verdict"}}\n',
    b'not-json\n',
])
async def test_collector_rejects_privileged_or_malformed_frames(tmp_path: Path, invalid: bytes):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session-1", run_id="run-1")
        writer = _Writer()
        with pytest.raises(RuntimeStreamError):
            await collector.collect(_reader(invalid), writer)
        assert writer.responses() == []
        assert journal.events_after("session-1") == []


async def test_collector_pins_run_and_does_not_ack_crossed_event(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session-1", run_id="run-1")
        foreign = _frame(RuntimeEvent(
            session_id="session-1", run_id="run-2", event_id="foreign",
            sequence=1, actor_id="lead", kind="actor_started",
        ))
        writer = _Writer()
        with pytest.raises(RuntimeStreamError, match="different session or run"):
            await collector.collect(_reader(foreign), writer)
        assert writer.responses() == []
        assert journal.runtime_ack("session-1") == 0


async def test_collector_refuses_partial_frame_after_last_ack(tmp_path: Path):
    with RuntimeJournal(tmp_path / "events.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session-1", run_id="run-1")
        writer = _Writer()
        with pytest.raises(RuntimeStreamError, match="partial frame"):
            await collector.collect(_reader(_frame(_event(1)), b"{unfinished"), writer)
        assert writer.responses()[0]["sequence"] == 1
        assert journal.runtime_ack("session-1") == 1
