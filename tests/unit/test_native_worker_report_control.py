"""Report resubmission touches only turn-bound host data and the journal."""
from __future__ import annotations

from pathlib import Path

import pytest

from zero.runtime.control_mcp import catalog
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_control import NativeControlStore
from zero.runtime.protocol import HostEvent, ProtocolError, RuntimeEvent

REPORT = {"coverage": "complete", "summary": "Scoped work done", "remaining": []}


async def test_invalid_report_can_be_corrected_in_same_turn_without_other_state(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        invalid = await store.call("pentester-1", "pentester", "submit_worker_report", {
            **REPORT, "summary": ["not text"],
        }, turn_id="worker-turn")
        assert invalid["status"] == "invalid"
        assert invalid["recoverable"] is True
        assert invalid["errors"][0]["path"] == "summary"
        assert journal.events_for_run("run") == []
        result = await store.call("pentester-1", "pentester", "submit_worker_report", {
            **REPORT, "candidates": [{"verdict": "confirmed"}], "actor_id": "lead", "turn_id": "spoofed",
        }, turn_id="worker-turn")
        assert result == {"status": "accepted", "report": REPORT}
        rows = journal.events_for_run("run")
        assert len(rows) == 1
        event = rows[0]["event"]
        assert event["kind"] == "worker_report_submitted"
        assert event["actor_id"] == "pentester-1" and event["turn_id"] == "worker-turn"
        assert event["payload"] == REPORT
        assert store.report_for("pentester-1", "worker-turn") == REPORT
        assert store.report_for("pentester-1", "next-turn") is None
        assert store.report_for("pentester-2", "worker-turn") is None
        copied = store.report_for("pentester-1", "worker-turn")
        copied["remaining"].append("mutated")
        assert store.report_for("pentester-1", "worker-turn") == REPORT
        restored = NativeControlStore(journal, run_id="run")
        assert restored.report_for("pentester-1", "worker-turn") == REPORT
        assert (await store.call("pentester-1", "pentester", "submit_worker_report", REPORT,
                                 turn_id="worker-turn"))["status"] == "accepted"
        assert len(journal.events_for_run("run")) == 1


@pytest.mark.parametrize("role", ["lead", "orchestrator", "finding_validator", "validator", "swarm_worker"])
async def test_report_tool_requires_pentester_role_and_host_turn(tmp_path: Path, role):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        assert "error" in await store.call("other", role, "submit_worker_report", REPORT, turn_id="turn")
        assert "error" in await store.call("pentester-1", "pentester", "submit_worker_report", REPORT)
        assert journal.events_for_run("run") == []
    assert "submit_worker_report" not in {tool["name"] for tool in catalog(role)}
    tool = next(tool for tool in catalog("pentester") if tool["name"] == "submit_worker_report")
    assert tool["inputSchema"]["additionalProperties"] is False


def test_host_report_event_requires_exact_normalized_data_and_turn():
    fields = dict(session_id="session", run_id="run", event_id="report", origin="native_control",
                  actor_id="pentester-1", kind="worker_report_submitted", turn_id="turn", payload=REPORT)
    assert HostEvent(**fields).payload == REPORT
    for changes in ({"turn_id": None}, {"payload": {**REPORT, "verdict": "confirmed"}},
                    {"payload": {**REPORT, "summary": "  not normalized  "}}):
        with pytest.raises(ProtocolError):
            HostEvent(**{**fields, **changes})
    with pytest.raises(ProtocolError, match="runtime cannot emit"):
        RuntimeEvent(session_id="session", run_id="run", event_id="spoof", sequence=1,
                     actor_id="pentester-1", turn_id="turn", kind="worker_report_submitted", payload=REPORT)
