"""No-token host/Kali session round trip through Docker exec stdio."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from zero.container.native_layout import prepare_native_layout
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_supervisor import NativeSessionError, NativeSessionSupervisor


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(), reason=f"Build {IMAGE} to run native session test"),
]


async def test_scripted_worker_round_trip_replay_and_cancel(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Scope\n```zero-scope\n'
        '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
        '```\n',
    )
    layout = prepare_native_layout(engagement, tmp_path / "run")
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id="session-1", run_id="run-1", actor_id="lead",
        )
        try:
            await supervisor.start()
            first = await supervisor.start_turn("hello", turn_id="turn-1", replay_last=True)
            finished = await supervisor.wait_turn("turn-1")
            assert finished["payload"] == {
                "status": "completed", "command_id": first.command_id,
                "provider_turn_id": "scripted:turn-1",
            }
            assert finished["actor_id"] == "lead"
            assert finished["turn_id"] == "turn-1"
            assert journal.runtime_ack("session-1") == 4
            await supervisor._deliver(first)  # same command ID is de-duplicated in Kali
            with pytest.raises(NativeSessionError, match="already used"):
                await supervisor.start_turn("stale", turn_id="turn-1")
            with pytest.raises(NativeSessionError, match="not active"):
                await supervisor.wait_turn("turn-1")

            second = await supervisor.start_turn(
                "cancel me", turn_id="turn-2", scripted_wait_seconds=10,
            )
            await supervisor._wait_for("agent_text_delta", "turn-2", timeout=10)
            cancel = await supervisor.cancel_turn("turn-2")
            stopped = await supervisor.wait_turn("turn-2")
            assert stopped["payload"]["status"] == "cancelled"
            assert stopped["payload"]["command_id"] == second.command_id
            rows = journal.events_after("session-1")
            runtime = [row["event"] for row in rows if row["origin"] == "runtime"]
            assert [event["sequence"] for event in runtime] == list(range(1, len(runtime) + 1))
            assert sum(event["kind"] == "actor_started" for event in runtime) == 1
            assert sum(event["kind"] == "actor_finished" for event in runtime) == 2
            cancel_row = next(row for row in rows if row["event"]["kind"] == "turn_cancelled")
            finish_row = next(row for row in rows if row["event"]["event_id"] == stopped["event_id"])
            assert cancel_row["position"] < finish_row["position"]
            assert cancel_row["event"]["payload"]["command_id"] == cancel.command_id
            assert not (layout.work_dir / ".pentest").exists()
            await supervisor.start_turn("close me", turn_id="turn-3", scripted_wait_seconds=10)
            await supervisor._wait_for("agent_text_delta", "turn-3", timeout=10)
            await supervisor.cancel_turn("turn-3")
        finally:
            await supervisor.close()
        final_rows = journal.events_after("session-1")
        assert final_rows[-1]["event"]["kind"] == "session_closed"
        assert subprocess.run(
            ["docker", "container", "inspect", supervisor.name], capture_output=True,
        ).returncode != 0
        assert any(row["event"]["kind"] == "actor_finished"
                   and row["event"]["turn_id"] == "turn-3"
                   and row["event"]["payload"]["status"] == "cancelled"
                   for row in final_rows)
