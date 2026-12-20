"""Failure handling for the host-owned native session launcher."""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from zero.container.native_layout import prepare_native_layout
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_supervisor import (
    NativeSessionError, NativeSessionSupervisor, NativeSessionTimeout,
)
from zero.runtime.protocol import HostCommand, HostEvent, RuntimeEvent


def _layout(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Scope\n```zero-scope\n'
        '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
        '```\n',
    )
    return prepare_native_layout(engagement, tmp_path / "run")


async def test_wait_timeout_has_a_distinct_type_for_host_handoff(tmp_path: Path):
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(
            journal, _layout(tmp_path), image="unused",
            session_id="s", run_id="r", actor_id="lead",
        )
        with pytest.raises(NativeSessionTimeout, match="timed out waiting for actor_finished"):
            await supervisor._wait_for("actor_finished", "lead-1", timeout=0.01)


async def test_docker_failure_does_not_start_host_agent(tmp_path: Path, monkeypatch):
    calls = []

    async def failed_docker(*args, **_kwargs):
        calls.append(args)
        return 125

    monkeypatch.setattr("zero.runtime.native_supervisor._docker", failed_docker)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(
            journal, _layout(tmp_path), image="missing",
            session_id="s", run_id="r", actor_id="lead",
        )
        with pytest.raises(NativeSessionError, match="Docker could not start"):
            await supervisor.start()
        assert len(calls) == 1 and calls[0][0] == "run"
        assert supervisor._process is None
        assert journal.events_after("s") == []


async def test_existing_session_id_cannot_match_stale_start_event(tmp_path: Path, monkeypatch):
    async def unexpected_docker(*_args, **_kwargs):
        pytest.fail("Docker must not start for a reused session ID")

    monkeypatch.setattr("zero.runtime.native_supervisor._docker", unexpected_docker)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        journal.append_runtime(RuntimeEvent(
            session_id="s", run_id="r", event_id="old", sequence=1,
            actor_id="lead", kind="actor_started",
        ))
        supervisor = NativeSessionSupervisor(
            journal, _layout(tmp_path), image="unused",
            session_id="s", run_id="r", actor_id="lead",
        )
        with pytest.raises(NativeSessionError, match="already has journal state"):
            await supervisor.start()


async def test_failed_container_removal_keeps_session_open_for_retry(tmp_path: Path, monkeypatch):
    calls = []

    async def remove_container(*args, **_kwargs):
        calls.append(args)
        return 1 if len(calls) == 1 else 0

    monkeypatch.setattr("zero.runtime.native_supervisor._docker", remove_container)
    with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
        supervisor = NativeSessionSupervisor(
            journal, _layout(tmp_path), image="unused",
            session_id="s", run_id="r", actor_id="lead",
        )
        journal.append_host(HostEvent(
            session_id="s", run_id="r", event_id="started",
            origin="supervisor", actor_id="lead", kind="session_started",
        ))
        supervisor._container_started = True
        supervisor._started = True
        with pytest.raises(NativeSessionError, match="could not remove"):
            await supervisor.close()
        assert supervisor._container_started and supervisor._started
        assert [row["event"]["kind"] for row in journal.events_after("s")] == [
            "session_started",
        ]
        await supervisor.close()
        assert not supervisor._container_started and not supervisor._started
        assert calls == [("rm", "-f", supervisor.name)] * 2
        assert journal.events_after("s")[-1]["event"]["kind"] == "session_closed"


async def test_worker_exits_when_host_disconnects_before_ack():
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-u", "-m", "zero.runtime.native_worker",
        "--session-id", "s", "--run-id", "r", "--actor-id", "lead",
        "--backend", "scripted",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    assert process.stdin is not None and process.stdout is not None
    assert await asyncio.wait_for(process.stdout.readline(), 5)
    process.stdin.close()
    assert await asyncio.wait_for(process.wait(), 5) != 0


async def test_worker_exits_when_host_disconnects_during_turn():
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-u", "-m", "zero.runtime.native_worker",
        "--session-id", "s", "--run-id", "r", "--actor-id", "lead",
        "--backend", "scripted",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    assert process.stdin is not None and process.stdout is not None
    started = json.loads(await asyncio.wait_for(process.stdout.readline(), 5))
    assert started["event"]["kind"] == "actor_started"
    process.stdin.write(json.dumps({
        "type": "ack", "schema_version": 1, "session_id": "s", "run_id": "r",
        "sequence": 1,
    }).encode() + b"\n")
    command = HostCommand(session_id="s", run_id="r", command_id="c", actor_id="lead",
                          turn_id="t", kind="start_turn", payload={"prompt": "hello"})
    process.stdin.write(json.dumps({"type": "host_command", "command": command.to_dict()}
                                   ).encode() + b"\n")
    await process.stdin.drain()
    delta = json.loads(await asyncio.wait_for(process.stdout.readline(), 5))
    assert delta["event"]["kind"] == "agent_text_delta"
    process.stdin.close()
    assert await asyncio.wait_for(process.wait(), 5) is not None
