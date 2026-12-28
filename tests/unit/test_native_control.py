"""Native coordination persists host-bound state without adding execution tools."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zero.runtime.control_mcp import _reply, catalog
from zero.runtime.native_custom_artifacts import NativeCustomArtifacts
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_control import NativeControlStore
from zero.runtime.protocol import RuntimeEvent
from zero.runtime.stdio_collector import RuntimeStdioCollector, RuntimeStreamError


@pytest.mark.parametrize("failure", [
    {"error": "unknown subagent result reference"},
    {"error": "artifact unavailable", "status": "unavailable"},
])
def test_mcp_control_call_failures_remain_tool_errors(monkeypatch, failure):
    monkeypatch.setattr("zero.runtime.control_mcp.call_control", lambda *_args: failure)
    reply = _reply({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "read_subagent_result", "arguments": {"actor_id": "missing"},
    }}, role="lead")["result"]
    assert reply["isError"]
    assert json.loads(reply["content"][0]["text"]) == failure


async def test_state_isolation_durability_and_version_conflicts(tmp_path: Path):
    path = tmp_path / "journal.sqlite3"
    with RuntimeJournal(path) as journal:
        store = NativeControlStore(journal, run_id="run")
        saved = await store.call("pentester-1", "pentester", "memory_write", {"content": "observed"})
        assert saved["version"] == 1
        assert await store.call("pentester-2", "pentester", "memory_read", {}) == {
            "actor_id": "pentester-2", "version": 0, "content": "",
        }
        conflict = await store.call("pentester-1", "pentester", "memory_write", {
            "content": "lost update", "expected_version": 0,
        })
        assert "version conflict" in conflict["error"]
        items = [{"id": "verify", "text": "check evidence", "status": "in_progress"}]
        await store.call("pentester-1", "pentester", "todo_write", {"items": items})
        rows = journal.events_for_run("run")
        assert [row["event"]["kind"] for row in rows] == ["memory_updated", "todo_updated"]
        assert all(row["event"]["session_id"].startswith("native-") for row in rows)
    with RuntimeJournal(path) as journal:
        store = NativeControlStore(journal, run_id="run")
        assert (await store.call("pentester-1", "pentester", "memory_read", {}))["content"] == "observed"
        assert (await store.call("pentester-1", "pentester", "todo_read", {}))["items"] == items
        other = NativeControlStore(journal, run_id="other")
        assert (await other.call("pentester-1", "pentester", "memory_read", {}))["version"] == 0


async def test_shared_artifacts_role_permissions_paths_and_optimistic_changes(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run")
        created = await store.call("p", "pentester", "custom_tool_create", {
            "name": "inspect", "content": "#!/bin/sh\necho one\n",
        })
        assert created["path"] == "/work/.zero-custom-tools/inspect/v1"
        assert (store.artifact_root / "inspect/v1").read_text() == created["content"]
        changed = await store.call("v", "validator", "custom_tool_modify", {
            "name": "inspect", "content": "#!/bin/sh\necho two\n", "expected_version": 1,
        })
        assert changed["version"] == 2
        assert (store.artifact_root / "inspect/v1").read_text().endswith("one\n")
        assert (store.artifact_root / "inspect/v2").read_text().endswith("two\n")
        denied = await store.call("p", "pentester", "custom_tool_delete", {
            "name": "inspect", "expected_version": 2,
        })
        assert "orchestrator" in denied["error"]
        conflict = await store.call("v", "validator", "custom_tool_modify", {
            "name": "inspect", "content": "race", "expected_version": 1,
        })
        assert "version conflict" in conflict["error"]
        deleted = await store.call("lead", "lead", "custom_tool_delete", {
            "name": "inspect", "expected_version": 2,
        })
        assert deleted["deleted"]
        assert (await store.call("p", "pentester", "custom_tool_list", {}))["tools"] == []
        assert "error" in await store.call("p", "pentester", "custom_tool_create", {
            "name": "../../host", "content": "bad",
        })
        assert "error" in await store.call("p", "pentester", "memory_write", {
            "actor_id": "lead", "content": "spoof",
        })


def test_role_catalog_excludes_execution_and_published_files_cannot_change(tmp_path: Path):
    worker = {item["name"] for item in catalog("validator")}
    lead = {item["name"] for item in catalog("lead")}
    assert {"memory_read", "custom_tool_create", "custom_tool_modify", "ask_user"} <= worker
    assert "custom_tool_delete" not in worker
    assert "dispatch_pentester" not in worker
    assert "cancel_subagent" not in worker
    assert {"dispatch_pentester", "finalize", "custom_tool_delete", "cancel_subagent"} <= lead
    assert not {"web_search", "bash", "python", "execute_custom_tool"} & lead
    artifact = {"name": "inspect", "version": 1, "content": "one", "actor_id": "lead"}
    artifacts = NativeCustomArtifacts(tmp_path / "tools", "run")
    artifacts.publish(artifact)
    with pytest.raises(ValueError, match="differs"):
        artifacts.publish({**artifact, "content": "two"})


class _Writer:
    def __init__(self) -> None:
        self.frames: list[dict] = []

    def write(self, raw: bytes) -> None:
        self.frames.append(json.loads(raw))

    async def drain(self) -> None:
        await asyncio.sleep(0)


def _event(sequence: int, *, actor_id: str = "lead", turn_id: str = "turn",
           kind: str = "control_request", request_id: str = "request") -> RuntimeEvent:
    return RuntimeEvent(session_id="session", run_id="run", event_id=f"event-{sequence}",
                        sequence=sequence, actor_id=actor_id, turn_id=turn_id, kind=kind,
                        payload={"tool": "await_subagents", "arguments": {},
                                 "request_id": request_id} if kind == "control_request" else {})


async def test_slow_control_handler_does_not_block_ack_and_result_is_committed(tmp_path: Path):
    release = asyncio.Event()
    entered = asyncio.Event()
    calls = []

    async def handler(actor_id, tool, args, request_id):
        calls.append((actor_id, tool, args, request_id))
        entered.set()
        await release.wait()
        return {"status": "done"}

    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                          actor_id="lead", control_handler=handler,
                                          active_turn=lambda: "turn")
        reader = asyncio.StreamReader()
        writer = _Writer()
        task = asyncio.create_task(collector.collect(reader, writer))
        for event in (_event(1), _event(2, kind="agent_text_delta")):
            reader.feed_data(json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode() + b"\n")
        await asyncio.wait_for(entered.wait(), 1)
        for _ in range(20):
            if journal.runtime_ack("session") == 2:
                break
            await asyncio.sleep(0)
        assert journal.runtime_ack("session") == 2
        assert [frame["sequence"] for frame in writer.frames] == [1, 2]
        release.set()
        for _ in range(20):
            if any(frame["type"] == "control_response" for frame in writer.frames):
                break
            await asyncio.sleep(0)
        assert writer.frames[-1]["result"] == {"status": "done"}
        assert journal.events_after("session")[-1]["event"]["kind"] == "control_response"
        assert calls == [("lead", "await_subagents", {}, "request")]
        reader.feed_eof()
        await task


@pytest.mark.parametrize("actor,turn", [("spoof", "turn"), ("lead", "other")])
async def test_control_requires_host_bound_actor_and_active_turn(tmp_path: Path, actor, turn):
    async def handler(*args):
        pytest.fail("invalid provenance must not invoke handler")
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                          actor_id="lead", control_handler=handler,
                                          active_turn=lambda: "turn")
        event = _event(1, actor_id=actor, turn_id=turn)
        with pytest.raises(RuntimeStreamError):
            await collector._accept(json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode(), _Writer())
        assert journal.events_after("session") == []


async def test_imported_traffic_is_read_only_bound_to_registered_source_and_provenance(tmp_path: Path):
    imported = {"capture-1": {"provenance": "operator import sha256:fixture",
                               "records": [{"url": "http://app.test/login", "method": "POST"},
                                           {"url": "http://app.test/public", "method": "GET"}]}}
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="run", imported_traffic=imported)
        imported["capture-1"]["records"].clear()
        sources = await store.call("p", "pentester", "burp_query", {})
        assert sources["sources"][0]["total"] == 2
        found = await store.call("p", "pentester", "burp_query", {
            "source_id": "capture-1", "contains": "login", "limit": 1,
        })
        assert found["provenance"] == "operator import sha256:fixture"
        assert len(found["records"]) == 1
        assert found["records"][0]["method"] == "POST"
        assert "error" in await store.call("p", "pentester", "burp_query", {
            "source_id": "/etc/passwd",
        })
        assert "error" in await store.call("p", "pentester", "burp_query", {
            "path": "/etc/passwd",
        })
        empty = NativeControlStore(journal, run_id="empty")
        assert (await empty.call("p", "pentester", "burp_query", {}))["records"] == []


def _control_frame(event: RuntimeEvent) -> bytes:
    return json.dumps({"type": "runtime_event", "event": event.to_dict()}).encode()


async def _settle(collector: RuntimeStdioCollector) -> None:
    if collector._control_tasks:
        await asyncio.wait_for(asyncio.gather(*collector._control_tasks.values()), 1)


async def test_control_response_replays_across_collectors_without_repeating_mutation(tmp_path: Path):
    path = tmp_path / "journal.sqlite3"
    event = RuntimeEvent(session_id="session", run_id="run", event_id="write-event", sequence=1,
                         actor_id="lead", turn_id="turn", kind="control_request",
                         payload={"tool": "memory_write", "arguments": {"content": "one"},
                                  "request_id": "write-request"})
    calls = []
    with RuntimeJournal(path) as journal:
        store = NativeControlStore(journal, run_id="run")

        async def handler(actor, tool, args, request_id):
            calls.append(request_id)
            return await store.call(actor, "lead", tool, args)

        first = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                      actor_id="lead", control_handler=handler,
                                      active_turn=lambda: "turn")
        writer = _Writer()
        await first._accept(_control_frame(event), writer)
        await _settle(first)
        expected = writer.frames[-1]
        # A completed duplicate in the same collector resends the response.
        await first._accept(_control_frame(event), writer)
        assert writer.frames[-1] == expected
        assert len([f for f in writer.frames if f["type"] == "control_response"]) == 2
    # Reopen the database too: no in-memory request or store cache can help.
    with RuntimeJournal(path) as journal:
        restored = NativeControlStore(journal, run_id="run")

        async def forbidden(*args):
            pytest.fail("a committed request must not execute again")

        second = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                       actor_id="lead", control_handler=forbidden,
                                       active_turn=lambda: "turn")
        replay = _Writer()
        await second._accept(_control_frame(event), replay)
        await _settle(second)
        assert replay.frames[-1] == expected
        assert (await restored.call("lead", "lead", "memory_read", {}))["version"] == 1
        assert calls == ["write-request"]
        assert len([r for r in journal.events_after("session")
                    if r["event"]["kind"] == "control_response"]) == 1


async def test_interrupted_durable_request_returns_uncertain_without_retry(tmp_path: Path):
    event = _event(1)
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        # Simulate a crash after request commit, possibly after a side effect,
        # before response commit. No retry can establish whether it executed.
        journal.append_runtime(event)

        async def forbidden(*args):
            pytest.fail("an unknown interrupted side effect must not be retried")

        collector = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                          actor_id="lead", control_handler=forbidden,
                                          active_turn=lambda: "turn")
        writer = _Writer()
        await collector._accept(_control_frame(event), writer)
        assert writer.frames[-1]["result"]["status"] == "interrupted"
        assert writer.frames[-1]["result"]["outcome"] == "uncertain"
        assert "not retried" in writer.frames[-1]["result"]["error"]
        # A changed request ID binding cannot use the saved result.
        changed = RuntimeEvent(**{**event.to_dict(), "event_id": "altered", "sequence": 2,
                                  "payload": {**event.payload, "arguments": {"timeout": 1}}})
        with pytest.raises(RuntimeStreamError):
            await collector._accept(_control_frame(changed), writer)


async def test_replay_still_requires_current_turn(tmp_path: Path):
    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        event = _event(1)
        journal.append_runtime(event)
        journal.commit_control_response(event, {"status": "done"})

        async def forbidden(*args):
            pytest.fail("stale turn must not reach handler")

        collector = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                          actor_id="lead", control_handler=forbidden,
                                          active_turn=lambda: "next-turn")
        writer = _Writer()
        with pytest.raises(RuntimeStreamError):
            await collector._accept(_control_frame(event), writer)
        assert writer.frames == []


async def test_collector_cleanup_cancels_handler_and_persists_uncertainty(tmp_path: Path):
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def handler(*args):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        collector = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                          actor_id="lead", control_handler=handler,
                                          active_turn=lambda: "turn")
        reader = asyncio.StreamReader()
        writer = _Writer()
        collection = asyncio.create_task(collector.collect(reader, writer))
        reader.feed_data(_control_frame(_event(1)) + b"\n")
        await asyncio.wait_for(started.wait(), 1)
        reader.feed_eof()
        await asyncio.wait_for(collection, 1)
        assert cancelled.is_set()
        assert all(task.done() for task in collector._control_tasks.values())
        assert journal.control_response(_event(1))["outcome"] == "uncertain"


async def test_inflight_duplicate_shares_handler_and_concurrent_collector_never_reexecutes(tmp_path: Path):
    started = asyncio.Event()
    release = asyncio.Event()
    calls = []

    async def handler(*args):
        calls.append(args)
        started.set()
        await release.wait()
        return {"status": "done"}

    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal:
        first = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                      actor_id="lead", control_handler=handler,
                                      active_turn=lambda: "turn")
        writer = _Writer()
        await first._accept(_control_frame(_event(1)), writer)
        await asyncio.wait_for(started.wait(), 1)
        await first._accept(_control_frame(_event(1)), writer)
        assert len(calls) == 1
        # Another collector cannot recover ownership of this unfinished call.
        # It returns uncertainty, while the original may already have side effects.
        second = RuntimeStdioCollector(journal, session_id="session", run_id="run",
                                       actor_id="lead", control_handler=handler,
                                       active_turn=lambda: "turn")
        other = _Writer()
        await second._accept(_control_frame(_event(1)), other)
        assert other.frames[-1]["result"]["outcome"] == "uncertain"
        release.set()
        await _settle(first)
        assert len(calls) == 1
        assert writer.frames[-1]["result"] == other.frames[-1]["result"]


def test_artifacts_reject_symlinks_and_cross_run_publication_roots(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    symlink = tmp_path / "linked"
    symlink.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        NativeCustomArtifacts(symlink, "run")
    artifacts = NativeCustomArtifacts(tmp_path / "artifacts", "run")
    with pytest.raises(ValueError, match="differs"):
        NativeCustomArtifacts(artifacts.root, "other-run")
    (artifacts.root / "inspect").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        artifacts.publish({"name": "inspect", "version": 1, "content": "bad", "actor_id": "lead"})
    assert list(outside.iterdir()) == []


async def test_published_historical_versions_replay_after_catalog_deletion(tmp_path: Path):
    path = tmp_path / "journal.sqlite3"
    with RuntimeJournal(path) as journal:
        store = NativeControlStore(journal, run_id="run")
        first = await store.call("p", "pentester", "custom_tool_create", {"name": "inspect", "content": "one"})
        await store.call("v", "validator", "custom_tool_modify", {"name": "inspect", "content": "two", "expected_version": 1})
        await store.call("lead", "lead", "custom_tool_delete", {"name": "inspect", "expected_version": 2})
    with RuntimeJournal(path) as journal:
        restored = NativeControlStore(journal, run_id="run", artifact_root=tmp_path / "restored")
        assert (await restored.call("lead", "lead", "custom_tool_list", {}))["tools"] == []
        assert restored.artifacts.referenced("sh " + first["path"])[0]["source"] == "one"
        assert restored.artifacts.referenced("sh /work/.zero-custom-tools/inspect/v2")[0]["source"] == "two"
        assert (restored.artifact_root / "inspect/v1").stat().st_mode & 0o222 == 0
        assert restored.artifacts.referenced("sh /tmp/work/.zero-custom-tools/inspect/v1") == []
        assert restored.artifacts.referenced("sh /tmp\"/work/.zero-custom-tools/inspect/v1\"") == []
        assert restored.artifacts.referenced("sh .zero-custom-tools/inspect/v1") == []
        with pytest.raises(ValueError, match="not registered"):
            restored.artifacts.referenced("sh /work/.zero-custom-tools/unknown/v1")
        with pytest.raises(ValueError, match="text"):
            restored.artifacts.referenced({})


def test_artifacts_reject_nonregular_existing_publications_without_blocking(tmp_path: Path):
    import os

    artifacts = NativeCustomArtifacts(tmp_path / "artifacts", "run")
    artifacts.publish({"name": "inspect", "version": 1, "content": "one", "actor_id": "lead"})
    path = artifacts.root / "inspect/v1"
    path.unlink()
    os.mkfifo(path)
    with pytest.raises(ValueError, match="regular"):
        artifacts.referenced("sh /work/.zero-custom-tools/inspect/v1")
    with pytest.raises(ValueError, match="differs"):
        artifacts.publish({"name": "inspect", "version": 1, "content": "one", "actor_id": "lead"})


@pytest.mark.parametrize("failed_operation", ["create", "modify"])
async def test_committed_custom_versions_survive_publication_failure_and_recovery(tmp_path: Path, monkeypatch, failed_operation):
    journal_path = tmp_path / "journal.sqlite3"
    with RuntimeJournal(journal_path) as journal:
        store = NativeControlStore(journal, run_id="run")
        if failed_operation == "modify":
            await store.call("p", "pentester", "custom_tool_create", {"name": "probe", "content": "original"})
        publish = store.artifacts.publish

        def unavailable(value):
            raise OSError("injected publication failure")

        monkeypatch.setattr(store.artifacts, "publish", unavailable)
        committed_version = 1 if failed_operation == "create" else 2
        arguments = {"name": "probe", "content": "first"}
        if failed_operation == "modify":
            arguments["expected_version"] = 1
        failed = await store.call("p", "pentester", "custom_tool_" + failed_operation, arguments)
        assert failed["status"] == "unavailable"
        assert "committed versions retained" in failed["error"]
        prior_count = len(journal.events_for_run("run"))
        # Different logical requests cannot publish a conflicting version or
        # acknowledge an incomplete catalog while recovery remains blocked.
        for tool, args in (
            ("custom_tool_list", {}),
            ("custom_tool_create", {"name": "probe", "content": "second"}),
            ("custom_tool_modify", {"name": "probe", "content": "second", "expected_version": committed_version}),
            ("custom_tool_delete", {"name": "probe", "expected_version": committed_version}),
        ):
            assert (await store.call("lead", "lead", tool, args))["status"] == "unavailable"
        assert len(journal.events_for_run("run")) == prior_count
        monkeypatch.setattr(store.artifacts, "publish", publish)
        duplicate = await store.call("p", "pentester", "custom_tool_create", {"name": "probe", "content": "second"})
        assert "already exists" in duplicate["error"]
        listed = await store.call("p", "pentester", "custom_tool_list", {})
        assert listed["tools"][0]["version"] == committed_version
        assert listed["tools"][0]["content"] == "first"
        updated = await store.call("p", "pentester", "custom_tool_modify", {
            "name": "probe", "content": "second", "expected_version": committed_version,
        })
        assert updated["version"] == committed_version + 1
        versions = [row["event"]["payload"]["version"] for row in journal.events_for_run("run")
                    if row["event"]["kind"] == "custom_tool_updated"]
        assert versions == list(range(1, committed_version + 2))
    with RuntimeJournal(journal_path) as journal:
        restored = NativeControlStore(journal, run_id="run", artifact_root=tmp_path / "restored")
        assert (restored.artifact_root / f"probe/v{committed_version}").read_text() == "first"
        assert (restored.artifact_root / f"probe/v{committed_version + 1}").read_text() == "second"
        assert (await restored.call("p", "pentester", "custom_tool_list", {}))["tools"][0]["version"] == committed_version + 1
