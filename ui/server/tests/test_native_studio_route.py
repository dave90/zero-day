"""Native Codex Studio selection, journal projection, and worker IPC lifecycle."""
from __future__ import annotations

import asyncio
import io
import json

import httpx

from zero.findings.schema import Finding, FindingRecord
from zero.runtime import HostEvent, RuntimeEvent, RuntimeJournal
from zero.runtime.native_cli import NativeRunReport
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero_web import native_worker
from zero_web.app import create_app
from zero_web.sessions import Worker
from zero_web.storage import Store


async def test_service_selects_explicit_native_codex_run(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=False)

    async def preflight(_cfg, _scripted):
        pass

    async def start(session):
        assert session["runtime"] == "native_codex"
        assert session["target_routes"] == ["http://fixture.test:8080=127.0.0.1:8080"]

    monkeypatch.setattr("zero_web.app.preflight", preflight)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            attack = (await client.post("/api/v1/engagements", json={
                "name": "Native fixture", "target": "http://fixture.test:8080",
                "context": "# Scope\n```zero-scope\n"
                           '{"version":1,"allow":["http://fixture.test:8080"],'
                           '"exclude":[]}\n```\n',
            })).json()
            cfg = (await client.get("/api/v1/config-schema")).json()["defaults"]
            cfg.update({"backend": "codex", "execution_mode": "a", "goal": "Read fixture"})
            url = f"/api/v1/engagements/{attack['id']}/sessions"
            invalid = await client.post(url, json={
                "config": {**cfg, "backend": "claude"}, "runtime": "native_codex",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
                "idempotency_key": "invalid",
            })
            assert invalid.status_code == 422
            response = await client.post(url, json={
                "config": cfg, "runtime": "native_codex",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
                "idempotency_key": "native",
            })
            assert response.status_code == 201, response.text
            session = (await client.get(
                f"/api/v1/sessions/{response.json()['session_id']}/snapshot"
            )).json()
            assert session["runtime"] == "native_codex"
            assert session["target_routes"] == ["http://fixture.test:8080=127.0.0.1:8080"]
            native_parent = app.state.store.root / "native-runs"
            native_paths = [native_parent / response.json()["session_id"],
                            native_parent / f"{response.json()['session_id']}-host"]
            for path in native_paths:
                path.mkdir(parents=True)
                (path / "owned.txt").write_text("owned")
            deleted = await client.request("DELETE", f"/api/v1/engagements/{attack['id']}",
                                           json={"confirm_name": "Native fixture",
                                                 "close_session": True})
            assert deleted.status_code == 200, deleted.text
            assert all(not path.exists() for path in native_paths)


async def test_service_polls_lead_and_validator_after_lead_closes(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"backend": "codex", "files_root": "zero_files"})
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex", "target_routes": ["route"]})
    store.append(sid, {"kind": "runtime_state", "lifecycle": "active",
                       "execution_location": "container", "runtime": "native_codex"})
    worker = Worker(store, sid, scripted=False)
    host = worker.native_run_root().parent / f"{sid}-host"
    journal_path = host / f"{run_id}.sqlite3"
    with RuntimeJournal(journal_path) as journal:
        worker.bind_native({
            "type": "native_binding", "run_id": run_id,
            "journal_path": str(journal_path),
            "actors": {"lead": "native-lead", "finding-validator-1": "native-validator"},
        })
        journal.append_runtime(RuntimeEvent(
            session_id="native-lead", run_id=run_id, event_id="lead-text", sequence=1,
            actor_id="lead", turn_id="lead-1", kind="agent_text_delta",
            payload={"text": "Lead answer"},
        ))
        journal.append_host(HostEvent(
            session_id="native-lead", run_id=run_id, event_id="lead-close",
            origin="supervisor", actor_id="lead", kind="session_closed", payload={},
        ))
        for _ in range(30):
            if store.native_binding(sid, "native-lead"):
                break
            await asyncio.sleep(0.05)
        assert store.native_binding(sid, "native-lead")["position"] == 2
        assert store.session(sid)["snapshot"]["lifecycle"] == "active"
        journal.append_runtime(RuntimeEvent(
            session_id="native-validator", run_id=run_id, event_id="validator-text",
            sequence=1, actor_id="finding-validator-1", turn_id="validate-1",
            kind="agent_text_delta", payload={"text": "Validated later"},
        ))
        for _ in range(30):
            if store.native_binding(sid, "native-validator"):
                break
            await asyncio.sleep(0.05)
        assert store.native_binding(sid, "native-validator")["position"] == 3
        assert [m["text"] for m in store.session(sid)["snapshot"]["messages"]] == [
            "Lead answer", "Validated later",
        ]
    worker.native_stop.set()
    await worker.native_pump
    worker.native_journal.close()
    store.append(sid, {"kind": "runtime_state", "lifecycle": "closed", "activity": "idle"})
    store.db.close()
    app = create_app(tmp_path / "studio", scripted=True)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            refreshed = (await client.get(f"/api/v1/sessions/{sid}/snapshot")).json()
            assert refreshed["snapshot"]["lifecycle"] == "closed"
            assert [m["text"] for m in refreshed["snapshot"]["messages"]] == [
                "Lead answer", "Validated later",
            ]
            assert app.state.store.native_binding(sid, "native-lead")["position"] == 2
            assert app.state.store.native_binding(sid, "native-validator")["position"] == 3


async def test_native_worker_ack_follows_journaled_container_start(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 0},
    }

    class Reader:
        def __init__(self):
            self.first = True

        async def readline(self):
            if self.first:
                self.first = False
                return json.dumps(first)
            await asyncio.Event().wait()

    output = io.StringIO()
    monkeypatch.setattr(native_worker, "PROTOCOL", output)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {"fileno": lambda _self: 0})())

    async def run(settings, *, operator=None):
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
            await asyncio.sleep(0.05)
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            await asyncio.sleep(0.1)
        record = FindingRecord(
            id="a" * 10, dedup_hash="test", submitted_by="lead",
            finding=Finding(title="Pending observation", summary="Needs validation",
                            endpoint="GET /fixture", evidence="Observed response"),
        )
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSingleFlowResult("candidates", "completed", (record,)))

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    assert await native_worker.main() == 0
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [row["type"] for row in lines[:3]] == ["native_binding", "event", "ack"]
    assert lines[1]["payload"]["execution_location"] == "container"
    assert lines[2]["command_id"] == "init-1"
    finding, = [row["payload"] for row in lines if row.get("payload", {}).get("kind")
                == "finding"]
    assert finding["finding_id"] == "a" * 10
    assert finding["verdict"] == "pending"
    assert finding["actor_id"] == "lead"
    assert finding["file_path"] == ".pentest/findings/pending/aaaaaaaaaa.md"
    finding_row = next(row for row in lines if row.get("payload") == finding)
    assert finding_row["run_id"] == "run-1"
    assert lines.index(finding_row) < len(lines) - 1
    store = Store(tmp_path / "snapshot-store")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"backend": "codex"})
    store.append(session["id"], finding, run_id="run-1")
    assert store.session(session["id"])["snapshot"]["findings"]["a" * 10]["verdict"] == "pending"
    assert store.events(session["id"])[0]["actor_id"] == "lead"
    assert lines[-1]["payload"]["lifecycle"] == "closed"


async def test_native_worker_rejects_startup_without_container_event(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 0},
    }

    class Reader:
        def __init__(self):
            self.first = True

        async def readline(self):
            if self.first:
                self.first = False
                return json.dumps(first)
            await asyncio.Event().wait()

    output = io.StringIO()
    monkeypatch.setattr(native_worker, "PROTOCOL", output)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {"fileno": lambda _self: 0})())

    async def run(settings, *, operator=None):
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path):
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSingleFlowResult("failed", "not_started"))

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    assert await native_worker.main() == 1
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert lines[0]["type"] == "native_binding"
    assert lines[1]["type"] == "ack" and "error" in lines[1]
    assert not any(row.get("result", {}).get("ready") for row in lines)
    assert lines[-1]["payload"]["lifecycle"] == "failed"


async def test_native_worker_cancel_command_reaches_runner(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 0},
    }
    started = asyncio.Event()

    class Reader:
        def __init__(self):
            self.index = 0

        async def readline(self):
            self.index += 1
            if self.index == 1:
                return json.dumps(first)
            if self.index == 2:
                await started.wait()
                return json.dumps({"version": 1, "action": "cancel",
                                   "command_id": "cancel-1"})
            await asyncio.Event().wait()

    output = io.StringIO()
    monkeypatch.setattr(native_worker, "PROTOCOL", output)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {"fileno": lambda _self: 0})())

    async def run(settings, *, operator=None):
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {"lead": "native-lead"})
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            started.set()
            await asyncio.wait_for(settings.cancel_event.wait(), 2)
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSingleFlowResult("cancelled", "cancelled"))

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    assert await native_worker.main() == 0
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert any(row.get("command_id") == "cancel-1" and row.get("result") == {
        "cancelled": True,
    } for row in lines)
    assert lines[-1]["payload"]["lifecycle"] == "closed"
