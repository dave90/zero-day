"""Native Codex Studio selection, journal projection, and worker IPC lifecycle."""
from __future__ import annotations

import asyncio
import io
import json

import httpx
import pytest

from zero.findings.schema import Finding, FindingRecord
from zero.runtime import HostEvent, RuntimeEvent, RuntimeJournal
from zero.runtime.native_cli import NativeRunReport
from zero.runtime.native_orchestrated_flow import NativeOrchestratedResult
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero_web import native_worker
from zero_web.app import create_app
from zero_web.native_bridge import NativeJournalStudioBridge
from zero_web.native_plan import native_studio_plan
from zero_web.sessions import Manager, Worker
from zero_web.storage import Store


async def test_native_operator_reply_uses_question_id_with_exact_call(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid = session["id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {
        "kind": "ask_user", "ask_id": "question-1", "call_id": "call-1",
        "question": "Approve this action?", "options": ["Deny action", "Approve this action"],
        "free_form": False,
    })
    assert "question-1" in store.session(sid)["snapshot"]["interactions"]
    assert "call-1" not in store.session(sid)["snapshot"]["interactions"]

    calls = []

    class FakeWorker:
        async def command(self, action, body):
            calls.append((action, body))
            return {"answered": True}

    monkeypatch.setattr(app.state.manager, "worker", lambda _sid: FakeWorker())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            reply = await client.post(
                f"/api/v1/sessions/{sid}/questions/question-1",
                json={"answer": "Approve this action", "call_id": "call-1",
                      "idempotency_key": "answer-1"},
            )
            assert reply.status_code == 200, reply.text
            assert not store.session(sid)["snapshot"]["interactions"]
    assert calls == [("answer", {"answer": "Approve this action", "call_id": "call-1",
                                  "idempotency_key": "answer-1", "request_id": "question-1"})]


@pytest.mark.parametrize("mode", ["a", "c"])
async def test_service_selects_explicit_native_codex_run(tmp_path, monkeypatch, mode):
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
            cfg.update({"execution_mode": mode, "goal": "Read fixture",
                        "model": "gpt-6-sol", "native_daybreak_blue": True})
            url = f"/api/v1/engagements/{attack['id']}/sessions"
            invalid = await client.post(url, json={
                "config": {**cfg, "backend": "claude"}, "runtime": "native_codex",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
                "idempotency_key": "invalid",
            })
            assert invalid.status_code == 422
            legacy = await client.post(url, json={
                "config": cfg, "runtime": "legacy", "idempotency_key": "legacy-daybreak",
            })
            assert legacy.status_code == 422
            assert "Only native Codex execution" in legacy.text
            missing_model = await client.post(url, json={
                "config": {**cfg, "model": ""}, "runtime": "native_codex",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
                "idempotency_key": "missing-model",
            })
            assert missing_model.status_code == 422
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
            assert session["config"]["native_daybreak_blue"] is True
            assert session["config"]["model"] == "gpt-6-sol"
            assert session["target_routes"] == ["http://fixture.test:8080=127.0.0.1:8080"]
            app.state.store.append(session["id"], {
                "kind": "runtime_state", "lifecycle": "closed", "activity": "idle",
                "cleanup_verified": True,
            })
            downgrade = await client.post(url, json={
                "config": cfg, "idempotency_key": "implicit-followup",
            })
            assert downgrade.status_code == 422
            assert "A pinned route is required" in downgrade.text
            assert app.state.store.engagement(attack["id"])["session_id"] == session["id"]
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
    store.append(sid, {"kind": "runtime_state", "lifecycle": "closed", "activity": "idle",
                       "cleanup_verified": True})
    store.seal_path(sid, worker.seal_files(attack["id"], session["context"]))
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


def test_native_bridge_projects_actor_lifecycle_for_studio_agents(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {
        "execution_mode": "c", "files_root": "zero_files",
    })
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    with RuntimeJournal(tmp_path / "native-journal.sqlite3") as journal:
        bridge = NativeJournalStudioBridge(
            journal=journal, store=store, studio_session_id=sid,
            native_session_id="native-pentester", run_id=run_id, actor_id="pentester-1",
        )
        journal.append_host(HostEvent(
            session_id="native-pentester", run_id=run_id, event_id="started",
            origin="supervisor", actor_id="pentester-1", kind="session_started", payload={},
        ))
        bridge.poll()
        assert store.session(sid)["snapshot"]["actors"]["pentester-1"] == {
            "id": "pentester-1", "subkind": "pentester", "state": "running", "turn": 0,
        }
        journal.append_host(HostEvent(
            session_id="native-pentester", run_id=run_id, event_id="closed",
            origin="supervisor", actor_id="pentester-1", kind="session_closed", payload={},
        ))
        bridge.poll()
        assert store.session(sid)["snapshot"]["actors"]["pentester-1"]["state"] == "closed"
        assert len([event for event in store.events(sid)
                    if event["kind"] == "actor_snapshot"]) == 2
        assert bridge.poll() == []


async def test_native_projection_failure_requests_worker_shutdown(tmp_path, monkeypatch):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    worker = Worker(store, sid, scripted=False)
    journal_path = tmp_path / "native-journal.sqlite3"
    shutdown = asyncio.Event()

    async def close():
        shutdown.set()

    monkeypatch.setattr(worker, "close", close)
    with RuntimeJournal(journal_path) as journal:
        journal.append_runtime(RuntimeEvent(
            session_id="native-lead", run_id=run_id, event_id="wrong-actor", sequence=1,
            actor_id="other-actor", turn_id="turn-1", kind="agent_text_delta",
            payload={"text": "untrusted"},
        ))
        worker.native_bridges = [NativeJournalStudioBridge(
            journal=journal, store=store, studio_session_id=sid,
            native_session_id="native-lead", run_id=run_id, actor_id="lead",
        )]
        await asyncio.wait_for(worker.poll_native(), 2)
    await asyncio.wait_for(shutdown.wait(), 2)
    assert worker.native_stop.is_set()
    assert store.native_binding(sid, "native-lead")["failure"]
    assert store.session(sid)["snapshot"]["lifecycle"] == "failed"


@pytest.mark.parametrize("cleanup_ok", [True, False])
async def test_native_terminal_waits_for_verified_docker_cleanup(
    tmp_path, monkeypatch, cleanup_ok,
):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    worker = Worker(store, sid, scripted=False)
    terminal = {"version": 1, "type": "event", "run_id": run_id, "payload": {
        "kind": "runtime_state", "lifecycle": "closed", "activity": "idle",
        "scope_digest": "a" * 64,
    }}

    class Output:
        def __init__(self):
            self.lines = [json.dumps(terminal).encode() + b"\n", b""]

        async def readline(self):
            return self.lines.pop(0)

    class Process:
        stdout = Output()
        returncode = 0

        async def wait(self):
            return 0

    worker.process = Process()
    await worker.read()
    assert store.session(sid)["snapshot"]["lifecycle"] == "starting"
    calls = []

    async def docker(*args):
        calls.append(args)
        return (0, "") if cleanup_ok else (1, "")

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    worker.tasks = [asyncio.get_running_loop().create_future()]
    worker.tasks[0].set_result(None)
    worker.ready = True
    await worker.watch()
    assert calls[0] == (
        "ps", "-aq", "--filter", f"label=zero.native.run_id={run_id}",
        "--format", "{{.Names}}",
    )
    snapshot = store.session(sid)["snapshot"]
    assert snapshot["lifecycle"] == ("closed" if cleanup_ok else "stopping")
    assert snapshot["effective"]["cleanup_verified"] is cleanup_ok
    if cleanup_ok:
        assert snapshot["effective"]["scope_digest"] == "a" * 64
    else:
        assert "cleanup could not be verified" in snapshot["error"]


async def test_failed_worker_outcome_survives_later_cleanup_retry(tmp_path, monkeypatch):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid = session["id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    worker = Worker(store, sid, scripted=False)

    class Process:
        returncode = 1

        async def wait(self):
            return 1

    worker.process = Process()
    worker.tasks = [asyncio.get_running_loop().create_future()]
    worker.tasks[0].set_result(None)
    clean = False

    async def docker(*_args):
        return (0, "") if clean else (1, "")

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    await worker.watch()
    snapshot = store.session(sid)["snapshot"]
    assert snapshot["lifecycle"] == "stopping"
    assert snapshot["effective"]["recovery_prior_lifecycle"] == "failed"
    clean = True
    manager = Manager(store)
    await manager.reconcile_native()
    assert store.session(sid)["snapshot"]["lifecycle"] == "failed"


async def test_native_cleanup_removes_prejournal_labeled_actor(tmp_path, monkeypatch):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    store.annotate_session(session["id"], {"runtime": "native_codex"})
    worker = Worker(store, session["id"], scripted=False)
    name = "zero-native-012345abcdef"
    calls = []

    async def docker(*args):
        calls.append(args)
        if args[0] == "ps":
            return 0, f"{name}\n" if len(calls) == 1 else ""
        assert args == ("rm", "-f", name)
        return 0, name

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    assert await worker.cleanup_native_containers()
    assert calls[0][3] == f"label=zero.native.run_id={session['run_id']}"
    assert calls[1] == ("rm", "-f", name)
    assert calls[2][0] == "ps"


async def test_malformed_native_binding_still_cleans_run_labeled_actor(tmp_path, monkeypatch):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    worker = Worker(store, sid, scripted=False)
    binding = {"version": 1, "type": "native_binding", "run_id": run_id,
               "journal_path": "/wrong/path", "actors": {"lead": "native-lead"}}

    class Output:
        def __init__(self):
            self.lines = [json.dumps(binding).encode() + b"\n", b""]

        async def readline(self):
            return self.lines.pop(0)

    class Process:
        stdout = Output()
        returncode = None

        async def wait(self):
            return self.returncode

    worker.process = Process()
    terminated = []

    async def terminate(process):
        terminated.append(True)
        process.returncode = 1

    monkeypatch.setattr("zero_web.sessions.terminate_tree", terminate)
    await worker.read()
    assert terminated == [True]
    name = "zero-native-012345abcdef"
    calls = []

    async def docker(*args):
        calls.append(args)
        if args[0] == "rm":
            return 0, name
        return 0, name + "\n" if len(calls) == 1 else ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    worker.tasks = [asyncio.get_running_loop().create_future()]
    worker.tasks[0].set_result(None)
    await worker.watch()
    assert calls[1] == ("rm", "-f", name)
    assert store.session(sid)["snapshot"]["lifecycle"] == "failed"


@pytest.mark.parametrize("prior_lifecycle", ["starting", "failed"])
async def test_service_restart_reconciles_stale_native_actor_before_serving(
    tmp_path, monkeypatch, prior_lifecycle,
):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid = session["id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {"kind": "runtime_state", "lifecycle": prior_lifecycle,
                       "cleanup_verified": False})
    manager = Manager(store)
    assert store.session(sid)["snapshot"]["lifecycle"] == "stopping"
    name = "zero-native-012345abcdef"
    calls = []

    async def docker(*args):
        calls.append(args)
        if args[0] == "rm":
            return 0, name
        return 0, name + "\n" if len(calls) == 1 else ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    await manager.reconcile_native()
    assert calls[1] == ("rm", "-f", name)
    assert store.session(sid)["snapshot"]["lifecycle"] == (
        "failed" if prior_lifecycle == "failed" else "interrupted"
    )


async def test_unverified_native_cleanup_blocks_new_run_and_deletion(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"files_root": "zero_files"})
    sid = session["id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {"kind": "runtime_state", "lifecycle": "failed",
                       "cleanup_verified": False})
    clean = False

    async def docker(*_args):
        return (0, "") if clean else (1, "")

    async def preflight(_cfg, _scripted):
        pass

    async def start(_session):
        pass

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    monkeypatch.setattr("zero_web.app.preflight", preflight)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            cfg = (await client.get("/api/v1/config-schema")).json()["defaults"]
            cfg.update({"goal": "Read fixture"})
            url = f"/api/v1/engagements/{attack['id']}"
            start_url = url + "/sessions"
            blocked_run = await client.post(start_url, json={
                "config": cfg, "idempotency_key": "first",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
            })
            assert blocked_run.status_code == 409
            blocked_delete = await client.request("DELETE", url, json={
                "confirm_name": "Fixture", "close_session": True,
            })
            assert blocked_delete.status_code == 409
            assert store.session(sid)["snapshot"]["lifecycle"] == "stopping"
            clean = True
            started = await client.post(start_url, json={
                "config": cfg, "idempotency_key": "second",
                "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
            })
            assert started.status_code == 201, started.text
            assert store.session(sid)["snapshot"]["effective"]["cleanup_verified"] is True


async def test_fenced_native_worker_cannot_start_after_recovery(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    owner = run_root.parent / "session-1-owner"
    owner.mkdir(parents=True)
    (owner / "fenced").touch()
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 0},
    }

    class Reader:
        async def readline(self):
            return json.dumps(first)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("fenced worker started a native actor")

    monkeypatch.setattr(native_worker, "PROTOCOL", io.StringIO())
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type("Input", (), {"fileno": lambda _self: 0})())
    monkeypatch.setattr(native_worker, "run_native_codex", forbidden)
    with pytest.raises(RuntimeError, match="fenced"):
        await native_worker.main()


@pytest.mark.parametrize("mode", ["a", "c"])
@pytest.mark.parametrize("warning", ["", "Peer validator timed out after partial validation"])
async def test_native_worker_ack_follows_journaled_container_start(
    tmp_path, monkeypatch, mode, warning,
):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "execution_mode": mode,
                   "max_total_subagents": 4, "max_subagents": 2,
                   "native_lead_max_turns": 2,
                   "native_pentester_max_turns": 3,
                   "native_validator_max_turns": 4,
                   "model": "gpt-6-sol", "native_daybreak_blue": True},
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
        plan = native_studio_plan(first["config"])
        assert settings.execution_mode == mode
        assert settings.model == "gpt-6-sol"
        assert settings.cyber_access_program == "daybreakBlue"
        assert settings.max_pentesters == plan.max_pentesters
        assert settings.max_validations == plan.max_validations
        assert settings.max_concurrent == plan.max_concurrent
        assert (settings.lead_max_turns, settings.pentester_max_turns,
                settings.validator_max_turns) == (2, 3, 4)
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {
                actor_id: f"native-{actor_id}" for actor_id in plan.actor_ids
            })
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
        result = (NativeOrchestratedResult("candidates", "completed", records=(record,),
                                           error=warning)
                  if mode == "c" else NativeSingleFlowResult(
                      "candidates", "completed", (record,), error=warning,
                  ))
        return NativeRunReport(settings.run_id, path, "a" * 64, result)

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    assert await native_worker.main() == 0
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [row["type"] for row in lines[:3]] == ["native_binding", "event", "ack"]
    assert set(lines[0]["actors"]) == set(native_studio_plan(first["config"]).actor_ids)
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
    warnings = [row["payload"] for row in lines if row.get("payload", {}).get("kind")
                == "runtime_warning"]
    assert [row["warning"] for row in warnings] == ([warning] if warning else [])
    store = Store(tmp_path / "snapshot-store")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"backend": "codex"})
    store.append(session["id"], finding, run_id="run-1")
    for payload in warnings:
        store.append(session["id"], payload, run_id="run-1")
    store.append(session["id"], lines[-1]["payload"], run_id="run-1")
    assert store.session(session["id"])["snapshot"]["findings"]["a" * 10]["verdict"] == "pending"
    assert store.events(session["id"])[0]["actor_id"] == "lead"
    assert lines[-1]["payload"]["lifecycle"] == "closed"
    snapshot = store.session(session["id"])["snapshot"]
    assert snapshot["lifecycle"] == "closed"
    assert snapshot["warning"] == warning
    assert snapshot["error"] == ""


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
