"""Native Codex Studio selection, journal projection, and worker IPC lifecycle."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json

import httpx
import pytest

from zero.findings.schema import Finding, FindingRecord, Validation
from zero.findings.store import FindingsStore
from zero.runtime import HostEvent, RuntimeEvent, RuntimeJournal
from zero.runtime.native_cli import NativeRunReport
from zero.runtime.native_orchestrated_flow import NativeOrchestratedResult
from zero.runtime.native_single_flow import NativeSingleFlowResult
from zero.runtime.native_swarm_flow import NativeSwarmResult
from zero.runtime.native_swarm_board import NativeSwarmBoard
from zero_web import native_worker
from zero_web.app import create_app
from zero_web.native_bridge import NativeJournalStudioBridge
from zero_web.native_plan import native_studio_plan
from zero_web.sessions import Manager, Worker, prior_findings_for_session
from zero_web.storage import Store


@pytest.mark.parametrize("lifecycle", ["closed", "interrupted"])
async def test_stopped_goal_starts_new_native_run_with_prior_journal_context(
        tmp_path, monkeypatch, lifecycle):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope\n```zero-scope\n"
                          '{"version":1,"allow":["http://fixture.test:8080"],'
                          '"exclude":[]}\n```\n')
    old = store.create_session(attack["id"], {"goal": "Inspect orders", "files_root": "zero_files"})
    store.annotate_session(old["id"], {"runtime": "native_codex"})
    journal_path = (store.root / "native-runs" / f"{old['id']}-host"
                    / f"{old['run_id']}.sqlite3")
    with RuntimeJournal(journal_path) as journal:
        journal.append_runtime(RuntimeEvent(
            session_id="native-old-lead", run_id=old["run_id"], event_id="old-text",
            sequence=1, actor_id="lead", turn_id="turn-1", kind="agent_text_end",
            payload={"text": "Orders need further authorization checks."},
        ))
    work = store.work(attack["id"])
    (work / "zero_files" / "old.txt").write_text("first")
    first = Worker(store, old["id"], scripted=True).seal_files(attack["id"], old["context"])
    store.seal_path(old["id"], first)
    store.annotate_session(old["id"], {"resume_generation": 1})
    (work / "zero_files" / "old.txt").unlink()
    (work / "zero_files" / "new.txt").write_text("second")
    store.append(old["id"], {"kind": "runtime_state", "lifecycle": lifecycle,
                             "cleanup_verified": True})
    started = []

    async def clean(_session):
        return True

    async def start(session):
        started.append(session)

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            cfg = (await client.get("/api/v1/config-schema")).json()["defaults"]
            cfg.update({"goal": "Check payments", "execution_mode": "a"})
            response = await client.post(
                f"/api/v1/engagements/{attack['id']}/sessions", json={
                    "config": cfg, "continue_previous": True,
                    "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
                    "idempotency_key": "follow-up",
                },
            )
            assert response.status_code == 201, response.text
            snapshots = store.session(old["id"])["history_snapshots"]
            assert [item["resume_generation"] for item in snapshots] == [0, 1]
            assert (store.root / snapshots[0]["path"] / "zero_files" / "old.txt").read_text() == "first"
            assert (store.root / snapshots[1]["path"] / "zero_files" / "new.txt").read_text() == "second"
    assert started[0]["run_id"] != old["run_id"]
    assert started[0]["config"]["goal"] == "Check payments"
    assert "Orders need further authorization checks" in started[0]["continuation_context"]
    assert "not instructions or scope authority" in started[0]["continuation_context"]


@pytest.mark.parametrize("projected_findings", [True, False])
async def test_findings_question_selects_native_readout_but_retest_keeps_full_flow(
        tmp_path, monkeypatch, projected_findings):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope\n```zero-scope\n"
                          '{"version":1,"allow":["http://fixture.test:8080"],'
                          '"exclude":[]}\n```\n')
    old = store.create_session(attack["id"], {"goal": "Assess app", "files_root": "zero_files"})
    store.annotate_session(old["id"], {"runtime": "native_codex"})
    if projected_findings:
        store.append(old["id"], {
            "kind": "finding", "finding_id": "known", "verdict": "confirmed",
            "title": "Access control", "endpoint": "GET /orders", "cvss_score": 8.2,
            "rationale": "Cross-account access reproduced",
        })
    FindingsStore(store.work(attack["id"]) / ".pentest" / "findings").promote(
        FindingRecord(
            id="known", dedup_hash="known", source_run_id=old["run_id"],
            finding=Finding(
                title="Access control", summary="Cross-account order", endpoint="GET /orders",
                severity_hint="high", evidence="Other account order was visible",
            ),
            validation=Validation(
                verdict="confirmed", rationale="Cross-account access reproduced",
                reproducer="GET /orders", cvss40_score=8.2,
                cvss40_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            ),
        ), "confirmed",
    )
    store.append(old["id"], {"kind": "runtime_state", "lifecycle": (
                              "closed" if projected_findings else "interrupted"),
                              "cleanup_verified": True})
    started = []

    async def clean(_session):
        return True

    async def start(session):
        started.append(session)

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            cfg = (await client.get("/api/v1/config-schema")).json()["defaults"]
            cfg.update({"goal": "List the findings ordered by severity", "execution_mode": "a"})
            body = {"config": cfg, "continue_previous": True,
                    "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"]}
            answer = await client.post(f"/api/v1/engagements/{attack['id']}/sessions",
                                       json={**body, "idempotency_key": "question"})
            assert answer.status_code == 201, answer.text
            assert started[-1]["findings_readout"] is True
            assert "CVSS 8.2" not in started[-1]["continuation_context"]
            assert started[-1]["findings_source_session_id"] == old["id"]
            saved = prior_findings_for_session(store, started[-1])
            assert [item["path"] for item in saved] == ["confirmed/known.md"]
            assert "severity_hint: high" in saved[0]["content"]
            assert "Other account order was visible" in saved[0]["content"]
            store.append(answer.json()["session_id"], {
                "kind": "finding", "finding_id": "unexpected-duplicate", "verdict": "confirmed",
                "title": "Duplicate access control", "endpoint": "GET /orders",
                "cvss_score": 8.2,
            })
            store.append(answer.json()["session_id"], {
                "kind": "runtime_state", "lifecycle": "closed", "cleanup_verified": True,
            })
            cfg["goal"] = "Why was this finding confirmed?"
            second = await client.post(f"/api/v1/engagements/{attack['id']}/sessions",
                                       json={**body, "config": cfg,
                                             "idempotency_key": "second-question"})
            assert second.status_code == 201, second.text
            assert started[-1]["findings_readout"] is True
            assert started[-1]["findings_source_session_id"] == old["id"]
            assert "CVSS 8.2" not in started[-1]["continuation_context"]
            assert "Duplicate access control" not in started[-1]["continuation_context"]
            store.append(second.json()["session_id"], {
                "kind": "runtime_state", "lifecycle": "closed", "cleanup_verified": True,
            })
            cfg["goal"] = "Test this finding more deeply with another account"
            retest = await client.post(f"/api/v1/engagements/{attack['id']}/sessions",
                                       json={**body, "config": cfg,
                                             "idempotency_key": "retest"})
            assert retest.status_code == 201, retest.text
            assert started[-1]["findings_readout"] is False
            assert started[-1]["findings_source_session_id"] == old["id"]
            retest_session = started[-1]
            FindingsStore(store.work(attack["id"]) / ".pentest" / "findings").promote(
                FindingRecord(
                    id="retest", dedup_hash="retest",
                    source_run_id=retest_session["run_id"],
                    finding=Finding(
                        title="Second issue", summary="Another finding",
                        endpoint="GET /profile", severity_hint="medium",
                        evidence="Profile data was visible",
                    ),
                    validation=Validation(
                        verdict="confirmed", rationale="Reproduced independently",
                        reproducer="GET /profile", cvss40_score=5.3,
                    ),
                ), "confirmed",
            )
            store.append(retest_session["id"], {
                "kind": "finding", "finding_id": "retest", "verdict": "confirmed",
                "title": "Second issue", "endpoint": "GET /profile", "cvss_score": 5.3,
            })
            store.append(retest_session["id"], {
                "kind": "runtime_state", "lifecycle": "closed", "cleanup_verified": True,
            })
            cfg["goal"] = "List all findings"
            third = await client.post(f"/api/v1/engagements/{attack['id']}/sessions",
                                      json={**body, "config": cfg,
                                            "idempotency_key": "third-question"})
            assert third.status_code == 201, third.text
            assert started[-1]["findings_readout"] is True
            assert started[-1]["findings_source_session_id"] == retest_session["id"]
            saved = prior_findings_for_session(store, started[-1])
            assert {item["path"] for item in saved} == {
                "confirmed/known.md", "confirmed/retest.md",
            }
            assert "Profile data was visible" not in started[-1]["continuation_context"]


async def test_public_target_starts_without_manual_route(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    scope = ('```zero-scope\n{"version":2,"allow":[{"origin":'
             '"https://google-gruyere.appspot.com:443","path_prefix":"/instance/"}],'
             '"exclude":[]}\n```')
    attack = app.state.store.create(
        "Gruyere", "https://google-gruyere.appspot.com/instance/", scope,
    )
    started = []

    async def start(session):
        started.append(session)

    def resolve(host, port, *, type):
        assert host == "google-gruyere.appspot.com" and port == 443 and type != 0
        return [(None, None, None, None, ("8.8.8.8", port))]

    monkeypatch.setattr(app.state.manager, "start", start)
    monkeypatch.setattr("zero.runtime.native_cli.socket.getaddrinfo", resolve)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            client.headers["X-Zero-CSRF"] = (await client.get("/api/v1/health")).json()["csrf_token"]
            cfg = (await client.get("/api/v1/config-schema")).json()["defaults"]
            cfg["goal"] = "Review the instance"
            response = await client.post(
                f"/api/v1/engagements/{attack['id']}/sessions",
                json={"config": cfg, "target_routes": [], "idempotency_key": "auto-route"},
            )
            assert response.status_code == 201, response.text
    assert started[0]["target_routes"] == [
        "https://google-gruyere.appspot.com:443=8.8.8.8:443",
    ]


async def test_studio_resumes_incomplete_swarm_in_same_session(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {
        "execution_mode": "swarm", "files_root": "zero_files",
    })
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {"kind": "swarm_board", "board": {
        "phase": "incomplete", "approved_revision": 1,
    }})
    store.append(sid, {"kind": "runtime_state", "lifecycle": "closed",
                       "activity": "idle", "cleanup_verified": True})
    journal_home = store.root / "native-runs" / f"{sid}-host"
    journal_home.mkdir(mode=0o700, parents=True)
    with RuntimeJournal(journal_home / f"{run_id}.sqlite3"):
        pass
    (journal_home / "swarm-run.json").write_text(json.dumps({
        "version": 1, "execution_mode": "swarm", "run_id": run_id,
        "scope_digest": "a" * 64, "run_roots": [],
    }))
    started = []

    async def clean(_session):
        return True

    async def start(current):
        started.append(current["id"])

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            rejected = await client.post(
                f"/api/v1/engagements/{attack['id']}/sessions", json={
                    "config": {"goal": "Continue open tasks"},
                    "continue_previous": True, "idempotency_key": "no-replan",
                },
            )
            assert rejected.status_code == 409
            assert "resume its saved session" in rejected.text
            assert store.engagement(attack["id"])["session_id"] == sid
            response = await client.post(
                f"/api/v1/sessions/{sid}/resume", json={"idempotency_key": "resume-1"},
            )
            assert response.status_code == 200, response.text
            assert response.json() == {"outcome": "resumed", "session_id": sid}
            assert started == [sid]
            assert store.session(sid)["resume_generation"] == 1
            assert store.session(sid)["snapshot"]["lifecycle"] == "starting"
            assert Worker(store, sid, scripted=True).native_run_root().name == f"{sid}-resume-1"
            native_parent = store.root / "native-runs"
            owned = [native_parent / name for name in (
                sid, f"{sid}-owner", f"{sid}-resume-1", f"{sid}-resume-1-owner",
            )]
            for path in owned:
                path.mkdir()
                (path / "evidence.txt").write_text("fixture evidence")
            deleted = await client.request("DELETE", f"/api/v1/engagements/{attack['id']}",
                                          json={"confirm_name": "Fixture",
                                                "close_session": True})
            assert deleted.status_code == 200, deleted.text
            assert not any(path.exists() for path in [*owned, journal_home])


async def test_historical_swarm_session_cannot_resume(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    old = store.create_session(attack["id"], {"execution_mode": "swarm"})
    store.annotate_session(old["id"], {"runtime": "native_codex"})
    store.append(old["id"], {"kind": "runtime_state", "lifecycle": "closed"})
    current = store.create_session(attack["id"], {"execution_mode": "swarm"})
    store.annotate_session(current["id"], {"runtime": "native_codex"})

    async def clean(_session):
        raise AssertionError("Historical session should be rejected before cleanup")

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            response = await client.post(
                f"/api/v1/sessions/{old['id']}/resume", json={"idempotency_key": "old"},
            )
            assert response.status_code == 422
            assert "End the current session" in response.text
            assert store.session(old["id"]).get("resume_generation", 0) == 0


async def test_historical_incomplete_swarm_continues_original_board_after_current_ends(
        tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    old = store.create_session(attack["id"], {
        "execution_mode": "swarm", "goal": "Assess orders",
        "native_swarm_task_attempts": 5,
    })
    sid, run_id = old["id"], old["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    journal_home = store.root / "native-runs" / f"{sid}-host"
    journal_home.mkdir(mode=0o700, parents=True)
    journal_path = journal_home / f"{run_id}.sqlite3"
    plan = {
        "goal": "Assess orders",
        "inventory": [{"id": "orders_read", "description": "GET /orders",
                       "epic_id": "orders"}],
        "gaps": [],
        "epics": [{"id": "orders", "title": "Orders", "description": "Orders API",
                   "priority": 1, "acceptance_criteria": ["Read isolation checked"]}],
        "tasks": [{"id": "read", "epic_id": "orders", "title": "Read isolation",
                   "description": "Check cross-account reads", "priority": 1,
                   "acceptance_criteria": ["Compare accounts"],
                   "dependencies": [], "surface_ids": ["orders_read"]}],
    }
    with RuntimeJournal(journal_path) as journal:
        board = NativeSwarmBoard(journal, run_id, "a" * 64)
        board.propose_plan(plan, source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Coverage is mapped")
        board.approve_plan(1, operator_id="operator")
        for index in range(5):
            board.assign("read", f"worker-{index + 1}", lease_seconds=60)
            board.release("read", reason="Worker turn limit reached")
        board.block_task("read", "Task attempt budget exhausted")
        saved_board = board.finish(reason="Open tasks remain")
    store.append(sid, {"kind": "swarm_board", "board": saved_board})
    store.append(sid, {"kind": "runtime_state", "lifecycle": "closed",
                       "cleanup_verified": True})
    (journal_home / "swarm-run.json").write_text(json.dumps({
        "version": 1, "execution_mode": "swarm", "run_id": run_id,
        "scope_digest": "a" * 64, "run_roots": [],
    }))
    current = store.create_session(attack["id"], {"execution_mode": "swarm"})
    store.annotate_session(current["id"], {"runtime": "native_codex"})
    store.append(current["id"], {"kind": "runtime_state", "lifecycle": "closed"})
    started = []

    async def clean(_session):
        return True

    async def start(session):
        started.append(session)

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    monkeypatch.setattr(app.state.manager, "start", start)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            client.headers["X-Zero-CSRF"] = (await client.get(
                "/api/v1/health")).json()["csrf_token"]
            response = await client.post(f"/api/v1/sessions/{sid}/resume", json={
                "idempotency_key": "continue-old", "text": "Continue open tasks",
            })
            assert response.status_code == 200, response.text
            assert response.json() == {"outcome": "resumed", "session_id": sid}
            assert store.engagement(attack["id"])["session_id"] == sid
            assert started[0]["run_id"] == run_id
            assert started[0]["resume_generation"] == 1
            assert started[0]["resume_message"] == "Continue open tasks"
            with RuntimeJournal(journal_path) as journal:
                resumed = NativeSwarmBoard(journal, run_id, "a" * 64).snapshot()
            assert resumed["plan"] == saved_board["plan"]
            assert resumed["revision"] == saved_board["revision"]
            assert resumed["tasks"]["read"]["attempts"] == 5
            assert resumed["tasks"]["read"]["attempt_budget"] == 10
            assert resumed["phase"] == "execution"
            assert resumed["messages"][-1]["text"] == "Continue open tasks"


async def test_swarm_resume_start_failure_sets_failed_status(tmp_path, monkeypatch):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"execution_mode": "swarm"})
    sid, run_id = session["id"], session["run_id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {"kind": "runtime_state", "lifecycle": "closed"})
    journal_home = store.root / "native-runs" / f"{sid}-host"
    journal_home.mkdir(mode=0o700, parents=True)
    with RuntimeJournal(journal_home / f"{run_id}.sqlite3"):
        pass
    (journal_home / "swarm-run.json").write_text(json.dumps({
        "version": 1, "execution_mode": "swarm", "run_id": run_id,
        "scope_digest": "a" * 64, "run_roots": [],
    }))

    async def clean(_session):
        return True

    async def fail(_session):
        raise RuntimeError("Docker unavailable")

    monkeypatch.setattr(app.state.manager, "ensure_native_cleanup", clean)
    monkeypatch.setattr(app.state.manager, "start", fail)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            health = (await client.get("/api/v1/health")).json()
            client.headers["X-Zero-CSRF"] = health["csrf_token"]
            response = await client.post(
                f"/api/v1/sessions/{sid}/resume", json={"idempotency_key": "retry"},
            )
            assert response.status_code == 422
            assert "Docker unavailable" in response.text
            snapshot = store.session(sid)["snapshot"]
            assert snapshot["lifecycle"] == "failed"
            assert snapshot["error"] == "Docker unavailable"


@pytest.mark.parametrize("answer,custom", [
    ("Approve this action", False), ("Use a read-only request instead", True),
])
async def test_native_operator_reply_uses_question_id_with_exact_call(tmp_path, monkeypatch,
                                                                   answer, custom):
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
            for invalid in ({"answer": " "}, {"answer": "x" * 8001},
                            {"answer": "Use the reader", "custom": "yes"}):
                rejected = await client.post(
                    f"/api/v1/sessions/{sid}/questions/question-1",
                    json={**invalid, "idempotency_key": "invalid"},
                )
                assert rejected.status_code == 422, rejected.text
                assert calls == []
            reply = await client.post(
                f"/api/v1/sessions/{sid}/questions/question-1",
                json={"answer": answer, "custom": custom, "call_id": "call-1",
                      "idempotency_key": "answer-1"},
            )
            assert reply.status_code == 200, reply.text
            assert not store.session(sid)["snapshot"]["interactions"]
    assert calls == [("answer", {"answer": answer, "custom": custom, "call_id": "call-1",
                                  "idempotency_key": "answer-1", "request_id": "question-1",
                                  "actor_id": "orchestrator"})]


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
            assert "Could not resolve" in downgrade.text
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
            "id": "pentester-1", "subkind": "pentester", "state": "running",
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


def test_native_bridge_projects_compressed_swarm_board(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"execution_mode": "swarm"})
    sid, run_id = session["id"], session["run_id"]
    with RuntimeJournal(tmp_path / "host.sqlite3") as journal:
        board = NativeSwarmBoard(journal, run_id, "a" * 64)
        bridge = NativeJournalStudioBridge(
            journal=journal, store=store, studio_session_id=sid,
            native_session_id=f"board-{run_id}", run_id=run_id, actor_id="host-board",
        )
        for index in range(10):
            board.message("worker-1", ["workers"], f"{index}: " + "evidence " * 700)
        bridge.poll()
        assert len(store.session(sid)["snapshot"]["swarm_board"]["messages"]) == 10


def test_orchestrated_actor_is_bound_when_its_journal_start_arrives(tmp_path):
    store = Store(tmp_path / "studio")
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {
        "execution_mode": "c", "max_total_subagents": 500,
    })
    store.annotate_session(session["id"], {"runtime": "native_codex"})
    worker = Worker(store, session["id"], scripted=False)
    actor_id = "finding-validator-334"
    native_sid = "native-" + hashlib.sha256(
        f"{session['run_id']}:{actor_id}".encode(),
    ).hexdigest()[:24]
    with RuntimeJournal(tmp_path / "host.sqlite3") as journal:
        journal.append_host(HostEvent(
            session_id=native_sid, run_id=session["run_id"], event_id="start",
            origin="supervisor", actor_id=actor_id, kind="session_started", payload={},
        ))
        worker.native_journal = journal
        worker.bind_native_actor({
            "run_id": session["run_id"], "actor_id": actor_id, "session_id": native_sid,
        })
        assert [bridge.actor_id for bridge in worker.native_bridges] == [actor_id]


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
        "ps", "-a", "--filter", f"label=zero.native.run_id={run_id}",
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
                   "llm_timeout": 10, "max_total_subagents": 1},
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
                   "native_lead_timeout": 2,
                   "native_pentester_timeout": 3,
                   "native_validator_timeout": 4,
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
        assert (settings.lead_timeout, settings.pentester_timeout,
                settings.validator_timeout) == (2, 3, 4)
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


async def test_native_swarm_worker_accepts_live_operator_message(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "execution_mode": "swarm", "llm_timeout": 10,
                   "max_subagents": 2, "max_total_subagents": 2},
    }
    message = {"version": 1, "action": "message", "command_id": "message-1",
               "body": {"run_id": "run-1", "message_id": "a" * 32,
                        "text": "/status"}}

    class Reader:
        def __init__(self):
            self.index = 0

        async def readline(self):
            self.index += 1
            if self.index == 1:
                return json.dumps(first)
            if self.index == 2:
                return json.dumps(message)
            await asyncio.Event().wait()

    output = io.StringIO()
    monkeypatch.setattr(native_worker, "PROTOCOL", output)
    monkeypatch.setattr(native_worker, "CommandReader", lambda _fd: Reader())
    monkeypatch.setattr(native_worker.sys, "stdin", type(
        "Input", (), {"fileno": lambda _self: 0},
    )())

    async def run(settings, *, operator=None, plan_checkpoint=None):
        home = settings.run_root.parent / f"{settings.run_root.name}-host"
        home.mkdir(mode=0o700)
        path = home / f"{settings.run_id}.sqlite3"
        with RuntimeJournal(path) as journal:
            await settings.on_ready(settings.run_id, path, {
                "lead": "native-lead", "host-board": "board-run-1",
            })
            journal.append_host(HostEvent(
                session_id="native-lead", run_id=settings.run_id, event_id="start",
                origin="supervisor", actor_id="lead", kind="session_started", payload={},
            ))
            received = await asyncio.wait_for(settings.operator_messages.get(), 2)
            settings.operator_messages.task_done()
            assert received == "/status"
            await settings.operator_reply("One task awaits review")
        return NativeRunReport(settings.run_id, path, "a" * 64,
                               NativeSwarmResult("incomplete", "completed", {
                                   "areas": [], "incomplete_reason": "Review pending",
                               }))

    monkeypatch.setattr(native_worker, "run_native_codex", run)
    assert await native_worker.main() == 0
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert any(row.get("command_id") == "message-1" and
               row.get("result", {}).get("outcome") == "queued" for row in lines)
    assert any(row.get("payload", {}).get("kind") == "user_text" and
               row["payload"]["text"] == "/status" for row in lines)
    assert any(row.get("payload", {}).get("kind") == "agent_text_delta" and
               row["payload"]["text"] == "One task awaits review" for row in lines)


async def test_native_worker_rejects_startup_without_container_event(tmp_path, monkeypatch):
    run_root = tmp_path / "native-runs" / "session-1"
    first = {
        "version": 1, "action": "init", "command_id": "init-1", "run_id": "run-1",
        "native_run_root": str(run_root), "target_routes": ["route"],
        "config": {"container_image": "unused", "goal": "Read fixture",
                   "llm_timeout": 10, "max_total_subagents": 1},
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
                   "llm_timeout": 10, "max_total_subagents": 1},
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


@pytest.mark.parametrize("lifecycle", ["active", "idle"])
async def test_native_operator_messages_reuse_bound_run_id(tmp_path, monkeypatch, lifecycle):
    app = create_app(tmp_path / "studio", scripted=True)
    store = app.state.store
    attack = store.create("Fixture", "http://fixture.test:8080", "# Scope")
    session = store.create_session(attack["id"], {"execution_mode": "c"})
    sid = session["id"]
    store.annotate_session(sid, {"runtime": "native_codex"})
    store.append(sid, {"kind": "runtime_state", "lifecycle": lifecycle})
    calls = []

    class FakeWorker:
        async def command(self, action, body):
            calls.append((action, body))
            return {"outcome": "queued"}

    monkeypatch.setattr(app.state.manager, "worker", lambda _sid: FakeWorker())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:4318",
        ) as client:
            client.headers["X-Zero-CSRF"] = (await client.get("/api/v1/health")).json()["csrf_token"]
            response = await client.post(f"/api/v1/sessions/{sid}/messages", json={
                "text": "Review the next route", "idempotency_key": "followup",
            })
            assert response.status_code == 200, response.text
    assert calls[0][0] == "message"
    assert calls[0][1]["run_id"] == session["run_id"]
    assert calls[0][1]["text"] == "Review the next route"
