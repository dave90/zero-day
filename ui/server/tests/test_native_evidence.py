"""Native actor files become bounded Studio artifacts without source symlinks."""
from __future__ import annotations

import asyncio
import hashlib
import shutil

import httpx
import pytest

from zero.runtime.ownership import WorkspaceOwnership
from zero.runtime import RuntimeEvent
from zero.runtime.journal import RuntimeJournal
from zero.findings.schema import Finding, FindingRecord, Validation
from zero.findings.store import FindingsStore
from zero_web.artifacts import artifact, findings, inventory
from zero_web.app import create_app
from zero_web.native_evidence import NativeEvidenceMirror
from zero_web.sessions import Manager, Worker
from zero_web.storage import Store


def _studio(tmp_path, config=None):
    store = Store(tmp_path / "studio")
    engagement = store.create("Native", "http://fixture.test:8080", "# Frozen scope")
    session = store.create_session(engagement["id"], {"files_root": "zero_files", **(config or {})})
    store.annotate_session(session["id"], {"runtime": "native_codex"})
    return store, engagement, store.session(session["id"])


def _actor_source(run_root, actor_id="lead"):
    token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
    root = run_root / "actors" / token
    (root / "work").mkdir(parents=True)
    (root / "evidence").mkdir()
    return root


def test_findings_artifacts_follow_the_selected_session_run(tmp_path):
    store, engagement, first = _studio(tmp_path)
    eid = engagement["id"]
    disk = FindingsStore(store.work(eid) / ".pentest" / "findings")

    def confirmed(fid, run_id):
        disk.promote(FindingRecord(
            id=fid, dedup_hash=fid, source_run_id=run_id,
            finding=Finding(title=f"Finding {fid}", summary="Observed",
                            endpoint="GET /test", evidence="Reproduced"),
            validation=Validation(verdict="confirmed", rationale="Verified",
                                  reproducer="Request /test", cvss40_score=7.2),
        ), "confirmed")

    confirmed("first-record", first["run_id"])
    assert [item["id"] for item in findings(store, eid, first["id"])] == ["first-record"]
    second = store.create_session(eid, {"files_root": "zero_files"})
    # A new session shares the workspace, but must not inherit its counts.
    assert findings(store, eid, second["id"]) == []
    confirmed("second-record", second["run_id"])
    assert [item["id"] for item in findings(store, eid, second["id"])] == ["second-record"]


async def test_legacy_unscored_finding_download_is_corrected_without_rewriting_disk(tmp_path):
    app = create_app(tmp_path / "studio", scripted=True)
    async with app.router.lifespan_context(app):
        store = app.state.store
        engagement = store.create("Export", "http://fixture.test:8080", "# Scope")
        eid = engagement["id"]
        disk = FindingsStore(store.work(eid) / ".pentest" / "findings")
        record = FindingRecord(
            id="legacy-score", dedup_hash="legacy-score",
            finding=Finding(title="Example", summary="Observed", endpoint="GET /test",
                            evidence="Reproduced"),
            validation=Validation(verdict="confirmed", rationale="Verified",
                                  reproducer="Request /test"),
        )
        path = disk.promote(record, "confirmed")
        legacy = path.read_text().replace("**CVSS 4.0:** Unscored",
                                           "**CVSS 4.0:** 0.0 (``)")
        path.write_text(legacy)
        item = next(a for a in inventory(store, eid) if a["path"].endswith("legacy-score.md"))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:4318") as client:
            response = await client.get(f"/api/v1/engagements/{eid}/artifacts/{item['id']}?download=1")
            assert response.status_code == 200
            assert "**CVSS 4.0:** Unscored" in response.text
            assert "**CVSS 4.0:** 0.0" not in response.text
            preview = await client.get(f"/api/v1/engagements/{eid}/artifacts/{item['id']}")
            assert "**CVSS 4.0:** Unscored" in preview.json()["content"]
        assert path.read_text() == legacy


def test_resumed_session_seals_distinct_immutable_snapshot(tmp_path):
    store, engagement, session = _studio(tmp_path)
    work = store.work(engagement["id"])
    (work / "zero_files" / "old.txt").write_text("first")
    worker = Worker(store, session["id"], scripted=True)
    first = worker.seal_files(engagement["id"], session["context"])
    store.seal_path(session["id"], first)

    (work / "zero_files" / "old.txt").unlink()
    (work / "zero_files" / "new.txt").write_text("second")
    store.annotate_session(session["id"], {"resume_generation": 1})
    store.append(session["id"], {"kind": "runtime_state", "lifecycle": "starting"})
    assert {item["path"] for item in inventory(store, engagement["id"], session["id"])
            if item["path"].startswith("zero_files/")} == {"zero_files/new.txt"}
    resumed = Worker(store, session["id"], scripted=True)
    second = resumed.seal_files(engagement["id"], session["context"])
    store.seal_path(session["id"], second)

    assert second != first
    assert (store.root / first / "zero_files" / "old.txt").read_text() == "first"
    assert not (store.root / second / "zero_files" / "old.txt").exists()
    assert (store.root / second / "zero_files" / "new.txt").read_text() == "second"
    earlier = inventory(store, engagement["id"], session["id"], first)
    assert {item["path"] for item in earlier if item["path"].startswith("zero_files/")} == {
        "zero_files/old.txt",
    }
    old_item = next(item for item in earlier if item["path"] == "zero_files/old.txt")
    assert artifact(store, engagement["id"], old_item["id"], session["id"], first)[1].read_text() == "first"
    with pytest.raises(ValueError, match="does not belong"):
        inventory(store, engagement["id"], session["id"], "engagements/other/history/run")
    (work / "zero_files" / "new.txt").write_text("changed again")
    assert resumed.seal_files(engagement["id"], session["context"]) == second
    assert (store.root / second / "zero_files" / "new.txt").read_text() == "second"


async def test_recovery_requires_the_current_resume_generation_seal(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    first = Worker(store, session["id"], scripted=True).seal_files(
        engagement["id"], session["context"],
    )
    store.seal_path(session["id"], first)
    store.append(session["id"], {
        "kind": "runtime_state", "lifecycle": "closed", "cleanup_verified": True,
    })
    assert store.has_current_seal(store.session(session["id"]))
    store.annotate_session(session["id"], {"resume_generation": 1})
    assert not store.has_current_seal(store.session(session["id"]))

    recovered = []

    async def recover(worker):
        recovered.append(worker.sid)
        relative = worker.seal_files(engagement["id"], session["context"])
        worker.store.seal_path(worker.sid, relative)

    monkeypatch.setattr(Worker, "recover_native_files", recover)
    manager = Manager(store, scripted=True)
    assert manager.recover_native == [session["id"]]
    assert store.session(session["id"])["snapshot"]["lifecycle"] == "stopping"
    assert await manager.ensure_native_cleanup(store.session(session["id"]))
    assert recovered == [session["id"]]
    current = store.session(session["id"])
    assert store.has_current_seal(current)
    assert current["history_path"].endswith("-resume-1")


def test_seal_rejects_redirected_history_directory(tmp_path):
    store, engagement, session = _studio(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (store.work(engagement["id"]).parent / "history").symlink_to(outside)
    with pytest.raises(ValueError, match="redirected"):
        Worker(store, session["id"], scripted=True).seal_files(
            engagement["id"], session["context"],
        )
    assert list(outside.iterdir()) == []


def test_native_mirror_exposes_work_and_evidence_then_preserves_sealed_history(tmp_path):
    store, engagement, session = _studio(tmp_path)
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root())
    (actor / "work" / "notes.txt").write_text("investigation notes")
    (actor / "work" / "pentest.md").write_text("untrusted placeholder")
    (actor / "evidence" / "screen.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (actor / "evidence" / "trace").mkdir()
    (actor / "evidence" / "trace" / "run.zip").write_bytes(b"trace")
    outside = tmp_path / "outside.txt"
    outside.write_text("do not import")
    (actor / "work" / "outside-link").symlink_to(outside)
    (actor / "evidence" / "outside-dir").symlink_to(tmp_path, target_is_directory=True)

    mirror = NativeEvidenceMirror(run_root=worker.native_run_root(),
                                  work_root=store.work(engagement["id"]),
                                  session_id=session["id"], actor_ids=("lead",))
    summary = mirror.sync(force=True)
    assert summary.copied == 3 and summary.skipped == 2
    expected = {
        f".native_artifacts/{session['id']}/lead/work/notes.txt",
        f".native_artifacts/{session['id']}/lead/evidence/screen.png",
        f".native_artifacts/{session['id']}/lead/evidence/trace/run.zip",
    }
    live = [item for item in inventory(store, engagement["id"], session["id"])
            if item["path"].startswith(".native_artifacts/")]
    assert {item["path"] for item in live} == expected
    assert all(item["actor_id"] == "lead" and not item["sealed"] for item in live)
    assert all(item["session_id"] == session["id"] for item in live)
    screen = next(item for item in live if item["path"].endswith("screen.png"))
    assert screen["actor_source"] == "evidence"
    assert artifact(store, engagement["id"], screen["id"], session["id"])[1].read_bytes().startswith(
        b"\x89PNG"
    )

    sealed = worker.seal_files(engagement["id"], session["context"])
    store.seal_path(session["id"], sealed)
    store.append(session["id"], {"kind": "runtime_state", "lifecycle": "closed"})
    shutil.rmtree(worker.native_run_root())
    history = [item for item in inventory(store, engagement["id"], session["id"])
               if item["path"].startswith(".native_artifacts/")]
    assert {item["path"] for item in history} == expected
    assert all(item["sealed"] for item in history)
    assert artifact(store, engagement["id"], screen["id"], session["id"])[1].read_bytes().startswith(
        b"\x89PNG"
    )


def test_native_mirror_rejects_oversized_files_and_redirected_destination(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root())
    (actor / "evidence" / "too-large.bin").write_bytes(b"0123456789")
    (actor / "evidence" / "small.txt").write_text("ok")
    monkeypatch.setattr("zero_web.native_evidence.MAX_FILE_BYTES", 4)
    mirror = NativeEvidenceMirror(run_root=worker.native_run_root(),
                                  work_root=store.work(engagement["id"]),
                                  session_id=session["id"], actor_ids=("lead",))
    summary = mirror.sync(force=True)
    assert summary.copied == 1 and summary.skipped == 1
    assert not (mirror.destination / "lead" / "evidence" / "too-large.bin").exists()

    outside = tmp_path / "outside"
    outside.mkdir()
    shutil.rmtree(mirror.destination / "lead" / "evidence")
    (mirror.destination / "lead" / "evidence").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="Symlink|escapes"):
        mirror.sync(force=True)
    assert list(outside.iterdir()) == []


def test_later_session_does_not_inherit_native_artifacts(tmp_path):
    store, engagement, session = _studio(tmp_path)
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root())
    (actor / "evidence" / "proof.txt").write_text("first session")
    NativeEvidenceMirror(
        run_root=worker.native_run_root(), work_root=store.work(engagement["id"]),
        session_id=session["id"], actor_ids=("lead",),
    ).sync(force=True)
    first = worker.seal_files(engagement["id"], session["context"])
    store.seal_path(session["id"], first)

    later = store.create_session(engagement["id"], {"files_root": "zero_files"})
    assert not any(item.get("actor_id") for item in inventory(store, engagement["id"], later["id"]))
    newer_worker = Worker(store, later["id"], scripted=True)
    later_history = newer_worker.seal_files(engagement["id"], later["context"])
    store.seal_path(later["id"], later_history)
    assert not any(item.get("actor_id") for item in inventory(store, engagement["id"], later["id"]))
    assert [item["actor_id"] for item in inventory(store, engagement["id"], session["id"])
            if item.get("actor_id")] == ["lead"]


def test_native_mirror_caps_retained_files_across_scans(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root())
    source = actor / "evidence"
    (source / "first.txt").write_bytes(b"1234")
    monkeypatch.setattr("zero_web.native_evidence.MAX_TOTAL_BYTES", 7)
    mirror = NativeEvidenceMirror(
        run_root=worker.native_run_root(), work_root=store.work(engagement["id"]),
        session_id=session["id"], actor_ids=("lead",),
    )
    assert mirror.sync(force=True).copied == 1
    (source / "first.txt").unlink()
    (source / "second.txt").write_bytes(b"5678")
    assert mirror.sync(force=True).skipped == 1
    assert not (mirror.destination / "lead" / "evidence" / "second.txt").exists()


async def test_native_worker_pump_mirrors_new_actor_evidence_while_running(tmp_path):
    store, engagement, session = _studio(tmp_path)
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root())
    host = worker.native_run_root().parent / f"{session['id']}-host"
    path = host / f"{session['run_id']}.sqlite3"
    with RuntimeJournal(path):
        worker.bind_native({
            "run_id": session["run_id"], "journal_path": str(path),
            "actors": {"lead": "native-lead"},
        })
        (actor / "evidence" / "live.txt").write_text("available now")
        for _ in range(30):
            paths = {item["path"] for item in inventory(store, engagement["id"], session["id"])}
            if f".native_artifacts/{session['id']}/lead/evidence/live.txt" in paths:
                break
            await asyncio.sleep(0.05)
        assert f".native_artifacts/{session['id']}/lead/evidence/live.txt" in paths
    worker.native_stop.set()
    await worker.native_pump
    worker.native_journal.close()


@pytest.mark.parametrize(("mode", "actor_id"), [("a", "lead"), ("c", "pentester-1")])
async def test_restart_recovers_final_actor_file_before_marking_run_stopped(
    tmp_path, monkeypatch, mode, actor_id,
):
    store, engagement, session = _studio(tmp_path, {
        "execution_mode": mode, "max_total_subagents": 4, "max_subagents": 2,
    })
    worker = Worker(store, session["id"], scripted=False)
    actor = _actor_source(worker.native_run_root(), actor_id)
    (actor / "evidence" / "final.txt").write_text("last trace")
    journal_path = (worker.native_run_root().parent / f"{session['id']}-host"
                    / f"{session['run_id']}.sqlite3")
    journal_path.parent.mkdir(parents=True)
    native_sid = "native-" + hashlib.sha256(
        f"{session['run_id']}:{actor_id}".encode(),
    ).hexdigest()[:24]
    with RuntimeJournal(journal_path) as journal:
        journal.append_runtime(RuntimeEvent(
            session_id=native_sid, run_id=session["run_id"], event_id="last-text",
            sequence=1, actor_id=actor_id, turn_id="turn-1", kind="agent_text_delta",
            payload={"text": "Last committed result"},
        ))
    manager = Manager(store)

    async def docker(*_args):
        return 0, ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    await manager.reconcile_native()
    snapshot = store.session(session["id"])
    assert snapshot["snapshot"]["lifecycle"] == "interrupted"
    assert snapshot["snapshot"]["effective"]["cleanup_verified"] is True
    assert snapshot["history_path"]
    assert [msg["text"] for msg in snapshot["snapshot"]["messages"]] == [
        "Last committed result",
    ]
    files = inventory(store, engagement["id"], session["id"])
    assert any(item["path"].endswith(f"/{actor_id}/evidence/final.txt") and item["sealed"]
               for item in files)


async def test_restart_waits_for_orphaned_native_worker_lock(tmp_path, monkeypatch):
    store, _engagement, session = _studio(tmp_path)
    manager = Manager(store)
    calls = []

    async def docker(*args):
        calls.append(args)
        return 0, ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    owner_dir = store.root / "native-runs" / f"{session['id']}-owner"
    with WorkspaceOwnership(owner_dir):
        await manager.reconcile_native()
    assert not calls
    assert store.session(session["id"])["snapshot"]["lifecycle"] == "stopping"
    assert await manager.ensure_native_cleanup(store.session(session["id"]))
    assert calls


async def test_late_docker_start_recovers_session_without_restarting_studio(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    sid = session["id"]
    store.append(sid, {"kind": "agent_text_delta", "text": "Saved investigation"},
                 message_id="saved")
    store.append(sid, {"kind": "finding", "finding_id": "saved-finding",
                       "verdict": "confirmed", "title": "Saved finding"})
    worker = Worker(store, sid, scripted=False)
    source = _actor_source(worker.native_run_root())
    (source / "evidence" / "last.txt").write_text("saved evidence")
    store.db.close()
    available = False
    containers = {"zero-native-012345abcdef"}
    calls = []

    async def docker(*args):
        calls.append(args)
        assert f"label=zero.native.run_id={session['run_id']}" in args or args[0] == "rm"
        if not available:
            return 1, ""
        if args[0] == "ps":
            # Docker ignores --format when --quiet is set and returns IDs.
            quiet = any("q" in arg for arg in args[1:] if arg.startswith("-"))
            return 0, "012345abcdef\n" if quiet and containers else "\n".join(containers)
        assert args == ("rm", "-f", "zero-native-012345abcdef")
        containers.remove(args[-1])
        return 0, args[-1]

    retry = Manager.retry_native_recovery

    async def retry_soon(manager, stop):
        await retry(manager, stop, interval=0.01)

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    monkeypatch.setattr(Manager, "retry_native_recovery", retry_soon)
    app = create_app(store.root)
    manager = app.state.manager
    async with app.router.lifespan_context(app):
        snapshot = app.state.store.session(sid)["snapshot"]
        assert snapshot["lifecycle"] == "stopping"
        assert snapshot["effective"]["recovery_pending"] is True
        assert manager.recover_native == [sid]
        seq = snapshot["seq"]
        await manager.reconcile_native()
        assert app.state.store.session(sid)["snapshot"]["seq"] == seq
        available = True
        async with asyncio.timeout(2):
            while app.state.store.session(sid)["snapshot"]["lifecycle"] == "stopping":
                await asyncio.sleep(0.01)
        recovered = app.state.store.session(sid)
        assert recovered["snapshot"]["lifecycle"] == "interrupted"
        assert recovered["snapshot"]["error"] == ""
        assert recovered["snapshot"]["effective"]["cleanup_verified"] is True
        assert recovered["snapshot"]["effective"]["recovery_pending"] is False
        assert recovered["snapshot"]["messages"][0]["text"] == "Saved investigation"
        assert recovered["snapshot"]["findings"]["saved-finding"]["verdict"] == "confirmed"
        assert app.state.store.has_current_seal(recovered)
        evidence = inventory(app.state.store, engagement["id"], sid)
        assert any(item["path"].endswith("/lead/evidence/last.txt") and item["sealed"]
                   for item in evidence)
        assert not containers and not manager.recover_native and not manager.workers
    count = len(calls)
    await asyncio.sleep(0.03)
    assert len(calls) == count


async def test_recovery_retry_waits_for_engagement_lock(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    manager = Manager(store)
    calls = []

    async def docker(*args):
        calls.append(args)
        return 0, ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    async with manager.lock(engagement["id"]):
        recovering = asyncio.create_task(manager.reconcile_native())
        await asyncio.sleep(0)
        assert not calls and not recovering.done()
    await recovering
    assert store.session(session["id"])["snapshot"]["lifecycle"] == "interrupted"


async def test_recovery_retry_finds_teardown_failure_after_startup(tmp_path, monkeypatch):
    store, engagement, session = _studio(tmp_path)
    manager = Manager(store)

    async def docker(*_args):
        return 0, ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    await manager.reconcile_native()
    assert not manager.recover_native
    later = store.create_session(engagement["id"], {"files_root": "zero_files"})
    store.annotate_session(later["id"], {"runtime": "native_codex"})
    store.append(later["id"], {"kind": "runtime_state", "lifecycle": "stopping",
                               "cleanup_verified": False, "recovery_prior_lifecycle": "failed"})
    store.append(later["id"], {"kind": "runtime_error", "error": "Investigator failed"})
    await manager.reconcile_native()
    recovered = store.session(later["id"])["snapshot"]
    assert recovered["lifecycle"] == "failed"
    assert recovered["error"] == "Investigator failed"
    assert recovered["effective"]["cleanup_verified"] is True


async def test_recovery_waits_for_owned_worker_watch_to_finish(tmp_path, monkeypatch):
    store, _engagement, session = _studio(tmp_path)
    manager = Manager(store)
    watch_done = asyncio.get_running_loop().create_future()

    class ExitedProcess:
        returncode = 0

    class ExitingWorker:
        process = ExitedProcess()
        tasks = [None, None, watch_done]

    manager.workers[session["id"]] = ExitingWorker()
    calls = []

    async def docker(*args):
        calls.append(args)
        return 0, ""

    monkeypatch.setattr("zero_web.sessions._docker_output", docker)
    recovering = asyncio.create_task(manager.ensure_native_cleanup(store.session(session["id"])))
    await asyncio.sleep(0)
    assert not calls and not recovering.done()
    watch_done.set_result(None)
    assert await recovering
    assert calls
