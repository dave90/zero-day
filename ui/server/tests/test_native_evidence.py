"""Native actor files become bounded Studio artifacts without source symlinks."""
from __future__ import annotations

import asyncio
import hashlib
import shutil

import pytest

from zero.orchestrator.ownership import WorkspaceOwnership
from zero.runtime import RuntimeEvent
from zero.runtime.journal import RuntimeJournal
from zero_web.artifacts import artifact, inventory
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
