"""Worker supervision. No orchestration or global tool state lives in the server."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import signal
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from zero.orchestrator.ownership import WorkspaceOwnership
from zero.runtime.journal import RuntimeJournal
from zero_web.native_bridge import NativeJournalStudioBridge
from zero_web.native_evidence import NativeEvidenceMirror
from zero_web.storage import Store, TERMINAL, identity


_NATIVE_CONTAINER = re.compile(r"zero-native-[0-9a-f]{12}\Z")


async def _docker_output(*args: str) -> tuple[int, str]:
    """Bound a host Docker cleanup operation; never use a shell."""
    process = await asyncio.create_subprocess_exec(
        "docker", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=20)
    except TimeoutError:
        process.kill()
        await process.wait()
        return 1, ""
    return process.returncode, stdout.decode(errors="replace")


async def terminate_tree(process):
    """Escalate only after cooperative shutdown of an owned worker times out."""
    if process.returncode is not None:
        return
    if os.name == "nt":
        # terminate()/kill() only stop the Python parent on Windows. taskkill's
        # tree option also stops model/tool children left behind by a stuck worker.
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill", "/PID", str(process.pid), "/T", "/F",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await killer.wait()
        except OSError:
            pass
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.wait()
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(process.wait(), 3)
    except TimeoutError:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        await process.wait()


class Worker:
    def __init__(self, store: Store, sid: str, scripted: bool):
        self.store, self.sid, self.scripted = store, sid, scripted
        self.native = store.session(sid).get("runtime") == "native_codex"
        self.process = None
        self.pending = {}
        self.tasks = []
        self.closing = False
        self.ready = False
        self.write_lock = asyncio.Lock()
        self.startup = asyncio.Event()
        self.stderr_tail = ""
        self.native_journal: RuntimeJournal | None = None
        self.native_bridges: list[NativeJournalStudioBridge] = []
        self.native_pump: asyncio.Task | None = None
        self.native_stop = asyncio.Event()
        self.native_shutdown_task: asyncio.Task | None = None
        self.native_terminal_payload: dict | None = None
        self.close_timeout = 120 if self.native else 18
        self.native_evidence: NativeEvidenceMirror | None = None
        self.native_evidence_error_reported = False

    def native_run_root(self) -> Path:
        return self.store.root / "native-runs" / self.sid

    async def start(self):
        session = self.store.session(self.sid)
        env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {"ZERO_FILES_ROOT", "ZERO_MEMORY_ROOT", "ZERO_TODO_ROOT", "ZERO_LLM_LOG_DIR"}
        }
        override = os.environ.get("ZERO_LLM_LOG_DIR")
        if override:
            log_root = (
                Path(override).expanduser().resolve()
                / "zero-studio"
                / session["engagement_id"]
                / self.sid
            )
            env["ZERO_LLM_LOG_DIR"] = str(log_root)
            self.store.annotate_session(self.sid, {"model_log_root": str(log_root)})
        package_root = str(Path(__file__).resolve().parents[1])
        env["PYTHONPATH"] = (
            package_root + os.pathsep + str(Path(__file__).resolve().parents[3] / "src")
        )
        if self.native:
            env["ZERO_STUDIO_PARENT_PID"] = str(os.getpid())
            native_parent = self.native_run_root().parent
            native_parent.mkdir(mode=0o700, exist_ok=True)
            if (native_parent.is_symlink() or
                    stat.S_IMODE(native_parent.stat().st_mode) != 0o700
                    or self.native_run_root().is_symlink()):
                raise ValueError("Native run directory must be private")
        self.process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "zero_web.native_worker" if self.native
            else "zero_web.worker",
            cwd=self.store.work(session["engagement_id"]),
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=16 * 1024 * 1024,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        self.tasks = [
            asyncio.create_task(self.read()),
            asyncio.create_task(self.errors()),
            asyncio.create_task(self.watch()),
        ]
        try:
            await self.command(
                "init",
                config=session["config"],
                scripted=self.scripted,
                replay_path=session.get("replay_path"),
                run_id=session["run_id"],
                native_run_root=str(self.native_run_root()),
                target_routes=session.get("target_routes", []),
                timeout=90,
            )
            self.ready = True
        except BaseException:
            await self.close()
            raise

    async def command(self, action: str, body: dict | None = None, *, timeout=15, **top):
        if self.process is None or self.process.returncode is not None:
            raise ValueError("Runtime session is no longer active")
        cid = identity()
        future = asyncio.get_running_loop().create_future()
        self.pending[cid] = future
        try:
            async with self.write_lock:
                self.process.stdin.write(
                    (
                        json.dumps(
                            {
                                "version": 1,
                                "command_id": cid,
                                "action": action,
                                "body": body or {},
                                **top,
                            }
                        )
                        + "\n"
                    ).encode()
                )
                await self.process.stdin.drain()
            return await asyncio.wait_for(future, timeout)
        finally:
            self.pending.pop(cid, None)

    async def read(self):
        try:
            while line := await self.process.stdout.readline():
                data = json.loads(line)
                if data.get("version") != 1:
                    raise ValueError("Unsupported worker protocol")
                if data["type"] == "event":
                    if (self.native and data["payload"].get("kind") == "runtime_state"
                            and data["payload"].get("lifecycle") in TERMINAL):
                        # The worker has finished its flow, but Studio cannot
                        # report a stopped run until Docker cleanup is verified.
                        self.native_terminal_payload = data["payload"]
                        continue
                    if (
                        data["payload"].get("kind") == "runtime_state"
                        and data["payload"].get("lifecycle") == "idle"
                    ):
                        session = self.store.session(self.sid)
                        run_id = data.get("run_id") or session["snapshot"]["run_id"]
                        await self.sync_native_evidence(force=True)
                        relative = await asyncio.to_thread(
                            self.seal_files,
                            session["engagement_id"],
                            session["context"],
                            session["config"]["files_root"],
                            run_id,
                        )
                        runs = session.get("runs", [])
                        for run in runs:
                            if run["id"] == run_id:
                                run["artifact_path"] = relative
                        self.store.annotate_session(self.sid, {"runs": runs})
                    self.store.append(
                        self.sid,
                        data["payload"],
                        message_id=data.get("message_id", ""),
                        run_id=data.get("run_id", ""),
                    )
                elif data["type"] == "native_binding":
                    self.bind_native(data)
                elif data["type"] == "ack":
                    future = self.pending.get(data["command_id"])
                    if future and not future.done():
                        if "error" in data:
                            future.set_exception(ValueError(data["error"]))
                        else:
                            future.set_result(data.get("result", {}))
        except Exception as exc:
            self.store.append(self.sid, {"kind": "runtime_error", "error": str(exc)})
            if self.process.returncode is None:
                if self.native:
                    await terminate_tree(self.process)
                else:
                    self.process.terminate()

    def bind_native(self, data: dict) -> None:
        """Bind only this Studio session's host-owned native journal streams."""
        session = self.store.session(self.sid)
        if session.get("runtime") != "native_codex" or self.native_journal is not None:
            raise ValueError("Unexpected native journal binding")
        run_id = session["run_id"]
        expected = (self.native_run_root().parent /
                    f"{self.native_run_root().name}-host" / f"{run_id}.sqlite3")
        if (data.get("run_id") != run_id or not expected.is_file()
                or expected.is_symlink() or Path(data.get("journal_path", "")) != expected):
            raise ValueError("Native journal binding differs from this Studio run")
        actors = data.get("actors")
        if (not isinstance(actors, dict) or actors.get("lead") is None
                or len(actors) > 33 or any(
                    not isinstance(actor_id, str) or not isinstance(native_sid, str)
                    or not native_sid.startswith("native-")
                    for actor_id, native_sid in actors.items()
                )):
            raise ValueError("Native actor binding is malformed")
        journal = RuntimeJournal(expected)
        try:
            bridges = [NativeJournalStudioBridge(
                journal=journal, store=self.store, studio_session_id=self.sid,
                native_session_id=native_sid, run_id=run_id, actor_id=actor_id,
            ) for actor_id, native_sid in actors.items()]
            evidence = NativeEvidenceMirror(
                run_root=self.native_run_root(),
                work_root=self.store.work(session["engagement_id"]),
                session_id=self.sid,
                actor_ids=tuple(actors),
            )
        except BaseException:
            journal.close()
            raise
        self.native_journal = journal
        self.native_bridges = bridges
        self.native_evidence = evidence
        self.native_pump = asyncio.create_task(self.poll_native())

    async def poll_native(self) -> None:
        try:
            while not self.native_stop.is_set():
                for bridge in self.native_bridges:
                    await asyncio.to_thread(bridge.poll)
                    binding = self.store.native_binding(
                        self.sid, bridge.native_session_id,
                    )
                    if binding and binding["failure"]:
                        # A bridge can persist terminal projection failure
                        # without raising. Stop the actor instead of leaving
                        # Kali running behind a failed Studio session.
                        self.native_stop.set()
                        if self.native_shutdown_task is None:
                            self.native_shutdown_task = asyncio.create_task(self.close())
                        return
                await self.sync_native_evidence()
                try:
                    await asyncio.wait_for(self.native_stop.wait(), timeout=0.2)
                except TimeoutError:
                    pass
        except Exception as exc:
            self.store.append(self.sid, {
                "kind": "runtime_error", "error": f"Native journal projection failed: {exc}",
            })
            if self.process is not None and self.process.returncode is None:
                await terminate_tree(self.process)

    async def cleanup_native_containers(self) -> bool:
        """Remove this run's labeled actors, including pre-journal starts."""
        if not self.native:
            return True
        run_id = self.store.session(self.sid)["run_id"]
        label = f"label=zero.native.run_id={run_id}"
        try:
            for _ in range(2):
                code, output = await _docker_output(
                    "ps", "-aq", "--filter", label, "--format", "{{.Names}}",
                )
                if code:
                    return False
                names = [name for name in output.splitlines() if name]
                if not names:
                    return True
                if any(not _NATIVE_CONTAINER.fullmatch(name) for name in names):
                    return False
                for name in names:
                    await _docker_output("rm", "-f", name)
            code, output = await _docker_output(
                "ps", "-aq", "--filter", label, "--format", "{{.Names}}",
            )
            return code == 0 and not output.strip()
        except OSError:
            return False

    async def sync_native_evidence(self, *, force: bool = False):
        if self.native_evidence is None:
            return None
        try:
            return await asyncio.to_thread(self.native_evidence.sync, force=force)
        except Exception as exc:
            if not self.native_evidence_error_reported:
                self.store.append(self.sid, {
                    "kind": "runtime_error", "error": f"Native evidence copy failed: {exc}",
                })
                self.native_evidence_error_reported = True
            return None

    async def recover_native_files(self) -> None:
        """Mirror the stopped actors and seal exactly this Studio session."""
        session = self.store.session(self.sid)
        max_validations = min(3, session["config"].get("max_total_subagents") or 3)
        actors = ("lead", *(f"finding-validator-{i}"
                             for i in range(1, max_validations + 1)))
        journal_path = (self.native_run_root().parent / f"{self.sid}-host"
                        / f"{session['run_id']}.sqlite3")
        if journal_path.is_symlink():
            raise ValueError("Native host journal is redirected")
        if journal_path.is_file():
            with RuntimeJournal(journal_path) as journal:
                for actor_id in actors:
                    native_sid = "native-" + hashlib.sha256(
                        f"{session['run_id']}:{actor_id}".encode(),
                    ).hexdigest()[:24]
                    bridge = NativeJournalStudioBridge(
                        journal=journal, store=self.store, studio_session_id=self.sid,
                        native_session_id=native_sid, run_id=session["run_id"], actor_id=actor_id,
                    )
                    await asyncio.to_thread(bridge.poll)
                    binding = self.store.native_binding(self.sid, native_sid)
                    if binding and binding["failure"]:
                        raise RuntimeError("Native journal projection could not be verified")
        if self.native_evidence is None:
            self.native_evidence = NativeEvidenceMirror(
                run_root=self.native_run_root(),
                work_root=self.store.work(session["engagement_id"]),
                session_id=self.sid, actor_ids=actors,
            )
        summary = await self.sync_native_evidence(force=True)
        if self.native_evidence_error_reported:
            raise RuntimeError("Native evidence copy could not be verified")
        if summary is not None and summary.skipped:
            self.store.append(self.sid, {
                "kind": "activity_line", "text":
                f"Skipped {summary.skipped} unsafe or oversized native artifact(s)",
            })
        relative = await asyncio.to_thread(
            self.seal_files, session["engagement_id"], session["context"],
            session["config"]["files_root"],
        )
        self.store.seal_path(self.sid, relative)

    async def errors(self):
        while chunk := await self.process.stderr.read(4096):
            # Keep bounded diagnostics in memory, never duplicate raw model logs.
            self.stderr_tail = (self.stderr_tail + chunk.decode(errors="replace"))[-8000:]

    async def watch(self):
        code = await self.process.wait()
        await self.tasks[0]
        self.native_stop.set()
        if self.native_pump is not None:
            try:
                await self.native_pump
                for bridge in self.native_bridges:
                    await asyncio.to_thread(bridge.poll)
            except Exception as exc:
                self.store.append(self.sid, {"kind": "runtime_error", "error": str(exc)})
            finally:
                assert self.native_journal is not None
                self.native_journal.close()
        native_clean = await self.cleanup_native_containers()
        native_ready = native_clean
        if native_clean and self.native:
            try:
                await self.recover_native_files()
            except Exception as exc:
                native_ready = False
                self.store.append(self.sid, {"kind": "runtime_error",
                                             "error": f"Native recovery failed: {exc}"})
        if not native_ready:
            if not native_clean:
                self.store.append(self.sid, {"kind": "runtime_error",
                                             "error": "Native Docker cleanup could not be verified"})
            # A terminal state would let Studio replace/delete a run whose
            # actor or artifacts are not yet accounted for.
            prior = (self.native_terminal_payload or {}).get("lifecycle")
            if prior not in TERMINAL:
                prior = self.store.session(self.sid)["snapshot"]["lifecycle"]
            if prior not in TERMINAL:
                prior = ("failed" if code != 0 and not self.closing else
                         "closed" if self.closing or code == 0 else "interrupted")
            self.store.append(self.sid, {"kind": "runtime_state", "lifecycle": "stopping",
                                         "activity": "idle", "cleanup_verified": native_clean,
                                         **({"recovery_prior_lifecycle": prior}
                                            if prior in TERMINAL else {})})
        elif (self.native_terminal_payload is not None
              and self.store.session(self.sid)["snapshot"]["lifecycle"] not in TERMINAL):
            self.store.append(self.sid, {**self.native_terminal_payload,
                                         "cleanup_verified": True})
        for future in self.pending.values():
            if not future.done():
                future.set_exception(ValueError(f"Worker exited ({code})"))
        if not self.closing and code and not self.store.session(self.sid)["snapshot"]["error"]:
            self.store.append(
                self.sid, {"kind": "runtime_error", "error": f"Worker exited unexpectedly ({code})"}
            )
        failed_at_startup = not self.ready and code != 0
        if native_ready and self.store.session(self.sid)["snapshot"]["lifecycle"] not in TERMINAL:
            self.store.append(
                self.sid,
                {
                    "kind": "runtime_state",
                    "activity": "idle",
                    **({"cleanup_verified": True} if self.native else {}),
                    "lifecycle": (
                        "failed" if failed_at_startup else
                        "closed" if self.closing or code == 0 else "interrupted"
                    ),
                },
            )
        if not self.native:
            session = self.store.session(self.sid)
            relative = await asyncio.to_thread(
                self.seal_files,
                session["engagement_id"],
                session["context"],
                session["config"]["files_root"],
            )
            self.store.seal_path(self.sid, relative)

    def seal_files(self, eid, context, files_root="zero_files", goal_id=None):
        # Only file copying leaves the event loop; SQLite stays on its owner thread.
        work = self.store.root / "engagements" / eid / "work"
        destination = work.parent / "history" / self.sid
        if goal_id:
            destination = destination / "goals" / goal_id
        destination.mkdir(parents=True, exist_ok=True)
        for name in (".pentest", ".ralph", ".ralph_logs", ".recordings", "pentest.md",
                     files_root):
            source = work / name
            if source.is_symlink() or not source.exists():
                continue
            if source.is_dir():
                shutil.copytree(source, destination / name, symlinks=True, dirs_exist_ok=True)
            else:
                shutil.copy2(source, destination / name)
        if self.store.session(self.sid).get("runtime") == "native_codex":
            source = work / ".native_artifacts" / self.sid
            if source.is_dir() and not source.is_symlink():
                shutil.copytree(source, destination / ".native_artifacts" / self.sid,
                                symlinks=True, dirs_exist_ok=True)
        override = os.environ.get("ZERO_LLM_LOG_DIR")
        if override:
            log_root = Path(override).expanduser().resolve() / "zero-studio" / eid / self.sid
            if log_root.is_dir() and not log_root.is_symlink():
                shutil.copytree(
                    log_root, destination / ".pentest/llm", symlinks=True, dirs_exist_ok=True
                )
        (destination / "pentest.md").write_text(context, encoding="utf-8", newline="")
        return destination.relative_to(self.store.root).as_posix()

    async def close(self):
        self.closing = True
        if self.store.session(self.sid)["snapshot"]["lifecycle"] not in TERMINAL:
            self.store.append(self.sid, {"kind": "runtime_state", "lifecycle": "stopping"})
        if self.process is not None and self.process.returncode is None:
            try:
                await self.command("close", timeout=2)
                self.process.stdin.close()
                await asyncio.wait_for(asyncio.shield(self.tasks[2]),
                                       timeout=self.close_timeout)
            except (TimeoutError, ValueError, BrokenPipeError):
                await terminate_tree(self.process)
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)


class Manager:
    def __init__(self, store: Store, scripted: bool = False):
        self.store, self.scripted = store, scripted
        self.workers: dict[str, Worker] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.recover_native: list[str] = []
        for engagement in store.engagements():
            for session in store.sessions(engagement["id"]):
                snapshot = session["snapshot"]
                if (session.get("runtime") == "native_codex"
                        and (snapshot["effective"].get("cleanup_verified") is not True
                             or not session["history_path"])):
                    self.recover_native.append(session["id"])
                    prior = snapshot["effective"].get("recovery_prior_lifecycle")
                    if prior not in TERMINAL and snapshot["lifecycle"] in TERMINAL:
                        prior = snapshot["lifecycle"]
                    store.append(session["id"], {
                        "kind": "runtime_state", "lifecycle": "stopping", "activity": "idle",
                        "cleanup_verified": snapshot["effective"].get("cleanup_verified") is True,
                        **({"recovery_prior_lifecycle": prior} if prior in TERMINAL else {}),
                    })
                elif snapshot["lifecycle"] not in TERMINAL:
                    store.append(session["id"], {
                        "kind": "runtime_state", "lifecycle": "interrupted",
                        "activity": "idle",
                    })

    async def reconcile_native(self) -> None:
        """Fence stale native runs before the restarted service accepts requests."""
        for sid in self.recover_native:
            await self.ensure_native_cleanup(self.store.session(sid))
        self.recover_native.clear()

    async def ensure_native_cleanup(self, session: dict) -> bool:
        """Retry an unverified native teardown before replacing or deleting its run."""
        if session.get("runtime") != "native_codex":
            return True
        sid = session["id"]
        current = self.store.session(sid)
        snapshot = current["snapshot"]
        cleanup_verified = snapshot["effective"].get("cleanup_verified") is True
        worker = self.workers.get(sid)
        if worker and worker.process and worker.process.returncode is None:
            return False
        if worker and len(worker.tasks) > 2 and not worker.tasks[2].done():
            # Process exit precedes its journal drain, Docker cleanup and
            # artifact seal. Do not race a second recovery against watch().
            try:
                await asyncio.wait_for(asyncio.shield(worker.tasks[2]), timeout=120)
            except Exception as exc:
                self.store.append(sid, {"kind": "runtime_error",
                                        "error": f"Native teardown did not finish: {exc}"})
                return False
            current = self.store.session(sid)
            snapshot = current["snapshot"]
            cleanup_verified = snapshot["effective"].get("cleanup_verified") is True
        if cleanup_verified and current["history_path"]:
            return True
        recovery = Worker(self.store, sid, self.scripted)
        owner_dir = self.store.root / "native-runs" / f"{sid}-owner"
        try:
            # An orphaned worker holds this lock until its model and Docker
            # actors exit. Never declare cleanup while it could start a new one.
            with WorkspaceOwnership(owner_dir):
                fence = owner_dir / "fenced"
                try:
                    fd = os.open(fence, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
                except FileExistsError:
                    pass
                else:
                    os.close(fd)
                clean = cleanup_verified or await recovery.cleanup_native_containers()
                if not clean:
                    raise RuntimeError("Native Docker cleanup could not be verified")
                await recovery.recover_native_files()
        except Exception as exc:
            self.store.append(sid, {"kind": "runtime_error",
                                    "error": f"Native recovery failed: {exc}"})
            self.store.append(sid, {
                "kind": "runtime_state", "lifecycle": "stopping", "activity": "idle",
                "cleanup_verified": cleanup_verified,
            })
            return False
        self.store.append(sid, {
            "kind": "runtime_state", "activity": "idle", "cleanup_verified": True,
            "lifecycle": (snapshot["effective"].get("recovery_prior_lifecycle")
                          if snapshot["effective"].get("recovery_prior_lifecycle") in TERMINAL
                          else snapshot["lifecycle"] if snapshot["lifecycle"] in TERMINAL
                          else "interrupted"),
        })
        return True

    def lock(self, eid: str):
        return self.locks.setdefault(eid, asyncio.Lock())

    async def start(self, session: dict):
        worker = Worker(self.store, session["id"], self.scripted)
        self.workers[session["id"]] = worker
        await worker.start()
        return worker

    def worker(self, sid: str):
        worker = self.workers.get(sid)
        if worker is None or worker.process.returncode is not None:
            raise ValueError("Session expired; start a new session or resume Ralph")
        return worker

    async def close(self):
        await asyncio.gather(
            *(
                w.close()
                for w in self.workers.values()
                if w.process and w.process.returncode is None
            ),
            return_exceptions=True,
        )
