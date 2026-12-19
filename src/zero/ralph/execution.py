"""Bounded Ralph task waves, durable evidence, and restartable completion review.

The driver retains planning. This adapter composes the existing swarm/single
executors without giving peers authority to edit the approved task backlog.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from dataclasses import asdict
from types import SimpleNamespace

from zero.llm.llm_trace import reset_llm_loggers
from zero.ralph import state
from zero.ralph.checkpoint import atomic_write, save_checkpoint
from zero.ralph.dossier import append_evidence, read_dossier
from zero.ralph.prd import PRD, load_prd, save_prd
from zero.ralph.progress import append_iteration, read_progress
from zero.swarm.models import RalphPassResult, RalphTaskOutcome
from zero.swarm.runtime import SwarmRuntime
from zero.swarm.store import SwarmStore


class RalphExecution:
    def __init__(self, driver) -> None:
        self.driver = driver
        self.orch = driver.orch
        self.cfg = driver.cfg
        self.cwd = driver.cwd
        self.root = state.ralph_dir(self.cwd)
        self.passes = self.root / "passes"
        self.database = self.root / "swarm" / "state.sqlite3"
        self.runtime: SwarmRuntime | None = None
        self.store: SwarmStore | None = None
        self.run_id = ""

    async def run(self, prd: PRD) -> None:
        metadata = self.root / "execution.json"
        self.run_id = (
            json.loads(metadata.read_text())["run_id"]
            if self.cfg.ralph_resume and metadata.exists() else uuid.uuid4().hex[:12]
        )
        save_checkpoint(metadata, {"run_id": self.run_id})
        self.passes.mkdir(parents=True, exist_ok=True)
        try:
            if self.cfg.swarm_size > 1:
                self.runtime = SwarmRuntime(
                    self.orch, self.driver.project_ctx, store_path=self.database
                )
                self.orch._swarm_runtime = self.runtime
                self.store = self.runtime.store
            else:
                self.store = SwarmStore(self.database)
            if self.store:
                self.store.release_claims()
            # Recovery finishes an interrupted wave before allocating new iterations.
            for path in sorted(self.passes.glob("*.json")):
                checkpoint = json.loads(path.read_text())
                if checkpoint["phase"] != "snapshotted":
                    prd = await self._finish(path, checkpoint, recovering=True)
            last = max(
                [state.last_iteration_index(self.cwd)]
                + [int(p.stem) for p in self.passes.glob("*.json")]
            ) if self.cfg.ralph_resume else 0
            total = last + self.cfg.ralph_iterations
            for iteration in range(last + 1, total + 1):
                prd = load_prd(state.prd_path(self.cwd)) or prd
                prd.validate_graph()
                if self.store:
                    self._prepare_dossiers(prd)
                    self.store.sync_prd(prd)
                    save_prd(state.prd_path(self.cwd), prd)
                if prd.all_done():
                    break
                stalled = self._stalled_tasks(prd)
                for task in prd.incomplete():
                    if task.id in stalled and not task.note.startswith("Stalled"):
                        task.note = "Stalled after three passes without new evidence. " + task.note
                save_prd(state.prd_path(self.cwd), prd)
                selected = prd.ready(self.cfg.swarm_size, exclude=stalled)
                if not selected:
                    await self.driver._banner(
                        "blocked", last,
                        "No runnable PRD tasks: unresolved dependencies or repeated passes "
                        "without new evidence. Pending tasks: "
                        + ", ".join(f"{t.id}: {t.note or 'blocked'}" for t in prd.incomplete()),
                        total=total,
                    )
                    break
                await self.driver._banner(
                    "iteration", iteration,
                    "Working PRD tasks: " + ", ".join(f"{t.id} — {t.title}" for t in selected),
                    total=total,
                )
                path = self.passes / f"{iteration:06d}.json"
                checkpoint = {
                    "version": 1, "run_id": self.run_id, "iteration": iteration,
                    "phase": "executing", "prd": prd.model_dump(),
                    "task_ids": [t.id for t in selected], "verdicts": {},
                }
                save_checkpoint(path, checkpoint)
                context = self._context(iteration, selected)
                if self.runtime:
                    result = await self.runtime.run_ralph_pass(iteration, selected, context)
                else:
                    # A swarm run can be resumed with size one, using the original executor.
                    task = selected[0]
                    focused = PRD(goal=prd.goal, tasks=[task])
                    self.store.start_task(iteration, task.id, "orchestrator")
                    summary = await self.orch._run_orchestrated_pass(
                        seed_messages=[self.driver._iteration_seed(
                            iteration, focused, read_progress(state.progress_path(self.cwd))
                        )], max_turns=self.cfg.max_turns,
                        session_label=f"ralph_{self.run_id}_iteration_{iteration}",
                    )
                    append_evidence(
                        state.dossier_path(self.cwd, task.id), iteration=iteration,
                        summary=summary, memory_notes=self.driver._orchestrator_memory_notes(),
                        evidence_key=f"{self.run_id}:{iteration}:single",
                    )
                    result = RalphPassResult(
                        iteration, [RalphTaskOutcome(task.id, "orchestrator", summary=summary)], summary
                    )
                checkpoint["result"] = asdict(result)
                checkpoint["phase"] = "reviewing"
                save_checkpoint(path, checkpoint)
                prd = await self._finish(path, checkpoint)
                last = iteration
                if result.interrupted:
                    await self.driver._banner(
                        "interrupted", iteration,
                        "Pass interrupted; partial evidence saved. Resume to continue pending tasks.",
                        total=total,
                    )
                    break
            await self.driver._final_report(last, attempts=self._attempts(), prd=prd)
        finally:
            if self.runtime:
                # Stop the live projection before its SQLite connection closes.
                await self.runtime.close()
                self.orch._swarm_runtime = None
            elif self.store:
                self.store.close()
            if self.orch.subagents is not None:
                await self.orch.subagents.cancel_all()
            await self.orch._close_tool_sessions()

    def _context(self, iteration: int, selected: list) -> str:
        sections = [f"RALPH EXECUTION: iteration {iteration}", self.driver._findings_context()]
        for task in selected:
            sections.append(
                f"## Task {task.id}: {task.title}\nReview gap: {task.note or '(none)'}\n"
                + read_dossier(state.dossier_path(self.cwd, task.id), max_chars=6000)
            )
        return "\n\n".join(sections)

    async def _finish(self, path, checkpoint, *, recovering=False) -> PRD:
        iteration = checkpoint["iteration"]
        if checkpoint["phase"] == "executing":
            started = self.store.started_tasks(iteration) if self.store else set()
            checkpoint["result"] = asdict(RalphPassResult(
                iteration,
                [RalphTaskOutcome(tid, "interrupted", summary="Interrupted before pass commit.",
                                  interrupted=True, attempted=tid in started)
                 for tid in checkpoint["task_ids"]],
                "Recovered partial work from an interrupted pass.", interrupted=True,
            ))
            checkpoint["phase"] = "reviewing"
            save_checkpoint(path, checkpoint)
        result = checkpoint["result"]
        prd = PRD(**checkpoint["prd"])
        if checkpoint["phase"] == "reviewing":
            # A yielded python call/listener can outlive its peer's final. Stop
            # those writers before the judge inspects the supposedly finished work.
            if self.orch.subagents is not None:
                await self.orch.subagents.cancel_all()
            await self.orch._close_tool_sessions(strict=True)
            await self.driver._banner("reviewing", iteration, "Reviewing task evidence independently.")
            for outcome in result["outcomes"]:
                task = prd.by_id(outcome["task_id"])
                evidence = self.store.task_evidence(task.id) if self.store else []
                # Preserve provenance and concrete tool observations, not just peer prose.
                existing_path = state.dossier_path(self.cwd, task.id)
                existing = existing_path.read_text() if existing_path.exists() else ""
                notes = "\n\n".join(
                    f"[{e['evidence_id']}] {e['producer_id']} / {e['kind']}\n{e['content']}"
                    for e in evidence
                    if e["kind"] != "attempt_started" and f"[{e['evidence_id']}]" not in existing
                )
                append_evidence(
                    state.dossier_path(self.cwd, task.id), iteration=iteration,
                    summary=outcome["summary"], memory_notes=notes,
                    evidence_key=f"{checkpoint['run_id']}:{iteration}:{task.id}",
                )
                if task.id in checkpoint["verdicts"]:
                    continue
                verdict = {"task_id": task.id, "completed": False,
                           "reason": "Pass interrupted; continue from saved evidence."}
                if not outcome["interrupted"]:
                    try:
                        reviewed = await self.driver._judge_completion(
                            iteration, PRD(goal=prd.goal, tasks=[task]),
                            read_progress(state.progress_path(self.cwd)), outcome["summary"],
                            session_suffix=task.id,
                        )
                        matches = [v for v in reviewed if v.task_id == task.id]
                        if len(matches) == 1:
                            verdict = matches[0].model_dump()
                        else:
                            verdict["reason"] = "Missing or ambiguous completion verdict; review again."
                    except Exception as exc:  # noqa: BLE001 - a judge failure keeps work pending
                        verdict["reason"] = f"Completion review failed: {type(exc).__name__}: {exc}"
                        self.orch.audit.write("ralph_review_error", task_id=task.id, error=str(exc))
                checkpoint["verdicts"][task.id] = verdict
                save_checkpoint(path, checkpoint)
            for outcome in result["outcomes"]:
                task = prd.by_id(outcome["task_id"])
                verdict = checkpoint["verdicts"][task.id]
                task.passes += int(outcome.get("attempted", True))
                task.status = "completed" if verdict["completed"] else "pending"
                task.note = verdict["reason"]
            checkpoint["committed_prd"] = prd.model_dump()
            checkpoint["phase"] = "committed"
            save_checkpoint(path, checkpoint)
        # Reapply the same committed values after a crash rather than incrementing again.
        prd = PRD(**checkpoint["committed_prd"])
        current = load_prd(state.prd_path(self.cwd))
        if current and self._definitions(current) != self._definitions(prd):
            raise ValueError("PRD changed during an unfinished pass; restore its definition to resume")
        save_prd(state.prd_path(self.cwd), prd)
        if self.store:
            self.store.sync_prd(prd)
        append_iteration(
            state.progress_path(self.cwd), iteration=iteration, summary=result["summary"],
            confirmed_titles=[r.finding.title for r in self.orch.findings_store.all_records("confirmed")],
            task_notes=[f"{v['task_id']} [{'completed' if v['completed'] else 'pending'}]: {v['reason']}"
                        for v in checkpoint["verdicts"].values()],
            checkpoint_id=f"{checkpoint['run_id']}:{iteration}",
        )
        if self.orch.subagents is not None:
            await self.orch.subagents.cancel_all()
        await self.orch._close_tool_sessions(strict=True)
        dest = state.backup_and_reset(self.cwd, iteration, preserve_snapshot=recovering)
        if self.store:
            self.store.backup(dest / "swarm" / "state.sqlite3")
        reset_llm_loggers()
        checkpoint["phase"] = "snapshotted"
        save_checkpoint(path, checkpoint)
        self.orch.audit.write(
            "ralph_iteration_done", iteration=iteration, backup=str(dest),
            completed=[v["task_id"] for v in checkpoint["verdicts"].values() if v["completed"]],
        )
        return prd

    @staticmethod
    def _definitions(prd: PRD) -> list[dict]:
        return [t.model_dump(exclude={"status", "note", "passes"}) for t in prd.tasks]

    def _attempts(self) -> list:
        return [SimpleNamespace(**a) for a in self.store.attempts()] if self.store else []

    def _stalled_tasks(self, prd: PRD) -> set[str]:
        histories: dict[str, list[str]] = {}
        definitions = prd.definition_hashes()
        for path in sorted(self.passes.glob("*.json")):
            checkpoint = json.loads(path.read_text())
            prior = PRD(**checkpoint["prd"])
            previous_definitions = prior.definition_hashes()
            for outcome in checkpoint.get("result", {}).get("outcomes", []):
                task = prd.by_id(outcome["task_id"])
                original = prior.by_id(outcome["task_id"])
                if task is None or original is None or definitions[task.id] != previous_definitions[task.id]:
                    continue
                ids = outcome.get("evidence_ids", [])
                # Evidence IDs are content-addressed: unchanged observations keep the
                # same set even when the peer paraphrases its closing summary.
                fingerprint = outcome.get("evidence_fingerprint") or hashlib.sha256(
                    json.dumps(sorted(ids)).encode()
                ).hexdigest()
                histories.setdefault(outcome["task_id"], []).append(fingerprint)
        return {tid for tid, values in histories.items()
                if len(values) >= 3 and len(set(values[-3:])) == 1}

    def _prepare_dossiers(self, prd: PRD) -> None:
        hashes = prd.definition_hashes()
        known = self.store.task_definitions()
        for task in prd.tasks:
            path = state.dossier_path(self.cwd, task.id)
            text = path.read_text() if path.exists() else ""
            marker = f"<!-- task-definition:{hashes[task.id]} -->\n"
            invalidated = task.id in known and known[task.id] != hashes[task.id]
            if invalidated:
                task.status, task.passes = "pending", 0
                task.note = "Task definition or prerequisite changed; verify coverage again."
            if text.startswith(marker):
                continue
            changed = text.startswith("<!-- task-definition:") or (
                invalidated
            )
            if changed and text:
                archive = state.logs_dir(self.cwd) / "revised_tasks" / f"{uuid.uuid4().hex}_{path.name}"
                atomic_write(archive, text)
                text = ""
            atomic_write(path, marker + text)
        # Commit invalidation before replacing SQLite's old definition hashes.
        # Otherwise a crash between DB sync and PRD save could retain stale
        # completed flags while losing the information needed to invalidate them.
        save_prd(state.prd_path(self.cwd), prd)


def archive_execution(cwd) -> None:
    """A new plan/run must never adopt a previous swarm's ownership or mailboxes."""
    root = state.ralph_dir(cwd)
    for name in ("swarm", "passes", "execution.json"):
        path = root / name
        if path.exists():
            dest = state.logs_dir(cwd) / f"previous_{uuid.uuid4().hex[:12]}_{name}"
            shutil.move(str(path), str(dest))
    snapshots = list(state.logs_dir(cwd).glob(".pentest_*"))
    if snapshots:
        archive = state.logs_dir(cwd) / f"previous_snapshots_{uuid.uuid4().hex[:12]}"
        archive.mkdir()
        for path in snapshots:
            shutil.move(str(path), str(archive / path.name))
