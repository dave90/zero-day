"""Fixed-size live peer swarm over one engagement service owner."""
from __future__ import annotations

import asyncio
import json
import hashlib
import uuid
import time
from dataclasses import asdict, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from zero.findings.report import write_report
from zero.swarm.models import RalphPassResult, RalphTaskOutcome, WorkerIdentity
from zero.orchestrator.rate_limit import RateLimiter
from zero.swarm.store import SwarmStore
from zero.swarm.summarizer import SwarmSummarizer, deterministic_summary
from zero.swarm.worker import SwarmWorker
from zero.ui.events import (
    AgentTextDelta,
    AgentTextEnd,
    GoalBanner,
    SessionSummary,
    Status,
    SwarmPhase,
    RuntimeState,
)

if TYPE_CHECKING:
    from zero.orchestrator.orchestrator import Orchestrator


_LANES = (
    "surface mapping and exposure discovery",
    "authentication and access control",
    "server-side injection and request handling",
    "client-side and business-logic abuse",
)


class SwarmRuntime:
    """Deterministic lifecycle coordinator; offensive decisions stay in peer loops."""

    def __init__(
        self, services: "Orchestrator", project_context: str | None,
        *, store_path: Path | None = None,
    ) -> None:
        self.services = services
        self.project_context = project_context
        # Existing focused-child runners read this engagement context from their
        # shared service owner. There is still only one container/router/store.
        self.services._project_ctx = project_context
        self.size = services.cfg.swarm_size
        self.store = SwarmStore(
            store_path or services.cfg.cwd / ".pentest" / "swarm" / "state.sqlite3"
        )
        self.ralph_mode = store_path is not None and services.cfg.ralph
        self.assignments: dict[str, dict] = {}
        self.actor_assignments: dict[str, dict] = {}
        self.iteration = 0
        self.shared_limiter = RateLimiter(default_rate=services.cfg.rate_limit)
        self._closed = False
        self._cycle_interrupted = False
        self.identities: list[WorkerIdentity] = []
        self.lanes: dict[str, str] = {}
        self.workers: list[SwarmWorker] = []
        self._tasks: set[asyncio.Task] = set()
        self._event = asyncio.Event()
        self._stopping = False
        self._cycle_count = 0
        self._current_cycle_id = ""
        self._phase = "idle"
        for index in range(1, self.size + 1):
            worker_id = f"worker-{index}"
            lane = _LANES[(index - 1) % len(_LANES)]
            identity = WorkerIdentity(
                engagement_id=self.store.engagement_id,
                swarm_id=self.store.swarm_id,
                worker_id=worker_id,
                name=f"zero-{index}",
            )
            self.identities.append(identity)
            self.lanes[worker_id] = lane
            self.store.register_worker(
                worker_id, identity.actor_id, identity.name,
                generation=identity.generation, lane=lane,
            )
        self.store.retire_workers_except(identity.worker_id for identity in self.identities)

    def _backend_for(self, identity: WorkerIdentity):
        factory = getattr(self.services, "_swarm_backend_factory", None)
        return factory(identity) if factory is not None else self.services._build_backend()

    def signal_event(self) -> None:
        self._event.set()

    async def await_event(self, timeout: float) -> None:
        try:
            await asyncio.wait_for(self._event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            return
        finally:
            self._event.clear()

    async def run(self) -> None:
        """Process the CLI goal and subsequent user messages one FIFO cycle at a time."""
        goal = self.services.cfg.goal
        while not self._stopping:
            if not goal:
                goal = await self.services.user_queue.get()
                self.services.adopt_user_run(goal)
            await self.run_cycle(goal)
            goal = None

    async def run_cycle(self, goal: str) -> str:
        self._cycle_interrupted = False
        await self.services._emit(RuntimeState(lifecycle="active", activity="thinking"))
        initial_cycle = self._cycle_count == 0 and not self.ralph_mode
        identities = [
            ident for ident in self.identities
            if not self.ralph_mode or ident.worker_id in self.assignments
        ]
        findings_before = self._findings_fingerprint()
        cycle_id = self.store.start_cycle(goal, [i.worker_id for i in identities])
        self._current_cycle_id = cycle_id
        self._phase = "working" if self.ralph_mode else (
            "bootstrap" if initial_cycle else "follow-up"
        )
        await self.services._emit(GoalBanner(text=goal))
        self.workers = [
            SwarmWorker(
                self,
                ident,
                self._backend_for(ident),
                bootstrap_required=initial_cycle,
            )
            for ident in identities
        ]
        await self.services._emit(Status(turn=0, mode="ralph" if self.ralph_mode else "swarm"))
        await self.services._emit(SwarmPhase(
            phase=self._phase,
            size=self.size,
            text=(
                "Peers are negotiating ownership before target testing.\n"
                "Live coordination: /agents · /work · /messages · /groups"
                if initial_cycle else (
                    "Peers are executing approved PRD tasks and sharing evidence."
                    if self.ralph_mode else
                    "All peers are reviewing the new operator message against shared state."
                )
            ),
        ))
        tasks = {
            asyncio.create_task(worker.run(goal, cycle_id), name=f"swarm-{worker.identity.worker_id}"):
            worker for worker in self.workers
        }
        self._tasks.update(tasks)
        deadline = asyncio.get_running_loop().time() + self.services.cfg.ralph_pass_timeout_seconds
        try:
            gathering = asyncio.gather(*tasks, return_exceptions=True)
            if self.ralph_mode:
                try:
                    results = await asyncio.wait_for(
                        asyncio.shield(gathering), self.services.cfg.ralph_pass_timeout_seconds
                    )
                except asyncio.TimeoutError:
                    self.cancel_turns()
                    results = await gathering
                    self.services.audit.write("ralph_swarm_pass_timeout", iteration=self.iteration)
            else:
                results = await gathering
        except asyncio.CancelledError:
            self.cancel_turns()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        finally:
            self._tasks.difference_update(tasks)
        for worker, result in zip(self.workers, results):
            worker._finished = True
            if isinstance(result, BaseException):
                self.services.audit.write(
                    "swarm_worker_error", worker_id=worker.identity.worker_id,
                    error=f"{type(result).__name__}: {result}",
                )
                cycle = self.store.cycle(cycle_id)
                if not any(c["worker_id"] == worker.identity.worker_id for c in cycle["contributions"]):
                    self.store.contribute(
                        cycle_id, worker.identity.worker_id,
                        f"worker failed: {type(result).__name__}: {result}", status="unavailable",
                    )

        self._phase = "consolidating"
        cycle = self.store.cycle(cycle_id)
        expected = set(cycle["expected_workers"])
        contributed = {c["worker_id"] for c in cycle["contributions"]}
        await self.services._emit(SwarmPhase(
            phase="consolidating",
            size=self.size,
            text=f"Collected {len(contributed)}/{len(expected)} peer contributions; producing one response.",
        ))
        snapshot = {
            "cycle_id": cycle_id,
            "user_message": goal,
            "contributions": cycle["contributions"],
            "missing_workers": sorted(expected - contributed),
            "findings": {
                verdict: [
                    record.model_dump(mode="json")
                    for record in self.services.findings_store.all_records(verdict)
                ]
                for verdict in ("confirmed", "rejected", "pending")
            },
            "unresolved_work": [
                w for w in self.store.list_work()
                if w["state"] not in {"completed", "failed", "cancelled"}
            ],
            "candidates": self.store.candidates(),
        }
        if self.ralph_mode:
            remaining = deadline - asyncio.get_running_loop().time()
            try:
                summary = await asyncio.wait_for(self._summarize(snapshot), max(0.01, remaining))
            except asyncio.TimeoutError:
                summary = deterministic_summary(snapshot)
        else:
            summary = await self._summarize(snapshot)
        self.store.complete_cycle(cycle_id, summary)
        findings_changed = self._findings_fingerprint() != findings_before
        if not self.ralph_mode and (initial_cycle or findings_changed):
            await self._write_report()
        elif not self.ralph_mode:
            self.services.audit.write(
                "swarm_followup_response", cycle_id=cycle_id, report_unchanged=True
            )
        await self.services._emit(AgentTextDelta(text=f"\n{summary}\n"))
        await self.services._emit(AgentTextEnd())
        self._phase = "ready"
        if not self.ralph_mode:
            await self.services._emit(RuntimeState(lifecycle="idle", activity="idle"))
            await self.services._emit(Status(turn=0, mode="swarm"))
        self._cycle_count += 1
        return summary

    async def run_ralph_pass(self, iteration: int, tasks: list, context: str) -> RalphPassResult:
        """One finite execution wave. PRD completion belongs to the caller's judge."""
        self.iteration = iteration
        self.assignments = {}
        self.actor_assignments = {}
        work = {row["prd_task_id"]: row for row in self.store.list_work()
                if row["kind"] == "prd_task" and row["state"] != "cancelled"}
        generation = time.time_ns()
        self.identities = [replace(i, generation=generation) for i in self.identities]
        for identity, task in zip(self.identities, tasks):
            self.store.register_worker(
                identity.worker_id, identity.actor_id, identity.name,
                generation=generation, lane=f"PRD task {task.id}: {task.title}",
            )
            self.lanes[identity.worker_id] = f"PRD task {task.id}: {task.title}"
            work_id = work[task.id]["work_id"]
            claim = self.store.claim_work(identity.worker_id, work_id)
            if claim is None:
                continue
            self.assignments[identity.worker_id] = {
                "task": task.model_dump(), "work_id": work_id,
                "lease_token": claim.lease_token,
            }
            self.actor_assignments[identity.actor_id] = self.assignments[identity.worker_id]
        self.store.retire_workers_except(self.assignments)
        summary = await self.run_cycle(context)
        cycle = self.store.cycle(self._current_cycle_id)
        outcomes = []
        for worker in self.workers:
            assignment = self.assignments[worker.identity.worker_id]
            task_id = assignment["task"]["id"]
            contribution = next(
                (c for c in cycle["contributions"] if c["worker_id"] == worker.identity.worker_id),
                {"body": "peer unavailable", "status": "unavailable"},
            )
            evidence = self.store.task_evidence(task_id)
            observations = set()
            for record in evidence:
                if record["kind"] in {"contribution", "memory", "attempt_started"}:
                    continue
                content = record["content"]
                if record["kind"] == "child_result":
                    try:
                        child = json.loads(content)
                    except json.JSONDecodeError:
                        pass  # a large result may have been truncated for storage
                    else:
                        for field in ("subagent_id", "turns", "duration"):
                            child.pop(field, None)
                        content = json.dumps(child, sort_keys=True)
                observations.add(content)
            finding_ids = self.store.task_findings(task_id)
            outcomes.append(RalphTaskOutcome(
                task_id=task_id, worker_id=worker.identity.worker_id,
                summary=contribution["body"], evidence_ids=[
                    e["evidence_id"] for e in evidence
                    if e["kind"] not in {"contribution", "memory", "attempt_started"}
                ],
                finding_ids=sorted(finding_ids),
                interrupted=contribution["status"] != "complete",
                evidence_fingerprint=hashlib.sha256(
                    json.dumps(sorted(observations)).encode()
                ).hexdigest(),
            ))
            for attempt in worker.subagents.attempts:
                self.store.record_attempt(task_id, iteration, asdict(attempt))
        self.store.release_claims()
        self._phase = "reviewing"
        await self.services._emit(Status(turn=0, mode="ralph"))
        return RalphPassResult(
            iteration, outcomes, summary, interrupted=self._cycle_interrupted
        )

    def record_tool_result(self, actor_id: str, tool: str, args: dict, result) -> None:
        assignment = self.actor_assignments.get(actor_id)
        if assignment is None or tool in {
            "memory_read", "memory_write", "todo_read", "todo_write"
        }:
            return
        content = json.dumps({
            "tool": tool, "args": {k: v for k, v in args.items() if k != "session_id"},
            "ok": result.ok, "output": result.output,
        }, default=str)
        self.store.publish_evidence(
            actor_id, kind="tool_result", target=assignment["task"]["id"],
            summary=f"{actor_id}: {tool}", content=content[:100_000],
            work_id=assignment["work_id"],
        )

    def ui_snapshot(self) -> dict[str, int | str]:
        """Small live projection for the toolbar; authoritative data stays in SQLite."""
        workers = self.store.workers()
        work = self.store.list_work()
        contributions = []
        if self._current_cycle_id:
            contributions = self.store.cycle(self._current_cycle_id)["contributions"]
        bootstrapped = sum(worker._bootstrap_complete for worker in self.workers)
        phase = self._phase
        if phase == "bootstrap" and self.workers and bootstrapped == self.size:
            phase = "working"
        return {
            "phase": phase,
            "size": self.size,
            "active": sum(worker["state"] == "working" for worker in workers),
            "bootstrapped": bootstrapped,
            "contributions": len(contributions),
            "messages": len(self.store.messages(limit=10_000)),
            "work_total": len(work),
            "work_done": sum(
                item["state"] in {"completed", "failed", "cancelled"} for item in work
            ),
        }

    def _findings_fingerprint(self) -> str:
        return json.dumps(self.services.findings_store.index(), sort_keys=True)

    async def _summarize(self, snapshot: dict[str, Any]) -> str:
        factory = getattr(self.services, "_swarm_summarizer_backend_factory", None)
        try:
            backend = factory() if factory is not None else self.services._build_backend()
            summarizer = SwarmSummarizer(
                backend,
                session=self.services._make_session(
                    f"swarm-{self.store.swarm_id}__summarizer-{uuid.uuid4().hex[:6]}"
                ),
            )
            summary = await summarizer.summarize(snapshot)
            if summary:
                return summary
        except Exception as exc:  # noqa: BLE001 - contributions remain authoritative
            self.services.audit.write(
                "swarm_summarizer_error", error=f"{type(exc).__name__}: {exc}"
            )
        return deterministic_summary(snapshot)

    async def _write_report(self) -> str:
        attempts = [attempt for worker in self.workers for attempt in worker.subagents.attempts]
        path = write_report(
            self.services.findings_store,
            self.services.cfg.cwd / ".pentest" / "report.md",
            attempts=attempts,
        )
        def summary_rows(verdict: str) -> list[dict[str, Any]]:
            rows = []
            for record in self.services.findings_store.all_records(verdict):
                validation = record.validation
                rows.append({
                    "id": record.id,
                    "title": record.finding.title,
                    "cvss_score": validation.cvss40_score if validation else 0.0,
                    "file_path": self.services._find_record_path(record.id, verdict),
                })
            return rows

        # SessionSummary is a compact UI projection, unlike the nested record
        # documents passed to the narrative summarizer above. Keeping that contract
        # aligned with legacy mode avoids '(untitled)' / CVSS 0.0 report cards.
        confirmed = summary_rows("confirmed")
        rejected = summary_rows("rejected")
        pending = summary_rows("pending")
        await self.services._emit(SessionSummary(
            confirmed=confirmed, rejected=rejected, pending=pending,
            findings_dir=str(self.services.findings_store.root),
            audit_path=str(self.services.audit.path), report_path=str(path),
            turns=sum(getattr(w.loop, "turn", 0) for w in self.workers),
        ))
        self.services.audit.write("swarm_report", report_path=str(path), workers=self.size)
        return str(path)

    def cancel_turns(self) -> bool:
        active = False
        for task in list(self._tasks):
            if not task.done():
                task.cancel()
                active = True
        if active:
            self._cycle_interrupted = True
        return active

    def respond_now(self) -> bool:
        """Freeze available contributions by making active peers explicitly unavailable."""
        return self.cancel_turns()

    def inspection_lines(self, view: str) -> list[str]:
        if view == "agents":
            return [
                f"{w['name']} ({w['worker_id']})  {w['state']}  lane: {w['lane']}"
                for w in self.store.workers()
            ] or ["(no swarm workers)"]
        if view == "messages":
            return [
                f"#{m['sequence']} {m['sender_name']} → {m['addressing']}: {m['body']}"
                for m in reversed(self.store.messages())
            ] or ["(no swarm messages)"]
        if view == "groups":
            return [
                f"{g['group_id']} {g['name']} [{g['state']}] members={','.join(g['members'])}"
                for g in self.store.groups()
            ] or ["(no swarm groups)"]
        if view == "work":
            return [
                f"{w['work_id']} [{w['state']}] {w['title']} @ {w['target']}"
                for w in self.store.list_work()
            ] or ["(no shared work)"]
        if view == "history":
            return [
                f"#{e['sequence']} {e['kind']} {e['actor_id'] or ''}".rstrip()
                for e in self.store.events()
            ] or ["(no swarm history)"]
        return [f"unknown swarm view {view!r}"]

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stopping = True
        self.cancel_turns()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        self.store.close()
