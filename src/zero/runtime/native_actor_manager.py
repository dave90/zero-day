"""Host-owned candidate pool of isolated native Codex actor sessions.

This composes one reviewed Kali supervisor per actor. It does not dispatch
pentesters, choose finding validators, or run an orchestrator control loop.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import os
import shutil
import stat
import time
import uuid
from dataclasses import dataclass, field
from contextlib import contextmanager
from pathlib import Path
from typing import Awaitable, Callable, Iterator, Literal, Mapping

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import NativeLayout, _validate_layout
from zero.findings.schema import FindingRecord, Validation
from zero.findings.store import FindingsStore
from zero.runtime.frozen_scope import (
    FrozenScope, Origin, ScopeError, freeze_pentest_md, parse_scope,
)
from zero.runtime.command_review import CommandValidatorAgent, OperatorAnswer, OperatorReview
from zero.runtime.finding_projector import FindingProjection, NativeFindingProjector
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor
from zero.runtime.native_control import ControlHandler, NativeControlStore
from zero.runtime.native_supervisor import NativeSessionError, NativeSessionTimeout
from zero.runtime.protocol import HostCommand, HostEvent, ProtocolError, _identifier


ActorRole = Literal["lead", "pentester", "finding_validator", "swarm_worker",
                    "task_reviewer", "plan_reviewer"]
_BASE_ROLES = frozenset({"lead", "pentester", "finding_validator"})
_ROLES = _BASE_ROLES | {"swarm_worker", "task_reviewer", "plan_reviewer"}
_INVESTIGATORS = frozenset({"lead", "pentester", "swarm_worker"})
SupervisorFactory = Callable[..., NativeCodexSessionSupervisor]


class NativeActorManagerError(NativeSessionError):
    """An actor identity, capacity, budget, or pool lifecycle check failed."""


@dataclass(frozen=True, slots=True)
class NativeActorHandle:
    actor_id: str
    role: ActorRole
    session_id: str
    run_id: str
    scope_digest: str
    work_dir: Path
    evidence_dir: Path
    container_name: str


@dataclass(slots=True)
class _ActorState:
    handle: NativeActorHandle
    supervisor: NativeCodexSessionSupervisor
    status: Literal["starting", "running", "failed", "closed"] = "starting"
    started_at: float | None = None
    started_monotonic: float | None = None
    finished_at: float | None = None
    elapsed_seconds: float = 0.0
    active_since: float | None = None
    pause_depth: int = 0
    timer_changed: asyncio.Event = field(default_factory=asyncio.Event)
    expiry_task: asyncio.Task | None = None
    expired: asyncio.Event = field(default_factory=asyncio.Event)
    active_turn: str | None = None
    cancelled_turns: set[str] = field(default_factory=set)
    timed_out_turns: dict[str, int] = field(default_factory=dict)
    turn_commands: dict[str, str] = field(default_factory=dict)
    completed_turns: set[str] = field(default_factory=set)
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    turn_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    wait_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    close_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class NativeActorManager:
    """Bounded actor pool sharing one frozen scope and independent reviewer.

    The caller owns the Command Validator session and RuntimeJournal lifecycle.
    Finding validators are ordinary native actors with their own container and
    budget; they never reuse the Command Validator's model session.
    """

    def __init__(
        self, journal: RuntimeJournal, engagement_dir: Path, run_root: Path, *,
        image: str, run_id: str, reviewer: CommandValidatorAgent,
        auth_source: Path, target_routes: Mapping[Origin, GatewayEndpoint],
        provider_routes: Mapping[Origin, GatewayEndpoint] | None = None,
        max_concurrent: int, timeouts: Mapping[ActorRole, float | None] | None = None,
        max_total_actors: int = 0,
        prior_actors: int = 0,
        supervisor_factory: SupervisorFactory = NativeCodexSessionSupervisor,
        codex_binary: str = "codex",
        operator: OperatorReview | None = None,
        model: str | None = None,
        cyber_access_program: Literal["daybreakBlue"] | None = None,
        input_dir: Path | None = None,
        codebase_dir: Path | None = None,
        prior_findings_dir: Path | None = None,
        frozen_scope: FrozenScope | None = None,
        operator_question: Callable[[str, dict], Awaitable[dict]] | None = None,
    ) -> None:
        try:
            _identifier(run_id, "run_id")
        except ProtocolError as exc:
            raise ValueError("invalid native run ID") from exc
        if type(max_concurrent) is not int or max_concurrent < 1:
            raise ValueError("max_concurrent must be positive")
        if type(max_total_actors) is not int or max_total_actors < 0:
            raise ValueError("max_total_actors must be nonnegative")
        if type(prior_actors) is not int or prior_actors < 0:
            raise ValueError("prior_actors must be nonnegative")
        if timeouts is not None and (not set(timeouts) <= _ROLES or any(
            value is not None and (type(value) not in {int, float}
                                   or not math.isfinite(value) or value <= 0)
            for value in timeouts.values()
        )):
            raise ValueError("actor timeouts must be positive finite seconds or unset")
        engagement_dir = engagement_dir.resolve(strict=True)
        run_root = run_root.resolve()
        if (not engagement_dir.is_dir() or run_root.exists()
                or run_root == engagement_dir or run_root in engagement_dir.parents
                or engagement_dir in run_root.parents):
            raise ScopeError("native manager root must be fresh and disjoint from engagement")
        if journal.path.resolve().is_relative_to(run_root):
            raise ValueError("host journal must be outside the native manager root")
        run_root.mkdir(mode=0o700, parents=True)
        if stat.S_IMODE(run_root.stat().st_mode) != 0o700:
            raise ScopeError("native manager root must be private")
        if frozen_scope is None:
            self.scope = freeze_pentest_md(engagement_dir, run_root / "scope")
        else:
            source = frozen_scope.snapshot_path
            if (source.is_symlink() or not source.is_file()
                    or source.resolve().is_relative_to(engagement_dir)
                    or source.resolve().is_relative_to(run_root)):
                raise ScopeError("frozen scope source must be a host-owned snapshot")
            raw = source.read_bytes()
            if (hashlib.sha256(raw).hexdigest() != frozen_scope.digest
                    or raw.decode("utf-8") != frozen_scope.text
                    or parse_scope(frozen_scope.text) != frozen_scope.policy):
                raise ScopeError("frozen scope source changed")
            snapshot_dir = run_root / "scope"
            snapshot_dir.mkdir(mode=0o700)
            snapshot = snapshot_dir / f"{frozen_scope.digest}.md"
            fd = os.open(snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            self.scope = FrozenScope(frozen_scope.text, frozen_scope.digest,
                                     frozen_scope.policy, snapshot)
        if reviewer.scope.digest != self.scope.digest:
            raise ValueError("Command Validator must use the frozen manager scope")
        self.engagement_dir = engagement_dir
        self.run_root = run_root
        self.journal = journal
        self.image = image
        self.run_id = run_id
        self.reviewer = reviewer
        self.auth_source = auth_source
        self.target_routes = dict(target_routes)
        self.provider_routes = dict(provider_routes or {})
        self.max_concurrent = max_concurrent
        self.max_total_actors = max_total_actors
        self.timeouts = {role: (timeouts or {}).get(role) for role in _ROLES}
        self.supervisor_factory = supervisor_factory
        self.codex_binary = codex_binary
        self.model = model
        self.cyber_access_program = cyber_access_program
        self.input_dir = input_dir
        self.codebase_dir = codebase_dir
        self.prior_findings_dir = prior_findings_dir
        self.operator = operator
        self._findings_store: FindingsStore | None = None
        self._actors: dict[str, _ActorState] = {}
        self._total_actors = prior_actors
        self._closing = False
        self._control_store = NativeControlStore(journal, run_id=run_id,
                                                artifact_root=run_root / "custom-tools")
        self.reviewer.custom_artifact_resolver = self._control_store.artifacts.referenced
        self._operator_question = operator_question
        self._control_handler: ControlHandler = self._default_control
        self._dedicated_lead = False
        self._lock = asyncio.Lock()
        (run_root / "actors").mkdir(mode=0o700)

    @property
    def active_count(self) -> int:
        return sum(actor.status != "closed" for actor in self._actors.values())

    @property
    def control_store(self) -> NativeControlStore:
        return self._control_store

    async def _default_control(self, actor_id: str, tool: str, arguments: dict,
                               request_id: str, *, turn_id: str | None = None) -> dict:
        actor = self.actor(actor_id)
        if tool == "ask_user":
            if self._operator_question is None:
                return {"status": "unavailable", "reason": "operator questions unavailable"}
            with self.pause_orchestrator_timer(actor_id):
                return await self._operator_question(actor_id, arguments)
        if tool == "submit_worker_report" and (
            turn_id is None or turn_id != self.active_turn_id(actor_id)
        ):
            return {"error": "worker report requires its current host-bound turn"}
        return await self._control_store.call(actor_id, actor.role, tool, arguments,
                                              turn_id=turn_id)

    def active_turn_id(self, actor_id: str) -> str | None:
        state = self._state(actor_id)
        if state.status != "running" or state.active_turn in state.cancelled_turns:
            return None
        return state.active_turn

    async def _review_operator(self, proposal, verdict) -> OperatorAnswer:
        with self.pause_orchestrator_timer(proposal.actor_id):
            return await self.operator(proposal, verdict)

    def set_control_handler(self, handler: ControlHandler) -> None:
        """Install the host control boundary before any actor can issue requests."""
        if self._actors:
            raise NativeActorManagerError("control handler must be set before actors start")
        self._control_handler = handler

    def reserve_lead_capacity(self) -> None:
        """Keep one persistent lead outside the checked child concurrency limit."""
        if self._actors:
            raise NativeActorManagerError("lead capacity must be reserved before actors start")
        self._dedicated_lead = True

    def actor(self, actor_id: str) -> NativeActorHandle:
        return self._state(actor_id).handle

    def is_actor_closed(self, actor_id: str) -> bool:
        """A finished orchestration task alone cannot prove container cleanup."""
        return self._state(actor_id).status == "closed"

    def planned_session_id(self, actor_id: str) -> str:
        """Identify an actor's journal stream before its container starts."""
        try:
            _identifier(actor_id, "actor_id")
        except ProtocolError as exc:
            raise NativeActorManagerError("invalid native actor ID") from exc
        return "native-" + hashlib.sha256(
            f"{self.run_id}:{actor_id}".encode(),
        ).hexdigest()[:24]

    def _state(self, actor_id: str) -> _ActorState:
        try:
            return self._actors[actor_id]
        except KeyError as exc:
            raise NativeActorManagerError("unknown native actor") from exc

    def _prepare_layout(self, actor_id: str) -> NativeLayout:
        # Actor IDs never become path components. The manager's frozen snapshot
        # is copied, so later edits to engagement/pentest.md cannot split scope.
        token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
        root = self.run_root / "actors" / token
        root.mkdir(mode=0o700)
        try:
            work = root / "work"
            evidence = root / "evidence"
            snapshot_dir = root / "scope"
            for directory in (work, evidence, snapshot_dir):
                directory.mkdir(mode=0o700)
            raw = self.scope.snapshot_path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != self.scope.digest:
                raise ScopeError("manager frozen scope changed")
            snapshot = snapshot_dir / f"{self.scope.digest}.md"
            fd = os.open(snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            fd = os.open(work / "pentest.md", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            os.close(fd)
            scope = FrozenScope(self.scope.text, self.scope.digest, self.scope.policy, snapshot)
            layout = NativeLayout(self.engagement_dir, root, work, evidence, scope)
            _validate_layout(layout)
            return layout
        except BaseException:
            shutil.rmtree(root)
            raise

    async def start_actor(self, role: ActorRole, actor_id: str, *,
                          timeout: float = 30, parent_id: str | None = None) -> NativeActorHandle:
        if role not in _ROLES:
            raise NativeActorManagerError("unsupported native actor role")
        try:
            _identifier(actor_id, "actor_id")
            if parent_id is not None:
                _identifier(parent_id, "parent_id")
                if parent_id == actor_id:
                    raise ProtocolError("actor cannot parent itself")
        except ProtocolError as exc:
            raise NativeActorManagerError("invalid native actor ID") from exc
        if actor_id.startswith("command-validator"):
            raise NativeActorManagerError("Command Validator cannot be a native actor")
        async with self._lock:
            if self._closing:
                raise NativeActorManagerError("native actor manager is closing")
            if actor_id in self._actors:
                raise NativeActorManagerError("actor ID was already used")
            if self._dedicated_lead:
                active = [state for state in self._actors.values() if state.status != "closed"]
                if role == "lead":
                    if any(state.handle.role == "lead" for state in active):
                        raise NativeActorManagerError("persistent lead capacity limit reached")
                elif sum(state.handle.role != "lead" for state in active) >= self.max_concurrent:
                    raise NativeActorManagerError("native child concurrency limit reached")
            elif self.active_count >= self.max_concurrent:
                raise NativeActorManagerError("native actor concurrency limit reached")
            if self.max_total_actors and self._total_actors >= self.max_total_actors:
                raise NativeActorManagerError("native actor total limit reached")
            layout = self._prepare_layout(actor_id)
            session_id = self.planned_session_id(actor_id)
            try:
                options = {
                    "image": self.image, "session_id": session_id,
                    "run_id": self.run_id, "actor_id": actor_id, "reviewer": self.reviewer,
                    "auth_source": self.auth_source, "target_routes": self.target_routes,
                    "provider_routes": self.provider_routes, "codex_binary": self.codex_binary,
                    "custom_tools_dir": self._control_store.artifact_root,
                }
                if self._control_handler is not None:
                    options["control_handler"] = self._control_handler
                    options["role"] = role
                if self.operator is not None:
                    options["operator"] = self._review_operator
                if self.model is not None:
                    options["model"] = self.model
                if self.cyber_access_program is not None:
                    options["cyber_access_program"] = self.cyber_access_program
                if self.input_dir is not None:
                    options["input_dir"] = self.input_dir
                if self.codebase_dir is not None:
                    options["codebase_dir"] = self.codebase_dir
                if self.prior_findings_dir is not None:
                    options["prior_findings_dir"] = self.prior_findings_dir
                supervisor = self.supervisor_factory(self.journal, layout, **options)
            except BaseException:
                shutil.rmtree(layout.run_root)
                raise
            handle = NativeActorHandle(
                actor_id, role, session_id, self.run_id, self.scope.digest,
                layout.work_dir, layout.evidence_dir, supervisor.name,
            )
            state = _ActorState(handle, supervisor)
            self._actors[actor_id] = state
            self._total_actors += 1
        try:
            await supervisor.start(timeout=timeout)
            if parent_id is not None:
                self.journal.append_host(HostEvent(
                    session_id=session_id, run_id=self.run_id,
                    event_id=f"actor-parent-{actor_id}", origin="supervisor",
                    actor_id=actor_id, kind="actor_parent",
                    payload={"parent_id": parent_id},
                ))
        except BaseException:
            try:
                await supervisor.close()
            except Exception:  # A surviving container keeps its capacity slot.
                state.status = "failed"
            else:
                state.status = "closed"
            state.ready.set()
            raise
        state.status = "running"
        state.started_at = time.time()
        state.started_monotonic = time.monotonic()
        state.active_since = state.started_monotonic
        state.ready.set()
        try:
            self._timer_event(state)
        except BaseException:
            await self.close_actor(actor_id)
            raise
        limit = self.timeouts[role]
        if limit is not None:
            state.expiry_task = asyncio.create_task(self._expire_actor(state, limit))
        if self._closing:
            await self.close_actor(actor_id)
            raise NativeActorManagerError("manager closed during actor startup")
        return handle

    def _timer_event(self, state: _ActorState) -> None:
        self.journal.append_host(HostEvent(
            session_id=state.handle.session_id, run_id=self.run_id,
            event_id=f"actor-timer-{uuid.uuid4().hex}", origin="supervisor",
            actor_id=state.handle.actor_id, kind="actor_timer", payload={
                "role": state.handle.role, "started_at": state.started_at,
                "finished_at": state.finished_at,
                "timeout_seconds": self.timeouts[state.handle.role],
                "timed_out": state.expired.is_set(),
                "elapsed_seconds": self._elapsed_seconds(state),
                "observed_at": time.time(),
                "paused": state.pause_depth > 0 and state.finished_at is None,
            },
        ))

    def remaining_seconds(self, actor_id: str) -> float | None:
        state = self._state(actor_id)
        limit = self.timeouts[state.handle.role]
        if limit is None or state.started_monotonic is None:
            return None
        return max(0.0, limit - self._elapsed_seconds(state))

    @staticmethod
    def _elapsed_seconds(state: _ActorState) -> float:
        return state.elapsed_seconds + (
            time.monotonic() - state.active_since if state.active_since is not None else 0.0
        )

    @contextmanager
    def pause_orchestrator_timer(self, actor_id: str) -> Iterator[None]:
        """Only host-observed waits can pause the original mode-c lead."""
        state = self._state(actor_id)
        if (not self._dedicated_lead or state.handle.role != "lead"
                or state.status != "running"):
            yield
            return
        if state.expired.is_set() or self.remaining_seconds(actor_id) == 0:
            raise NativeSessionTimeout("native actor time budget exhausted")
        state.pause_depth += 1
        first_wait = state.pause_depth == 1
        if first_wait:
            state.elapsed_seconds = self._elapsed_seconds(state)
            state.active_since = None
            state.timer_changed.set()
        try:
            if first_wait:
                self._timer_event(state)
            yield
        finally:
            state.pause_depth -= 1
            if state.pause_depth == 0 and state.status == "running" and state.finished_at is None:
                state.active_since = time.monotonic()
                state.timer_changed.set()
                self._timer_event(state)

    async def wait_actor_timeout(self, actor_id: str) -> None:
        await self._state(actor_id).expired.wait()

    async def _expire_actor(self, state: _ActorState, limit: float) -> None:
        try:
            while state.status == "running":
                state.timer_changed.clear()
                remaining = max(0.0, limit - self._elapsed_seconds(state))
                if remaining == 0:
                    break
                if state.pause_depth:
                    await state.timer_changed.wait()
                else:
                    try:
                        await asyncio.wait_for(state.timer_changed.wait(), remaining)
                    except TimeoutError:
                        pass
            if state.status != "running":
                return
            state.expired.set()
            if state.active_turn is not None:
                rows = self.journal.events_after(state.handle.session_id)
                state.timed_out_turns[state.active_turn] = rows[-1]["position"] if rows else 0
            self._timer_event(state)
            await self.close_actor(state.handle.actor_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Watchdog failures must remain visible even while the lead is idle.
            self.journal.append_host(HostEvent(
                session_id=state.handle.session_id, run_id=self.run_id,
                event_id=f"timer-error-{uuid.uuid4().hex}", origin="supervisor",
                actor_id=state.handle.actor_id, kind="runtime_interrupted",
                payload={"reason": f"actor timeout cleanup failed: {type(exc).__name__}: {exc}"},
            ))

    async def start_turn(self, actor_id: str, prompt: str, *, turn_id: str) -> HostCommand:
        try:
            _identifier(turn_id, "turn_id")
        except ProtocolError as exc:
            raise NativeActorManagerError("invalid native turn ID") from exc
        if not isinstance(prompt, str) or not prompt:
            raise NativeActorManagerError("native turn prompt must be nonempty text")
        state = self._state(actor_id)
        await state.ready.wait()
        reserved = False
        try:
            async with state.turn_lock:
                if state.expired.is_set():
                    raise NativeSessionTimeout("native actor time budget exhausted")
                if self._closing or state.status != "running":
                    raise NativeActorManagerError("native actor is not running")
                if state.active_turn is not None:
                    raise NativeActorManagerError("native actor already has an active turn")
                if state.expired.is_set() or self.remaining_seconds(actor_id) == 0:
                    raise NativeSessionTimeout("native actor time budget exhausted")
                state.active_turn = turn_id
                reserved = True
                command = await state.supervisor.start_turn(prompt, turn_id=turn_id)
                if (not isinstance(command, HostCommand) or command.kind != "start_turn"
                        or command.session_id != state.handle.session_id
                        or command.run_id != self.run_id
                        or command.actor_id != actor_id or command.turn_id != turn_id):
                    raise NativeActorManagerError("native actor returned a mismatched turn")
                state.turn_commands[turn_id] = command.command_id
                return command
        except BaseException:
            if reserved:
                state.active_turn = None
                await self.close_actor(actor_id)
            raise

    async def wait_turn(self, actor_id: str, turn_id: str, *, timeout: float | None = None) -> dict:
        state = self._state(actor_id)
        await state.ready.wait()
        async with state.wait_lock:
            async with state.turn_lock:
                if state.expired.is_set():
                    raise NativeSessionTimeout("native actor time budget exhausted")
                if state.status != "running" or state.active_turn != turn_id:
                    raise NativeActorManagerError("turn is not active for this actor")
            waiter = asyncio.create_task(state.supervisor.wait_turn(turn_id, timeout=timeout))
            expired = asyncio.create_task(state.expired.wait())
            try:
                await asyncio.wait({waiter, expired}, return_when=asyncio.FIRST_COMPLETED)
                if state.expired.is_set():
                    raise NativeSessionTimeout("native actor time budget exhausted")
                event = await waiter
            except (TimeoutError, NativeSessionTimeout):
                async with state.turn_lock:
                    if state.active_turn == turn_id:
                        rows = self.journal.events_after(state.handle.session_id)
                        state.timed_out_turns.setdefault(turn_id, rows[-1]["position"] if rows else 0)
                raise
            finally:
                for task in (waiter, expired):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(waiter, expired, return_exceptions=True)
            async with state.turn_lock:
                payload = event.get("payload") if isinstance(event, dict) else None
                if (not isinstance(payload, dict)
                        or event.get("session_id") != state.handle.session_id
                        or event.get("run_id") != self.run_id
                        or event.get("actor_id") != actor_id
                        or event.get("turn_id") != turn_id
                        or payload.get("command_id") != state.turn_commands.get(turn_id)
                        or payload.get("status") not in {"completed", "failed", "cancelled"}):
                    state.status = "failed"
                    raise NativeActorManagerError("native actor returned a mismatched terminal")
                if payload["status"] == "completed":
                    state.completed_turns.add(turn_id)
                state.active_turn = None
                if turn_id in state.cancelled_turns:
                    # NativeCodexSessionSupervisor.wait_turn removes the container
                    # before returning a cancelled terminal event.
                    state.status = "closed"
            return event

    def seal_timeout_handoff(self, actor_id: str, turn_id: str, *,
                             max_candidates: int) -> tuple[FindingRecord, ...]:
        """Preserve acknowledged claims after a timed-out investigator is removed.

        A timeout is not a completed investigation. The host seal only lets a
        distinct Finding Validator examine claims acknowledged before the wait
        timed out; the caller still reports the actor's incomplete turn.
        """
        if type(max_candidates) is not int or not 1 <= max_candidates <= 100:
            raise NativeActorManagerError("invalid timeout handoff candidate limit")
        state = self._state(actor_id)
        if (state.handle.role not in _INVESTIGATORS or state.status != "closed"
                or turn_id not in state.turn_commands
                or turn_id not in state.timed_out_turns
                or turn_id in state.completed_turns
                or turn_id in state.cancelled_turns):
            raise NativeActorManagerError("timeout handoff needs a closed incomplete turn")
        cutoff = state.timed_out_turns[turn_id]
        rows = self.journal.events_after(state.handle.session_id)
        terminals = [row for row in rows if row["origin"] == "runtime"
                     and row["event"]["kind"] == "actor_finished"
                     and row["event"]["run_id"] == self.run_id
                     and row["event"]["actor_id"] == actor_id
                     and row["event"]["turn_id"] == turn_id]
        if any(row["position"] <= cutoff
               or row["event"]["payload"].get("status") != "cancelled"
               or row["event"]["payload"].get("command_id")
                   != state.turn_commands[turn_id] for row in terminals):
            raise NativeActorManagerError("actor turn had a terminal event before timeout")
        candidate_positions = {
            row["event"]["event_id"]: row["position"] for row in rows
            if row["origin"] == "runtime"
            and row["event"]["kind"] == "candidate_finding"
            and row["event"]["run_id"] == self.run_id
            and row["event"]["actor_id"] == actor_id
            and row["event"]["turn_id"] == turn_id
        }
        records = tuple(record for record in self.project_candidate_findings(actor_id).records
                        if record.submitted_by == actor_id
                        and record.source_turn_id == turn_id
                        and candidate_positions.get(record.source_event_id, cutoff + 1)
                            <= cutoff)[:max_candidates]
        if records:
            event_id = "candidate-handoff:" + hashlib.sha256(
                f"{self.run_id}:{actor_id}:{turn_id}".encode(),
            ).hexdigest()
            self.journal.append_host(HostEvent(
                session_id=state.handle.session_id, run_id=self.run_id,
                event_id=event_id, origin="supervisor", actor_id=actor_id,
                kind="candidate_handoff", turn_id=turn_id,
                payload={
                    "candidate_event_ids": [record.source_event_id for record in records],
                    "source_command_id": state.turn_commands[turn_id],
                    "timeout_cutoff_position": cutoff,
                    "reason": f"{state.handle.role}_timeout",
                },
            ))
        return records

    def seal_failed_handoff(self, actor_id: str, turn_id: str, *,
                            max_candidates: int) -> tuple[FindingRecord, ...]:
        """Hand off acknowledged pre-terminal claims from a failed investigator."""
        if type(max_candidates) is not int or not 1 <= max_candidates <= 100:
            raise NativeActorManagerError("invalid failed handoff candidate limit")
        state = self._state(actor_id)
        if (state.handle.role not in _INVESTIGATORS or state.status != "closed"
                or turn_id not in state.turn_commands
                or turn_id in state.completed_turns or turn_id in state.cancelled_turns):
            raise NativeActorManagerError("failed handoff needs a closed failed turn")
        rows = self.journal.events_after(state.handle.session_id)
        terminals = [row for row in rows if row["origin"] == "runtime"
                     and row["event"]["kind"] == "actor_finished"
                     and row["event"]["run_id"] == self.run_id
                     and row["event"]["actor_id"] == actor_id
                     and row["event"]["turn_id"] == turn_id]
        if (len(terminals) != 1
                or terminals[0]["event"]["payload"].get("status") != "failed"
                or terminals[0]["event"]["payload"].get("command_id")
                   != state.turn_commands[turn_id]):
            raise NativeActorManagerError("failed handoff has no matching terminal")
        cutoff = terminals[0]["position"]
        candidate_positions = {
            row["event"]["event_id"]: row["position"] for row in rows
            if row["origin"] == "runtime"
            and row["event"]["kind"] == "candidate_finding"
            and row["event"]["run_id"] == self.run_id
            and row["event"]["actor_id"] == actor_id
            and row["event"]["turn_id"] == turn_id
        }
        records = tuple(record for record in self.project_candidate_findings(actor_id).records
                        if record.submitted_by == actor_id
                        and record.source_turn_id == turn_id
                        and candidate_positions.get(record.source_event_id, cutoff) < cutoff
                        )[:max_candidates]
        if records:
            event_id = "candidate-handoff:" + hashlib.sha256(
                f"{self.run_id}:{actor_id}:{turn_id}".encode(),
            ).hexdigest()
            self.journal.append_host(HostEvent(
                session_id=state.handle.session_id, run_id=self.run_id,
                event_id=event_id, origin="supervisor", actor_id=actor_id,
                kind="candidate_handoff", turn_id=turn_id,
                payload={
                    "candidate_event_ids": [record.source_event_id for record in records],
                    "source_command_id": state.turn_commands[turn_id],
                    "failure_cutoff_position": cutoff,
                    "reason": f"{state.handle.role}_failed",
                },
            ))
        return records

    def seal_candidate_handoff(self, actor_id: str, candidate_event_id: str) -> None:
        """Bind an acknowledged active-turn claim before dispatching a validator.

        A persistent lead may await its own candidate's independent verdict while
        its turn is active. The host seals only an exact already committed claim;
        model text cannot expand the seal or substitute a later candidate.
        """
        state = self._state(actor_id)
        if state.handle.role not in _INVESTIGATORS:
            raise NativeActorManagerError("candidate source must be an investigator")
        rows = self.journal.events_after(state.handle.session_id)
        candidates = [row for row in rows if row["origin"] == "runtime"
                      and row["event"]["kind"] == "candidate_finding"
                      and row["event"]["run_id"] == self.run_id
                      and row["event"]["actor_id"] == actor_id
                      and row["event"]["event_id"] == candidate_event_id]
        if len(candidates) != 1:
            raise NativeActorManagerError("unknown acknowledged candidate")
        candidate = candidates[0]
        turn_id = candidate["event"]["turn_id"]
        if any(row["origin"] == "supervisor"
               and row["event"]["kind"] == "candidate_handoff"
               and candidate_event_id in row["event"]["payload"].get("candidate_event_ids", [])
               and row["event"]["turn_id"] == turn_id
               for row in rows):
            return
        if turn_id in state.completed_turns:
            # The normal completed-turn provenance check remains authoritative.
            return
        if (state.status != "running" or state.active_turn != turn_id
                or turn_id not in state.turn_commands
                or turn_id in state.cancelled_turns or turn_id in state.timed_out_turns
                or any(row["origin"] == "runtime"
                       and row["event"]["kind"] == "actor_finished"
                       and row["event"]["turn_id"] == turn_id for row in rows)):
            raise NativeActorManagerError("candidate has no active turn or sealed handoff")
        cutoff = rows[-1]["position"]
        digest = hashlib.sha256(
            f"{self.run_id}:{actor_id}:{candidate_event_id}".encode(),
        ).hexdigest()
        self.journal.append_host(HostEvent(
            session_id=state.handle.session_id, run_id=self.run_id,
            event_id=f"candidate-submission:{digest}", origin="supervisor",
            actor_id=actor_id, kind="candidate_handoff", turn_id=turn_id,
            payload={"candidate_event_ids": [candidate_event_id],
                     "source_command_id": state.turn_commands[turn_id],
                     "submission_cutoff_position": cutoff,
                     "reason": f"{state.handle.role}_submitted"},
        ))

    def commit_finding_verdict(self, *, candidate_actor_id: str,
                               candidate_event_id: str, validator_actor_id: str,
                               validator_turn_id: str,
                               validation: Validation) -> HostEvent:
        """Host-only verdict handoff from a completed, registered validator turn.

        The validation content is supplied by the trusted caller after parsing
        that actor's output. This method authenticates the actor/turn binding;
        it does not decide whether the vulnerability was truly reproduced.
        """
        try:
            for name, value in (
                ("candidate_actor_id", candidate_actor_id),
                ("candidate_event_id", candidate_event_id),
                ("validator_actor_id", validator_actor_id),
                ("validator_turn_id", validator_turn_id),
            ):
                _identifier(value, name)
        except ProtocolError as exc:
            raise NativeActorManagerError("invalid finding handoff identity") from exc
        candidate_state = self._state(candidate_actor_id)
        validator_state = self._state(validator_actor_id)
        if (candidate_state.handle.role not in _INVESTIGATORS
                or validator_state.handle.role != "finding_validator"
                or candidate_actor_id == validator_actor_id):
            raise NativeActorManagerError("finding verdict needs an independent validator actor")
        if not isinstance(validation, Validation):
            raise NativeActorManagerError("finding validator must return structured Validation")
        rows = self.journal.events_after(candidate_state.handle.session_id)
        candidates = [row for row in rows if row["origin"] == "runtime"
                      and row["event"]["kind"] == "candidate_finding"
                      and row["event"]["event_id"] == candidate_event_id]
        if (len(candidates) != 1
                or candidates[0]["event"]["run_id"] != self.run_id
                or candidates[0]["event"]["actor_id"] != candidate_actor_id):
            raise NativeActorManagerError("candidate has no matching manager actor turn")
        candidate = candidates[0]
        candidate_turn = candidate["event"]["turn_id"]
        completed = candidate_turn in candidate_state.completed_turns and any(
            row["origin"] == "runtime"
            and row["position"] > candidate["position"]
            and row["event"]["kind"] == "actor_finished"
            and row["event"]["run_id"] == self.run_id
            and row["event"]["actor_id"] == candidate_actor_id
            and row["event"]["turn_id"] == candidate_turn
            and row["event"]["payload"].get("status") == "completed"
            and row["event"]["payload"].get("command_id")
                == candidate_state.turn_commands.get(candidate_turn)
            for row in rows
        )
        def valid_handoff(row: dict) -> bool:
            event = row["event"]
            payload = event["payload"]
            if (row["origin"] != "supervisor" or row["position"] <= candidate["position"]
                    or event["kind"] != "candidate_handoff" or event["run_id"] != self.run_id
                    or event["actor_id"] != candidate_actor_id
                    or event["turn_id"] != candidate_turn
                    or payload.get("source_command_id")
                       != candidate_state.turn_commands.get(candidate_turn)
                    or candidate_event_id not in payload.get("candidate_event_ids", [])):
                return False
            reason = payload.get("reason")
            if reason == f"{candidate_state.handle.role}_submitted":
                cutoff = payload.get("submission_cutoff_position", -1)
                return (candidate["position"] <= cutoff < row["position"]
                        and payload.get("candidate_event_ids") == [candidate_event_id]
                        and not any(terminal["origin"] == "runtime"
                                    and terminal["position"] <= cutoff
                                    and terminal["event"]["kind"] == "actor_finished"
                                    and terminal["event"]["turn_id"] == candidate_turn
                                    for terminal in rows))
            if reason == f"{candidate_state.handle.role}_timeout":
                cutoff = payload.get("timeout_cutoff_position", -1)
                return candidate["position"] <= cutoff < row["position"]
            if reason == f"{candidate_state.handle.role}_failed":
                cutoff = payload.get("failure_cutoff_position", -1)
                return (candidate["position"] < cutoff < row["position"]
                        and any(terminal["origin"] == "runtime"
                                and terminal["position"] == cutoff
                                and terminal["event"]["kind"] == "actor_finished"
                                and terminal["event"]["run_id"] == self.run_id
                                and terminal["event"]["actor_id"] == candidate_actor_id
                                and terminal["event"]["turn_id"] == candidate_turn
                                and terminal["event"]["payload"].get("status") == "failed"
                                and terminal["event"]["payload"].get("command_id")
                                    == candidate_state.turn_commands.get(candidate_turn)
                                for terminal in rows))
            return False

        handoff = next((row for row in rows if valid_handoff(row)), None)
        if handoff is None and candidate_turn not in candidate_state.completed_turns:
            raise NativeActorManagerError(
                "candidate is not from a completed turn or sealed handoff"
            )
        if not completed and handoff is None:
            raise NativeActorManagerError(
                "candidate has no completed journal turn or sealed handoff"
            )
        if validator_turn_id not in validator_state.completed_turns:
            raise NativeActorManagerError("finding validator turn has not completed")
        if handoff is not None and not any(
            row["origin"] == "runtime"
            and row["position"] > handoff["position"]
            and row["event"]["kind"] == "actor_finished"
            and row["event"]["run_id"] == self.run_id
            and row["event"]["actor_id"] == validator_actor_id
            and row["event"]["turn_id"] == validator_turn_id
            and row["event"]["payload"].get("status") == "completed"
            for row in self.journal.events_after(validator_state.handle.session_id)
        ):
            raise NativeActorManagerError("validator turn did not follow sealed handoff")
        projector = self._finding_projector(candidate_state)
        event = projector.commit_validator_verdict(
            candidate_event_id, validator_actor_id, validation,
            validator_session_id=validator_state.handle.session_id,
            validator_turn_id=validator_turn_id,
        )
        projector.project()
        return event

    def project_candidate_findings(self, actor_id: str) -> FindingProjection:
        """Materialize untrusted pending candidates in the host findings store."""
        state = self._state(actor_id)
        if state.handle.role not in _INVESTIGATORS:
            raise NativeActorManagerError("only investigating actors submit candidates")
        return self._finding_projector(state).project()

    def _finding_projector(self, state: _ActorState) -> NativeFindingProjector:
        if self._findings_store is None:
            self._findings_store = FindingsStore(
                self.engagement_dir / ".pentest" / "findings",
            )
        return NativeFindingProjector(
            self.journal, self._findings_store, state.supervisor.layout,
            session_id=state.handle.session_id, run_id=self.run_id,
        )

    async def cancel_turn(self, actor_id: str, turn_id: str) -> HostCommand:
        state = self._state(actor_id)
        await state.ready.wait()
        async with state.turn_lock:
            if state.status != "running" or state.active_turn != turn_id:
                raise NativeActorManagerError("turn is not active for this actor")
            command = await state.supervisor.cancel_turn(turn_id)
            state.cancelled_turns.add(turn_id)
            return command

    async def close_actor(self, actor_id: str) -> None:
        state = self._state(actor_id)
        await state.ready.wait()
        async with state.close_lock:
            if state.status == "closed":
                self._stop_timer(state)
                return
            async with state.turn_lock:
                try:
                    await state.supervisor.close()
                except Exception:
                    state.status = "failed"
                    raise
                state.status = "closed"
                state.active_turn = None
                self._stop_timer(state)

    def _stop_timer(self, state: _ActorState) -> None:
        if state.started_at is not None and state.finished_at is None:
            state.elapsed_seconds = self._elapsed_seconds(state)
            state.active_since = None
            state.finished_at = state.started_at + (time.monotonic() - state.started_monotonic)
            state.timer_changed.set()
            self._timer_event(state)
        if state.expiry_task is not None and state.expiry_task is not asyncio.current_task():
            state.expiry_task.cancel()

    async def close(self) -> None:
        """Stop every actor, even if one teardown fails; retry failures later."""
        async with self._lock:
            self._closing = True
            actor_ids = tuple(self._actors)
        results = await asyncio.gather(
            *(self.close_actor(actor_id) for actor_id in actor_ids),
            return_exceptions=True,
        )
        for state in self._actors.values():
            if state.expiry_task is not None:
                state.expiry_task.cancel()
        await asyncio.gather(*(state.expiry_task for state in self._actors.values()
                               if state.expiry_task is not None), return_exceptions=True)
        failures = [result for result in results if isinstance(result, BaseException)]
        if failures:
            raise NativeActorManagerError(
                f"could not close {len(failures)} native actor session(s)"
            ) from failures[0]
