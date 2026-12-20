"""Host setup for the Codex-only native CLI control loops.

The command requires explicit pinned target routes. The manager freezes scope,
starts networkless Kali actors, and owns the finding handoff. This entry point
does not select the legacy orchestrator or fall back to host agent execution.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import socket
import stat
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Literal
from urllib.parse import urlsplit

from zero.container.native_egress import GatewayEndpoint
from zero.llm.codex_app_server import AppServerError, CodexAppServerSession, CodexStdioTransport
from zero.orchestrator.frozen_scope import FrozenScope, Origin, freeze_pentest_md, target_origin
from zero.runtime.command_review import CommandValidatorAgent, OperatorReview
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_actor_manager import NativeActorManager
from zero.runtime.native_codex_auth import CodexAuthStateError, NativeCodexAuthState
from zero.runtime.native_orchestrated_flow import NativeOrchestratedFlow, NativeOrchestratedResult
from zero.runtime.native_single_flow import NativeSingleAgentFlow, NativeSingleFlowResult


_PROVIDER_ORIGINS = (
    Origin("https", "chatgpt.com", 443), Origin("https", "api.openai.com", 443),
)
MAX_NATIVE_ACTOR_LIMIT = 100
MAX_NATIVE_TURN_BUDGET = 100
DAYBREAK_BLUE_MODEL = "gpt-6-sol"


class NativeCLIError(ValueError):
    """A native CLI preflight requirement is missing or malformed."""


ReadyCallback = Callable[[str, Path, dict[str, str]], Awaitable[None]]
NativeExecutionMode = Literal["a", "c"]


@dataclass(frozen=True, slots=True)
class NativeRunSettings:
    engagement_dir: Path
    run_root: Path
    auth_source: Path
    image: str
    goal: str
    target_routes: tuple[str, ...]
    model: str | None = None
    cyber_access_program: Literal["daybreakBlue"] | None = None
    execution_mode: NativeExecutionMode = "a"
    max_pentesters: int = 3
    max_concurrent: int = 3
    max_validations: int = 3
    lead_max_turns: int = 1
    pentester_max_turns: int = 1
    validator_max_turns: int = 1
    actor_timeout: float = 60
    turn_timeout: float = 900
    review_timeout: float = 90
    run_id: str | None = None
    on_ready: ReadyCallback | None = None
    cancel_event: asyncio.Event | None = None
    input_dir: Path | None = None
    codebase_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class NativeRunReport:
    run_id: str
    journal_path: Path
    scope_digest: str
    result: NativeSingleFlowResult | NativeOrchestratedResult


def _route(spec: str) -> tuple[Origin, GatewayEndpoint]:
    left, delimiter, right = spec.rpartition("=")
    if not delimiter:
        raise NativeCLIError("target route must be ORIGIN=IP:PORT")
    try:
        origin_parts = urlsplit(left)
        endpoint_parts = urlsplit("tcp://" + right)
        if (origin_parts.scheme not in {"http", "https"}
                or not origin_parts.hostname or origin_parts.port is None
                or origin_parts.path or origin_parts.query or origin_parts.fragment
                or origin_parts.username is not None or origin_parts.password is not None
                or not endpoint_parts.hostname or endpoint_parts.port is None
                or endpoint_parts.path or endpoint_parts.query or endpoint_parts.fragment
                or endpoint_parts.username is not None or endpoint_parts.password is not None):
            raise ValueError("route needs one origin and one TCP endpoint")
        origin = target_origin(left)
        endpoint = GatewayEndpoint(
            ipaddress.ip_address(endpoint_parts.hostname).compressed,
            endpoint_parts.port,
        )
    except ValueError as exc:
        raise NativeCLIError("target route must be ORIGIN=IP:PORT with a literal IP") from exc
    return origin, endpoint


def parse_target_routes(scope: FrozenScope, specs: tuple[str, ...]
                        ) -> dict[Origin, GatewayEndpoint]:
    """Require one pinned route per allowed origin before starting any model."""
    expected = set(scope.policy.allowed) - set(scope.policy.excluded)
    routes: dict[Origin, GatewayEndpoint] = {}
    for spec in specs:
        origin, endpoint = _route(spec)
        if origin in routes:
            raise NativeCLIError("duplicate target route origin")
        routes[origin] = endpoint
    if set(routes) != expected:
        raise NativeCLIError("target routes must exactly cover allowed non-excluded origins")
    if set(routes) & set(_PROVIDER_ORIGINS):
        raise NativeCLIError("target route conflicts with a Codex provider route")
    return routes


def resolve_codex_provider_routes() -> dict[Origin, GatewayEndpoint]:
    """Pin public provider addresses before any actor or gateway can dial them."""
    routes: dict[Origin, GatewayEndpoint] = {}
    for origin in _PROVIDER_ORIGINS:
        try:
            answers = socket.getaddrinfo(origin.host, origin.port, type=socket.SOCK_STREAM)
            addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}
        except (OSError, ValueError) as exc:
            raise NativeCLIError("Codex provider DNS resolution failed") from exc
        if not addresses or any(not address.is_global for address in addresses):
            raise NativeCLIError("Codex provider DNS contains a non-public address")
        selected = sorted(addresses, key=lambda address: (address.version, int(address)))[0]
        routes[origin] = GatewayEndpoint(str(selected), origin.port)
    return routes


async def run_native_codex(settings: NativeRunSettings, *,
                           operator: OperatorReview | None = None) -> NativeRunReport:
    """Run one Codex lead, optional pentesters, and independent validators."""
    if not settings.goal.strip():
        raise NativeCLIError("native goal must be nonempty")
    if (settings.model is not None and (
            not isinstance(settings.model, str) or not settings.model.strip()
            or len(settings.model) > 128 or any(ord(char) < 33 for char in settings.model))):
        raise NativeCLIError("native Codex model is invalid")
    if (settings.cyber_access_program is not None
            and settings.cyber_access_program != "daybreakBlue"):
        raise NativeCLIError("native Codex access program is unsupported")
    if settings.cyber_access_program and not settings.model:
        raise NativeCLIError("Daybreak requires an explicit Codex model")
    if settings.execution_mode not in {"a", "c"}:
        raise NativeCLIError("native execution mode must be a or c")
    if (type(settings.max_pentesters) is not int
            or not 0 <= settings.max_pentesters <= MAX_NATIVE_ACTOR_LIMIT
            or type(settings.max_concurrent) is not int
            or not 1 <= settings.max_concurrent <= MAX_NATIVE_ACTOR_LIMIT
            or type(settings.max_validations) is not int
            or not 1 <= settings.max_validations <= MAX_NATIVE_ACTOR_LIMIT
            or any(type(value) is not int or not 1 <= value <= MAX_NATIVE_TURN_BUDGET
                   for value in (settings.lead_max_turns, settings.pentester_max_turns,
                                 settings.validator_max_turns))
            or settings.actor_timeout <= 0
            or settings.turn_timeout <= 0 or settings.review_timeout <= 0):
        raise NativeCLIError("native actor counts, turn budgets, and timeouts are invalid")
    engagement = settings.engagement_dir.resolve(strict=True)
    run_root = settings.run_root.resolve()
    if run_root.exists() or not run_root.parent.is_dir():
        raise NativeCLIError("native run root must be a fresh path with an existing parent")
    if (run_root == engagement or run_root in engagement.parents
            or engagement in run_root.parents):
        raise NativeCLIError("native run root must be disjoint from the engagement")
    if not settings.auth_source.is_file() or settings.auth_source.is_symlink():
        raise NativeCLIError("Codex login file is missing or is a symlink")
    for label, directory in (("input", settings.input_dir),
                             ("codebase", settings.codebase_dir)):
        if directory is not None and (directory.is_symlink() or not directory.is_dir()):
            raise NativeCLIError(f"native {label} directory must be a real directory")
    auth = settings.auth_source.resolve(strict=True)
    if auth.is_relative_to(engagement) or auth.is_relative_to(run_root):
        raise NativeCLIError("Codex login file must be outside the engagement and run root")
    if shutil.which("codex") is None or shutil.which("docker") is None:
        raise NativeCLIError("native run requires Codex and Docker on the host")
    run_id = settings.run_id if settings.run_id is not None else "native-" + uuid.uuid4().hex
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
        raise NativeCLIError("native run ID must be a short path-safe identifier")
    journal_home = run_root.parent / f"{run_root.name}-host"
    if journal_home.exists() or journal_home.is_symlink():
        raise NativeCLIError("native host journal directory must be fresh")
    journal_path = journal_home / f"{run_id}.sqlite3"
    with tempfile.TemporaryDirectory(prefix="zero-native-review-", dir=run_root.parent) as folder:
        review_home = Path(folder)
        scope = freeze_pentest_md(engagement, review_home / "scope")
        routes = parse_target_routes(scope, settings.target_routes)
        provider_routes = await asyncio.to_thread(resolve_codex_provider_routes)
        journal_home.mkdir(mode=0o700)
        if stat.S_IMODE(journal_home.stat().st_mode) != 0o700:
            raise NativeCLIError("native host journal directory must be private")
        # The reviewer and Daybreak catalog preflight must use the same selected
        # login as the Kali actors. A separate private home keeps host Codex
        # config (especially hooks) out of the Command Validator session.
        reviewer_auth = NativeCodexAuthState(review_home)
        try:
            reviewer_auth.current_or_seed(auth)
        except CodexAuthStateError as exc:
            raise NativeCLIError("Codex login file is invalid or cannot be copied") from exc
        reviewer_env = {key: value for key, value in os.environ.items()
                        if key not in {"OPENAI_API_KEY", "CODEX_API_KEY"}}
        reviewer_env["CODEX_HOME"] = str(reviewer_auth.root)
        transport = await CodexStdioTransport.start(review_home, env=reviewer_env)
        session = CodexAppServerSession(
            transport, actor_id="command-validator-" + run_id, cwd=review_home,
            sandbox="read-only", model=settings.model,
            cyber_access_program=settings.cyber_access_program,
        )
        manager: NativeActorManager | None = None
        try:
            if settings.cyber_access_program:
                try:
                    await session._ensure_thread()
                except AppServerError as exc:
                    raise NativeCLIError("Codex Daybreak model is unavailable for this account") from exc
            with RuntimeJournal(journal_path) as journal:
                reviewer = CommandValidatorAgent(session, scope, timeout=settings.review_timeout)
                manager = NativeActorManager(
                    journal, engagement, run_root, image=settings.image, run_id=run_id,
                    reviewer=reviewer, auth_source=auth,
                    target_routes=routes, provider_routes=provider_routes,
                    model=settings.model,
                    cyber_access_program=settings.cyber_access_program,
                    input_dir=settings.input_dir,
                    codebase_dir=settings.codebase_dir,
                    max_concurrent=(1 if settings.execution_mode == "a"
                                    else settings.max_concurrent),
                    max_total_actors=(1 + settings.max_validations
                                      + (settings.max_pentesters
                                         if settings.execution_mode == "c" else 0)),
                    turn_budgets={
                        "lead": settings.lead_max_turns,
                        "pentester": settings.pentester_max_turns,
                        "finding_validator": settings.validator_max_turns,
                    },
                    operator=operator,
                )
                if settings.execution_mode == "a":
                    flow = NativeSingleAgentFlow(
                        manager, max_validations=settings.max_validations,
                        actor_timeout=settings.actor_timeout, turn_timeout=settings.turn_timeout,
                    )
                else:
                    flow = NativeOrchestratedFlow(
                        manager, max_pentesters=settings.max_pentesters,
                        max_validations=settings.max_validations,
                        actor_timeout=settings.actor_timeout, turn_timeout=settings.turn_timeout,
                    )
                cancel_task: asyncio.Task | None = None
                try:
                    if settings.cancel_event is not None:
                        async def watch_cancel() -> None:
                            await settings.cancel_event.wait()
                            flow.request_cancel()

                        cancel_task = asyncio.create_task(watch_cancel())
                        if settings.cancel_event.is_set():
                            flow.request_cancel()
                    if settings.on_ready is not None:
                        actor_sessions = {"lead": manager.planned_session_id("lead")}
                        if settings.execution_mode == "c":
                            for index in range(1, settings.max_pentesters + 1):
                                actor_id = f"pentester-{index}"
                                actor_sessions[actor_id] = manager.planned_session_id(actor_id)
                        for index in range(1, settings.max_validations + 1):
                            actor_id = f"finding-validator-{index}"
                            actor_sessions[actor_id] = manager.planned_session_id(actor_id)
                        await settings.on_ready(run_id, journal_path, actor_sessions)
                    result = await flow.run(settings.goal)
                finally:
                    if cancel_task is not None:
                        cancel_task.cancel()
                        await asyncio.gather(cancel_task, return_exceptions=True)
                return NativeRunReport(run_id, journal_path, scope.digest, result)
        finally:
            try:
                if manager is not None:
                    await manager.close()
            finally:
                await session.aclose()
