"""Codex-only blind regression adapter for the networkless native Kali runtime.

The existing ground-truth matcher remains the scorer. A native run is complete
only when its lead and at least one reviewed Kali tool finish; infrastructure
failures are recorded separately from missed vulnerabilities.
"""
from __future__ import annotations

import asyncio
import json
import re
import subprocess
from dataclasses import dataclass
from dataclasses import replace
from pathlib import Path
from typing import Awaitable, Callable

from tests.regression.assertions import CoverageResult, score_coverage
from tests.regression.manifest import TargetSpec
from zero.runtime.native_cli import NativeRunReport, NativeRunSettings, run_native_codex


class NativeCleanupError(RuntimeError):
    """A native run cannot be scored while an actor may survive its teardown."""


def _labeled_native_containers(run_id: str) -> list[str]:
    try:
        result = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"label=zero.native.run_id={run_id}"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NativeCleanupError("could not inspect native actor containers") from exc
    if result.returncode:
        raise NativeCleanupError("could not inspect native actor containers")
    identifiers = result.stdout.split()
    if any(not re.fullmatch(r"[0-9a-f]{12,64}", value) for value in identifiers):
        raise NativeCleanupError("Docker returned an invalid actor container ID")
    return identifiers


def fence_native_run_containers(run_id: str) -> bool:
    """Force-remove any run-labeled actor, then prove the label has no container."""
    identifiers = _labeled_native_containers(run_id)
    if identifiers:
        try:
            removed = subprocess.run(
                ["docker", "rm", "-f", *identifiers], capture_output=True,
                text=True, timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NativeCleanupError("native actor removal failed") from exc
        if removed.returncode:
            raise NativeCleanupError("native actor removal failed")
    if _labeled_native_containers(run_id):
        raise NativeCleanupError("native actor container remains after teardown")
    return bool(identifiers)


NativeRunner = Callable[[NativeRunSettings], Awaitable[NativeRunReport]]
NativeFence = Callable[[str], bool]


async def _stop_native_task(task: asyncio.Task, signal: asyncio.Event, run_id: str,
                            *, grace_s: float, hard_stop_s: float,
                            fence: NativeFence) -> None:
    signal.set()
    done, _pending = await asyncio.wait({task}, timeout=grace_s)
    if not done:
        # Removing the container interrupts an actor stalled in provider or
        # Docker I/O. The native runner still gets time to finish teardown.
        await asyncio.to_thread(fence, run_id)
        done, _pending = await asyncio.wait({task}, timeout=hard_stop_s)
    if not done:
        task.cancel()
        done, _pending = await asyncio.wait({task}, timeout=hard_stop_s)
    if not done:
        await asyncio.to_thread(fence, run_id)
        raise NativeCleanupError("native runner remained active after forced teardown")
    try:
        task.result()
    except (Exception, asyncio.CancelledError):
        pass
    await asyncio.to_thread(fence, run_id)


async def run_native_with_deadline(
    settings: NativeRunSettings, *, deadline_s: float, grace_s: float = 180,
    hard_stop_s: float = 30, runner: NativeRunner = run_native_codex,
    fence: NativeFence = fence_native_run_containers,
) -> tuple[NativeRunReport | None, str]:
    """Cancel cooperatively, then fence all actors before returning a result."""
    if not settings.run_id:
        raise ValueError("bounded native run needs a fixed run ID")
    signal = asyncio.Event()
    task = asyncio.create_task(runner(replace(settings, cancel_event=signal)))
    try:
        report = await asyncio.wait_for(asyncio.shield(task), timeout=deadline_s)
    except TimeoutError:
        await _stop_native_task(task, signal, settings.run_id, grace_s=grace_s,
                                hard_stop_s=hard_stop_s, fence=fence)
        return None, "native run exceeded the whole-target deadline"
    except asyncio.CancelledError:
        await _stop_native_task(task, signal, settings.run_id, grace_s=grace_s,
                                hard_stop_s=hard_stop_s, fence=fence)
        if asyncio.current_task().cancelling():
            raise
        return None, "native runner was cancelled"
    except Exception as exc:
        await asyncio.to_thread(fence, settings.run_id)
        return None, f"native run error: {type(exc).__name__}: {exc}"[:200]
    forced = await asyncio.to_thread(fence, settings.run_id)
    if forced:
        return None, "native actor required forced container teardown"
    return report, ""


def blind_native_brief(spec: TargetSpec, origin: str) -> str:
    """Use operational notes only; the known-vulnerability checklist stays host-side."""
    return (
        "# Authorized black-box pentest\n\n"
        "This intentionally vulnerable local application is authorized for testing.\n"
        f"Target: {origin}\n\n"
        "## Operational context\n"
        f"{spec.blind_scope_note}\n\n"
        "## Scope\n"
        "Only the target origin below is in scope. Everything else is excluded.\n"
        "```zero-scope\n"
        + json.dumps({"version": 1, "allow": [origin], "exclude": []}, sort_keys=True)
        + "\n```\n"
    )


@dataclass(frozen=True, slots=True)
class NativeBlindObservation:
    status: str
    coverage: CoverageResult
    run_id: str
    scope_digest: str
    journal_path: str
    model: str | None = None
    cyber_access_program: str | None = None
    error: str = ""

    def save(self, path: Path) -> None:
        """Persist a small status record; the host journal holds raw evidence."""
        data = {
            "schema_version": 1,
            "target": self.coverage.name,
            "status": self.status,
            "expected_vulns": sorted(self.coverage.found + self.coverage.missed),
            "found_vulns": self.coverage.found,
            "missed_vulns": self.coverage.missed,
            "native_tool_proposals": self.coverage.tool_calls,
            "run_id": self.run_id,
            "model": self.model,
            "cyber_access_program": self.cyber_access_program or "standard",
            "scope_digest": self.scope_digest,
            "journal_path": self.journal_path,
            "artifact_path": self.journal_path,
            "reason": self.error,
            "error": self.error,
        }
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _native_proposal(event: dict) -> tuple[str, str] | None:
    tool = event.get("payload", {}).get("tool")
    if tool == "Bash":
        return "commandExecution", ""
    if tool == "apply_patch":
        return "fileChange", ""
    if isinstance(tool, str) and tool.startswith("mcp__playwright__"):
        return "mcpToolCall", tool.removeprefix("mcp__playwright__")
    return None


def _native_completion(event: dict) -> tuple[str, str] | None:
    payload = event.get("payload", {})
    if payload.get("event") != "tool_completed" or payload.get("status") != "completed":
        return None
    kind = payload.get("type")
    if kind in {"commandExecution", "fileChange"}:
        return kind, ""
    if (kind == "mcpToolCall" and payload.get("server") == "playwright"
            and isinstance(payload.get("tool"), str)
            and payload["tool"].startswith("browser_")):
        return kind, payload["tool"]
    return None


def score_native_blind(spec: TargetSpec, store, *,
                       report: NativeRunReport | None,
                       journal_rows: list[dict], error: str = "",
                       run_id: str = "", scope_digest: str = "",
                       journal_path: Path | None = None,
                       model: str | None = None,
                       cyber_access_program: str | None = None) -> NativeBlindObservation:
    """Adapt native journal events to the existing confirmed-finding matcher."""
    rows = sorted((row for row in journal_rows
                   if row["event"].get("run_id") == (report.run_id if report else run_id)),
                  key=lambda row: row["position"])
    lead_started = any(row["event"].get("kind") == "session_started"
                       and row["event"].get("actor_id") == "lead"
                       and row["origin"] == "supervisor" for row in rows)
    proposals = [row for row in rows if row["event"].get("kind") == "action_proposed"
                 and row["origin"] == "hook_observation"]
    # App-server item IDs do not identify the exact hook call. Require an
    # approved hook for the same native tool class and a completed provider
    # item in the same actor/turn, in journal order. This is a run-completeness
    # signal, not proof that those two rows represent the same call.
    proposed: dict[tuple[str, str, str], tuple[str, str]] = {}
    approved: dict[tuple[str, str], set[tuple[str, str]]] = {}
    reviewed_completion = False
    for row in rows:
        event = row["event"]
        actor, turn, call = (event.get("actor_id"), event.get("turn_id"),
                             event.get("call_id"))
        if (row["origin"] == "hook_observation"
                and event.get("kind") == "action_proposed"):
            native = _native_proposal(event)
            if native is not None:
                proposed[(actor, turn, call)] = native
        elif (row["origin"] in {"command_validator", "operator"}
              and event.get("kind") in {"review_decision", "operator_decision"}
              and event.get("payload", {}).get("decision") == "approve"):
            native = proposed.get((actor, turn, call))
            if native is not None:
                approved.setdefault((actor, turn), set()).add(native)
        elif (row["origin"] == "runtime"
              and event.get("kind") == "agent_tool_observation"):
            native = _native_completion(event)
            if native is not None and native in approved.get((actor, turn), set()):
                reviewed_completion = True
    audit = ([{"kind": "container_started"}] if lead_started else []) + [
        {"kind": "tool_proposal"} for _ in proposals
    ]
    coverage = score_coverage(spec, store, audit)
    finished = (report is not None and report.result.outcome in {"no_candidates", "candidates"}
                and report.result.lead_status == "completed")
    reason = error or (report.result.error if report is not None else "native run did not finish")
    if finished and not lead_started:
        reason = "native lead container did not start"
    elif finished and not reviewed_completion:
        reason = "no approved native hook and completed Kali tool item in one actor turn"
    elif not finished and not reason:
        reason = "native run did not complete"
    status = "complete" if finished and lead_started and reviewed_completion else "incomplete"
    if status == "incomplete":
        coverage.note = reason
    return NativeBlindObservation(
        status=status, coverage=coverage,
        run_id=report.run_id if report else run_id,
        scope_digest=report.scope_digest if report else scope_digest,
        journal_path=str(report.journal_path if report else journal_path or ""),
        model=model, cyber_access_program=cyber_access_program,
        error=reason if status == "incomplete" else "",
    )
