"""Host-owned, journal-backed plan and task board for native swarm runs.

Actors may propose plans and dossiers, but only these host transitions change
ownership or completion. Transitions write replayable deltas with periodic full
checkpoints to the native journal before becoming visible to the caller.
"""
from __future__ import annotations

import copy
import base64
import binascii
import json
import re
import threading
import time
import uuid
import zlib
from collections.abc import Callable
from typing import Any

from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostEvent


MAX_PLAN_BYTES = 131_072
MAX_PLAN_ITEMS = 100
MAX_BOARD_BYTES = 16 * 1024 * 1024
CHECKPOINT_INTERVAL = 50
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_STATUSES = frozenset({"not_started", "in_progress", "to_verify", "closed"})


class SwarmBoardError(ValueError):
    """An untrusted plan or requested board transition is invalid."""


def board_state_from_event(payload: dict[str, Any],
                           previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """Replay a delta or read a compressed or plain full checkpoint."""
    if "state_delta" in payload:
        if previous is None:
            raise SwarmBoardError("board delta has no prior checkpoint")
        state = copy.deepcopy(previous)
        try:
            for action, path, value in payload["state_delta"]:
                node = state
                for part in path[:-1]:
                    node = node[part]
                if action == "set":
                    node[path[-1]] = value
                elif action == "remove":
                    del node[path[-1]]
                elif action == "append":
                    node[path[-1]].extend(value)
                else:
                    raise SwarmBoardError("board delta has an unknown action")
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise SwarmBoardError("board delta cannot be applied") from exc
    elif "state" in payload:
        state = payload["state"]
    else:
        try:
            compressed = base64.b64decode(payload["state_zlib"], validate=True)
            decoder = zlib.decompressobj()
            raw = decoder.decompress(compressed, MAX_BOARD_BYTES + 1)
            if len(raw) > MAX_BOARD_BYTES or decoder.unconsumed_tail:
                raise SwarmBoardError("board snapshot exceeds its decode limit")
            raw += decoder.flush()
            if len(raw) > MAX_BOARD_BYTES or not decoder.eof:
                raise SwarmBoardError("board snapshot is incomplete or oversized")
            state = json.loads(raw)
        except (KeyError, TypeError, ValueError, binascii.Error, zlib.error) as exc:
            raise SwarmBoardError("board snapshot cannot be decoded") from exc
    if not isinstance(state, dict):
        raise SwarmBoardError("board snapshot must be an object")
    return state


def _board_delta(previous: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    if len(json.dumps(state, allow_nan=False, separators=(",", ":")).encode()) > MAX_BOARD_BYTES:
        raise SwarmBoardError("board exceeds its 16 MB state budget")
    actions: list[list[Any]] = []

    def visit(before: Any, after: Any, path: list[str]) -> None:
        if before == after:
            return
        if isinstance(before, dict) and isinstance(after, dict):
            for key in before.keys() - after.keys():
                actions.append(["remove", [*path, key], None])
            for key in after:
                if key not in before:
                    actions.append(["set", [*path, key], after[key]])
                else:
                    visit(before[key], after[key], [*path, key])
        elif (isinstance(before, list) and isinstance(after, list)
              and len(after) >= len(before) and after[:len(before)] == before):
            actions.append(["append", path, after[len(before):]])
        else:
            actions.append(["set", path, after])

    visit(previous, state, [])
    raw = json.dumps(actions, allow_nan=False, separators=(",", ":")).encode()
    if len(raw) > 900_000:
        return _board_state_payload(state)
    return {"state_delta": actions}


def _board_state_payload(state: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(state, allow_nan=False, separators=(",", ":")).encode()
    if len(raw) <= 32_768:
        return {"state": state}
    if len(raw) > MAX_BOARD_BYTES:
        raise SwarmBoardError("board exceeds its 16 MB state budget")
    encoded = base64.b64encode(zlib.compress(raw, level=6)).decode()
    if len(encoded) > 900_000:
        raise SwarmBoardError("compressed board exceeds the journal event budget")
    return {"state_zlib": encoded}


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SwarmBoardError("plan contains a duplicate JSON key")
        result[key] = value
    return result


def _text(value: Any, label: str, *, limit: int = 4000) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(char) < 32 and char not in "\n\t" for char in value)):
        raise SwarmBoardError(f"{label} must be bounded nonempty text")
    return value.strip()


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise SwarmBoardError(f"{label} has an invalid ID")
    return value


def _criteria(value: Any, label: str) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not 1 <= len(value) <= 20:
        raise SwarmBoardError(f"{label} needs one to twenty acceptance criteria")
    return [_text(item, label, limit=1000) for item in value]


def _ids(value: Any, label: str, *, limit: int = MAX_PLAN_ITEMS) -> list[str]:
    if not isinstance(value, list) or len(value) > limit:
        raise SwarmBoardError(f"{label} must be a bounded list")
    result = [_id(item, label) for item in value]
    if len(set(result)) != len(result):
        raise SwarmBoardError(f"{label} contains duplicate IDs")
    return result


def _priority(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 5:
        raise SwarmBoardError("priority must be an integer from 1 to 5")
    return value


def parse_swarm_plan(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Normalize an exact, surface-based plan without accepting agent status."""
    if isinstance(raw, str):
        try:
            if len(raw.encode("utf-8")) > MAX_PLAN_BYTES:
                raise SwarmBoardError("plan exceeds the size limit")
            raw = json.loads(raw, object_pairs_hook=_unique_keys)
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise SwarmBoardError("plan must be one JSON object") from exc
    if not isinstance(raw, dict) or set(raw) != {
        "goal", "inventory", "gaps", "epics", "tasks",
    }:
        raise SwarmBoardError("plan needs goal, inventory, gaps, epics, and tasks")
    goal = _text(raw["goal"], "goal")
    for field in ("inventory", "gaps", "epics", "tasks"):
        if not isinstance(raw[field], list) or len(raw[field]) > MAX_PLAN_ITEMS:
            raise SwarmBoardError(f"{field} must be a bounded list")
    epics: list[dict[str, Any]] = []
    for item in raw["epics"]:
        if not isinstance(item, dict) or set(item) != {
            "id", "title", "description", "priority", "acceptance_criteria",
        }:
            raise SwarmBoardError("epic has invalid fields")
        epics.append({
            "id": _id(item["id"], "epic"), "title": _text(item["title"], "epic title", limit=200),
            "description": _text(item["description"], "epic description"),
            "priority": _priority(item["priority"]),
            "acceptance_criteria": _criteria(item["acceptance_criteria"], "epic"),
        })
    epic_ids = {item["id"] for item in epics}
    if not epics or len(epic_ids) != len(epics):
        raise SwarmBoardError("plan needs distinct app-section epics")
    inventory: list[dict[str, str]] = []
    for item in raw["inventory"]:
        if not isinstance(item, dict) or set(item) != {"id", "description", "epic_id"}:
            raise SwarmBoardError("inventory item has invalid fields")
        epic_id = _id(item["epic_id"], "inventory epic")
        if epic_id not in epic_ids:
            raise SwarmBoardError("observed surface has no epic")
        inventory.append({"id": _id(item["id"], "surface"),
                          "description": _text(item["description"], "surface"),
                          "epic_id": epic_id})
    gaps: list[dict[str, str]] = []
    for item in raw["gaps"]:
        if not isinstance(item, dict) or set(item) != {"id", "description", "epic_id"}:
            raise SwarmBoardError("unexplored area has invalid fields")
        epic_id = _id(item["epic_id"], "gap epic")
        if epic_id not in epic_ids:
            raise SwarmBoardError("unexplored area has no epic")
        gaps.append({"id": _id(item["id"], "gap"),
                     "description": _text(item["description"], "gap"),
                     "epic_id": epic_id})
    surface_ids = {item["id"] for item in inventory}
    gap_ids = {item["id"] for item in gaps}
    if (len(surface_ids) != len(inventory) or len(gap_ids) != len(gaps)
            or surface_ids & gap_ids):
        raise SwarmBoardError("surface and gap IDs must be distinct")
    surfaces = {item["id"]: item["epic_id"] for item in inventory + gaps}
    tasks: list[dict[str, Any]] = []
    for item in raw["tasks"]:
        if not isinstance(item, dict) or set(item) != {
            "id", "epic_id", "title", "description", "priority",
            "acceptance_criteria", "dependencies", "surface_ids",
        }:
            raise SwarmBoardError("task has invalid fields")
        epic_id = _id(item["epic_id"], "task epic")
        if epic_id not in epic_ids:
            raise SwarmBoardError("task names an unknown epic")
        task_id = _id(item["id"], "task")
        covered = _ids(item["surface_ids"], "task surface IDs")
        if not covered or any(surfaces.get(surface) != epic_id for surface in covered):
            raise SwarmBoardError(f"task {task_id} must cover surfaces in its own epic")
        tasks.append({
            "id": task_id, "epic_id": epic_id,
            "title": _text(item["title"], "task title", limit=200),
            "description": _text(item["description"], "task description"),
            "priority": _priority(item["priority"]),
            "acceptance_criteria": _criteria(item["acceptance_criteria"], "task"),
            "dependencies": _ids(item["dependencies"], "task dependencies"),
            "surface_ids": covered,
        })
    task_ids = {item["id"] for item in tasks}
    if not tasks or len(task_ids) != len(tasks):
        raise SwarmBoardError("plan needs distinct tasks")
    if any(not any(task["epic_id"] == epic_id for task in tasks) for epic_id in epic_ids):
        raise SwarmBoardError("every epic needs a task")
    if set(surfaces) - {surface for task in tasks for surface in task["surface_ids"]}:
        raise SwarmBoardError("inventory or unexplored area has no task")
    dependencies = {task["id"]: task["dependencies"] for task in tasks}
    if any(task_id in deps or any(dep not in task_ids for dep in deps)
           for task_id, deps in dependencies.items()):
        raise SwarmBoardError("task dependency is unknown or self-referential")
    visited: set[str] = set()
    visiting: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise SwarmBoardError("task dependencies contain a cycle")
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in dependencies[task_id]:
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in task_ids:
        visit(task_id)
    return {"goal": goal, "inventory": inventory, "gaps": gaps,
            "epics": epics, "tasks": tasks}


class NativeSwarmBoard:
    """Single host writer with replayable snapshots and guarded transitions."""

    def __init__(self, journal: RuntimeJournal, run_id: str, scope_digest: str,
                 *, clock: Callable[[], float] = time.time) -> None:
        self.journal = journal
        if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
            raise SwarmBoardError("run has an invalid ID")
        self.run_id = run_id
        self.scope_digest = _text(scope_digest, "scope digest", limit=128)
        self.session_id = f"board-{run_id}"
        self._clock = clock
        self._lock = threading.RLock()
        self._transition_count = 0
        self._state: dict[str, Any] = {
            "run_id": run_id, "scope_digest": scope_digest,
            "revision": 0, "approved_revision": None, "pending_plan": None,
            "plan_review": None,
            "plan": None, "tasks": {}, "epics": {}, "retired_tasks": {},
            "messages": [], "discoveries": [], "phase": "planning", "incomplete_reason": "",
        }
        for row in journal.events_after(self.session_id):
            event = row["event"]
            if (row["origin"] != "swarm_board" or event["kind"] != "board_snapshot"
                    or event["run_id"] != run_id):
                raise SwarmBoardError("board journal contains an unrelated event")
            state = board_state_from_event(event["payload"], self._state)
            if (not isinstance(state, dict) or state.get("run_id") != run_id
                    or state.get("scope_digest") != scope_digest):
                raise SwarmBoardError("board journal scope or run differs")
            self._state = state
            self._transition_count += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    def continue_work(self, attempts_per_task: int) -> dict[str, Any]:
        """Grant another bounded attempt window without replacing the approved plan."""
        if type(attempts_per_task) is not int or not 1 <= attempts_per_task <= 20:
            raise SwarmBoardError("continuation attempt allowance is invalid")

        def change(state: dict[str, Any]) -> None:
            if state["phase"] != "incomplete" or state["approved_revision"] is None:
                raise SwarmBoardError("only an incomplete approved board can continue")
            for task in state["tasks"].values():
                if task["status"] == "closed":
                    continue
                previous = task.get("attempt_budget", attempts_per_task)
                task["attempt_budget"] = max(previous, task["attempts"] + attempts_per_task)
                if task["blocker"] == "Task attempt budget exhausted":
                    task["blocker"] = ""
            state["phase"] = "execution"
            state["incomplete_reason"] = ""

        return self._commit("work_continued", {"attempts_per_task": attempts_per_task}, change)

    def _commit(self, operation: str, detail: dict[str, Any],
                change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        with self._lock:
            state = copy.deepcopy(self._state)
            change(state)
            payload = (_board_state_payload(state)
                       if self._transition_count % CHECKPOINT_INTERVAL == 0
                       else _board_delta(self._state, state))
            event = HostEvent(
                session_id=self.session_id, run_id=self.run_id,
                event_id=uuid.uuid4().hex, origin="swarm_board", actor_id="host-board",
                kind="board_snapshot", payload={
                    "operation": operation, "detail": detail, **payload,
                },
            )
            self.journal.append_host(event)
            self._state = state
            self._transition_count += 1
            return copy.deepcopy(state)

    def propose_plan(self, plan: str | dict[str, Any], *, source: str,
                     feedback: str = "") -> dict[str, Any]:
        normalized = parse_swarm_plan(plan)

        def change(state: dict[str, Any]) -> None:
            state["revision"] += 1
            state["pending_plan"] = normalized
            state["plan_review"] = None
            state["phase"] = "plan_review"

        return self._commit("plan_proposed", {"source": _text(source, "plan source"),
                                              "feedback": feedback}, change)

    def record_plan_review(self, revision: int, reviewer_id: str, *,
                           approved: bool, feedback: str) -> dict[str, Any]:
        reviewer_id = _id(reviewer_id, "planning reviewer")
        feedback = _text(feedback, "planning review feedback")

        def change(state: dict[str, Any]) -> None:
            if (state["pending_plan"] is None or state["revision"] != revision
                    or state["plan_review"] is not None):
                raise SwarmBoardError("planning review is stale")
            state["plan_review"] = {"revision": revision, "reviewer_id": reviewer_id,
                                    "approved": approved, "feedback": feedback}

        return self._commit("plan_reviewed", {"revision": revision,
                                               "approved": approved}, change)

    def request_plan_revision(self, revision: int, *, feedback: str) -> dict[str, Any]:
        feedback = _text(feedback, "plan revision feedback")

        def change(state: dict[str, Any]) -> None:
            if state["pending_plan"] is None or state["revision"] != revision:
                raise SwarmBoardError("plan revision request is stale")
            state["pending_plan"] = None
            state["plan_review"] = None
            state["phase"] = "execution" if state["approved_revision"] is not None \
                else "planning"

        return self._commit("plan_revision_requested", {"revision": revision,
                                                         "feedback": feedback}, change)

    def approve_plan(self, revision: int, *, operator_id: str) -> dict[str, Any]:
        def change(state: dict[str, Any]) -> None:
            if (type(revision) is not int or revision != state["revision"]
                    or state["pending_plan"] is None):
                raise SwarmBoardError("plan approval must name the current pending revision")
            if (state["plan_review"] is None or not state["plan_review"]["approved"]
                    or state["plan_review"]["revision"] != revision):
                raise SwarmBoardError("plan needs an accepted independent planning review")
            plan = state["pending_plan"]
            previous_plan = state["plan"]
            if previous_plan is not None:
                for epic_id, prior_epic in state["epics"].items():
                    if not prior_epic["coverage_reason"] or prior_epic["closed"]:
                        continue
                    before = (
                        prior_epic["spec"],
                        [item for item in previous_plan["inventory"] + previous_plan["gaps"]
                         if item["epic_id"] == epic_id],
                        [item for item in previous_plan["tasks"]
                         if item["epic_id"] == epic_id],
                    )
                    after = (
                        next((item for item in plan["epics"] if item["id"] == epic_id), None),
                        [item for item in plan["inventory"] + plan["gaps"]
                         if item["epic_id"] == epic_id],
                        [item for item in plan["tasks"] if item["epic_id"] == epic_id],
                    )
                    if before == after:
                        raise SwarmBoardError("epic gap requires changed coverage work")
            prior = state["tasks"]
            updated: dict[str, dict[str, Any]] = {}
            for spec in plan["tasks"]:
                previous = prior.get(spec["id"])
                if previous is not None and previous["spec"] == spec:
                    updated[spec["id"]] = previous
                else:
                    if previous is not None:
                        state["retired_tasks"][f"{spec['id']}@{previous['spec_revision']}"] = previous
                    updated[spec["id"]] = self._new_task(spec, revision)
            for task_id, previous in prior.items():
                if task_id not in updated:
                    state["retired_tasks"][f"{task_id}@{previous['spec_revision']}"] = previous
            state["plan"] = plan
            state["pending_plan"] = None
            state["plan_review"] = None
            state["approved_revision"] = revision
            state["tasks"] = updated
            mapped = {(item["epic_id"], item["description"].casefold()) for item in
                      plan["inventory"] + plan["gaps"]}
            for discovery in state["discoveries"]:
                if (discovery["epic_id"], discovery["description"].casefold()) in mapped:
                    discovery["resolved"] = True
            prior_epics = state["epics"]
            state["epics"] = {}
            for spec in plan["epics"]:
                previous = prior_epics.get(spec["id"])
                keep_closed = (previous is not None and previous["spec"] == spec
                               and previous["closed"] and all(
                                   task["status"] == "closed"
                                   for task in updated.values()
                                   if task["spec"]["epic_id"] == spec["id"]
                               ))
                state["epics"][spec["id"]] = {
                    "spec": spec, "closed": bool(keep_closed),
                    "coverage_reason": previous["coverage_reason"] if keep_closed else "",
                }
            state["phase"] = "execution"

        return self._commit("plan_approved", {"revision": revision,
                                              "operator_id": _id(operator_id, "operator")}, change)

    @staticmethod
    def _new_task(spec: dict[str, Any], revision: int) -> dict[str, Any]:
        return {
            "spec": spec, "spec_revision": revision, "status": "not_started",
            "assigned_worker": None, "lease_token": None, "lease_expires_at": None,
            "attempts": 0, "blocker": "", "dossier": None, "submission": None,
            "review_history": [],
        }

    def add_discovery(self, surface: dict[str, str], task: dict[str, Any],
                      *, source: str) -> dict[str, Any]:
        """Add work inside an approved epic without changing its accepted goal."""
        def change(state: dict[str, Any]) -> None:
            if state["plan"] is None or state["pending_plan"] is not None:
                raise SwarmBoardError("discovery needs a stable approved plan")
            plan = copy.deepcopy(state["plan"])
            plan["inventory"].append(surface)
            plan["tasks"].append(task)
            parsed = parse_swarm_plan(plan)
            epic_id = task["epic_id"]
            if state["epics"][epic_id]["closed"]:
                raise SwarmBoardError("closed epic needs an operator plan revision")
            state["revision"] += 1
            state["approved_revision"] = state["revision"]
            state["plan"] = parsed
            state["tasks"][task["id"]] = self._new_task(parsed["tasks"][-1], state["revision"])
            for discovery in state["discoveries"]:
                if (discovery["epic_id"] == surface["epic_id"]
                        and discovery["description"].casefold()
                        == surface["description"].casefold()):
                    discovery["resolved"] = True

        return self._commit("surface_discovered", {"source": _text(source, "source")}, change)

    def report_discovery(self, task_id: str, source: str,
                         description: str) -> dict[str, Any]:
        task_id, source = _id(task_id, "task"), _id(source, "source")
        description = _text(description, "discovered surface", limit=2000)

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if task is None:
                raise SwarmBoardError("discovery has no approved source task")
            epic_id = task["spec"]["epic_id"]
            if (any(item["epic_id"] == epic_id
                    and item["description"].casefold() == description.casefold()
                    for item in state["plan"]["inventory"] + state["plan"]["gaps"])
                    or any(discovery["epic_id"] == epic_id
                           and discovery["description"].casefold() == description.casefold()
                           for discovery in state["discoveries"])):
                return
            state["discoveries"].append({
                "id": uuid.uuid4().hex, "task_id": task_id,
                "epic_id": epic_id, "source": source,
                "description": description, "resolved": False,
            })

        return self._commit("surface_reported", {"task_id": task_id,
                                                  "description": description}, change)

    def assign(self, task_id: str, worker_id: str, *, lease_seconds: float | None) -> dict[str, Any]:
        task_id, worker_id = _id(task_id, "task"), _id(worker_id, "worker")
        if lease_seconds is not None and not 1 <= lease_seconds <= 86_400:
            raise SwarmBoardError("worker lease must be between one second and one day")
        token = uuid.uuid4().hex

        def change(state: dict[str, Any]) -> None:
            if state["approved_revision"] is None or task_id not in state["tasks"]:
                raise SwarmBoardError("task is not approved")
            task = state["tasks"][task_id]
            if task["status"] != "not_started":
                raise SwarmBoardError("only ready tasks may be assigned")
            if any(other["assigned_worker"] == worker_id
                   and other["status"] in {"in_progress", "to_verify"}
                   for other in state["tasks"].values()):
                raise SwarmBoardError("worker already owns a task")
            if any(state["tasks"][dep]["status"] != "closed"
                   for dep in task["spec"]["dependencies"]):
                raise SwarmBoardError("task dependencies are not closed")
            task.update(status="in_progress", assigned_worker=worker_id,
                        lease_token=token, lease_expires_at=(self._clock() + lease_seconds
                                                           if lease_seconds is not None else None),
                        blocker="")
            task["attempts"] += 1

        return self._commit("task_assigned", {"task_id": task_id, "worker_id": worker_id,
                                               "lease_token": token}, change)

    def release(self, task_id: str, *, reason: str) -> dict[str, Any]:
        task_id = _id(task_id, "task")

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if task is None or task["status"] not in {"in_progress", "to_verify"}:
                raise SwarmBoardError("task has no releasable assignment")
            task.update(status="not_started", assigned_worker=None,
                        lease_token=None, lease_expires_at=None,
                        blocker=_text(reason, "release reason"))

        return self._commit("task_released", {"task_id": task_id, "reason": reason}, change)

    def expire_leases(self) -> list[str]:
        expired = [task_id for task_id, task in self.snapshot()["tasks"].items()
                   if task["status"] == "in_progress" and task["lease_expires_at"] is not None
                   and task["lease_expires_at"] <= self._clock()]
        for task_id in expired:
            self.release(task_id, reason="Worker lease expired")
        return expired

    def block_task(self, task_id: str, reason: str) -> dict[str, Any]:
        task_id, reason = _id(task_id, "task"), _text(reason, "task blocker")

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if task is None or task["status"] == "closed":
                raise SwarmBoardError("closed or unknown task cannot be blocked")
            task["blocker"] = reason

        return self._commit("task_blocked", {"task_id": task_id, "reason": reason}, change)

    def submit(self, task_id: str, worker_id: str, lease_token: str,
               dossier: dict[str, Any]) -> dict[str, Any]:
        task_id, worker_id = _id(task_id, "task"), _id(worker_id, "worker")
        if not isinstance(lease_token, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_token):
            raise SwarmBoardError("task submission has an invalid lease token")
        if not isinstance(dossier, dict) or set(dossier) != {
            "surface_tested", "methods_and_roles", "positive_results", "negative_results",
            "unresolved_hypotheses", "artifacts", "candidate_ids", "finding_outcomes",
            "child_agent_ids",
        }:
            raise SwarmBoardError("task dossier has invalid fields")
        for key in ("surface_tested", "methods_and_roles", "positive_results",
                    "negative_results", "unresolved_hypotheses", "artifacts",
                    "candidate_ids", "child_agent_ids"):
            value = dossier[key]
            # Host-bound child identities must not introduce a per-task actor
            # quota. The serialized board size still bounds journal storage.
            if (not isinstance(value, list) or key != "child_agent_ids" and len(value) > 100
                    or any(not isinstance(item, str) or len(item) > 4000 for item in value)):
                raise SwarmBoardError(f"dossier {key} must be bounded text entries")
        if not dossier["artifacts"] and not dossier["positive_results"] and not dossier["negative_results"]:
            raise SwarmBoardError("task submission needs concrete test evidence")
        outcomes = dossier["finding_outcomes"]
        if not isinstance(outcomes, dict) or set(outcomes) != set(dossier["candidate_ids"]):
            raise SwarmBoardError("every candidate needs a validation outcome or pending reason")
        for item in outcomes.values():
            if (not isinstance(item, dict) or set(item) != {"verdict", "reason"}
                    or item["verdict"] not in {"confirmed", "rejected", "pending"}):
                raise SwarmBoardError("candidate outcome is invalid")
            _text(item["reason"], "candidate outcome reason")
        submission_id = uuid.uuid4().hex

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if (task is None or task["status"] != "in_progress"
                    or task["assigned_worker"] != worker_id
                    or task["lease_token"] != lease_token
                    or (task["lease_expires_at"] is not None
                        and task["lease_expires_at"] <= self._clock())):
                raise SwarmBoardError("task submission has no live worker lease")
            task["status"] = "to_verify"
            task["dossier"] = copy.deepcopy(dossier)
            task["submission"] = {"id": submission_id,
                                  "spec_revision": task["spec_revision"],
                                  "worker_id": worker_id, "submitted_at": self._clock()}

        return self._commit("task_submitted", {"task_id": task_id,
                                                "submission_id": submission_id}, change)

    def review(self, task_id: str, submission_id: str, spec_revision: int,
               reviewer_id: str, *, decision: str, reason: str,
               next_action: str = "") -> dict[str, Any]:
        task_id, reviewer_id = _id(task_id, "task"), _id(reviewer_id, "reviewer")
        if decision not in {"complete", "needs_work"}:
            raise SwarmBoardError("Task Reviewer must decide complete or needs_work")
        reason = _text(reason, "review reason")
        if decision == "needs_work":
            next_action = _text(next_action, "next action")

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if task is None or task["status"] != "to_verify" or task["submission"] is None:
                raise SwarmBoardError("task is not awaiting review")
            submission = task["submission"]
            if (submission["id"] != submission_id
                    or submission["spec_revision"] != spec_revision
                    or reviewer_id == submission["worker_id"]
                    or reviewer_id in task["dossier"]["child_agent_ids"]):
                raise SwarmBoardError("reviewer is stale or not independent")
            task["review_history"].append({
                "submission_id": submission_id, "spec_revision": spec_revision,
                "reviewer_id": reviewer_id, "decision": decision,
                "reason": reason, "next_action": next_action,
                "reviewed_at": self._clock(),
            })
            if decision == "complete":
                task.update(status="closed", assigned_worker=None, lease_token=None,
                            lease_expires_at=None, blocker="")
            elif task["lease_expires_at"] is not None and task["lease_expires_at"] > self._clock():
                task.update(status="in_progress", blocker=next_action, submission=None)
            else:
                task.update(status="not_started", assigned_worker=None,
                            lease_token=None, lease_expires_at=None,
                            blocker=next_action, submission=None)

        return self._commit("task_reviewed", {"task_id": task_id,
                                               "submission_id": submission_id,
                                               "decision": decision}, change)

    def review_failure(self, task_id: str, submission_id: str, reason: str) -> dict[str, Any]:
        task_id, reason = _id(task_id, "task"), _text(reason, "review failure")

        def change(state: dict[str, Any]) -> None:
            task = state["tasks"].get(task_id)
            if (task is None or task["status"] != "to_verify" or task["submission"] is None
                    or task["submission"]["id"] != submission_id):
                raise SwarmBoardError("review failure is stale")
            task["blocker"] = reason

        return self._commit("review_failed", {"task_id": task_id, "reason": reason}, change)

    def close_epic(self, epic_id: str, *, lead_id: str,
                   coverage_reason: str) -> dict[str, Any]:
        epic_id = _id(epic_id, "epic")
        coverage_reason = _text(coverage_reason, "coverage reason")

        def change(state: dict[str, Any]) -> None:
            epic = state["epics"].get(epic_id)
            if epic is None or epic["closed"]:
                raise SwarmBoardError("epic is unknown or already closed")
            if epic["coverage_reason"]:
                raise SwarmBoardError("epic coverage gap requires a plan revision")
            tasks = [task for task in state["tasks"].values()
                     if task["spec"]["epic_id"] == epic_id]
            if not tasks or any(task["status"] != "closed" for task in tasks):
                raise SwarmBoardError("epic still has open tasks")
            if any(not item["resolved"] and item["epic_id"] == epic_id
                   for item in state["discoveries"]):
                raise SwarmBoardError("epic has uncovered discovered surfaces")
            epic["closed"] = True
            epic["coverage_reason"] = coverage_reason

        return self._commit("epic_closed", {"epic_id": epic_id,
                                             "lead_id": _id(lead_id, "lead")}, change)

    def block_epic(self, epic_id: str, *, reason: str) -> dict[str, Any]:
        epic_id, reason = _id(epic_id, "epic"), _text(reason, "epic coverage gap")

        def change(state: dict[str, Any]) -> None:
            epic = state["epics"].get(epic_id)
            if epic is None or epic["closed"]:
                raise SwarmBoardError("only an open epic can have a coverage gap")
            epic["coverage_reason"] = reason

        return self._commit("epic_gap", {"epic_id": epic_id, "reason": reason}, change)

    def message(self, sender: str, recipients: list[str], text: str) -> dict[str, Any]:
        sender = _id(sender, "sender")
        recipients = _ids(recipients, "recipients", limit=30)
        content = _text(text, "message", limit=8000)
        if not recipients:
            raise SwarmBoardError("message needs a recipient")

        def change(state: dict[str, Any]) -> None:
            state["messages"].append({"id": uuid.uuid4().hex, "sender": sender,
                                      "recipients": recipients, "text": content,
                                      "created_at": self._clock()})
            state["messages"] = state["messages"][-100:]

        return self._commit("message", {"sender": sender, "recipients": recipients}, change)

    def finish(self, *, reason: str = "") -> dict[str, Any]:
        def change(state: dict[str, Any]) -> None:
            if state["approved_revision"] is None:
                raise SwarmBoardError("run has no approved plan")
            if not reason and any(not epic["closed"] for epic in state["epics"].values()):
                raise SwarmBoardError("run cannot finish with open epics")
            state["phase"] = "incomplete" if reason else "complete"
            state["incomplete_reason"] = reason

        return self._commit("run_finished", {"reason": reason}, change)


def board_report(state: dict[str, Any]) -> dict[str, Any]:
    """Keep tested, incomplete, and untested coverage separate from findings."""
    groups = []
    for epic_id, epic in state["epics"].items():
        tasks = [task for task in state["tasks"].values()
                 if task["spec"]["epic_id"] == epic_id]
        groups.append({
            "epic_id": epic_id, "title": epic["spec"]["title"],
            "closed": epic["closed"], "coverage_reason": epic["coverage_reason"],
            "closed_tasks": sum(task["status"] == "closed" for task in tasks),
            "incomplete_tasks": sum(task["status"] in {"in_progress", "to_verify"}
                                    or task["status"] == "not_started" and task["attempts"] > 0
                                    for task in tasks),
            "untested_tasks": sum(task["status"] == "not_started" and task["attempts"] == 0
                                  for task in tasks),
            "uncovered_discoveries": [item["description"] for item in state["discoveries"]
                                      if item["epic_id"] == epic_id and not item["resolved"]],
            "tasks": [{"id": task["spec"]["id"], "title": task["spec"]["title"],
                       "status": task["status"], "attempts": task["attempts"],
                       "blocker": task["blocker"], "dossier": task["dossier"],
                       "review_history": task["review_history"]} for task in tasks],
        })
    return {"run_id": state["run_id"], "revision": state["approved_revision"],
            "phase": state["phase"], "incomplete_reason": state["incomplete_reason"],
            "areas": groups}
