"""Bounded actor plan shared by Studio native launch and crash recovery."""
from __future__ import annotations

from dataclasses import dataclass

from zero.runtime.native_cli import split_specialist_budget


@dataclass(frozen=True, slots=True)
class NativeStudioPlan:
    execution_mode: str
    max_pentesters: int
    max_validations: int
    max_concurrent: int
    max_workers: int = 20
    max_children_per_task: int | None = None
    max_task_attempts: int = 5
    lead_timeout: float | None = None
    pentester_timeout: float | None = None
    validator_timeout: float | None = None
    swarm_worker_timeout: float | None = None
    task_reviewer_timeout: float | None = None
    plan_reviewer_timeout: float | None = None

    @property
    def actor_ids(self) -> tuple[str, ...]:
        if self.execution_mode == "swarm":
            # Workers and reviewers are created from the approved task board.
            return ("lead",)
        return ("lead", *(f"pentester-{i}" for i in range(1, self.max_pentesters + 1)),
                *(f"finding-validator-{i}" for i in range(1, self.max_validations + 1)))

    def allows_actor_id(self, actor_id: str) -> bool:
        return (actor_id in self.actor_ids or self.execution_mode == "swarm"
                or self.execution_mode == "c" and actor_id in {
                    "lead-review-1", "lead-review-2", "lead-final",
                })


def native_studio_plan(config: dict) -> NativeStudioPlan:
    """Honor smaller Studio subagent caps and bound the native candidate path."""
    mode = config.get("execution_mode", "a")
    if mode not in {"a", "c", "swarm"}:
        raise ValueError("Native Studio needs single-agent, orchestrated, or swarm mode")
    configured_total = config.get("max_total_subagents", 500)
    configured_concurrent = config.get("max_subagents", 100)
    timeouts = {role + "_timeout": config.get("native_" + role + "_timeout")
                for role in ("lead", "pentester", "validator", "swarm_worker",
                             "task_reviewer", "plan_reviewer")}
    max_workers = config.get("native_swarm_max_workers", 20)
    children = config.get("native_swarm_children_per_task")
    attempts = config.get("native_swarm_task_attempts", 5)
    if (type(configured_total) is not int or not 1 <= configured_total <= 500
            or type(configured_concurrent) is not int or not 1 <= configured_concurrent <= 100
            or any(value is not None and (type(value) is not int or value <= 0)
                   for value in timeouts.values())
            or type(max_workers) is not int or not 1 <= max_workers <= 100
            or children is not None and (type(children) is not int or children < 0)
            or type(attempts) is not int or not 1 <= attempts <= 20):
        raise ValueError("Native Studio actor budgets are invalid")
    if mode == "a":
        pentesters = 0
        validators = configured_total
    elif mode == "c":
        pentesters, validators = split_specialist_budget(configured_total)
    else:
        if configured_concurrent < 2:
            raise ValueError("Swarm needs at least two concurrent actor slots")
        pentesters = 0
        validators = configured_total
    return NativeStudioPlan(mode, pentesters, validators,
                            configured_concurrent,
                            max_workers, children, attempts, **timeouts)
