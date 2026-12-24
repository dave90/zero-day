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
    lead_max_turns: int
    pentester_max_turns: int
    validator_max_turns: int
    max_workers: int = 20
    max_children_per_task: int = 10
    max_task_attempts: int = 5
    swarm_worker_max_turns: int = 2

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
    turns = (
        config.get("native_swarm_lead_max_turns", 50) if mode == "swarm"
        else config.get("native_lead_max_turns", 50),
        config.get("native_pentester_max_turns", 50),
        config.get("native_validator_max_turns", 50),
    )
    max_workers = config.get("native_swarm_max_workers", 20)
    children = config.get("native_swarm_children_per_task", 10)
    attempts = config.get("native_swarm_task_attempts", 5)
    worker_turns = config.get("native_swarm_worker_max_turns", 2)
    if (type(configured_total) is not int or not 1 <= configured_total <= 500
            or type(configured_concurrent) is not int or not 1 <= configured_concurrent <= 100
            or any(type(value) is not int or not 1 <= value <= 100 for value in turns)
            or type(max_workers) is not int or not 1 <= max_workers <= 100
            or type(children) is not int or not 0 <= children <= 10
            or type(attempts) is not int or not 1 <= attempts <= 20
            or type(worker_turns) is not int or not 1 <= worker_turns <= 100):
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
                            configured_concurrent, *turns,
                            max_workers, children, attempts, worker_turns)
