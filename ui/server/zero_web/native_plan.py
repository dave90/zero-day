"""Bounded actor plan shared by Studio native launch and crash recovery."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NativeStudioPlan:
    execution_mode: str
    max_pentesters: int
    max_validations: int
    max_concurrent: int

    @property
    def actor_ids(self) -> tuple[str, ...]:
        return ("lead", *(f"pentester-{i}" for i in range(1, self.max_pentesters + 1)),
                *(f"finding-validator-{i}" for i in range(1, self.max_validations + 1)))


def native_studio_plan(config: dict) -> NativeStudioPlan:
    """Honor smaller Studio subagent caps and bound the native candidate path."""
    mode = config.get("execution_mode", "a")
    if mode not in {"a", "c"}:
        raise ValueError("Native Studio needs single-agent or orchestrated mode")
    configured_total = config.get("max_total_subagents", 0)
    configured_concurrent = config.get("max_subagents", 3)
    if (type(configured_total) is not int or configured_total < 0
            or type(configured_concurrent) is not int or configured_concurrent < 1):
        raise ValueError("Native Studio actor budgets are invalid")
    if mode == "a":
        pentesters = 0
        validators = min(3, configured_total or 3)
    else:
        total = min(6, configured_total or 6)
        pentesters = min(3, total // 2)
        validators = min(3, total - pentesters)
    return NativeStudioPlan(mode, pentesters, validators,
                            min(3, configured_concurrent))
