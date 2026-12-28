"""Studio configuration for the native Codex runtime."""
from __future__ import annotations

import json
import shlex
from pathlib import Path, PurePosixPath

from pydantic import ConfigDict, StrictBool, StrictInt, StrictStr, create_model

from zero_web.native_plan import native_studio_plan

SCHEMA = json.loads(Path(__file__).with_name("config-schema.json").read_text())
TYPES = {
    "text": StrictStr,
    "select": StrictStr,
    "boolean": StrictBool,
    "number": StrictInt,
}
FIELDS = {}
for field in SCHEMA:
    typ = TYPES[field["type"]]
    if field["default"] is None:
        typ = typ | None
    FIELDS[field["key"]] = (typ, field["default"])
RunConfig = create_model("RunConfig", __config__=ConfigDict(extra="forbid"), **FIELDS)


def relative_name(value: str) -> str:
    """A portable relative path, never an absolute path, drive name or traversal."""
    path = PurePosixPath(value)
    if not value or "\\" in value or ":" in value or "\x00" in value:
        raise ValueError("Use a relative path inside this engagement")
    if path.is_absolute() or any(part in {"..", "."} for part in value.split("/")):
        raise ValueError("Path escapes the engagement directory")
    if any(part.startswith(".") for part in path.parts):
        raise ValueError("Hidden paths are reserved for runtime state")
    return str(path)


def validate_config(raw: dict) -> dict:
    # Saved attacks may contain retired turn budgets. They cannot be converted
    # into seconds, and their old default must not impose a new timeout.
    retired = {"native_lead_max_turns", "native_pentester_max_turns",
               "native_validator_max_turns", "native_swarm_lead_max_turns",
               "native_swarm_worker_max_turns", "llm_timeout"}
    cfg = RunConfig.model_validate({key: value for key, value in raw.items()
                                    if key not in retired}).model_dump()
    for field in SCHEMA:
        value = cfg[field["key"]]
        if field["choices"] and value not in field["choices"]:
            raise ValueError(f"Invalid {field['label']}")
    for field in SCHEMA:
        if field["key"].endswith("_timeout"):
            value = cfg[field["key"]]
            if value is not None and value <= 0:
                raise ValueError(f"{field['label']} must be positive or blank")
    if not 1 <= cfg["max_subagents"] <= 100:
        raise ValueError("Max concurrent actors must be between 1 and 100")
    if not 1 <= cfg["max_total_subagents"] <= 500:
        raise ValueError("Total specialist budget must be between 1 and 500")
    if not 1 <= cfg["native_swarm_max_workers"] <= 100:
        raise ValueError("Swarm worker count must be between 1 and 100")
    children = cfg["native_swarm_children_per_task"]
    if children is not None and children < 0:
        raise ValueError("Swarm children per task must be nonnegative or blank for no limit")
    if not 1 <= cfg["native_swarm_task_attempts"] <= 20:
        raise ValueError("Swarm task attempts must be between 1 and 20")
    if not cfg["container_image"].strip():
        raise ValueError("Kali image is required")
    if cfg["native_daybreak_blue"] and (
            not cfg["model"].strip() or cfg["model"].lower().startswith("claude")):
        raise ValueError("Daybreak Blue requires an explicit Codex model")
    cfg["files_root"] = relative_name(cfg["files_root"])
    return cfg


def command_for(cfg: dict) -> str:
    plan = native_studio_plan(cfg)
    args = ["uv", "run", "zero", "run"]
    if cfg["goal"]:
        args += ["--goal", cfg["goal"]]
    args += [
        "--execution-mode", plan.execution_mode,
        "--target-route", "ORIGIN=IP:PORT",
        "--image", cfg["container_image"],
        "--max-pentesters", str(plan.max_pentesters),
        "--max-validations", str(plan.max_validations),
        "--max-concurrent", str(plan.max_concurrent),
    ]
    if plan.execution_mode == "swarm":
        args += [
            "--max-workers", str(plan.max_workers),
            "--max-task-attempts", str(plan.max_task_attempts),
        ]
        if plan.max_children_per_task is not None:
            args += ["--max-children-per-task", str(plan.max_children_per_task)]
    for field in SCHEMA:
        if field["key"].endswith("_timeout") and cfg.get(field["key"]) is not None:
            args += [field["flag"], str(cfg[field["key"]])]
    if cfg["model"]:
        args += ["--model", cfg["model"]]
    if cfg["native_daybreak_blue"]:
        args.append("--daybreak-blue")
    return shlex.join(args)
