"""Codex model settings used by native Studio sessions."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path


def codex_home() -> Path:
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")


def codex_model(model: str | None) -> str:
    return "" if not model or model.lower().startswith("claude") else model


def codex_configured_model() -> str:
    try:
        with (codex_home() / "config.toml").open("rb") as source:
            config = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError):
        return ""
    model = config.get("model")
    return model if isinstance(model, str) else ""
