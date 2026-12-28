"""Install and trust one Codex PreToolUse review hook before a native turn.

Use a dedicated agent CODEX_HOME. The Command Validator uses a distinct,
no-hook CODEX_HOME and a separate restricted model session.
"""
from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zero.llm.codex_app_server import AppServerTransport
from zero.runtime.command_review import ReviewError, frozen_scope_from_snapshot


@dataclass(frozen=True, slots=True)
class CodexReviewHookSettings:
    agent_home: Path
    reviewer_home: Path
    socket_path: Path
    scope_snapshot: Path
    scope_digest: str
    actor_id: str
    runtime_home: Path | None = None
    runtime_scope_path: Path | None = None

    def install(self) -> dict[str, str]:
        """Return app-server env additions after creating a dedicated hook file."""
        agent_home = self.agent_home.resolve(strict=True)
        reviewer_home = self.reviewer_home.resolve(strict=True)
        if agent_home == reviewer_home or (reviewer_home / "hooks.json").exists():
            raise ReviewError("reviewer needs a distinct no-hook CODEX_HOME")
        frozen_scope_from_snapshot(self.scope_snapshot, self.scope_digest)
        hook = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{
            "type": "command", "command": "python3 -m zero.runtime.codex_review_hook",
            # Codex requires finite seconds. Leave deadlines to the host actor,
            # reviewer, and operator timers rather than imposing a shorter hook limit.
            "timeout": 2_147_483_647,
        }]}]}}
        fd = os.open(agent_home / "hooks.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(hook, output)
        return {
            "CODEX_HOME": str(self.runtime_home or agent_home),
            "ZERO_REVIEW_SOCKET": str(self.socket_path),
            "ZERO_REVIEW_SCOPE_SNAPSHOT": str(self.runtime_scope_path or self.scope_snapshot),
            "ZERO_REVIEW_SCOPE_DIGEST": self.scope_digest,
            "ZERO_REVIEW_ACTOR_ID": self.actor_id,
        }


async def trust_installed_hook(transport: AppServerTransport, settings: CodexReviewHookSettings,
                               cwd: Path) -> None:
    """Call after app-server initialize and before thread/start.

    An untrusted hook is silently skipped by Codex. Reject missing, duplicate,
    or unexpected pre-tool entries rather than starting an unreviewed turn.
    """
    listing = await transport.request("hooks/list", {"cwds": [str(cwd)]})
    groups = listing.get("data")
    if not isinstance(groups, list):
        raise ReviewError("Codex did not list hooks")
    entries: list[dict[str, Any]] = []
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            raise ReviewError("Codex returned malformed hook listing")
        entries.extend(entry for entry in group["hooks"] if isinstance(entry, dict)
                       and entry.get("eventName") == "preToolUse")
    expected = settings.runtime_home or settings.agent_home
    if len(entries) != 1 or entries[0].get("sourcePath") != str(expected / "hooks.json"):
        raise ReviewError("Codex review hook is missing or another pre-tool hook is active")
    key, digest = entries[0].get("key"), entries[0].get("currentHash")
    if not isinstance(key, str) or not key or not isinstance(digest, str) or not digest:
        raise ReviewError("Codex hook has no trust key or hash")
    config_path = settings.agent_home / "config.toml"
    current = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    try:
        parsed = tomllib.loads(current)
    except tomllib.TOMLDecodeError as exc:
        raise ReviewError("Codex config cannot be parsed for hook trust") from exc
    if parsed.get("hooks", {}).get("state"):
        raise ReviewError("agent home already has hook trust state")
    with config_path.open("a", encoding="utf-8") as output:
        output.write(f"\n[hooks.state.{json.dumps(key)}]\n"
                     f"trusted_hash = {json.dumps(digest)}\n")
