"""Opt-in real Codex text turn through the candidate networkless supervisor."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor
from zero.runtime.native_cli import resolve_codex_provider_routes


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


class _UnusedReviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-unused"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("text_completed", self.actor_id, turn_id, "unused", "unused",
                         payload={"item": {"text": (
                             '{"decision":"reject","reason":"text-only probe"}'
                         )}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "unused", "unused")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


@pytest.mark.parametrize("target_scheme", ["http", "https"])
async def test_real_codex_text_turn_uses_native_supervisor(
    tmp_path: Path, target_scheme: str,
):
    auth_source = Path.home() / ".codex" / "auth.json"
    if not auth_source.is_file():
        pytest.skip("host Codex subscription login unavailable")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode:
        pytest.skip(f"Build {IMAGE} before running this live test")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n"
        f'{{"version":1,"allow":["{target_scheme}://fixture.test:8080"],'
        '"exclude":[]}\n'
        "```\n", encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    session_id = f"native-live-{target_scheme}-session"
    decisions: list[tuple[str, str, bool]] = []
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id=session_id, run_id="native-live-run", actor_id="lead",
            reviewer=CommandValidatorAgent(_UnusedReviewer(), layout.scope),
            auth_source=auth_source,
            target_routes={Origin(target_scheme, "fixture.test", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            provider_routes=resolve_codex_provider_routes(),
            egress_observer=lambda method, origin, allowed:
                decisions.append((method, origin, allowed)),
        )
        try:
            await supervisor.start(timeout=60)
            for turn_id, prompt in (
                ("live-text-1", "Reply with exactly READY. Do not use tools."),
                ("live-text-2", "Reply with exactly AGAIN. Do not use tools."),
            ):
                await supervisor.start_turn(prompt, turn_id=turn_id)
                finished = await supervisor.wait_turn(turn_id, timeout=150)
                assert finished["payload"]["status"] == "completed"
            rows = journal.events_after(session_id)
            text = "".join(row["event"]["payload"]["text"] for row in rows
                           if row["event"]["kind"] == "agent_text_end")
            assert "READY" in text
            assert "AGAIN" in text
            assert all(row["event"]["kind"] != "agent_tool_observation" for row in rows)
            provider_origins = {"https://chatgpt.com:443", "https://api.openai.com:443"}
            assert any(accepted and method != "CONNECT" and origin in provider_origins
                       for method, origin, accepted in decisions)
            assert all("/" not in origin.removeprefix("https://")
                       for _method, origin, _accepted in decisions
                       if origin.startswith("https://chatgpt.com:")
                       or origin.startswith("https://api.openai.com:"))
        finally:
            await supervisor.close()
        assert not (layout.run_root / "auth-stage").exists()
        assert not (layout.run_root / "actor-scope.md").exists()
        assert subprocess.run(
            ["docker", "container", "inspect", supervisor.name], capture_output=True,
        ).returncode != 0
