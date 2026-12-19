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
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id=session_id, run_id="native-live-run", actor_id="lead",
            reviewer=CommandValidatorAgent(_UnusedReviewer(), layout.scope),
            auth_source=auth_source,
            target_routes={Origin(target_scheme, "fixture.test", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            provider_routes={
                Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
                Origin("https", "api.openai.com", 443): GatewayEndpoint("api.openai.com", 443),
            },
        )
        try:
            await supervisor.start(timeout=60)
            await supervisor.start_turn("Reply with exactly READY. Do not use tools.",
                                        turn_id="live-text-1")
            finished = await supervisor.wait_turn("live-text-1", timeout=150)
            assert finished["payload"]["status"] == "completed"
            rows = journal.events_after(session_id)
            text = "".join(row["event"]["payload"]["text"] for row in rows
                           if row["event"]["kind"] == "agent_text_end")
            assert "READY" in text
            assert all(row["event"]["kind"] != "agent_tool_observation" for row in rows)
        finally:
            await supervisor.close()
        assert not (layout.run_root / "auth-stage").exists()
        assert not (layout.run_root / "actor-scope.md").exists()
        assert subprocess.run(
            ["docker", "container", "inspect", supervisor.name], capture_output=True,
        ).returncode != 0
