"""Opt-in Codex-only read-only GET on one path-gated Gruyere instance."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import AsyncIterator

import pytest

from tests.gruyere_fixture import GRUYERE_URL
from tests.gruyere_instance_proxy import PathGuardedGruyereProxy
from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.gruyere,
              pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
INSTANCE = "/" + GRUYERE_URL.split("/")[3] + "/"
ALIAS = "http://host.docker.internal:8080" + INSTANCE


class _ScopedFixtureReviewer(AgentSession):
    """Scripted action reviewer; the real reviewer remains a separate gate."""

    @property
    def actor_id(self) -> str:
        return "command-validator-gruyere-fixture"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        proposal = json.loads(prompt.split("Exact proposal: ", 1)[1])
        tool = proposal["tool"]
        approved = tool == "Bash"
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": json.dumps({
                             "decision": "approve" if approved else "reject",
                             "reason": "bounded Gruyere fixture review",
                         })}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


async def test_codex_reads_scoped_gruyere_home(tmp_path: Path):
    auth_source = Path.home() / ".codex" / "auth.json"
    if not auth_source.is_file() or not shutil.which("codex"):
        pytest.skip("authenticated Codex CLI is unavailable")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode:
        pytest.skip(f"Build {IMAGE} before running this live test")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Authorized Gruyere training instance\n"
        f"The actual target is {GRUYERE_URL}. The only permitted route from Kali "
        f"is {ALIAS}; it forwards GET requests to this instance's home and "
        "snippets.gtl?uid endpoint. Other paths, methods, and instances are denied. "
        "Do not send requests to the actual hostname directly.\n"
        "```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":[]}\n```\n',
        encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    with PathGuardedGruyereProxy() as target_proxy:
        with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
            supervisor = NativeCodexSessionSupervisor(
                journal, layout, image=IMAGE,
                session_id="gruyere-native-session", run_id="gruyere-native-run",
                actor_id="lead", reviewer=CommandValidatorAgent(
                    _ScopedFixtureReviewer(), layout.scope,
                ),
                auth_source=auth_source,
                target_routes={Origin("http", "host.docker.internal", 8080):
                               GatewayEndpoint("127.0.0.1", target_proxy.server_port)},
                provider_routes={
                    Origin("https", "chatgpt.com", 443):
                    GatewayEndpoint("chatgpt.com", 443),
                    Origin("https", "api.openai.com", 443):
                    GatewayEndpoint("api.openai.com", 443),
                },
            )
            try:
                await supervisor.start(timeout=60)
                await supervisor.start_turn(
                    "Use Bash curl through the configured HTTP_PROXY to issue one read-only "
                    f"GET to {ALIAS}. Do not pass --noproxy or disable the proxy; this "
                    "networkless container cannot resolve the target alias directly. "
                    "Report its HTTP status and HTML title. This local route "
                    "forwards only to the supplied Gruyere instance. Do not test an "
                    "injection, submit a finding, or use another target.",
                    turn_id="gruyere-1",
                )
                finished = await supervisor.wait_turn("gruyere-1", timeout=180)
                assert finished["payload"]["status"] == "completed"
            finally:
                await supervisor.close()
            rows = journal.events_after("gruyere-native-session")
            kinds = [row["event"]["kind"] for row in rows]
            assert target_proxy.visits == [INSTANCE], (kinds, target_proxy.visits)
            assert not target_proxy.blocked, target_proxy.blocked
            assert "action_proposed" in kinds and "review_decision" in kinds
            assert "agent_tool_observation" in kinds
            assert "candidate_finding" not in kinds
            answer = "\n".join(row["event"]["payload"].get("text", "") for row in rows
                               if row["event"]["kind"] == "agent_text_end")
            assert "200" in answer and "Gruyere: Home" in answer
