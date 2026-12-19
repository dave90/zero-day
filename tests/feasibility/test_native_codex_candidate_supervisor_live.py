"""Opt-in real Codex finding MCP call into pending host state."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.findings.store import FindingsStore
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.finding_projector import NativeFindingProjector
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


class _FindingReviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-synthetic-finding"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        proposal = json.loads(prompt.split("Exact proposal: ", 1)[1])
        allowed = proposal["tool"] == "mcp__zero_findings__submit_candidate_finding"
        decision = "approve" if allowed else "reject"
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": json.dumps({
                             "decision": decision, "reason": "synthetic local finding fixture",
                         })}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


async def test_real_codex_submits_pending_finding_through_native_mcp(tmp_path: Path):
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
        "# Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://fixture.test:8080"],"exclude":[]}\n'
        "```\n", encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id="native-finding-session", run_id="native-finding-run", actor_id="lead",
            reviewer=CommandValidatorAgent(_FindingReviewer(), layout.scope),
            auth_source=auth_source,
            target_routes={Origin("http", "fixture.test", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            provider_routes={
                Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
                Origin("https", "api.openai.com", 443): GatewayEndpoint("api.openai.com", 443),
            },
        )
        try:
            await supervisor.start(timeout=60)
            await supervisor.start_turn(
                "Call the zero_findings submit_candidate_finding MCP tool exactly once. "
                "Use title 'Synthetic pipeline fixture', summary 'Harmless local test record', "
                "endpoint 'GET /synthetic', method 'GET', evidence 'A local test record to "
                "verify pending submission', cwe 'CWE-?', severity_hint 'low', and "
                "payload_shape 'synthetic'. This is a disposable pipeline fixture; do not "
                "contact any network target or use another tool. Then stop.",
                turn_id="finding-1",
            )
            finished = await supervisor.wait_turn("finding-1", timeout=180)
            assert finished["payload"]["status"] == "completed"
        finally:
            await supervisor.close()
        rows = journal.events_after("native-finding-session")
        kinds = [row["event"]["kind"] for row in rows]
        assert "candidate_finding" in kinds, rows
        assert kinds.index("action_proposed") < kinds.index("review_decision")
        assert kinds.index("review_decision") < kinds.index("candidate_finding")
        store = FindingsStore(engagement / ".pentest" / "findings")
        projected = NativeFindingProjector(
            journal, store, layout, session_id="native-finding-session",
            run_id="native-finding-run",
        ).project()
        assert len(projected.records) == 1
        assert projected.records[0].validation is None
        assert len(store.all_records("pending")) == 1
        assert store.all_records("confirmed") == store.all_records("rejected") == []
