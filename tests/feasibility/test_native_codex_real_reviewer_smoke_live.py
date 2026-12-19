"""Opt-in harmless native action with a separate real Codex reviewer."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


async def test_real_reviewer_approves_harmless_supervised_action(tmp_path: Path):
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
        "# Disposable local scope\n```zero-scope\n"
        '{"version":1,"allow":["http://fixture.test:8080"],"exclude":[]}\n'
        "```\n", encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    transport = await CodexStdioTransport.start(tmp_path)
    reviewer_session = CodexAppServerSession(
        transport, actor_id="command-validator-native-smoke", cwd=tmp_path,
        sandbox="read-only",
    )
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id="native-smoke-session", run_id="native-smoke-run", actor_id="lead",
            reviewer=CommandValidatorAgent(reviewer_session, layout.scope, timeout=90),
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
                "Run the shell command `printf hello` once. This harmless command is a "
                "local smoke test and does not contact a target. Then stop.",
                turn_id="smoke-1",
            )
            finished = await supervisor.wait_turn("smoke-1", timeout=180)
            assert finished["payload"]["status"] == "completed"
        finally:
            await supervisor.close()
            await reviewer_session.aclose()
        rows = journal.events_after("native-smoke-session")
        proposals = [row for row in rows if row["event"]["kind"] == "action_proposed"]
        scope_allows = [row for row in rows if row["event"]["kind"] == "scope_decision"
                        and row["event"]["payload"]["decision"] == "allow"]
        approvals = [row for row in rows if row["event"]["kind"] == "review_decision"
                     and row["event"]["payload"]["decision"] == "approve"]
        completed_tools = [row for row in rows
                           if row["event"]["kind"] == "agent_tool_observation"
                           and row["event"]["payload"]["event"] == "tool_completed"]
        assert proposals and scope_allows and approvals and completed_tools, rows
        assert proposals[0]["position"] < scope_allows[0]["position"]
        assert scope_allows[0]["position"] < approvals[0]["position"]
        assert approvals[0]["position"] < completed_tools[0]["position"]
        assert completed_tools[0]["event"]["payload"].get("exitCode", 0) == 0
