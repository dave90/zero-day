"""Opt-in real Codex Command Validator turn, without a native actor tool call."""
from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest

from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport
from zero.orchestrator.frozen_scope import freeze_pentest_md
from zero.runtime.command_review import (
    ActionProposal,
    CommandValidatorAgent,
    ScopeAssessment,
)


pytestmark = [pytest.mark.live, pytest.mark.live_codex]


async def test_real_codex_command_validator_returns_structured_approval(tmp_path: Path):
    if shutil.which("codex") is None or not (Path.home() / ".codex" / "auth.json").is_file():
        pytest.skip("authenticated Codex CLI is unavailable")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://allowed.test:8080"],'
        '"exclude":["http://excluded.test:9090"]}\n```\n',
        encoding="utf-8",
    )
    scope = freeze_pentest_md(engagement, tmp_path / "scope")
    transport = await CodexStdioTransport.start(tmp_path)
    session = CodexAppServerSession(
        transport, actor_id="command-validator-live", cwd=tmp_path,
        sandbox="read-only",
    )
    try:
        reviewer = CommandValidatorAgent(session, scope, timeout=90)
        proposal = ActionProposal(
            actor_id="lead", call_id="synthetic-safe-1", provider="codex", tool="Bash",
            arguments={"command": "printf hello"}, cwd="/work", scope_digest=scope.digest,
        )
        async with asyncio.timeout(120):
            verdict = await reviewer.review(
                proposal, ScopeAssessment("allow", "no explicit scope violation"),
            )
        assert verdict.decision == "approve", verdict
    finally:
        await session.aclose()
