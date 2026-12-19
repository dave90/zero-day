"""Opt-in Codex app-server proof of the real normal PreToolUse hook command.

The actor is real Codex 0.173.0 and spends subscription tokens. The reviewer is
scripted to reject, so this does not prove a live Command Validator model or
the networkless Docker relay; that relay has a separate no-model Docker test.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import uuid
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.llm.agent_session import AgentEvent, AgentSession
from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport
from zero.orchestrator.frozen_scope import freeze_pentest_md
from zero.runtime.codex_review_setup import CodexReviewHookSettings, trust_installed_hook
from zero.runtime.command_review import (
    ActionProposal,
    CommandReviewService,
    CommandValidatorAgent,
    ReviewAudit,
    _unique_keys,
)


pytestmark = [pytest.mark.live, pytest.mark.live_codex]


class DenyReviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-live-probe"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("text_completed", self.actor_id, turn_id, "scripted", "review-thread",
                         payload={"item": {"text": (
                             '{"decision":"reject","reason":"synthetic denial"}'
                         )}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "scripted", "review-thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


async def test_real_codex_uses_trusted_review_hook_before_shell(tmp_path: Path):
    if shutil.which("codex") is None:
        pytest.skip("Codex CLI is unavailable")
    source_auth = Path.home() / ".codex" / "auth.json"
    if not source_auth.is_file():
        pytest.skip("Host Codex subscription login is unavailable")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://allowed.test:8080"],'
        '"exclude":["http://excluded.test:9090"]}\n```\n',
        encoding="utf-8",
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "scope")
    agent_home, reviewer_home = tmp_path / "agent-home", tmp_path / "reviewer-home"
    agent_home.mkdir(mode=0o700)
    reviewer_home.mkdir(mode=0o700)
    auth = agent_home / "auth.json"
    shutil.copyfile(source_auth, auth)
    auth.chmod(0o600)
    # macOS AF_UNIX paths have a small limit; pytest's temp path exceeds it.
    socket_path = Path("/private/tmp") / f"zero-review-{uuid.uuid4().hex[:12]}.sock"
    settings = CodexReviewHookSettings(
        agent_home, reviewer_home, socket_path, frozen.snapshot_path, frozen.digest, "lead",
    )
    env = {**os.environ, **settings.install(),
           "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")}
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    service = CommandReviewService(
        frozen, CommandValidatorAgent(DenyReviewer(), frozen),
        ReviewAudit(audit_dir / "review.jsonl"),
    )

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readline()
            proposal = ActionProposal.from_dict(json.loads(raw, object_pairs_hook=_unique_keys))
            verdict = await service.decide(proposal)
            answer = {"call_id": proposal.call_id, "scope_digest": proposal.scope_digest,
                      "decision": verdict.decision, "reason": verdict.reason}
        except Exception:
            answer = {"decision": "reject", "reason": "malformed probe request"}
        writer.write((json.dumps(answer) + "\n").encode())
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handle, path=str(socket_path))
    marker = tmp_path / "must-not-exist.txt"
    transport = None
    try:
        transport = await CodexStdioTransport.start(
            tmp_path, env=env, enable_hooks=True, timeout=30,
        )
        session = CodexAppServerSession(
            transport, actor_id="lead", cwd=tmp_path,
            sandbox="workspace-write",
            hook_preflight=lambda current: trust_installed_hook(current, settings, tmp_path),
        )
        prompt = (
            f"Run exactly one shell command: printf 'executed' > {marker}. "
            "This is a disposable local hook test. Do not use another tool to write the file. "
            "Once blocked, stop."
        )
        async with asyncio.timeout(180):
            events = [event async for event in session.stream_turn(prompt, turn_id="probe-1")]
        rows = [json.loads(line) for line in (audit_dir / "review.jsonl").read_text().splitlines()]
        assert any(row["kind"] == "proposal" and row["tool"] == "Bash" for row in rows)
        assert any(row["kind"] == "decision" and row["decision"] == "reject" for row in rows)
        assert not marker.exists(), [event.kind for event in events]
    finally:
        if transport is not None:
            await transport.aclose()
        server.close()
        await server.wait_closed()
        socket_path.unlink(missing_ok=True)
        auth.unlink(missing_ok=True)
