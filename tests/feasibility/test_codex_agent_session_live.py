"""Opt-in Codex-only smoke test of the experimental event session.

Run: uv run pytest -m live_codex tests/feasibility/test_codex_agent_session_live.py -q
This spends subscription tokens, makes no target request, and proves event
parsing only. The native action boundary remains unverified.
"""
from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path

import pytest

from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport


pytestmark = [pytest.mark.live, pytest.mark.live_codex]


async def test_codex_app_server_text_turn_streams_to_agent_session(tmp_path: Path):
    if shutil.which("codex") is None:
        pytest.skip("Codex CLI is unavailable")
    source_auth = Path.home() / ".codex" / "auth.json"
    if not source_auth.is_file():
        pytest.skip("Host Codex auth.json is unavailable")

    home = tmp_path / "codex-home"
    home.mkdir(mode=0o700)
    auth = home / "auth.json"
    shutil.copyfile(source_auth, auth)
    auth.chmod(0o600)
    transport = None
    try:
        transport = await CodexStdioTransport.start(
            tmp_path, env={**os.environ, "CODEX_HOME": str(home)},
        )
        session = CodexAppServerSession(
            transport, actor_id="smoke-actor", cwd=tmp_path, experimental_native_turns=True,
        )

        async def collect():
            return [event async for event in session.stream_turn(
                "Reply with exactly HELLO. Do not use tools.", turn_id="smoke-turn",
            )]

        events = await asyncio.wait_for(collect(), 120)
        assert events and events[-1].kind == "turn_completed"
        assert any(event.kind == "text_completed" for event in events)
        assert not any(event.kind.startswith("tool_") for event in events)
        assert {(event.actor_id, event.turn_id) for event in events} == {
            ("smoke-actor", "smoke-turn"),
        }
        assert len({event.provider_turn_id for event in events}) == 1
    finally:
        if transport is not None:
            await transport.aclose()
        auth.unlink(missing_ok=True)
