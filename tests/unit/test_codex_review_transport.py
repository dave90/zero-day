"""Offline socket/stdio regression checks for pending native approvals."""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import uuid
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from zero.runtime import codex_review_hook as hook
from zero.runtime.codex_review_setup import CodexReviewHookSettings
from zero.runtime.command_review import (
    ActionProposal, CommandReviewService, DockerExecReviewBridge, JournalReviewBinding,
    OPERATOR_REVIEW_TIMEOUT_SECONDS, ReviewAudit, ReviewError, ReviewVerdict,
)
from zero.runtime.frozen_scope import freeze_pentest_md
from zero.runtime.journal import RuntimeJournal


@pytest.fixture
def frozen(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://allowed.test:8080"],'
        '"exclude":[]}\n```\n', encoding="utf-8",
    )
    return freeze_pentest_md(engagement, tmp_path / "scope")


def hook_input(tool="Bash"):
    return {"hook_event_name": "PreToolUse", "tool_use_id": uuid.uuid4().hex,
            "tool_name": tool, "tool_input": {"command": "pwd"} if tool == "Bash"
            else {"target": "#unknown"}, "cwd": "/work"}


def hook_env(frozen, socket="/unused"):
    return {"ZERO_REVIEW_SCOPE_SNAPSHOT": str(frozen.snapshot_path),
            "ZERO_REVIEW_SCOPE_DIGEST": frozen.digest, "ZERO_REVIEW_ACTOR_ID": "pentester-1",
            "ZERO_REVIEW_SOCKET": socket}


def test_hook_leaves_decision_deadlines_to_host(frozen, tmp_path, monkeypatch):
    raw = hook_input()

    class Socket:
        timeout = 0

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def settimeout(self, value):
            self.timeout = value

        def connect(self, _path):
            pass

        def sendall(self, _data):
            pass

        def recv(self, _size):
            # Represents a reviewer or approval that takes longer than 110s.
            if self.timeout is not None:
                raise TimeoutError("decision is still pending")
            return (json.dumps({"call_id": raw["tool_use_id"], "scope_digest": frozen.digest,
                                "decision": "approve", "reason": "operator approved"}) + "\n").encode()

    monkeypatch.setattr(hook.socket, "socket", lambda *_args: Socket())
    assert hook._review(raw, hook_env(frozen)) == ("approve", "operator approved")
    agent, reviewer = tmp_path / "agent", tmp_path / "reviewer"
    agent.mkdir()
    reviewer.mkdir()
    CodexReviewHookSettings(agent, reviewer, Path("/unused"), frozen.snapshot_path,
                            frozen.digest, "pentester-1").install()
    installed = json.loads((agent / "hooks.json").read_text())
    assert installed["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] > OPERATOR_REVIEW_TIMEOUT_SECONDS


@pytest.mark.parametrize("field,value", [("call_id", "another-call"), ("scope_digest", "0" * 64)])
def test_hook_still_rejects_mismatched_decisions(frozen, monkeypatch, field, value):
    raw = hook_input()
    reply = {"call_id": raw["tool_use_id"], "scope_digest": frozen.digest,
             "decision": "approve", "reason": "approved", field: value}

    class Socket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def settimeout(self, _value):
            pass

        def connect(self, _path):
            pass

        def sendall(self, _data):
            pass

        def recv(self, _size):
            return (json.dumps(reply) + "\n").encode()

    monkeypatch.setattr(hook.socket, "socket", lambda *_args: Socket())
    with pytest.raises(ReviewError, match="mismatched decision"):
        hook._review(raw, hook_env(frozen))


@pytest.fixture
async def transport(frozen, tmp_path):
    state = SimpleNamespace(entered=asyncio.Event(), release=asyncio.Event(),
                            resolved=asyncio.Event())

    class Reviewer:
        scope = frozen

        async def review(self, _proposal, assessment):
            return (ReviewVerdict("ask_user", "destination unknown")
                    if assessment.decision == "ambiguous" else ReviewVerdict("approve", "in scope"))

    async def operator(_proposal, _verdict):
        state.entered.set()
        try:
            await state.release.wait()
            return True
        finally:
            state.resolved.set()

    with RuntimeJournal(tmp_path / "journal.sqlite3") as journal, tempfile.TemporaryDirectory(
        prefix="zero-review-", dir="/private/tmp",
    ) as directory:
        state.journal = journal
        service = CommandReviewService(
            frozen, Reviewer(), ReviewAudit(tmp_path / "review.jsonl"), operator=operator,
            journal_binding=JournalReviewBinding(journal, "session-1", "run-1", "pentester-1",
                                                lambda: "turn-1"),
        )
        socket_path = str(Path(directory) / "review.sock")
        # Exercise the production relay as a local subprocess. Only its root-owned
        # directory check is replaced; Docker verifies that boundary separately.
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-c",
            "import sys; from pathlib import Path; from zero.runtime import codex_review_relay as r; "
            "r._prepare_socket = lambda path: None; r.run(Path(sys.argv[1]))", socket_path,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        bridge = DockerExecReviewBridge("unused", socket_path, service)
        bridge.process = process
        state.socket = socket_path
        state.env = hook_env(frozen, socket_path)
        state.frozen = frozen
        try:
            ready = await asyncio.wait_for(process.stdout.readline(), 3)
            assert ready == b'{"kind":"ready"}\n', (await process.stderr.read()).decode()
            bridge._task = asyncio.create_task(bridge._serve())
            yield state
        finally:
            await bridge.aclose()


async def test_pending_operator_approval_preserves_busy_reason_and_later_reviews(transport):
    pending = asyncio.create_task(asyncio.to_thread(
        hook._review, hook_input("mcp__playwright__browser_click"), transport.env,
    ))
    try:
        await asyncio.wait_for(transport.entered.wait(), 3)
        busy = await asyncio.wait_for(asyncio.to_thread(hook._review, hook_input(), transport.env), 3)
        assert busy[0] == "reject" and "review busy" in busy[1]
        assert not pending.done()
        transport.release.set()
        assert await asyncio.wait_for(pending, 3) == ("approve", "operator approved")
        assert await asyncio.wait_for(asyncio.to_thread(
            hook._review, hook_input(), transport.env,
        ), 3) == ("approve", "in scope")
    finally:
        transport.release.set()
        await asyncio.gather(pending, return_exceptions=True)


async def test_disconnected_hook_cancels_approval_and_releases_relay(transport):
    _, writer = await asyncio.open_unix_connection(transport.socket)
    action = ActionProposal.from_hook(hook_input("mcp__playwright__browser_click"),
                                      actor_id="pentester-1", cwd="/work",
                                      scope_digest=transport.frozen.digest)
    writer.write((json.dumps(asdict(action)) + "\n").encode())
    await writer.drain()
    await asyncio.wait_for(transport.entered.wait(), 3)
    writer.close()
    await writer.wait_closed()
    await asyncio.wait_for(transport.resolved.wait(), 3)
    async with asyncio.timeout(3):
        while True:
            result = await asyncio.to_thread(hook._review, hook_input(), transport.env)
            if "review busy" not in result[1]:
                break
            await asyncio.sleep(0.01)
    assert result == ("approve", "in scope")
    decisions = [r["event"]["payload"] for r in transport.journal.events_after("session-1")
                 if r["event"]["kind"] == "operator_decision"]
    assert len(decisions) == 1 and decisions[0]["decision"] == "reject"
    assert "cancelled" in decisions[0]["reason"]
