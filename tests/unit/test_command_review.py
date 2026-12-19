"""Offline normal-hook decisions with a separate scripted Command Validator."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.llm.agent_session import AgentEvent, AgentSession
from zero.orchestrator.frozen_scope import freeze_pentest_md
from zero.runtime.command_review import (
    ActionProposal,
    CommandReviewService,
    CommandValidatorAgent,
    ReviewAudit,
    ReviewError,
    ReviewVerdict,
    assess_scope,
    frozen_scope_from_snapshot,
)
from zero.runtime.codex_review_setup import CodexReviewHookSettings, trust_installed_hook


class ScriptedReviewer(AgentSession):
    def __init__(self, answer: str = '{"decision":"approve","reason":"in scope"}',
                 *, delay: float = 0, fail: bool = False) -> None:
        self.answer = answer
        self.delay = delay
        self.fail = fail
        self.prompts: list[str] = []

    @property
    def actor_id(self) -> str:
        return "command-validator-1"

    async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        self.prompts.append(prompt)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            yield AgentEvent("turn_failed", self.actor_id, turn_id, "provider", "thread")
            return
        yield AgentEvent("text_completed", self.actor_id, turn_id, "provider", "thread",
                         payload={"item": {"text": self.answer}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "provider", "thread")

    async def cancel_turn(self, turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


def scope(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://allowed.test:8080"],'
        '"exclude":["http://excluded.test:9090"]}\n'
        "```\n", encoding="utf-8",
    )
    return freeze_pentest_md(engagement, tmp_path / "snapshot")


def proposal(frozen, tool: str, arguments: dict, call_id: str = "call-1") -> ActionProposal:
    return ActionProposal("pentester-1", call_id, "codex", tool, arguments, "/work", frozen.digest)


def service(tmp_path: Path, reviewer: ScriptedReviewer, *, operator=None, timeout=1):
    frozen = scope(tmp_path)
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    audit = ReviewAudit(audit_dir / "review.jsonl")
    agent = CommandValidatorAgent(reviewer, frozen, timeout=timeout)
    return CommandReviewService(frozen, agent, audit, operator=operator), audit.path


def test_literal_exclusions_and_unsupported_tools_reject_before_model(tmp_path: Path):
    frozen = scope(tmp_path)
    for tool, args in [
        ("Bash", {"command": "curl http://excluded.test:9090/secret"}),
        ("apply_patch", {"patch": "*** Add File: x\n+http://excluded.test:9090/"}),
        ("mcp__playwright__browser_navigate",
         {"url": "http://excluded.test:9090/"}),
        ("Bash", {"command": "curl http://other.test:8080/"}),
        ("mcp__other__run", {"url": "http://allowed.test:8080/"}),
        ("apply_patch", {"patch": "*** Update File: /work/pentest.md\n"}),
    ]:
        assert assess_scope(proposal(tool=tool, arguments=args, frozen=frozen), frozen).decision \
            == "exclude"
    assert assess_scope(proposal(frozen, "Bash", {
        "command": "curl http://allowed.test:8080/",
    }), frozen).decision == "allow"
    assert assess_scope(proposal(frozen, "Bash", {
        "command": "curl http://allowed.test:bad/",
    }), frozen).decision == "ambiguous"


@pytest.mark.parametrize("tool,args", [
    ("Bash", {"command": "printf harmless"}),
    ("apply_patch", {"patch": "*** Add File: /work/note.txt\n+harmless"}),
    ("mcp__playwright__browser_navigate", {"url": "http://allowed.test:8080/"}),
])
async def test_approved_shell_edit_and_playwright_are_reviewed_and_recorded(
    tmp_path: Path, tool: str, args: dict,
):
    reviewer = ScriptedReviewer()
    review, path = service(tmp_path, reviewer)
    verdict = await review.decide(proposal(review.scope, tool, args))
    assert verdict.decision == "approve"
    assert len(reviewer.prompts) == 1
    assert tool in reviewer.prompts[0] and review.scope.digest in reviewer.prompts[0]
    kinds = [json.loads(line)["kind"] for line in path.read_text().splitlines()]
    assert kinds == ["proposal", "scope_decision", "review_decision", "decision"]
    assert json.loads(path.read_text().splitlines()[-1])["decision"] == "approve"


async def test_explicit_exclusion_skips_reviewer_and_operator(tmp_path: Path):
    reviewer = ScriptedReviewer()
    asked = False

    async def operator(*_args):
        nonlocal asked
        asked = True
        return True

    review, path = service(tmp_path, reviewer, operator=operator)
    verdict = await review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://excluded.test:9090/",
    }))
    assert verdict.decision == "reject"
    assert not reviewer.prompts and not asked
    assert [json.loads(line)["kind"] for line in path.read_text().splitlines()] == [
        "proposal", "scope_decision", "decision",
    ]


@pytest.mark.parametrize("answer,delay,fail", [
    ("", 0, False),
    ('{"decision":"approve"}', 0, False),
    ('{"decision":"approve","decision":"reject","reason":"x"}', 0, False),
    ('{"decision":"allow","reason":"x"}', 0, False),
    ('{"decision":"approve","reason":"x"}', 0.1, False),
    ("", 0, True),
])
async def test_missing_malformed_or_failed_reviewer_denies(
    tmp_path: Path, answer: str, delay: float, fail: bool,
):
    reviewer = ScriptedReviewer(answer, delay=delay, fail=fail)
    review, _ = service(tmp_path, reviewer, timeout=0.01)
    verdict = await review.decide(proposal(review.scope, "Bash", {"command": "pwd"}))
    assert verdict.decision == "reject"
    assert review.reviewer._unavailable


async def test_only_ambiguous_action_can_ask_operator(tmp_path: Path):
    calls: list[str] = []

    async def operator(action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        calls.append(action.call_id)
        return True

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"unclear port"}')
    review, _ = service(tmp_path, reviewer, operator=operator)
    clear = await review.decide(proposal(review.scope, "Bash", {"command": "pwd"}, "clear"))
    ambiguous = await review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://allowed.test:bad/",
    }, "ambiguous"))
    assert clear.decision == "reject"
    assert ambiguous.decision == "approve" and calls == ["ambiguous"]


async def test_duplicate_call_cannot_reuse_previous_approval(tmp_path: Path):
    reviewer = ScriptedReviewer()
    review, _ = service(tmp_path, reviewer)
    action = proposal(review.scope, "Bash", {"command": "pwd"})
    assert (await review.decide(action)).decision == "approve"
    assert (await review.decide(action)).decision == "reject"
    assert len(reviewer.prompts) == 1


def test_snapshot_digest_and_hook_arguments_are_strict(tmp_path: Path):
    frozen = scope(tmp_path)
    assert frozen_scope_from_snapshot(frozen.snapshot_path, frozen.digest).digest == frozen.digest
    with pytest.raises(ReviewError, match="digest changed"):
        frozen_scope_from_snapshot(frozen.snapshot_path, "wrong")
    raw = {"hook_event_name": "PreToolUse", "tool_use_id": "tool-1", "tool_name": "Bash",
           "tool_input": {"command": "pwd"}}
    assert ActionProposal.from_hook(raw, actor_id="lead", cwd="/work",
                                    scope_digest=frozen.digest).tool == "Bash"
    with pytest.raises(ReviewError, match="arguments"):
        ActionProposal.from_hook({**raw, "tool_input": None}, actor_id="lead",
                                 cwd="/work", scope_digest=frozen.digest)
    with pytest.raises(ReviewError, match="tool_use_id"):
        ActionProposal.from_hook({key: value for key, value in raw.items()
                                  if key != "tool_use_id"}, actor_id="lead",
                                 cwd="/work", scope_digest=frozen.digest)


class HookListing:
    def __init__(self, path: Path) -> None:
        self.path = path

    async def request(self, method: str, _params: dict) -> dict:
        assert method == "hooks/list"
        return {"data": [{"hooks": [{"eventName": "preToolUse",
                  "sourcePath": str(self.path), "key": "review-key",
                  "currentHash": "hash"}]}]}


async def test_install_and_trust_require_a_distinct_no_hook_home(tmp_path: Path):
    frozen = scope(tmp_path)
    agent_home, reviewer_home = tmp_path / "agent-home", tmp_path / "reviewer-home"
    agent_home.mkdir()
    reviewer_home.mkdir()
    settings = CodexReviewHookSettings(agent_home, reviewer_home, Path("/tmp/review.sock"),
                                       frozen.snapshot_path, frozen.digest, "lead")
    env = settings.install()
    assert env["ZERO_REVIEW_SCOPE_DIGEST"] == frozen.digest
    assert json.loads((agent_home / "hooks.json").read_text())["hooks"]["PreToolUse"]
    await trust_installed_hook(HookListing(agent_home / "hooks.json"), settings, tmp_path)
    assert toml_hash(agent_home / "config.toml") == "hash"
    with pytest.raises(ReviewError, match="distinct no-hook"):
        CodexReviewHookSettings(agent_home, agent_home, Path("/tmp/review.sock"),
                                frozen.snapshot_path, frozen.digest, "lead").install()


def toml_hash(path: Path) -> str:
    import tomllib
    return tomllib.loads(path.read_text())["hooks"]["state"]["review-key"]["trusted_hash"]
