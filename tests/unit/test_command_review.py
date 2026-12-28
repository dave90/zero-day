"""Offline normal-hook decisions with a separate scripted Command Validator."""
from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import AsyncIterator

import pytest

from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.frozen_scope import freeze_pentest_md
from zero.runtime.command_review import (
    ActionProposal,
    CommandReviewService,
    CommandValidatorAgent,
    FindingsReadoutValidator,
    DockerExecReviewBridge,
    JournalReviewBinding,
    OperatorGuidance,
    ReviewAudit,
    ReviewError,
    ReviewVerdict,
    recover_reviewer_with_operator,
    assess_scope,
    frozen_scope_from_snapshot,
)
from zero.runtime.codex_review_setup import CodexReviewHookSettings, trust_installed_hook
from zero.runtime import HostCommand, RuntimeJournal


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


def journal_service(tmp_path: Path, reviewer: ScriptedReviewer, *, operator=None,
                    audit: ReviewAudit | None = None, turn=None):
    frozen = scope(tmp_path)
    journal = RuntimeJournal(tmp_path / "host" / "events.sqlite3")
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    mirror = audit or ReviewAudit(audit_dir / "review.jsonl")
    active = turn or (lambda: "turn-1")
    binding = JournalReviewBinding(journal, "session-1", "run-1", "pentester-1", active)
    service = CommandReviewService(frozen, CommandValidatorAgent(reviewer, frozen), mirror,
                                   operator=operator, journal_binding=binding)
    return service, journal, mirror


async def test_findings_readout_rejects_tools_without_reviewer_or_operator(tmp_path: Path):
    frozen = scope(tmp_path)
    session = ScriptedReviewer()
    audit = ReviewAudit(tmp_path / "readout-review.jsonl")
    service = CommandReviewService(
        frozen, FindingsReadoutValidator(session, frozen), audit,
    )
    verdict = await service.decide(proposal(
        frozen, "Bash", {"command": "curl http://allowed.test:8080"},
    ))
    assert verdict.decision == "reject"
    assert "readout" in verdict.reason
    read = await service.decide(proposal(
        frozen, "mcp__zero_findings__list_prior_findings", {}, call_id="call-2",
    ))
    assert read.decision == "approve"
    assert session.prompts == []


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


def test_browser_click_needs_declared_destination_for_scope_review(tmp_path: Path):
    frozen = scope(tmp_path)
    tool = "mcp__playwright__browser_click"
    args = {"element": "Update profile", "target": "e27"}
    assert assess_scope(proposal(frozen, tool, args), frozen).decision == "ambiguous"
    assert assess_scope(proposal(frozen, tool, {
        **args, "destination_url": "http://allowed.test:8080/saveprofile",
    }), frozen).decision == "allow"
    assert assess_scope(proposal(frozen, tool, {
        **args, "destination_url": "http://other.test:8080/saveprofile",
    }), frozen).decision == "exclude"
    assert assess_scope(proposal(frozen, tool, {
        **args, "element": "http://allowed.test:8080/saveprofile",
    }), frozen).decision == "ambiguous"
    script = {"element": "Proof link", "target": "a[href='javascript:window.__proof=1']"}
    assessment = assess_scope(proposal(frozen, tool, script), frozen)
    assert assessment.decision == "ambiguous"
    assert "JavaScript link" in assessment.reason
    assert assess_scope(proposal(frozen, tool, {
        **script, "destination_url": "javascript:window.__proof=1",
    }), frozen).decision == "ambiguous"
    assert assess_scope(proposal(frozen, tool, {
        **args, "destination_url": "mailto:owner@allowed.test",
    }), frozen).decision == "ambiguous"
    assert assess_scope(proposal(frozen, tool, {
        **args, "page_url": "http://allowed.test:8080/profile",
    }), frozen).decision == "allow"
    assert assess_scope(proposal(frozen, tool, {
        **args, "page_url": "http://other.test:8080/profile",
    }), frozen).decision == "exclude"
    assert assess_scope(proposal(frozen, tool, {
        **args, "destination_url": "http://allowed.test:8080/saveprofile",
        "page_url": "http://allowed.test:8080/profile",
    }), frozen).decision == "exclude"


async def test_verified_browser_click_does_not_ask_operator(tmp_path: Path):
    calls = []

    async def operator(_action, _verdict):
        calls.append("asked")
        return False

    reviewer = ScriptedReviewer()
    review, _ = service(tmp_path, reviewer, operator=operator)
    result = await review.decide(proposal(review.scope, "mcp__playwright__browser_click", {
        "element": "Update profile", "target": "e27",
        "destination_url": "http://allowed.test:8080/saveprofile",
    }))
    assert result.decision == "approve"
    assert calls == []


async def test_scripted_click_on_scoped_page_does_not_ask_operator(tmp_path: Path):
    calls = []

    async def operator(_action, _verdict):
        calls.append("asked")
        return False

    reviewer = ScriptedReviewer()
    review, _ = service(tmp_path, reviewer, operator=operator)
    result = await review.decide(proposal(review.scope, "mcp__playwright__browser_click", {
        "element": "Refresh link", "target": "#refresh",
        "page_url": "http://allowed.test:8080/feed",
    }))
    assert result.decision == "approve"
    assert calls == []


async def test_script_link_review_explains_why_operator_is_needed(tmp_path: Path):
    reasons = []

    async def operator(_action, verdict):
        reasons.append(verdict.reason)
        return False

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"Destination unknown"}')
    review, _ = service(tmp_path, reviewer, operator=operator)
    result = await review.decide(proposal(review.scope, "mcp__playwright__browser_click", {
        "element": "Proof link", "target": "a[href='javascript:window.__proof=1']",
    }))
    assert result.decision == "reject"
    assert reasons == ["JavaScript link has no verifiable HTTP destination"]


async def test_browser_inspection_is_read_only_and_needs_no_model(tmp_path: Path):
    reviewer = ScriptedReviewer()
    review, _ = service(tmp_path, reviewer)
    result = await review.decide(proposal(review.scope,
        "mcp__playwright__browser_inspect_click", {
            "element": "Update profile", "target": "e27",
        }))
    assert result.decision == "approve"
    assert reviewer.prompts == []


@pytest.mark.parametrize("proxy_option", ["--proxy ", "--proxy=", "-x "])
def test_curl_local_relay_proxy_is_not_a_target(tmp_path: Path, proxy_option: str):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "Synthetic HTTPS path scope\n```zero-scope\n"
        '{"version":2,"allow":[{"origin":"https://allowed.test:443",'
        '"path_prefix":"/instance/"}],"exclude":[{"origin":"https://allowed.test:443",'
        '"path_prefix":"/instance/private/"}]}\n```\n',
        encoding="utf-8",
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    allowed = "https://allowed.test/instance/snippets.gtl?uid=%22test%22"
    excluded = "https://allowed.test/instance/private/secrets"
    command = f"curl {proxy_option}http://127.0.0.1:18080 '{allowed}'"
    assessment = assess_scope(proposal(frozen, "Bash", {"command": command}), frozen)
    assert assessment.decision == "allow"
    assert assessment.targets == (allowed,)
    journal_shape = (
        f"curl --silent --show-error --include --proxy http://127.0.0.1:18080 '{allowed}'"
    )
    journal_assessment = assess_scope(
        proposal(frozen, "Bash", {"command": journal_shape}), frozen,
    )
    assert journal_assessment.decision == "allow"
    assert journal_assessment.targets == (allowed,)

    for command in (
        f"curl {proxy_option}http://127.0.0.1:18080 '{allowed}' '{excluded}'",
        f"curl {proxy_option}http://127.0.0.1:18080 http://127.0.0.1:18080",
        f"curl --proxy http://127.0.0.1:18081 '{allowed}'",
        "curl http://127.0.0.1:18080",
        f"curl --data 'text --proxy http://127.0.0.1:18080' '{allowed}'",
        f"wget --proxy http://127.0.0.1:18080 '{allowed}'",
    ):
        assert assess_scope(proposal(frozen, "Bash", {"command": command}), frozen).decision \
            == "exclude"
    for consuming_option in ("--header", "--output", "-o", "--data"):
        command = (
            f"curl --silent {consuming_option} --proxy http://127.0.0.1:18080 '{allowed}'"
        )
        assert assess_scope(proposal(frozen, "Bash", {"command": command}), frozen).decision \
            == "exclude"


def test_browser_origin_guard_is_not_mistaken_for_navigation(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "```zero-scope\n"
        '{"version":2,"allow":[{"origin":"https://allowed.test:443",'
        '"path_prefix":"/instance/"}],"exclude":[]}\n```\n',
        encoding="utf-8",
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    guarded = (
        "async (page) => { const base='https://allowed.test:443/instance/'; "
        "await page.route('**/*', route => { const u=new URL(route.request().url()); "
        "if(u.origin==='https://allowed.test') return route.continue(); "
        "return route.abort(); }); await page.goto(base); }"
    )
    assert assess_scope(proposal(frozen, "mcp__playwright__browser_run_code_unsafe",
                                 {"code": guarded}), frozen).decision == "allow"
    for code in (
        "await page.goto('https://allowed.test')",
        "if(u.origin==='https://outside.test') await page.goto(base)",
        "if(u.origin==='https://allowed.test/outside/') await page.goto(base)",
    ):
        assert assess_scope(proposal(frozen, "mcp__playwright__browser_run_code_unsafe",
                                     {"code": code}), frozen).decision == "exclude"
    shell = (
        "base='https://allowed.test:443/instance/'; "
        "path=base.removeprefix('https://allowed.test:443').rstrip('/'); "
        "requests.get(base+'login',allow_redirects=False)"
    )
    assert assess_scope(proposal(frozen, "Bash", {"command": shell}), frozen).decision == "allow"
    for command in (
        "requests.get('https://allowed.test:443')",
        "base.removeprefix('https://outside.test')",
        "base.removeprefix('https://allowed.test:443/outside/')",
    ):
        assert assess_scope(proposal(frozen, "Bash", {"command": command}), frozen).decision \
            == "exclude"


def test_candidate_evidence_urls_are_data_but_endpoint_is_checked(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "```zero-scope\n"
        '{"version":2,"allow":[{"origin":"https://allowed.test:443",'
        '"path_prefix":"/instance/"}],"exclude":[]}\n```\n',
        encoding="utf-8",
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    tool = "mcp__zero_findings__submit_candidate_finding"
    evidence = "The page origin was https://allowed.test. A separate host was not contacted."
    assert assess_scope(proposal(frozen, tool, {
        "endpoint": "POST /instance/upload", "evidence": evidence,
    }), frozen).decision == "allow"
    assert assess_scope(proposal(frozen, tool, {
        "endpoint": "https://outside.test/report", "evidence": evidence,
    }), frozen).decision == "exclude"


async def test_url_free_browser_controls_can_escalate_to_operator(tmp_path: Path):
    calls: list[str] = []

    async def operator(action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        calls.append(action.call_id)
        return True

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"page state is unclear"}')
    review, _ = service(tmp_path, reviewer, operator=operator)
    for tool, args, call_id in (
        ("mcp__playwright__browser_click", {"target": "e27"}, "click"),
        ("mcp__playwright__browser_press_key", {"key": "Enter"}, "enter"),
    ):
        action = proposal(review.scope, tool, args, call_id)
        assert assess_scope(action, review.scope).decision == "ambiguous"
        assert (await review.decide(action)).decision == "approve"
    assert calls == ["click", "enter"]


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


@pytest.mark.parametrize("answer,delay,fail,category", [
    ("not JSON", 0, False, "invalid_response"),
    ('{"decision":[],"reason":"scoped"}', 0, False, "invalid_response"),
    ('{"decision":{},"reason":"scoped"}', 0, False, "invalid_response"),
    ("", 0, True, "session_failure"),
    ('{"decision":"approve","reason":"scoped"}', 0.1, False, "timeout"),
])
async def test_reviewer_service_failure_has_sanitized_diagnostics(
    tmp_path: Path, answer: str, delay: float, fail: bool, category: str,
):
    reviewer = ScriptedReviewer(answer, delay=delay, fail=fail)
    review, audit = service(tmp_path, reviewer, timeout=0.01)
    verdict = await review.decide(proposal(review.scope, "Bash", {"command": "pwd"}))
    assert verdict.decision == "reject"
    assert verdict.failure.category == category
    assert verdict.failure.duration_ms >= 0
    assert verdict.failure.call_id == "call-1"
    assert verdict.failure.scope_digest == review.scope.digest
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    decision = next(row for row in records if row["kind"] == "review_decision")
    assert decision["reviewer_failure"]["category"] == category
    assert category in verdict.reason


async def test_reviewer_explicit_recovery_uses_fresh_session_and_new_call(tmp_path: Path):
    frozen = scope(tmp_path)

    class TrackedReviewer(ScriptedReviewer):
        closed = 0

        async def aclose(self):
            self.closed += 1

    failed = TrackedReviewer(fail=True)
    healthy = TrackedReviewer()
    created = []

    async def fresh_session():
        created.append(healthy)
        return healthy

    agent = CommandValidatorAgent(failed, frozen, session_factory=fresh_session)
    audit = ReviewAudit(tmp_path / "recovery-audit.jsonl")
    review = CommandReviewService(frozen, agent, audit)
    first = await review.decide(proposal(frozen, "Bash", {"command": "pwd"}))
    assert first.decision == "reject"
    failed.fail = False
    blocked = await review.decide(proposal(frozen, "Bash", {"command": "pwd"}, "blocked"))
    assert blocked.decision == "reject" and len(failed.prompts) == 1
    assert not await agent.recover("stale-failure")
    assert created == []
    assert await agent.recover(first.failure.failure_id)
    assert failed.closed == 1 and created == [healthy]
    assert agent.scope is frozen
    assert (await review.decide(proposal(frozen, "Bash", {"command": "pwd"}))).decision == "reject"
    assert healthy.prompts == []
    fresh = await review.decide(proposal(frozen, "Bash", {"command": "pwd"}, "fresh"))
    assert fresh.decision == "approve" and len(healthy.prompts) == 1
    excluded = await review.decide(proposal(
        frozen, "Bash", {"command": "curl http://excluded.test:9090"}, "excluded",
    ))
    assert excluded.decision == "reject" and len(healthy.prompts) == 1


@pytest.mark.parametrize("error,category", [
    (OSError("credential=must-not-appear"), "transport_failure"),
    (RuntimeError("credential=must-not-appear"), "internal_error"),
])
async def test_reviewer_failure_diagnostics_do_not_disclose_exception_values(tmp_path, error, category):
    class BrokenReviewer(ScriptedReviewer):
        async def stream_turn(self, prompt, *, turn_id):
            raise error
            yield

    review, journal, mirror = journal_service(tmp_path, BrokenReviewer())
    try:
        verdict = await review.decide(proposal(review.scope, "Bash", {"command": "pwd"}))
        assert verdict.decision == "reject" and verdict.failure.category == category
        event = journal.events_after("session-1")[-1]["event"]
        assert event["payload"]["reviewer_failure"]["category"] == category
        assert "credential=" not in json.dumps(event) + mirror.path.read_text() + verdict.reason
    finally:
        journal.close()


async def test_concurrent_recovery_uses_one_fresh_session_and_repeated_failure_has_new_id(tmp_path):
    frozen = scope(tmp_path)
    created = []
    healthy = ScriptedReviewer()

    async def factory():
        created.append(healthy)
        return healthy

    agent = CommandValidatorAgent(ScriptedReviewer(fail=True), frozen, session_factory=factory)
    action = proposal(frozen, "Bash", {"command": "pwd"})
    first = await agent.review(action, assess_scope(action, frozen))
    assert await asyncio.gather(agent.recover(first.failure.failure_id),
                                agent.recover(first.failure.failure_id)) == [True, False]
    assert created == [healthy]
    healthy.fail = True
    second = await agent.review(action, assess_scope(action, frozen))
    assert second.failure.failure_id != first.failure.failure_id
    assert second.decision == "reject"


async def test_operator_recovery_factory_failure_stays_blocked_until_another_explicit_choice(tmp_path):
    frozen = scope(tmp_path)
    attempts = []
    choices = []
    healthy = ScriptedReviewer()

    async def factory():
        attempts.append(1)
        if len(attempts) == 1:
            raise OSError("sensitive transport detail")
        return healthy

    agent = CommandValidatorAgent(ScriptedReviewer(fail=True), frozen, session_factory=factory)
    action = proposal(frozen, "Bash", {"command": "pwd"})
    denied = await agent.review(action, assess_scope(action, frozen))

    async def question(actor, arguments):
        assert actor == action.actor_id
        if attempts:
            assert agent.failure is not None and healthy.prompts == []
            assert "transport_failure" in arguments["question"]
            assert "sensitive" not in arguments["question"]
        return {"answer": "Restart Command Validator"}

    assert await recover_reviewer_with_operator(agent, denied.failure, question, choices.append)
    assert choices == [True, True] and len(attempts) == 2
    assert healthy.prompts == []


async def test_operator_recovery_journal_failure_cannot_restart_reviewer(tmp_path):
    frozen = scope(tmp_path)
    created = []

    async def factory():
        created.append(1)
        return ScriptedReviewer()

    async def question(actor, arguments):
        return {"answer": "Restart Command Validator"}

    def failed_record(choice):
        raise OSError("journal unavailable")

    agent = CommandValidatorAgent(ScriptedReviewer(fail=True), frozen, session_factory=factory)
    action = proposal(frozen, "Bash", {"command": "pwd"})
    denied = await agent.review(action, assess_scope(action, frozen))
    assert not await recover_reviewer_with_operator(agent, denied.failure, question, failed_record)
    assert created == [] and agent.failure is not None


async def test_cancelled_review_leaves_later_actions_blocked(tmp_path):
    frozen = scope(tmp_path)
    session = ScriptedReviewer(delay=100)
    agent = CommandValidatorAgent(session, frozen)
    action = proposal(frozen, "Bash", {"command": "pwd"})
    task = asyncio.create_task(agent.review(action, assess_scope(action, frozen)))
    async with asyncio.timeout(1):
        while not session.prompts:
            await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert agent.failure.category == "cancelled"
    assert (await agent.review(action, assess_scope(action, frozen))).decision == "reject"
    assert len(session.prompts) == 1


async def test_recovery_rejects_wrong_session_identity_and_closes_replacement(tmp_path):
    frozen = scope(tmp_path)

    class WrongReviewer(ScriptedReviewer):
        closed = False

        @property
        def actor_id(self):
            return "command-validator-other"

        async def aclose(self):
            self.closed = True

    wrong = WrongReviewer()

    async def factory():
        return wrong

    agent = CommandValidatorAgent(ScriptedReviewer(fail=True), frozen, session_factory=factory)
    action = proposal(frozen, "Bash", {"command": "pwd"})
    denied = await agent.review(action, assess_scope(action, frozen))
    assert not await agent.recover(denied.failure.failure_id)
    assert wrong.closed and agent.failure == denied.failure
    assert agent.recovery_error == "invalid_response"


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


async def test_operator_denial_records_reason(tmp_path: Path):
    async def operator(_action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        return False

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"unclear target"}')
    review, journal, _ = journal_service(tmp_path, reviewer, operator=operator)
    result = await review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://allowed.test:bad/",
    }))
    assert result == ReviewVerdict("reject", "operator denied or run cancelled")
    final = journal.events_after("session-1")[-1]["event"]
    assert final["kind"] == "operator_decision"
    assert final["payload"]["reason"] == "operator denied or run cancelled"
    journal.close()


@pytest.mark.parametrize("journaled", [False, True])
async def test_operator_guidance_denies_current_action_and_reaches_actor(tmp_path, journaled):
    from zero.runtime.codex_review_hook import hook_output

    guidance = "Use the reader account instead.\n" + "Preserve this instruction. " * 80

    async def operator(_action, _verdict):
        return OperatorGuidance(guidance)

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"unclear target"}')
    journal = None
    if journaled:
        review, journal, audit = journal_service(tmp_path, reviewer, operator=operator)
        path = audit.path
    else:
        review, path = service(tmp_path, reviewer, operator=operator)
    try:
        result = await review.decide(proposal(review.scope, "Bash", {
            "command": "curl http://allowed.test:bad/",
        }))
        assert result == ReviewVerdict("reject", "operator guidance: " + guidance)
        emitted = hook_output(result.decision, result.reason)["hookSpecificOutput"]
        assert emitted["permissionDecision"] == "deny"
        assert emitted["permissionDecisionReason"] == result.reason
        decisions = [json.loads(line) for line in path.read_text().splitlines()]
        assert decisions[-1]["decision"] == "reject"
        assert decisions[-1]["reason"] == result.reason
        if journal is not None:
            final = journal.events_after("session-1")[-1]["event"]
            assert final["kind"] == "operator_decision"
            assert final["payload"]["reason"] == result.reason
    finally:
        if journal is not None:
            journal.close()


async def test_unanswered_operator_review_denies_and_records_timeout(
    tmp_path: Path, monkeypatch,
):
    monkeypatch.setattr("zero.runtime.command_review.OPERATOR_REVIEW_TIMEOUT_SECONDS", 0.01)

    async def operator(_action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        await asyncio.sleep(1)
        return True

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"destination unknown"}')
    review, journal, _ = journal_service(tmp_path, reviewer, operator=operator)
    result = await review.decide(proposal(review.scope, "mcp__playwright__browser_click",
                                          {"target": "e27"}))
    assert result == ReviewVerdict("reject", "operator review timed out")
    final = journal.events_after("session-1")[-1]["event"]
    assert final["kind"] == "operator_decision"
    assert final["payload"]["reason"] == "operator review timed out"
    journal.close()


async def test_duplicate_call_cannot_reuse_previous_approval(tmp_path: Path):
    reviewer = ScriptedReviewer()
    review, _ = service(tmp_path, reviewer)
    action = proposal(review.scope, "Bash", {"command": "pwd"})
    assert (await review.decide(action)).decision == "approve"
    assert (await review.decide(action)).decision == "reject"
    assert len(reviewer.prompts) == 1


async def test_journal_hook_review_orders_observation_and_authoritative_decisions(tmp_path: Path):
    reviewer = ScriptedReviewer()
    review, journal, mirror = journal_service(tmp_path, reviewer)
    action = proposal(review.scope, "Bash", {"command": "printf harmless"}, "call-1")
    assert (await review.decide(action)).decision == "approve"
    events = journal.events_after("session-1")
    assert [item["event"]["kind"] for item in events] == [
        "action_proposed", "scope_decision", "review_decision",
    ]
    assert [item["origin"] for item in events] == [
        "hook_observation", "scope_guard", "command_validator",
    ]
    first, scope_event, review_event = (item["event"] for item in events)
    assert first["payload"] == {
        "provider": "codex", "tool": "Bash", "arguments": {"command": "printf harmless"},
        "cwd": "/work", "scope_digest": review.scope.digest,
    }
    assert {first["actor_id"], scope_event["actor_id"], review_event["actor_id"]} == {
        "pentester-1",
    }
    assert first["turn_id"] == scope_event["turn_id"] == review_event["turn_id"] == "turn-1"
    assert first["call_id"] == scope_event["call_id"] == review_event["call_id"] == "call-1"
    assert scope_event["payload"]["proposal_event_id"] == first["event_id"]
    assert review_event["payload"]["proposal_event_id"] == first["event_id"]
    assert journal.runtime_ack("session-1") == 0
    assert journal.hook_decision(session_id="session-1", run_id="run-1",
                                 actor_id="pentester-1", turn_id="turn-1",
                                 call_id="call-1", proposal_event_id=first["event_id"]) == "approve"
    assert [json.loads(line)["kind"] for line in mirror.path.read_text().splitlines()] == [
        "proposal", "scope_decision", "review_decision", "decision",
    ]
    journal.close()


async def test_journal_duplicate_call_and_untrusted_actor_cannot_reuse_approval(tmp_path: Path):
    reviewer = ScriptedReviewer()
    review, journal, mirror = journal_service(tmp_path, reviewer)
    action = proposal(review.scope, "Bash", {"command": "true"})
    assert (await review.decide(action)).decision == "approve"
    assert (await review.decide(action)).decision == "reject"
    restarted = CommandReviewService(review.scope, review.reviewer, mirror,
                                     journal_binding=review.journal_binding)
    assert (await restarted.decide(action)).decision == "reject"
    spoofed = ActionProposal("pentester-2", "new-call", "codex", "Bash",
                             {"command": "true"}, "/work", review.scope.digest)
    assert (await restarted.decide(spoofed)).decision == "reject"
    assert len(journal.events_after("session-1")) == 3
    assert len(reviewer.prompts) == 1
    journal.close()


async def test_journal_excluded_target_rejects_before_reviewer_and_operator(tmp_path: Path):
    reviewer = ScriptedReviewer()
    asked = False

    async def operator(*_args):
        nonlocal asked
        asked = True
        return True

    review, journal, _ = journal_service(tmp_path, reviewer, operator=operator)
    verdict = await review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://excluded.test:9090/",
    }))
    assert verdict.decision == "reject"
    assert not reviewer.prompts and not asked
    events = journal.events_after("session-1")
    assert [item["event"]["kind"] for item in events] == [
        "action_proposed", "scope_decision",
    ]
    assert events[-1]["event"]["payload"]["decision"] == "exclude"
    journal.close()


async def test_journal_cancellation_fences_delayed_reviewer_approval(tmp_path: Path):
    entered, release = asyncio.Event(), asyncio.Event()

    class DelayedReviewer(ScriptedReviewer):
        async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
            entered.set()
            await release.wait()
            async for event in super().stream_turn(prompt, turn_id=turn_id):
                yield event

    reviewer = DelayedReviewer()
    review, journal, _ = journal_service(tmp_path, reviewer)
    task = asyncio.create_task(review.decide(proposal(
        review.scope, "Bash", {"command": "true"},
    )))
    await asyncio.wait_for(entered.wait(), 1)
    journal.submit_command(HostCommand(
        session_id="session-1", run_id="run-1", command_id="cancel-1",
        kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1",
    ))
    release.set()
    assert (await task).decision == "reject"
    assert [item["event"]["kind"] for item in journal.events_after("session-1")] == [
        "action_proposed", "scope_decision", "turn_cancelled",
    ]
    journal.close()


async def test_journal_operator_answer_is_bound_and_cancellation_fences_it(tmp_path: Path):
    entered, release = asyncio.Event(), asyncio.Event()

    async def operator(_action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        entered.set()
        await release.wait()
        return True

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"unclear port"}')
    review, journal, _ = journal_service(tmp_path, reviewer, operator=operator)
    task = asyncio.create_task(review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://allowed.test:bad/",
    })))
    await asyncio.wait_for(entered.wait(), 1)
    journal.submit_command(HostCommand(
        session_id="session-1", run_id="run-1", command_id="cancel-operator",
        kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1",
    ))
    release.set()
    assert (await task).decision == "reject"
    assert [item["event"]["kind"] for item in journal.events_after("session-1")] == [
        "action_proposed", "scope_decision", "review_decision", "turn_cancelled",
    ]
    journal.close()


async def test_journal_operator_approval_has_matching_final_state(tmp_path: Path):
    async def operator(_action: ActionProposal, _verdict: ReviewVerdict) -> bool:
        return True

    reviewer = ScriptedReviewer('{"decision":"ask_user","reason":"unclear port"}')
    review, journal, _ = journal_service(tmp_path, reviewer, operator=operator)
    assert (await review.decide(proposal(review.scope, "Bash", {
        "command": "curl http://allowed.test:bad/",
    }))).decision == "approve"
    events = [item["event"] for item in journal.events_after("session-1")]
    assert [event["kind"] for event in events] == [
        "action_proposed", "scope_decision", "review_decision", "operator_decision",
    ]
    assert events[-1]["payload"]["proposal_event_id"] == events[0]["event_id"]
    assert events[-1]["payload"]["decision"] == "approve"
    journal.close()


async def test_bridge_fence_denies_delayed_reviewer_and_later_proposals(tmp_path: Path):
    entered, release = asyncio.Event(), asyncio.Event()

    class DelayedReviewer(ScriptedReviewer):
        async def stream_turn(self, prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
            entered.set()
            await release.wait()
            async for event in super().stream_turn(prompt, turn_id=turn_id):
                yield event

    review, journal, _ = journal_service(tmp_path, DelayedReviewer())
    bridge = DockerExecReviewBridge("unused", "/tmp/unused.sock", review)
    first = asyncio.create_task(review.decide(proposal(
        review.scope, "Bash", {"command": "true"}, "first",
    )))
    await asyncio.wait_for(entered.wait(), 1)
    await bridge.fence_turn("turn-1")
    release.set()
    assert (await first).decision == "reject"
    assert [item["event"]["kind"] for item in journal.events_after("session-1")] == [
        "action_proposed", "scope_decision",
    ]
    assert (await review.decide(proposal(
        review.scope, "Bash", {"command": "true"}, "later",
    ))).decision == "reject"
    assert len(journal.events_after("session-1")) == 2
    journal.close()


async def test_bridge_fence_waits_for_inflight_reply_and_denies_later_write(tmp_path: Path):
    review, journal, _ = journal_service(tmp_path, ScriptedReviewer())
    action = proposal(review.scope, "Bash", {"command": "true"})
    verdict, turn_id = await review.decide_for_hook(action)
    assert verdict.decision == "approve" and turn_id == "turn-1"
    entered, release = asyncio.Event(), asyncio.Event()

    class PausingWriter:
        def __init__(self) -> None:
            self.answers: list[dict] = []

        def write(self, data: bytes) -> None:
            self.answers.append(json.loads(data))

        async def drain(self) -> None:
            entered.set()
            await release.wait()

    writer = PausingWriter()
    bridge = DockerExecReviewBridge("unused", "/tmp/unused.sock", review)
    bridge.process = SimpleNamespace(stdin=writer)
    sending = asyncio.create_task(bridge._send_answer(action, verdict, turn_id))
    await asyncio.wait_for(entered.wait(), 1)
    fencing = asyncio.create_task(bridge.fence_turn("turn-1"))
    await asyncio.sleep(0)
    assert not fencing.done()  # Cancellation acknowledgement waits for the started write.
    release.set()
    await sending
    await fencing
    assert writer.answers[0]["decision"] == "approve"  # Already in flight.
    await bridge._send_answer(action, verdict, turn_id)
    assert writer.answers[1]["decision"] == "reject"
    journal.close()


async def test_bridge_rechecks_direct_journal_cancellation_before_write(tmp_path: Path):
    review, journal, _ = journal_service(tmp_path, ScriptedReviewer())
    action = proposal(review.scope, "Bash", {"command": "true"})
    verdict, turn_id = await review.decide_for_hook(action)

    class CapturingWriter:
        def __init__(self) -> None:
            self.answer: dict | None = None

        def write(self, data: bytes) -> None:
            self.answer = json.loads(data)

        async def drain(self) -> None:
            pass

    writer = CapturingWriter()
    bridge = DockerExecReviewBridge("unused", "/tmp/unused.sock", review)
    bridge.process = SimpleNamespace(stdin=writer)
    journal.submit_command(HostCommand(
        session_id="session-1", run_id="run-1", command_id="cancel-before-write",
        kind="cancel_turn", actor_id="pentester-1", turn_id="turn-1",
    ))
    await bridge._send_answer(action, verdict, turn_id)
    assert writer.answer is not None and writer.answer["decision"] == "reject"
    journal.close()


@pytest.mark.parametrize("field,value", [("call_id", "different"), ("scope_digest", "0" * 64)])
async def test_bridge_disconnect_cancellation_is_bound_to_exact_review(tmp_path, field, value):
    entered, cancelled = asyncio.Event(), asyncio.Event()

    async def operator(_action, _verdict):
        entered.set()
        try:
            await asyncio.Future()
        finally:
            cancelled.set()

    review, journal, _ = journal_service(
        tmp_path, ScriptedReviewer('{"decision":"ask_user","reason":"unknown destination"}'),
        operator=operator,
    )
    action = proposal(review.scope, "mcp__playwright__browser_click", {"target": "#unknown"})
    reader = asyncio.StreamReader()
    answers = []

    class Writer:
        def write(self, raw):
            answers.append(json.loads(raw))

        async def drain(self):
            pass

    bridge = DockerExecReviewBridge("unused", "/unused", review)
    bridge.process = SimpleNamespace(stdout=reader, stdin=Writer())
    serving = asyncio.create_task(bridge._serve())
    try:
        reader.feed_data((json.dumps(asdict(action)) + "\n").encode())
        await asyncio.wait_for(entered.wait(), 1)
        cancel = {"kind": "cancel_review", "call_id": action.call_id,
                  "scope_digest": action.scope_digest}
        reader.feed_data((json.dumps({**cancel, field: value}) + "\n").encode())
        await asyncio.sleep(0.01)
        assert not cancelled.is_set() and not answers
        reader.feed_data((json.dumps(cancel) + "\n").encode())
        await asyncio.wait_for(cancelled.wait(), 1)
        reader.feed_eof()
        await asyncio.wait_for(serving, 1)
        assert len(answers) == 1 and answers[0]["decision"] == "reject"
        assert answers[0]["call_id"] == action.call_id
        assert "cancelled" in answers[0]["reason"]
    finally:
        serving.cancel()
        await asyncio.gather(serving, return_exceptions=True)
        journal.close()


async def test_bridge_disconnect_before_review_starts_still_replies(tmp_path):
    reviewer = ScriptedReviewer()
    review, journal, _ = journal_service(tmp_path, reviewer)
    action = proposal(review.scope, "Bash", {"command": "pwd"})
    reader = asyncio.StreamReader()
    answered = asyncio.Event()
    answers = []

    class Writer:
        def write(self, raw):
            answers.append(json.loads(raw))
            answered.set()

        async def drain(self):
            pass

    bridge = DockerExecReviewBridge("unused", "/unused", review)
    bridge.process = SimpleNamespace(stdout=reader, stdin=Writer())
    reader.feed_data((json.dumps(asdict(action)) + "\n" + json.dumps({
        "kind": "cancel_review", "call_id": action.call_id, "scope_digest": action.scope_digest,
    }) + "\n").encode())
    serving = asyncio.create_task(bridge._serve())
    try:
        await asyncio.wait_for(answered.wait(), 1)
        reader.feed_eof()
        await asyncio.wait_for(serving, 1)
        assert len(answers) == 1 and answers[0]["decision"] == "reject"
        assert answers[0]["call_id"] == action.call_id
        assert not reviewer.prompts
    finally:
        serving.cancel()
        await asyncio.gather(serving, return_exceptions=True)
        journal.close()


async def test_journal_audit_failure_cannot_return_or_commit_approval(tmp_path: Path):
    review, journal, mirror = journal_service(tmp_path, ScriptedReviewer())
    original_append = mirror.append

    def fail_decision(kind: str, action: ActionProposal, **fields):
        if kind == "decision":
            raise OSError("synthetic audit disk failure")
        original_append(kind, action, **fields)

    mirror.append = fail_decision
    assert (await review.decide(proposal(review.scope, "Bash", {"command": "true"}))).decision \
        == "reject"
    assert [item["event"]["kind"] for item in journal.events_after("session-1")] == [
        "action_proposed", "scope_decision",
    ]
    journal.close()


async def test_journal_write_failure_denies_even_after_affirmative_mirror(tmp_path: Path):
    review, journal, mirror = journal_service(tmp_path, ScriptedReviewer())
    original_append = journal.append_host

    def fail_review(event):
        if event.kind == "review_decision":
            raise OSError("synthetic journal disk failure")
        return original_append(event)

    journal.append_host = fail_review
    assert (await review.decide(proposal(review.scope, "Bash", {"command": "true"}))).decision \
        == "reject"
    assert [item["event"]["kind"] for item in journal.events_after("session-1")] == [
        "action_proposed", "scope_decision",
    ]
    assert json.loads(mirror.path.read_text().splitlines()[-1])["decision"] == "approve"
    journal.close()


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


async def test_control_data_is_host_validated_without_network_review_or_model(tmp_path: Path):
    reviewer = ScriptedReviewer(fail=True)
    review_service, _ = service(tmp_path, reviewer)
    action = proposal(review_service.scope, "mcp__zero_control__custom_tool_create", {
        "name": "inspect", "content": "# example http://excluded.test:9090 is stored text",
    })
    assert assess_scope(action, review_service.scope).decision == "allow"
    result = await review_service.decide(action)
    assert result.decision == "approve"
    assert reviewer.prompts == []


async def test_published_native_script_review_receives_verified_untrusted_source(tmp_path: Path):
    from zero.runtime.native_custom_artifacts import NativeCustomArtifacts

    frozen = scope(tmp_path)
    scripts = NativeCustomArtifacts(tmp_path / "scripts", "run")
    scripts.publish({"name": "inspect", "version": 1, "actor_id": "pentester-1",
                     "content": "#!/bin/sh\nprintf local-check\n"})
    reviewer = ScriptedReviewer()
    validator = CommandValidatorAgent(reviewer, frozen)
    validator.custom_artifact_resolver = scripts.referenced
    action = proposal(frozen, "Bash", {"command": "sh /work/.zero-custom-tools/inspect/v1"})
    result = await validator.review(action, assess_scope(action, frozen))
    assert result.decision == "approve"
    assert len(reviewer.prompts) == 1  # Publication never bypasses normal review.
    assert "printf local-check" in reviewer.prompts[0]
    assert '"run_id": "run"' in reviewer.prompts[0]
    assert '"sha256":' in reviewer.prompts[0]
    assert "untrusted code" in reviewer.prompts[0]
    assert "remain opaque" in reviewer.prompts[0]


async def test_published_script_excluded_source_or_changed_bytes_is_rejected(tmp_path: Path):
    from zero.runtime.native_custom_artifacts import NativeCustomArtifacts

    frozen = scope(tmp_path)
    scripts = NativeCustomArtifacts(tmp_path / "scripts", "run")
    scripts.publish({"name": "inspect", "version": 1, "actor_id": "pentester-1",
                     "content": "curl http://excluded.test:9090/secret"})
    reviewer = ScriptedReviewer()
    validator = CommandValidatorAgent(reviewer, frozen)
    validator.custom_artifact_resolver = scripts.referenced
    action = proposal(frozen, "Bash", {"command": "sh /work/.zero-custom-tools/inspect/v1"})
    assert (await validator.review(action, assess_scope(action, frozen))).decision == "reject"
    assert reviewer.prompts == []
    path = scripts.root / "inspect/v1"
    path.chmod(0o644)
    path.write_text("changed")
    assert (await validator.review(action, assess_scope(action, frozen))).decision == "reject"
    assert reviewer.prompts == []


async def test_nontext_custom_command_is_rejected_without_hook_failure(tmp_path: Path):
    from zero.runtime.native_custom_artifacts import NativeCustomArtifacts

    frozen = scope(tmp_path)
    reviewer = ScriptedReviewer()
    validator = CommandValidatorAgent(reviewer, frozen)
    validator.custom_artifact_resolver = NativeCustomArtifacts(tmp_path / "scripts", "run").referenced
    action = proposal(frozen, "Bash", {"command": {"unexpected": "object"}})
    result = await validator.review(action, assess_scope(action, frozen))
    assert result.decision == "reject"
    assert reviewer.prompts == []
