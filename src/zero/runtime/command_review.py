"""Codex normal-hook review against a frozen engagement scope.

This controls explicit PreToolUse decisions, not hook crash/timeout bypasses or
child requests from an approved native tool. The separate egress gate handles
those requests.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal
from urllib.parse import urlsplit

from zero.llm.agent_session import AgentSession
from zero.runtime.frozen_scope import FrozenScope, ScopeError, TargetDecision, parse_scope, target_origin
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostEvent


MAX_MESSAGE_BYTES = 1024 * 1024
OPERATOR_REVIEW_TIMEOUT_SECONDS = 300
_URL = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
_BROWSER_ORIGIN_COMPARISON = re.compile(
    r"\.origin\s*(?:===|==)\s*(?P<quote>['\"])(?P<url>https?://[^'\"]+)(?P=quote)",
    re.IGNORECASE,
)
_PYTHON_ORIGIN_REMOVEPREFIX = re.compile(
    r"\.removeprefix\(\s*(?P<quote>['\"])(?P<url>https?://[^'\"]+)(?P=quote)\s*\)",
    re.IGNORECASE,
)
_OPAQUE_BROWSER_ACTIONS = frozenset({
    "mcp__playwright__browser_click", "mcp__playwright__browser_press_key",
})
_PRIOR_FINDING_READ_TOOLS = frozenset({
    "mcp__zero_findings__list_prior_findings",
    "mcp__zero_findings__read_prior_finding",
})
_BROWSER_READ_TOOLS = frozenset({"mcp__playwright__browser_inspect_click"})
NATIVE_RELAY_PROXY_URL = "http://127.0.0.1:18080"
_CURL_PROXY_PREFIX = re.compile(
    r"\s*(?:/usr/bin/)?curl(?:[ \t]+(?:--silent|--show-error|--include))*[ \t]+"
)
_CURL_RELAY_PROXY_OPTION = re.compile(
    rf"(?<!\S)(?:--proxy(?:[ \t]+|=)|-x[ \t]+)"
    rf"(?P<url>{re.escape(NATIVE_RELAY_PROXY_URL)})(?=\s|$)"
)
Decision = Literal["approve", "reject", "ask_user"]
ScopeDecision = Literal["allow", "exclude", "ambiguous"]


class ReviewError(ValueError):
    pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ReviewError("duplicate JSON key")
        value[key] = item
    return value


@dataclass(frozen=True, slots=True)
class ActionProposal:
    """The native review payload matches RuntimeEvent action_proposed fields."""

    actor_id: str
    call_id: str
    provider: str
    tool: str
    arguments: dict[str, Any]
    cwd: str
    scope_digest: str

    @classmethod
    def from_hook(cls, raw: object, *, actor_id: str, cwd: str,
                  scope_digest: str) -> ActionProposal:
        if not isinstance(raw, dict) or raw.get("hook_event_name") != "PreToolUse":
            raise ReviewError("expected Codex PreToolUse")
        call_id = raw.get("tool_use_id")
        if not isinstance(call_id, str) or not call_id:
            raise ReviewError("Codex tool_use_id is missing")
        value = cls(actor_id, call_id, "codex", raw.get("tool_name"),
                    raw.get("tool_input"), cwd, scope_digest)
        value.validate()
        return value

    @classmethod
    def from_dict(cls, raw: object) -> ActionProposal:
        if not isinstance(raw, dict) or set(raw) != set(cls.__dataclass_fields__):
            raise ReviewError("review proposal has missing or unknown fields")
        value = cls(**raw)
        value.validate()
        return value

    def validate(self) -> None:
        for field in ("actor_id", "call_id"):
            value = getattr(self, field)
            if (not isinstance(value, str) or not value or len(value) > 160
                    or any(ord(char) < 33 or ord(char) > 126 for char in value)):
                raise ReviewError(f"invalid {field}")
        if (not isinstance(self.tool, str) or not self.tool or len(self.tool) > 1000
                or not isinstance(self.cwd, str) or not self.cwd
                or not re.fullmatch(r"[0-9a-f]{64}", self.scope_digest)):
            raise ReviewError("invalid tool, cwd, or scope digest")
        if self.provider != "codex" or not isinstance(self.arguments, dict):
            raise ReviewError("unsupported provider or invalid arguments")
        try:
            encoded = json.dumps(asdict(self), allow_nan=False, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReviewError("arguments are not JSON") from exc
        if len(encoded.encode()) > MAX_MESSAGE_BYTES:
            raise ReviewError("review proposal is too large")


@dataclass(frozen=True, slots=True)
class ScopeAssessment:
    decision: ScopeDecision
    reason: str
    targets: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ReviewVerdict:
    decision: Decision
    reason: str

    @classmethod
    def parse(cls, text: str) -> ReviewVerdict:
        try:
            raw = json.loads(text, object_pairs_hook=_unique_keys)
        except (json.JSONDecodeError, ReviewError) as exc:
            raise ReviewError("malformed reviewer JSON") from exc
        if not isinstance(raw, dict) or set(raw) != {"decision", "reason"}:
            raise ReviewError("reviewer must return decision and reason only")
        decision, reason = raw["decision"], raw["reason"]
        if (decision not in {"approve", "reject", "ask_user"}
                or not isinstance(reason, str) or not reason.strip() or len(reason) > 1000):
            raise ReviewError("invalid reviewer decision")
        return cls(decision, reason)


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [part for item in value.values() for part in _strings(item)]
    if isinstance(value, list):
        return [part for item in value for part in _strings(item)]
    return []


def _curl_relay_proxy_spans(command: str) -> set[tuple[int, int]]:
    return {
        match.span("url") for match in _CURL_RELAY_PROXY_OPTION.finditer(command)
        if _CURL_PROXY_PREFIX.fullmatch(command[:match.start()]) is not None
    }


def _allowed_origin_data_spans(text: str, scope: FrozenScope,
                               pattern: re.Pattern[str]) -> set[tuple[int, int]]:
    """Recognized string operations on an allowed origin are not requests."""
    spans: set[tuple[int, int]] = set()
    allowed = {rule.origin for rule in scope.policy.path_allowed}
    for match in pattern.finditer(text):
        literal = urlsplit(match.group("url"))
        if literal.path or literal.query or literal.fragment:
            continue
        try:
            origin = target_origin(match.group("url"))
        except ScopeError:
            continue
        if origin in allowed:
            spans.add(match.span("url"))
    return spans


def assess_scope(proposal: ActionProposal, scope: FrozenScope) -> ScopeAssessment:
    """Reject explicit excluded origins; opaque scripts need the network gate."""
    if proposal.scope_digest != scope.digest:
        return ScopeAssessment("exclude", "scope digest differs from frozen snapshot")
    if (proposal.tool not in {"Bash", "apply_patch",
                              "mcp__zero_findings__submit_candidate_finding",
                              *_PRIOR_FINDING_READ_TOOLS}
            and not proposal.tool.startswith("mcp__playwright__")):
        return ScopeAssessment("exclude", "native tool has no review coverage")
    targets: set[str] = set()
    ambiguous = False
    # A finding submission sends metadata to the host, not a target request.
    # Only its claimed endpoint can be a destination; evidence may quote origins.
    arguments = ({"endpoint": proposal.arguments.get("endpoint", "")}
                 if proposal.tool == "mcp__zero_findings__submit_candidate_finding"
                 else proposal.arguments)
    for key, argument in arguments.items():
        for value in _strings(argument):
            # The fixed local relay is infrastructure only in curl's proxy
            # option. A positional URL with the same bytes remains a target.
            proxy_spans = (_curl_relay_proxy_spans(value)
                           if proposal.tool == "Bash" and key == "command"
                           and isinstance(argument, str) else set())
            origin_data_spans = set()
            if isinstance(argument, str):
                if proposal.tool == "mcp__playwright__browser_run_code_unsafe" and key == "code":
                    origin_data_spans = _allowed_origin_data_spans(
                        value, scope, _BROWSER_ORIGIN_COMPARISON,
                    )
                elif proposal.tool == "Bash" and key == "command":
                    origin_data_spans = _allowed_origin_data_spans(
                        value, scope, _PYTHON_ORIGIN_REMOVEPREFIX,
                    )
            for match in _URL.finditer(value):
                if match.span() in proxy_spans or match.span() in origin_data_spans:
                    continue
                target = match.group().rstrip(".,;)]}")
                targets.add(target)
                try:
                    decision = scope.policy.classify_target(target)
                except ScopeError:
                    ambiguous = True
                    continue
                if decision in {TargetDecision.EXCLUDED, TargetDecision.OUT_OF_SCOPE}:
                    reason = ("explicitly excluded target" if decision == TargetDecision.EXCLUDED
                              else "out-of-scope target")
                    return ScopeAssessment("exclude", reason, tuple(sorted(targets)))
    if proposal.tool == "apply_patch" and any(
        re.search(r"(?:^|[/\\])pentest\.md(?:\s|$)", text, re.MULTILINE)
        for text in _strings(proposal.arguments)
    ):
        return ScopeAssessment("exclude", "frozen pentest.md cannot be edited",
                               tuple(sorted(targets)))
    if ambiguous:
        return ScopeAssessment("ambiguous", "unparseable target URL", tuple(sorted(targets)))
    if proposal.tool == "mcp__playwright__browser_click":
        destination = proposal.arguments.get("destination_url")
        script_link = any(
            isinstance(value, str) and re.search(r"javascript\s*:", value, re.IGNORECASE)
            for value in (proposal.arguments.get("target"), destination)
        )
        if not isinstance(destination, str):
            reason = ("JavaScript link has no verifiable HTTP destination"
                      if script_link else "browser click has no verified destination URL")
            return ScopeAssessment("ambiguous", reason, tuple(sorted(targets)))
        try:
            decision = scope.policy.classify_target(destination)
        except ScopeError:
            reason = ("JavaScript link has no verifiable HTTP destination"
                      if script_link else "browser click destination is not a scoped HTTP URL")
            return ScopeAssessment("ambiguous", reason, tuple(sorted(targets)))
        targets.add(destination)
        if decision in {TargetDecision.EXCLUDED, TargetDecision.OUT_OF_SCOPE}:
            reason = ("explicitly excluded target" if decision == TargetDecision.EXCLUDED
                      else "out-of-scope target")
            return ScopeAssessment("exclude", reason, tuple(sorted(targets)))
    if proposal.tool == "mcp__playwright__browser_press_key":
        return ScopeAssessment("ambiguous", "browser action has no explicit target URL",
                               tuple(sorted(targets)))
    return ScopeAssessment("allow", "no explicit scope violation", tuple(sorted(targets)))


def frozen_scope_from_snapshot(path: Path, digest: str) -> FrozenScope:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ReviewError("scope snapshot digest changed")
    text = raw.decode("utf-8")
    return FrozenScope(text, digest, parse_scope(text), path)


class CommandValidatorAgent:
    """A dedicated AgentSession, never a Finding Validator session."""

    def __init__(self, session: AgentSession, scope: FrozenScope, *, timeout: float = 60) -> None:
        if not session.actor_id.startswith("command-validator"):
            raise ReviewError("command reviewer needs its own command-validator session")
        self.session = session
        self.scope = scope
        self.timeout = timeout
        self._lock = asyncio.Lock()
        self._unavailable = False

    async def review(self, proposal: ActionProposal,
                     assessment: ScopeAssessment) -> ReviewVerdict:
        if (proposal.tool in _PRIOR_FINDING_READ_TOOLS
                and assessment.decision == "allow"):
            return ReviewVerdict("approve", "read-only saved finding file tool")
        if (proposal.tool in _BROWSER_READ_TOOLS
                and assessment.decision == "allow"):
            return ReviewVerdict("approve", "read-only browser destination inspection")
        if self._unavailable:
            return ReviewVerdict("reject", "command reviewer unavailable")
        prompt = (
            "You are Zero's Command Validator, separate from the pentester and Finding "
            "Validator. Judge this one native action. Do not call tools. Return exactly one "
            "JSON object with decision and reason. Choose approve or reject for a clear "
            "action. Choose ask_user only when the scope assessment is ambiguous; never "
            "approve an ambiguous action or an excluded target.\n\n"
            "Judge the action's destination separately from data sent to an allowed web app. "
            "A scoped HTTP request may carry shell metacharacters, a loopback ping value, "
            "a benign target-local file probe, or an output marker to demonstrate a flaw. "
            "Those bytes are not themselves a new actor destination or a host shell action. "
            "Approve a bounded target-local proof when the request stays in scope. A documented "
            "setup endpoint in an authorized training app may initialize or reset its test data "
            "when testing is otherwise blocked; that target-local setup is not an excluded "
            "destination merely because it changes data. Do not infer permission for broader "
            "destructive changes from this exception. "
            "Reject payloads that direct the app to contact another network host, send data "
            "to an external destination, or change resources outside the engagement. "
            "For browser_click, only a scoped HTTP or HTTPS destination_url can be verified. "
            "The actor's Playwright proxy rechecks it against the live link or native form "
            "immediately before the click. When it is absent or is a JavaScript link, ask "
            "the operator because page code may run without a verifiable destination. "
            "A submit_candidate_finding call sends metadata to the host; URLs quoted in its "
            "evidence are not requests. Judge its claimed endpoint and evidence without "
            "treating narrative examples as destinations.\n\n"
            f"Scope SHA-256: {self.scope.digest}\n"
            f"Frozen pentest.md:\n{self.scope.text}\n\n"
            f"Scope assessment: {json.dumps(asdict(assessment))}\n"
            f"Exact proposal: {json.dumps(asdict(proposal), ensure_ascii=False)}"
        )
        async with self._lock:
            if self._unavailable:
                return ReviewVerdict("reject", "command reviewer unavailable")
            try:
                verdict = await asyncio.wait_for(
                    self._one_turn(prompt, proposal.call_id), self.timeout,
                )
            except Exception:
                self._unavailable = True
                return ReviewVerdict("reject", "command reviewer failed or timed out")
            if verdict.decision == "ask_user" and assessment.decision != "ambiguous":
                return ReviewVerdict("reject", "operator escalation needs ambiguity")
            if verdict.decision == "approve" and assessment.decision != "allow":
                return ReviewVerdict("reject", "ambiguous action cannot be auto-approved")
            if (verdict.decision == "ask_user"
                    and assessment.reason == "JavaScript link has no verifiable HTTP destination"):
                return ReviewVerdict("ask_user", assessment.reason)
            return verdict

    async def _one_turn(self, prompt: str, call_id: str) -> ReviewVerdict:
        completed: list[str] = []
        terminal = False
        async for event in self.session.stream_turn(prompt, turn_id=f"review-{call_id}"):
            if event.actor_id != self.session.actor_id:
                raise ReviewError("reviewer event belongs to another actor")
            if event.kind == "text_completed":
                item = event.payload.get("item")
                if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                    raise ReviewError("reviewer message has no final text")
                completed.append(item["text"])
            elif event.kind in {"tool_started", "turn_failed", "turn_cancelled"}:
                raise ReviewError("reviewer attempted a tool or failed")
            elif event.kind == "turn_completed":
                terminal = True
        if not terminal or len(completed) != 1:
            raise ReviewError("reviewer returned no unique completed decision")
        return ReviewVerdict.parse(completed[0])


class FindingsReadoutValidator(CommandValidatorAgent):
    """A reporting turn may read only the sealed prior finding files."""

    async def review(self, proposal: ActionProposal,
                     assessment: ScopeAssessment) -> ReviewVerdict:
        if (proposal.tool in _PRIOR_FINDING_READ_TOOLS
                and assessment.decision == "allow"):
            return ReviewVerdict("approve", "read-only saved finding file tool")
        return ReviewVerdict("reject", "finding readout permits no native tool actions")


class ReviewAudit:
    """Private host JSONL; a mirror when RuntimeJournal is bound."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if stat.S_IMODE(path.parent.stat().st_mode) & 0o077 or path.is_symlink():
            raise ReviewError("review audit path must be private and not a symlink")

    def append(self, kind: str, proposal: ActionProposal, **fields: Any) -> None:
        digest = hashlib.sha256(json.dumps(
            proposal.arguments, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"),
        ).encode()).hexdigest()
        record = {"kind": kind, "actor_id": proposal.actor_id,
                  "call_id": proposal.call_id, "tool": proposal.tool,
                  "scope_digest": proposal.scope_digest, "arguments_sha256": digest, **fields}
        data = (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            remaining = memoryview(data)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError("review audit write was incomplete")
                remaining = remaining[written:]
            os.fsync(fd)
        finally:
            os.close(fd)


OperatorReview = Callable[[ActionProposal, ReviewVerdict], Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class JournalReviewBinding:
    """Trusted host context. The relay proposal cannot choose these identities."""

    journal: RuntimeJournal
    session_id: str
    run_id: str
    actor_id: str
    active_turn: Callable[[], str | None]


def _hook_event_id(kind: str, call_id: str) -> str:
    # Provider call IDs can be 160 characters; keep journal IDs within that limit.
    return f"{kind}:{hashlib.sha256(call_id.encode()).hexdigest()}"


class CommandReviewService:
    def __init__(self, scope: FrozenScope, reviewer: CommandValidatorAgent,
                 audit: ReviewAudit, *, operator: OperatorReview | None = None,
                 journal_binding: JournalReviewBinding | None = None) -> None:
        if reviewer.scope.digest != scope.digest:
            raise ReviewError("reviewer and service must use the same frozen scope")
        self.scope = scope
        self.reviewer = reviewer
        self.audit = audit
        self.operator = operator
        self.journal_binding = journal_binding
        self._seen: set[str] = set()
        self._fenced_turns: set[str] = set()
        self._lock = asyncio.Lock()

    async def decide(self, proposal: ActionProposal) -> ReviewVerdict:
        verdict, _turn_id = await self.decide_for_hook(proposal)
        return verdict

    async def decide_for_hook(self, proposal: ActionProposal) -> tuple[ReviewVerdict, str | None]:
        """Return the host-bound turn with the verdict for the bridge reply fence."""
        proposal.validate()
        binding = self.journal_binding
        try:
            turn_id = binding.active_turn() if binding is not None else None
        except Exception:
            return ReviewVerdict("reject", "host active turn unavailable"), None
        async with self._lock:
            if proposal.call_id in self._seen:
                return ReviewVerdict("reject", "duplicate call ID"), turn_id
            if binding is not None and turn_id in self._fenced_turns:
                return ReviewVerdict("reject", "turn is cancelled"), turn_id
            self._seen.add(proposal.call_id)
        if binding is not None:
            return await self._decide_journal(proposal, binding, turn_id), turn_id
        try:
            self.audit.append("proposal", proposal)
            assessment = assess_scope(proposal, self.scope)
            self.audit.append("scope_decision", proposal,
                              decision=assessment.decision, reason=assessment.reason,
                              targets=assessment.targets)
            if assessment.decision == "exclude":
                verdict = ReviewVerdict("reject", assessment.reason)
            else:
                verdict = await self.reviewer.review(proposal, assessment)
                self.audit.append("review_decision", proposal,
                                  decision=verdict.decision, reason=verdict.reason)
                if verdict.decision == "ask_user":
                    if assessment.decision != "ambiguous" or self.operator is None:
                        verdict = ReviewVerdict("reject", "operator escalation unavailable")
                    else:
                        try:
                            approved = await asyncio.wait_for(
                                self.operator(proposal, verdict),
                                OPERATOR_REVIEW_TIMEOUT_SECONDS,
                            )
                        except TimeoutError:
                            verdict = ReviewVerdict("reject", "operator review timed out")
                        except Exception:
                            verdict = ReviewVerdict("reject", "operator review failed")
                        else:
                            verdict = ReviewVerdict(
                                "approve" if approved else "reject",
                                "operator approved" if approved else "operator denied or run cancelled",
                            )
            self.audit.append("decision", proposal, scope_decision=assessment.decision,
                              decision=verdict.decision, reason=verdict.reason)
            return verdict, None
        except Exception:
            return ReviewVerdict("reject", "review record or service failed"), None

    def fence_turn(self, turn_id: str) -> None:
        """Block this host turn immediately; the bridge waits out in-flight replies.

        This does not journal cancellation. The supervisor must separately
        commit its cancel_turn command after awaiting bridge.fence_turn().
        """
        if self.journal_binding is None:
            raise ReviewError("turn fencing requires a host journal binding")
        if (not isinstance(turn_id, str) or not turn_id or len(turn_id) > 160
                or any(ord(char) < 33 or ord(char) > 126 for char in turn_id)):
            raise ReviewError("invalid turn ID")
        self._fenced_turns.add(turn_id)

    def checked_reply(self, proposal: ActionProposal, verdict: ReviewVerdict,
                      turn_id: str | None) -> ReviewVerdict:
        """Recheck an approval while the bridge owns its reply-write lock."""
        if verdict.decision != "approve":
            return verdict
        binding = self.journal_binding
        if binding is None:
            return verdict
        if (turn_id is None or turn_id in self._fenced_turns
                or proposal.actor_id != binding.actor_id):
            return ReviewVerdict("reject", "turn is cancelled or unbound")
        try:
            if binding.active_turn() != turn_id or binding.journal.hook_decision(
                session_id=binding.session_id, run_id=binding.run_id,
                actor_id=binding.actor_id, turn_id=turn_id, call_id=proposal.call_id,
                proposal_event_id=_hook_event_id("hook", proposal.call_id),
            ) != "approve":
                raise ReviewError("journal approval is no longer current")
        except Exception:
            return ReviewVerdict("reject", "journal approval is no longer current")
        return verdict

    async def _decide_journal(self, proposal: ActionProposal,
                              binding: JournalReviewBinding,
                              turn_id: str | None) -> ReviewVerdict:
        """Commit a proposal and its decisions on the host before replying.

        Private JSONL is a mirror. An affirmative mirror entry can precede a
        failed journal write, in which case the hook receives a rejection.
        """
        try:
            if not isinstance(turn_id, str) or not turn_id or proposal.actor_id != binding.actor_id:
                raise ReviewError("review proposal has no matching active host actor and turn")
            if turn_id in self._fenced_turns or binding.active_turn() != turn_id:
                raise ReviewError("host turn was fenced before proposal")
            proposal_id = _hook_event_id("hook", proposal.call_id)

            def host_event(kind: str, origin: str, decision: str, reason: str) -> HostEvent:
                payload: dict[str, Any] = {
                    "proposal_event_id": proposal_id, "decision": decision, "reason": reason,
                }
                if kind == "scope_decision":
                    payload["scope_digest"] = self.scope.digest
                return HostEvent(
                    session_id=binding.session_id, run_id=binding.run_id,
                    event_id=_hook_event_id(origin, proposal.call_id), origin=origin,
                    actor_id=binding.actor_id, kind=kind, turn_id=turn_id,
                    call_id=proposal.call_id, payload=payload,
                )

            binding.journal.append_host(HostEvent(
                session_id=binding.session_id, run_id=binding.run_id,
                event_id=proposal_id, origin="hook_observation", actor_id=binding.actor_id,
                kind="action_proposed", turn_id=turn_id, call_id=proposal.call_id,
                payload={"provider": proposal.provider, "tool": proposal.tool,
                         "arguments": proposal.arguments, "cwd": proposal.cwd,
                         "scope_digest": proposal.scope_digest},
            ))
            self.audit.append("proposal", proposal)
            assessment = assess_scope(proposal, self.scope)
            self.audit.append("scope_decision", proposal,
                              decision=assessment.decision, reason=assessment.reason,
                              targets=assessment.targets)
            if assessment.decision == "exclude":
                verdict = ReviewVerdict("reject", assessment.reason)
                self.audit.append("decision", proposal, scope_decision=assessment.decision,
                                  decision=verdict.decision, reason=verdict.reason)
                binding.journal.append_host(host_event(
                    "scope_decision", "scope_guard", "exclude", assessment.reason,
                ))
            else:
                binding.journal.append_host(host_event(
                    "scope_decision", "scope_guard", assessment.decision, assessment.reason,
                ))
                verdict = await self.reviewer.review(proposal, assessment)
                self.audit.append("review_decision", proposal,
                                  decision=verdict.decision, reason=verdict.reason)
                if verdict.decision == "ask_user":
                    binding.journal.append_host(host_event(
                        "review_decision", "command_validator", "ask_user", verdict.reason,
                    ))
                    if self.operator is None:
                        verdict = ReviewVerdict("reject", "operator escalation unavailable")
                    else:
                        try:
                            approved = await asyncio.wait_for(
                                self.operator(proposal, verdict),
                                OPERATOR_REVIEW_TIMEOUT_SECONDS,
                            )
                        except TimeoutError:
                            verdict = ReviewVerdict("reject", "operator review timed out")
                        except Exception:
                            verdict = ReviewVerdict("reject", "operator review failed")
                        else:
                            verdict = ReviewVerdict(
                                "approve" if approved else "reject",
                                "operator approved" if approved else "operator denied or run cancelled",
                            )
                    self.audit.append("operator_decision", proposal,
                                      decision=verdict.decision, reason=verdict.reason)
                    self.audit.append("decision", proposal, scope_decision=assessment.decision,
                                      decision=verdict.decision, reason=verdict.reason)
                    if binding.active_turn() != turn_id or turn_id in self._fenced_turns:
                        raise ReviewError("host active turn changed during operator review")
                    binding.journal.append_host(host_event(
                        "operator_decision", "operator", verdict.decision, verdict.reason,
                    ))
                else:
                    self.audit.append("decision", proposal, scope_decision=assessment.decision,
                                      decision=verdict.decision, reason=verdict.reason)
                    if binding.active_turn() != turn_id or turn_id in self._fenced_turns:
                        raise ReviewError("host active turn changed during command review")
                    binding.journal.append_host(host_event(
                        "review_decision", "command_validator", verdict.decision,
                        verdict.reason,
                    ))
            if binding.active_turn() != turn_id or turn_id in self._fenced_turns:
                raise ReviewError("host active turn changed before hook reply")
            final = binding.journal.hook_decision(
                session_id=binding.session_id, run_id=binding.run_id,
                actor_id=binding.actor_id, turn_id=turn_id, call_id=proposal.call_id,
                proposal_event_id=proposal_id,
            )
            if final != verdict.decision:
                raise ReviewError("journal has no matching final hook decision")
            return verdict
        except Exception:
            return ReviewVerdict("reject", "review journal or service failed")


class DockerExecReviewBridge:
    """Host service connected to an in-container hook socket over Docker stdio.

    The actor container can have ``--network none``. The relay is launched as
    root by the host supervisor so the actor UID cannot replace its socket.
    Only this host process calls ``service.decide`` and writes audit records.
    """

    def __init__(self, container: str, socket_path: str,
                 service: CommandReviewService) -> None:
        self.container = container
        self.socket_path = socket_path
        self.service = service
        self.process: asyncio.subprocess.Process | None = None
        self._task: asyncio.Task[None] | None = None
        self._reply_lock = asyncio.Lock()

    async def fence_turn(self, turn_id: str) -> None:
        """Fence the turn and wait for any started hook reply write to finish.

        Call this before acknowledging cancellation. An approval already sent
        to the container can still execute until provider/container teardown.
        """
        self.service.fence_turn(turn_id)
        async with self._reply_lock:
            pass

    async def start(self) -> None:
        self.process = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", "0", self.container,
            "python3", "-m", "zero.runtime.codex_review_relay", self.socket_path,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=MAX_MESSAGE_BYTES + 1,
        )
        assert self.process.stdout is not None
        try:
            ready = await asyncio.wait_for(self.process.stdout.readline(), 10)
            if ready != b'{"kind":"ready"}\n':
                raise ReviewError("container review relay did not become ready")
        except Exception:
            await self.aclose()
            raise
        self._task = asyncio.create_task(self._serve())

    async def _serve(self) -> None:
        assert self.process is not None
        assert self.process.stdout is not None and self.process.stdin is not None
        try:
            while raw := await self.process.stdout.readline():
                try:
                    proposal = ActionProposal.from_dict(
                        json.loads(raw, object_pairs_hook=_unique_keys),
                    )
                    verdict, turn_id = await self.service.decide_for_hook(proposal)
                except Exception:
                    proposal = None
                    verdict = ReviewVerdict("reject", "invalid review request")
                    turn_id = None
                await self._send_answer(proposal, verdict, turn_id)
        except (OSError, ValueError):
            pass  # A disconnected relay leaves the next hook request denied.

    async def _send_answer(self, proposal: ActionProposal | None,
                           verdict: ReviewVerdict, turn_id: str | None) -> None:
        assert self.process is not None and self.process.stdin is not None
        async with self._reply_lock:
            if proposal is not None:
                verdict = self.service.checked_reply(proposal, verdict, turn_id)
                answer = {"call_id": proposal.call_id,
                          "scope_digest": proposal.scope_digest,
                          "decision": verdict.decision, "reason": verdict.reason}
            else:
                answer = {"decision": "reject", "reason": verdict.reason}
            self.process.stdin.write((json.dumps(answer) + "\n").encode())
            await self.process.stdin.drain()

    async def aclose(self) -> None:
        if self.process is not None:
            if self.process.stdin is not None:
                self.process.stdin.close()
            if self.process.returncode is None:
                self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 3)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        if self._task is not None:
            if not self._task.done():
                self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
