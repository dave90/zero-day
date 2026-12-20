"""Bounded, incremental selection of native candidate findings for validation.

Candidate fields are untrusted. CWE, severity hint, endpoint, and source only
spread a limited validator budget across different claims; they never determine
a verdict.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import NamedTuple
from urllib.parse import urlsplit

from zero.findings.dedup import normalize_endpoint
from zero.findings.schema import FindingRecord
from zero.orchestrator.frozen_scope import ScopeError, target_origin


_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)
_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_METHODS = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS"
_REQUEST_BREAK = re.compile(rf";\s*(?=(?:{_METHODS})\s)", re.IGNORECASE)
_METHOD_PREFIX = re.compile(
    rf"^\s*({_METHODS})(?:\s*,\s*(?:{_METHODS}))*\s+(\S+)", re.IGNORECASE,
)


class _Route(NamedTuple):
    method: str
    path: str
    # A relative path has no origin. Explicit origins stay distinct when both
    # candidates name one; relative paths alias an explicit origin's path.
    origin: str | None


def _category(record: FindingRecord) -> str:
    value = record.finding.cwe.strip()
    return value.upper() if _CWE.fullmatch(value) else ""


def _routes(record: FindingRecord) -> tuple[_Route, ...]:
    # Some claims describe two requests separated by '; METHOD '. Do not split
    # semicolons inside a URL unless they introduce another HTTP request.
    routes: list[_Route] = []
    origin_hint: str | None = None
    for request in _REQUEST_BREAK.split(record.finding.endpoint, maxsplit=3):
        prefix = _METHOD_PREFIX.match(request)
        method = (prefix.group(1) if prefix else record.finding.method).strip().upper() or "GET"
        target = prefix.group(2) if prefix else request.strip().split(" ", 1)[0]
        try:
            parsed = urlsplit(target or "/")
        except ValueError:
            # Malformed untrusted URLs must not crash candidate scheduling.
            routes.append(_Route(method, normalize_endpoint(target).casefold(), origin_hint))
            continue
        origin = origin_hint
        if parsed.scheme.casefold() in {"http", "https"} and parsed.netloc:
            try:
                origin = target_origin(target).url
            except ScopeError:
                # A malformed candidate URL is still only a scheduling hint.
                # Keep a stable raw identity without admitting it to scope.
                origin = f"{parsed.scheme.casefold()}://{parsed.netloc.casefold()}"
            origin_hint = origin
        path = parsed.path or "/"
        if parsed.fragment:
            path += "#" + parsed.fragment.split("?", 1)[0]
        routes.append(_Route(method, normalize_endpoint(path).casefold(), origin))
    return tuple(dict.fromkeys(routes))


def _new_route(routes: tuple[_Route, ...], seen: set[_Route]) -> bool:
    for route in routes:
        same_path = [other for other in seen
                     if other.method == route.method and other.path == route.path]
        if not same_path:
            return True
        if route.origin is not None:
            named_origins = {other.origin for other in same_path if other.origin is not None}
            if named_origins and route.origin not in named_origins:
                return True
    return False


def _severity(record: FindingRecord) -> int:
    # Only exact, short known labels influence scheduling. Unknown text ranks
    # below a known low estimate; the validator alone decides actual severity.
    value = record.finding.severity_hint
    if not isinstance(value, str) or len(value) > 32:
        return -1
    label = value.strip().casefold()
    if label in {"info", "informational"}:
        label = "none"
    return _SEVERITY_RANK.get(label, -1)


class NativeCandidateSelector:
    """Select at most ``max_validations`` original records across source turns.

    ``offer`` is called after each completed source turn. A source gets its
    first claim and a small share of further distinct claims while one slot
    stays available for another source. A later turn from the same source may
    advance one new category. ``finish`` balances any unused slots across the
    sources that actually produced claims. Stable input order breaks ties.
    """

    def __init__(self, max_validations: int, *, triage_followups: bool = False) -> None:
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        if type(triage_followups) is not bool:
            raise ValueError("triage_followups must be a bool")
        self.max_validations = max_validations
        self._triage_followups = triage_followups
        # The first completed investigator may submit many claims before its
        # peers finish. A third of the budget per source leaves room for later
        # endpoint and actor coverage without delaying all validation.
        self._source_share = (max_validations if max_validations <= 2
                              else max(1, max_validations // 3))
        self._pending: dict[str, FindingRecord] = {}
        self._seen_ids: set[str] = set()
        self._seen_hashes: set[str] = set()
        self._selected: list[FindingRecord] = []
        self._offered_sources: set[str] = set()
        self._later_turn_slot_used = False
        self._finished = False

    def offer(self, records: Iterable[FindingRecord]) -> tuple[FindingRecord, ...]:
        """Queue a completed turn's records and return those ready to validate."""
        if self._finished:
            raise RuntimeError("candidate selection already finished")
        new_records: list[FindingRecord] = []
        for record in records:
            if record.id in self._seen_ids:
                continue
            self._seen_ids.add(record.id)
            if record.dedup_hash and record.dedup_hash in self._seen_hashes:
                continue
            if record.dedup_hash:
                self._seen_hashes.add(record.dedup_hash)
            self._pending[record.id] = record
            new_records.append(record)
        if not new_records:
            return ()

        ready: list[FindingRecord] = []
        for source in dict.fromkeys(record.submitted_by for record in new_records):
            source_records = [record for record in new_records
                              if record.submitted_by == source and record.id in self._pending]
            prior_offer = source in self._offered_sources
            self._offered_sources.add(source)
            if not source_records or len(self._selected) >= self.max_validations:
                continue
            count = sum(record.submitted_by == source for record in self._selected)
            if count == 0:
                # A source receives one slot before its peers' pending claims
                # are drained. Rank by hint and route; equal claims keep their
                # journal order even if another source claimed the same CWE.
                chosen = self._best(source_records, prefer_severity=True)
                assert chosen is not None
                ready.append(self._take(chosen))
                source_records.remove(chosen)
                count = 1
            # Keep weaker or repeated-category follow-ups pending while other
            # sources and later turns may produce distinct claims. The source's
            # first claim still gets a prompt validator regardless.
            seen_categories = {_category(record) for record in self._selected}
            strong = [record for record in source_records
                      if not self._triage_followups
                      or (_severity(record) >= 3 and _category(record)
                          and _category(record) not in seen_categories)]
            while (count < self._source_share and strong
                   and (self.max_validations <= 2
                        or len(self._selected) < self.max_validations
                        - 1 - int(self._later_turn_slot_used))):
                chosen = self._best(strong)
                assert chosen is not None
                ready.append(self._take(chosen))
                strong.remove(chosen)
                source_records.remove(chosen)
                count += 1
            if (prior_offer and not self._later_turn_slot_used and source_records
                    and len(self._selected) < self.max_validations - 2):
                seen_categories = {_category(record) for record in self._selected}
                later = (record for record in source_records
                         if (not self._triage_followups or _severity(record) >= 3)
                         and _category(record)
                         and _category(record) not in seen_categories)
                chosen = self._best(later)
                if chosen is not None:
                    ready.append(self._take(chosen))
                    self._later_turn_slot_used = True
        return tuple(ready)

    def finish(self) -> tuple[FindingRecord, ...]:
        """Fill unused slots from all queued records when investigation ends."""
        if self._finished:
            return ()
        self._finished = True
        ready: list[FindingRecord] = []
        while len(self._selected) < self.max_validations and self._pending:
            chosen = self._best(self._pending.values(), balance_sources=True)
            assert chosen is not None
            ready.append(self._take(chosen))
        return tuple(ready)

    def _take(self, record: FindingRecord) -> FindingRecord:
        del self._pending[record.id]
        self._selected.append(record)
        return record

    def _best(self, records: Iterable[FindingRecord], *, balance_sources: bool = False,
              prefer_severity: bool = False
              ) -> FindingRecord | None:
        seen_categories = {_category(record) for record in self._selected}
        seen_routes = {route for record in self._selected for route in _routes(record)}
        seen_sources = {record.submitted_by for record in self._selected}
        source_counts = {source: sum(record.submitted_by == source
                                     for record in self._selected)
                         for source in {record.submitted_by for record in self._pending.values()}}
        best: FindingRecord | None = None
        best_score = (-self.max_validations - 1, -1, -2, -1, -1)
        for record in records:
            category = _category(record)
            novel_category = int(bool(category) and category not in seen_categories)
            novel_route = int(_new_route(_routes(record), seen_routes))
            severity = _severity(record)
            priority = ((severity, novel_route, 0) if prefer_severity
                        else (novel_category, severity, novel_route))
            score = (
                *priority,
                -source_counts.get(record.submitted_by, 0) if balance_sources else 0,
                int(record.submitted_by not in seen_sources),
            )
            if score > best_score:
                best, best_score = record, score
        return best
