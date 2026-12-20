"""Bounded, incremental selection of native candidate findings for validation.

Candidate fields are untrusted. CWE, severity hint, endpoint, and source only
spread a limited validator budget across different claims; they never determine
a verdict.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from zero.findings.dedup import normalize_endpoint
from zero.findings.schema import FindingRecord


_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)
_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _category(record: FindingRecord) -> str:
    value = record.finding.cwe.strip()
    return value.upper() if _CWE.fullmatch(value) else ""


def _route(record: FindingRecord) -> str:
    # Query values often contain the reproducer payload. They should not make
    # repeated claims on the same route look like independent surfaces. Use
    # the finding normalizer so an embedded HTTP method and a bare path agree.
    endpoint = normalize_endpoint(record.finding.endpoint).split("?", 1)[0].casefold()
    return f"{record.finding.method.strip().upper()} {endpoint}"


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

    def __init__(self, max_validations: int) -> None:
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        self.max_validations = max_validations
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
                # The first journaled claim from a new investigator retains
                # its source/turn provenance, even if another actor already
                # submitted the same claimed CWE.
                ready.append(self._take(source_records.pop(0)))
                count = 1
            while (count < self._source_share and source_records
                   and (self.max_validations <= 2
                        or len(self._selected) < self.max_validations
                        - 1 - int(self._later_turn_slot_used))):
                chosen = self._best(source_records)
                assert chosen is not None
                ready.append(self._take(chosen))
                source_records.remove(chosen)
                count += 1
            if (prior_offer and not self._later_turn_slot_used and source_records
                    and len(self._selected) < self.max_validations - 2):
                seen_categories = {_category(record) for record in self._selected}
                later = (record for record in source_records if _category(record)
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

    def _best(self, records: Iterable[FindingRecord], *, balance_sources: bool = False
              ) -> FindingRecord | None:
        seen_categories = {_category(record) for record in self._selected}
        seen_routes = {_route(record) for record in self._selected}
        seen_sources = {record.submitted_by for record in self._selected}
        source_counts = {source: sum(record.submitted_by == source
                                     for record in self._selected)
                         for source in {record.submitted_by for record in self._pending.values()}}
        best: FindingRecord | None = None
        best_score = (-self.max_validations - 1, -1, -2, -1, -1)
        for record in records:
            category = _category(record)
            score = (
                -source_counts.get(record.submitted_by, 0) if balance_sources else 0,
                int(bool(category) and category not in seen_categories),
                _severity(record),
                int(_route(record) not in seen_routes),
                int(record.submitted_by not in seen_sources),
            )
            if score > best_score:
                best, best_score = record, score
        return best
