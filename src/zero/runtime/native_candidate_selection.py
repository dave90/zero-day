"""Bounded, incremental selection of native candidate findings for validation.

Candidate fields are untrusted. CWE, endpoint, and source only spread a limited
validator budget across different claims; they never determine a verdict.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from zero.findings.dedup import normalize_endpoint
from zero.findings.schema import FindingRecord


_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _category(record: FindingRecord) -> str:
    value = record.finding.cwe.strip()
    return value.upper() if _CWE.fullmatch(value) else ""


def _route(record: FindingRecord) -> str:
    # Query values often contain the reproducer payload. They should not make
    # repeated claims on the same route look like independent surfaces. Use
    # the finding normalizer so an embedded HTTP method and a bare path agree.
    endpoint = normalize_endpoint(record.finding.endpoint).split("?", 1)[0].casefold()
    return f"{record.finding.method.strip().upper()} {endpoint}"


class NativeCandidateSelector:
    """Select at most ``max_validations`` original records across source turns.

    ``offer`` is called after each completed source turn. The first batch uses
    only the unreserved portion of the budget. Each later batch can use one
    reserved slot for a newly submitted CWE category. ``finish`` spends any
    remaining slots after the source actors stop, including on repeated or
    unclassified claims. Stable input order breaks ties throughout.
    """

    def __init__(self, max_validations: int) -> None:
        if type(max_validations) is not int or max_validations < 1:
            raise ValueError("max_validations must be positive")
        self.max_validations = max_validations
        self._reserve = 0 if max_validations <= 2 else max(1, max_validations // 3)
        self._early_limit = max_validations - self._reserve
        self._pending: dict[str, FindingRecord] = {}
        self._seen_ids: set[str] = set()
        self._seen_hashes: set[str] = set()
        self._selected: list[FindingRecord] = []
        self._batches = 0
        self._reserved_used = 0
        self._finished = False

    def offer(self, records: Iterable[FindingRecord]) -> tuple[FindingRecord, ...]:
        """Queue a completed turn's records and return those ready to validate."""
        if self._finished:
            raise RuntimeError("candidate selection already finished")
        new_ids: set[str] = set()
        for record in records:
            if record.id in self._seen_ids:
                continue
            self._seen_ids.add(record.id)
            if record.dedup_hash and record.dedup_hash in self._seen_hashes:
                continue
            if record.dedup_hash:
                self._seen_hashes.add(record.dedup_hash)
            self._pending[record.id] = record
            new_ids.add(record.id)
        if not new_ids:
            return ()

        self._batches += 1
        ready: list[FindingRecord] = []
        while len(self._selected) < self._early_limit and self._pending:
            ready.append(self._select(self._pending.values()))

        # Do not let repeated early categories consume the slots set aside for
        # genuinely new categories discovered in later turns or by pentesters.
        if (self._batches > 1 and self._reserved_used < self._reserve
                and len(self._selected) < self.max_validations):
            seen_categories = {_category(record) for record in self._selected}
            later = (record for record in self._pending.values()
                     if record.id in new_ids and _category(record)
                     and _category(record) not in seen_categories)
            candidate = self._best(later)
            if candidate is not None:
                ready.append(self._take(candidate))
                self._reserved_used += 1
        return tuple(ready)

    def finish(self) -> tuple[FindingRecord, ...]:
        """Fill unused slots from all queued records when investigation ends."""
        if self._finished:
            return ()
        self._finished = True
        ready: list[FindingRecord] = []
        while len(self._selected) < self.max_validations and self._pending:
            ready.append(self._select(self._pending.values()))
        return tuple(ready)

    def _select(self, records: Iterable[FindingRecord]) -> FindingRecord:
        candidate = self._best(records)
        if candidate is None:
            raise RuntimeError("candidate selection requires a pending record")
        return self._take(candidate)

    def _take(self, record: FindingRecord) -> FindingRecord:
        del self._pending[record.id]
        self._selected.append(record)
        return record

    def _best(self, records: Iterable[FindingRecord]) -> FindingRecord | None:
        seen_categories = {_category(record) for record in self._selected}
        seen_routes = {_route(record) for record in self._selected}
        seen_sources = {record.submitted_by for record in self._selected}
        best: FindingRecord | None = None
        best_score = (-1, -1, -1)
        for record in records:
            category = _category(record)
            score = (
                int(bool(category) and category not in seen_categories),
                int(_route(record) not in seen_routes),
                int(record.submitted_by not in seen_sources),
            )
            if score > best_score:
                best, best_score = record, score
        return best
