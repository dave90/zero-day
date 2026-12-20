"""Offline checks for bounded native candidate scheduling."""
from __future__ import annotations

import pytest

from zero.findings.schema import Finding, FindingRecord
from zero.runtime.native_candidate_selection import NativeCandidateSelector


def _record(record_id: str, cwe: str, endpoint: str, *, source: str = "lead",
            dedup_hash: str | None = None) -> FindingRecord:
    return FindingRecord(
        id=record_id,
        finding=Finding(title=record_id, summary="Observed response", endpoint=endpoint,
                        cwe=cwe, evidence="Request and response"),
        dedup_hash=dedup_hash or record_id,
        submitted_by=source,
        source_turn_id=f"{source}-turn",
        source_event_id=f"event-{record_id}",
    )


def test_later_distinct_category_uses_reserved_slot_after_early_duplicates():
    selector = NativeCandidateSelector(6)
    first_turn = (
        _record("a", "CWE-552", "GET /files"),
        _record("b", "CWE-89", "POST /login"),
        _record("c", "CWE-89", "GET /search"),
        _record("d", "CWE-639", "GET /basket/{id}"),
        _record("e", "CWE-200", "GET /users"),
        _record("f", "CWE-200", "POST /login"),
        _record("g", "CWE-180", "GET /files/{file}"),
    )
    early = selector.offer(first_turn)
    assert [record.id for record in early] == ["a", "b", "d", "e"]

    later = _record("h", "CWE-79", "GET /#/search?q=", source="pentester-1")
    next_ready = selector.offer((later,))
    assert next_ready == (later,)
    assert next_ready[0].source_event_id == "event-h"

    final = selector.finish()
    assert len(early + next_ready + final) == 6
    assert len({record.id for record in early + next_ready + final}) == 6
    assert selector.finish() == ()


def test_reserved_slots_wait_for_new_category_then_fill_at_finish():
    selector = NativeCandidateSelector(6)
    first = tuple(_record(str(index), "CWE-89", f"GET /item/{index}")
                  for index in range(6))
    assert len(selector.offer(first)) == 4
    repeated = _record("6", "CWE-89", "GET /item/6", source="pentester-1")
    assert selector.offer((repeated,)) == ()
    new_category = _record("7", "CWE-79", "GET /profile", source="pentester-2")
    assert selector.offer((new_category,)) == (new_category,)
    assert len(selector.finish()) == 1


def test_duplicate_id_or_hash_never_schedules_twice():
    selector = NativeCandidateSelector(3)
    original = _record("first", "CWE-89", "GET /item", dedup_hash="same")
    assert selector.offer((original,)) == (original,)
    duplicate_id = _record("first", "CWE-79", "GET /other", dedup_hash="other")
    duplicate_hash = _record("second", "CWE-79", "GET /other", dedup_hash="same")
    assert selector.offer((duplicate_id, duplicate_hash, original)) == ()
    assert selector.finish() == ()


def test_small_budget_starts_immediately_without_reservation():
    selector = NativeCandidateSelector(2)
    records = (_record("a", "CWE-89", "GET /a"),
               _record("b", "CWE-79", "GET /b"))
    assert selector.offer(records) == records
    assert selector.finish() == ()


def test_category_then_route_then_source_breaks_ties_stably():
    selector = NativeCandidateSelector(6)
    records = (
        _record("a", "CWE-89", "GET /item"),
        _record("b", "CWE-89", "GET /item?other=1", source="pentester-1"),
        _record("c", "CWE-89", "GET /different", source="pentester-1"),
        _record("d", "cwe-79", "GET /item"),
        _record("e", "CWE-?", "GET /unknown"),
    )
    # A valid new category outranks a fresh route. Once categories are tied,
    # a fresh route outranks a new source. Query payloads do not split routes.
    assert [record.id for record in selector.offer(records)] == ["a", "d", "c", "e"]


def test_embedded_method_and_bare_path_share_one_route():
    selector = NativeCandidateSelector(2)
    records = (
        _record("a", "CWE-89", "GET /orders"),
        _record("b", "CWE-89", "/orders"),
        _record("c", "CWE-89", "GET /profile"),
    )
    assert [record.id for record in selector.offer(records)] == ["a", "c"]
    assert selector.finish() == ()


@pytest.mark.parametrize("invalid", [0, -1, True, 1.5])
def test_invalid_budget_rejected(invalid):
    with pytest.raises(ValueError, match="max_validations"):
        NativeCandidateSelector(invalid)


def test_offer_after_finish_rejected():
    selector = NativeCandidateSelector(1)
    selector.finish()
    with pytest.raises(RuntimeError, match="finished"):
        selector.offer(())
