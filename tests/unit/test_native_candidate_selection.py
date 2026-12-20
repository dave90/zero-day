"""Offline checks for bounded native candidate scheduling."""
from __future__ import annotations

import pytest

from zero.findings.schema import Finding, FindingRecord
from zero.runtime.native_candidate_selection import NativeCandidateSelector


def _record(record_id: str, cwe: str, endpoint: str, *, source: str = "lead",
            dedup_hash: str | None = None, severity_hint: str = "medium") -> FindingRecord:
    prefix = endpoint.split(" ", 1)[0]
    method = prefix if prefix in {"GET", "POST", "PUT", "PATCH", "DELETE"} else "GET"
    return FindingRecord(
        id=record_id,
        finding=Finding(title=record_id, summary="Observed response", endpoint=endpoint,
                        method=method, cwe=cwe, severity_hint=severity_hint,
                        evidence="Request and response"),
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
    assert [record.id for record in early] == ["a", "b"]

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
    assert len(selector.offer(first)) == 2
    repeated = _record("6", "CWE-89", "GET /item/6", source="pentester-1")
    assert selector.offer((repeated,)) == (repeated,)
    new_category = _record("7", "CWE-79", "GET /profile", source="pentester-2")
    assert selector.offer((new_category,)) == (new_category,)
    assert len(selector.finish()) == 2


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


def test_new_source_prefers_novel_route_over_earlier_duplicate():
    selector = NativeCandidateSelector(6)
    records = (
        _record("a", "CWE-89", "GET /item"),
        _record("b", "CWE-89", "GET /item?other=1", source="pentester-1"),
        _record("c", "CWE-89", "GET /different", source="pentester-1"),
        _record("d", "cwe-79", "GET /item"),
        _record("e", "CWE-?", "GET /unknown"),
    )
    # A new source gets a slot, but its first ranked claim need not be its
    # first submitted claim. Query payloads do not split routes.
    assert [record.id for record in selector.offer(records)] == ["a", "d", "c", "b"]


def test_later_turn_from_same_source_can_advance_new_category():
    selector = NativeCandidateSelector(6)
    first = (_record("a", "CWE-552", "GET /files"),
             _record("b", "CWE-89", "POST /login"))
    assert selector.offer(first) == first
    later = _record("c", "CWE-79", "GET /search?q=")
    assert selector.offer((later,)) == (later,)


def test_later_turn_slot_still_leaves_room_for_new_sources():
    selector = NativeCandidateSelector(6)
    assert len(selector.offer((
        _record("lead-1", "CWE-552", "GET /files"),
        _record("lead-2", "CWE-89", "POST /login"),
    ))) == 2
    assert [record.id for record in selector.offer((
        _record("lead-3", "CWE-79", "GET /search"),
    ))] == ["lead-3"]
    assert [record.id for record in selector.offer((
        _record("basket-1", "CWE-639", "GET /basket", source="basket"),
        _record("basket-2", "CWE-200", "GET /items", source="basket"),
    ))] == ["basket-1"]
    assert [record.id for record in selector.offer((
        _record("search-1", "CWE-863", "GET /products", source="search"),
    ))] == ["search-1"]
    assert [record.id for record in selector.offer((
        _record("account-1", "CWE-269", "POST /users", source="account"),
    ))] == ["account-1"]
    assert selector.finish() == ()


def test_large_first_source_keeps_routes_for_later_search_and_account_sources():
    selector = NativeCandidateSelector(6)
    basket = (
        _record("basket-1", "CWE-639", "GET /rest/basket/{id}", source="basket"),
        _record("basket-2", "CWE-639", "PUT /api/BasketItems/{id}", source="basket"),
        _record("basket-3", "CWE-639", "POST /rest/basket/{id}/checkout", source="basket"),
        _record("basket-4", "CWE-20", "PUT /api/BasketItems/{id}", source="basket"),
        _record("basket-5", "CWE-841", "POST /rest/basket/{id}/checkout", source="basket"),
        _record("basket-6", "CWE-200", "GET /api/BasketItems/", source="basket"),
    )
    search = (
        _record("search-sqli", "CWE-89", "GET /rest/products/search?q=", source="search"),
        _record("search-xss", "CWE-79", "GET /#/search?q=", source="search"),
        _record("search-review", "CWE-862", "PUT /rest/products/{id}/reviews",
                source="search"),
    )
    account = (
        _record("login-sqli", "CWE-89", "POST /rest/user/login", source="account",
                severity_hint="critical"),
        _record("account-priv", "CWE-269", "POST /api/Users", source="account"),
        _record("account-jwt", "CWE-347", "GET /api/Users", source="account"),
        _record("account-access", "CWE-863", "GET /api/Users", source="account"),
    )
    first = selector.offer(basket)
    second = selector.offer(search)
    third = selector.offer(account)
    final = selector.finish()
    selected = first + second + third + final

    assert [record.id for record in first] == ["basket-1", "basket-4"]
    assert [record.id for record in second] == ["search-sqli", "search-xss"]
    assert [record.id for record in third] == ["login-sqli"]
    assert len(selected) == 6
    assert {record.id for record in selected} >= {"search-xss", "login-sqli"}
    assert len({record.id for record in selected}) == 6
    assert all(record is next(original for original in basket + search + account
                              if original.id == record.id) for record in selected)
    assert all(record.source_event_id == f"event-{record.id}" for record in selected)


def test_high_claims_from_first_source_precede_earlier_medium_claims():
    selector = NativeCandidateSelector(6)
    first_source = (
        _record("ftp-disclosure", "CWE-552", "GET /ftp", source="files",
                severity_hint="medium"),
        _record("ftp-traversal", "CWE-22", "GET /ftp/{file}", source="files",
                severity_hint="medium"),
        _record("search-xss", "CWE-79", "GET /#/search?q=", source="files",
                severity_hint="high"),
        _record("user-enumeration", "CWE-200", "GET /api/Users", source="files",
                severity_hint="high"),
        _record("search-sqli", "CWE-89", "GET /rest/products/search?q=", source="files",
                severity_hint="high"),
    )
    account = (
        _record("login-sqli", "CWE-89", "POST /rest/user/login", source="account",
                severity_hint="high"),
        _record("account-access", "CWE-269", "POST /api/Users", source="account"),
    )
    basket = (
        _record("basket-idor", "CWE-639", "GET /rest/basket/{id}", source="basket"),
        _record("basket-input", "CWE-20", "PUT /api/BasketItems/{id}", source="basket"),
    )
    early = selector.offer(first_source)
    selected = early + selector.offer(account) + selector.offer(basket) + selector.finish()

    assert [record.id for record in early] == ["search-xss", "user-enumeration"]
    assert len(selected) == 6
    assert {record.id for record in selected} >= {"search-xss", "login-sqli"}
    assert len({record.id for record in selected}) == 6
    assert all(record is next(original for original in first_source + account + basket
                              if original.id == record.id) for record in selected)


def test_known_severity_breaks_category_tie_before_route_or_input_order():
    selector = NativeCandidateSelector(6)
    first = (
        _record("anchor", "CWE-89", "GET /item", severity_hint="critical"),
        _record("low", "CWE-79", "GET /first", severity_hint="low"),
        _record("high", "CWE-79", "GET /second", severity_hint=" High "),
    )
    assert [record.id for record in selector.offer(first)] == ["anchor", "high"]


def test_distinct_category_still_outranks_a_higher_severity_duplicate():
    selector = NativeCandidateSelector(6)
    first = (
        _record("anchor", "CWE-89", "GET /item", severity_hint="critical"),
        _record("distinct-low", "CWE-79", "GET /other", severity_hint="low"),
        _record("duplicate-high", "CWE-89", "GET /third", severity_hint="high"),
    )
    assert [record.id for record in selector.offer(first)] == ["anchor", "distinct-low"]


def test_unknown_severity_is_safe_and_ties_keep_input_order():
    first = (
        _record("anchor", "CWE-89", "GET /item"),
        _record("unknown", "CWE-79", "GET /first", severity_hint="urgent"),
        _record("oversized", "CWE-79", "GET /second", severity_hint="HIGH" * 100),
        _record("known-low", "CWE-79", "GET /third", severity_hint="low"),
    )
    assert [record.id for record in NativeCandidateSelector(6).offer(first)] == [
        "anchor", "known-low",
    ]
    assert [record.id for record in NativeCandidateSelector(6).offer(first[:3])] == [
        "anchor", "unknown",
    ]


def test_absolute_relative_route_alias_keeps_later_high_xss_and_deserialization():
    selector = NativeCandidateSelector(6)
    first = (
        _record("user-search", "CWE-89", "POST /app/usersearch", source="user",
                severity_hint="high"),
        _record("ping-command", "CWE-78", "POST /app/ping", source="user",
                severity_hint="critical"),
    )
    second = (
        _record("admin-access", "CWE-862", "GET /app/admin/usersapi", source="access",
                severity_hint="high"),
        _record("forgot-leak", "CWE-204", "POST /forgotpw", source="access",
                severity_hint="low"),
        _record("reset-token", "CWE-640", "GET /resetpw", source="access",
                severity_hint="critical"),
        _record("reset-session", "CWE-613", "POST /resetpw", source="access"),
        _record("login-session", "CWE-384", "POST /app/login", source="access"),
    )
    third = (
        _record("redirect", "CWE-601", "GET http://host.docker.internal:19090/app/redirect",
                source="products", severity_hint="Medium"),
        _record("admin-disclosure", "CWE-200",
                "GET http://host.docker.internal:19090/app/admin/usersapi",
                source="products", severity_hint="High"),
        _record("product-xss", "CWE-79",
                "POST http://host.docker.internal:19090/app/products",
                source="products", severity_hint="Medium"),
        _record("modify-xss", "CWE-79",
                "POST http://host.docker.internal:19090/app/modifyproduct; GET /app/products",
                source="products", severity_hint="High"),
        _record("bulk-deserialization", "CWE-502",
                "POST http://host.docker.internal:19090/app/bulkproductslegacy",
                source="products", severity_hint="Critical"),
    )
    selected = (selector.offer(first) + selector.offer(second)
                + selector.offer(third) + selector.finish())

    assert len(selected) == 6
    assert {record.id for record in selected} == {
        "ping-command", "user-search", "reset-token", "admin-access",
        "bulk-deserialization", "modify-xss",
    }
    assert len({record.id for record in selected}) == 6
    assert all(record is next(original for original in first + second + third
                              if original.id == record.id) for record in selected)
    assert all(record.source_event_id == f"event-{record.id}" for record in selected)


def test_first_account_slot_keeps_earlier_login_claim_after_search_sqli():
    selector = NativeCandidateSelector(6)
    search = (
        _record("product-sqli", "CWE-89", "GET /rest/products/search?q=",
                source="search", severity_hint="high"),
        _record("search-xss", "CWE-79", "GET /#/search?q=",
                source="search", severity_hint="high"),
    )
    basket = (
        _record("basket-idor", "CWE-639", "GET /rest/basket/{id}",
                source="basket", severity_hint="high"),
        _record("basket-input", "CWE-20", "PUT /api/BasketItems/{id}",
                source="basket", severity_hint="medium"),
    )
    account = (
        _record("login-sqli", "CWE-89", "POST /rest/user/login",
                source="account", severity_hint="critical"),
        _record("signup-assignment", "CWE-915", "POST /api/Users/",
                source="account", severity_hint="critical"),
        _record("user-list", "CWE-200", "GET /api/Users/", source="account"),
        _record("reset-disclosure", "CWE-204", "POST /rest/user/reset-password",
                source="account"),
        _record("session", "CWE-613", "POST /rest/user/login", source="account"),
        _record("password-hash", "CWE-916", "POST /rest/user/login", source="account"),
    )
    early = selector.offer(search) + selector.offer(basket)
    account_ready = selector.offer(account)
    selected = early + account_ready + selector.finish()

    assert [record.id for record in account_ready] == ["login-sqli"]
    assert len(selected) == 6
    assert {record.id for record in selected} >= {"login-sqli", "search-xss"}
    assert len({record.id for record in selected}) == 6
    assert all(record is next(original for original in search + basket + account
                              if original.id == record.id) for record in selected)
    assert all(record.source_event_id == f"event-{record.id}" for record in selected)


def test_live_followup_budget_keeps_later_critical_import_claim():
    selector = NativeCandidateSelector(6, triage_followups=True)
    first = selector.offer((
        _record("admin-list", "CWE-862", "GET /app/admin/users", source="imports"),
        _record("xml-import", "CWE-611", "POST /app/bulkproducts", source="imports",
                severity_hint="high"),
    ))
    second = selector.offer((
        _record("cross-user", "CWE-639", "POST /app/useredit", source="access",
                severity_hint="high"),
        _record("hash-list", "CWE-862", "GET /app/admin/usersapi", source="access",
                severity_hint="high"),
    ))
    third = selector.offer((
        _record("user-search", "CWE-89", "POST /app/usersearch", source="input",
                severity_hint="high"),
        _record("ping", "CWE-78", "POST /app/ping", source="input",
                severity_hint="critical"),
    ))
    selector.offer((_record("deserialization", "CWE-502", "POST /app/bulkproductslegacy",
                            source="imports", severity_hint="critical"),))
    selector.offer((_record("enumeration", "CWE-204", "POST /forgotpw", source="access",
                            severity_hint="low"),))
    selected = first + second + third + selector.finish()
    assert "deserialization" in {record.id for record in selected}
    assert "enumeration" not in {record.id for record in selected}
    assert len(selected) == 6


def test_final_slot_prefers_new_critical_class_over_second_xss_on_same_surface():
    selector = NativeCandidateSelector(6, triage_followups=True)
    selector.offer((
        _record("users", "CWE-200", "GET /app/admin/users", source="access",
                severity_hint="high"),
        _record("profile", "CWE-639", "POST /app/useredit", source="access",
                severity_hint="high"),
    ))
    selector.offer((
        _record("search", "CWE-89", "POST /app/usersearch", source="server",
                severity_hint="high"),
        _record("ping", "CWE-78", "POST /app/ping", source="server",
                severity_hint="critical"),
    ))
    selector.offer((
        _record("reflected-xss", "CWE-79", "POST /app/products", source="browser"),
        _record("stored-xss", "CWE-79", "POST /app/modifyproduct; GET /app/products",
                source="browser", severity_hint="high"),
    ))
    selector.offer((_record("deserialization", "CWE-502", "POST /app/bulkproductslegacy",
                            source="server", severity_hint="critical"),))
    final = selector.finish()
    assert [record.id for record in final] == ["deserialization"]


def test_live_followup_budget_keeps_later_file_inclusion_claim():
    selector = NativeCandidateSelector(6, triage_followups=True)
    selected = list(selector.offer((
        _record("backup", "CWE-552", "GET /setup.php.bak", severity_hint="high"),
    )))
    selected.extend(selector.offer((
        _record("command", "CWE-78", "GET /vulnerabilities/exec/", source="input",
                severity_hint="critical"),
        _record("sqli", "CWE-89", "GET /vulnerabilities/sqli/", source="input",
                severity_hint="high"),
    )))
    selected.extend(selector.offer((
        _record("csrf", "CWE-352", "GET /vulnerabilities/csrf/", source="access"),
        _record("brute-force", "CWE-307", "GET /vulnerabilities/brute/",
                source="access"),
    )))
    selected.extend(selector.offer((
        _record("file-inclusion", "CWE-22", "GET /vulnerabilities/fi/", source="files",
                severity_hint="high"),
    )))
    selector.offer((_record("upload", "CWE-434", "POST /vulnerabilities/upload/",
                            source="files", severity_hint="critical"),))
    selected.extend(selector.finish())
    assert "file-inclusion" in {record.id for record in selected}
    assert "brute-force" not in {record.id for record in selected}


def test_duplicate_lookup_claim_does_not_take_file_inclusion_slot():
    selector = NativeCandidateSelector(6, triage_followups=True)
    selected = list(selector.offer((
        _record("lead-command", "CWE-78", "POST /vulnerabilities/exec/",
                severity_hint="high"),
    )))
    selected.extend(selector.offer((
        _record("sqli", "CWE-89", "GET /vulnerabilities/sqli/", source="server",
                severity_hint="high"),
        _record("blind-sqli", "CWE-89", "GET /vulnerabilities/sqli_blind/",
                source="server", severity_hint="high"),
    )))
    selected.extend(selector.offer((
        _record("xss", "CWE-79", "GET /vulnerabilities/xss_d/", source="browser"),
    )))
    selected.extend(selector.offer((
        _record("reset", "CWE-306", "GET /setup.php", source="access",
                severity_hint="high"),
    )))
    selector.offer((
        _record("file-inclusion", "CWE-22", "GET /vulnerabilities/fi/", source="server",
                severity_hint="high"),
        _record("upload", "CWE-434", "POST /vulnerabilities/upload/", source="server",
                severity_hint="critical"),
    ))
    selected.extend(selector.finish())
    assert {"lead-command", "sqli", "xss", "file-inclusion"} <= {
        record.id for record in selected
    }
    assert "blind-sqli" not in {record.id for record in selected}


def test_two_explicit_origins_with_same_path_remain_distinct():
    selector = NativeCandidateSelector(2)
    records = (
        _record("first", "CWE-862", "GET http://one.test/app/admin"),
        _record("same-origin", "CWE-862", "GET http://one.test/app/admin?user=2"),
        _record("other-origin", "CWE-862", "GET http://two.test/app/admin"),
    )
    assert [record.id for record in selector.offer(records)] == ["first", "other-origin"]


@pytest.mark.parametrize("first,alias", [
    ("http://app.test/p", "http://APP.TEST.:80/p"),
    ("http://bücher.example/p", "http://xn--bcher-kva.example:80/p"),
    ("http://[0:0:0:0:0:0:0:1]/p", "http://[::1]:80/p"),
])
def test_canonical_origin_aliases_do_not_consume_a_second_slot(first, alias):
    selector = NativeCandidateSelector(2)
    records = (
        _record("first", "CWE-862", f"GET {first}"),
        _record("alias", "CWE-862", f"GET {alias}"),
        _record("different", "CWE-862", "GET /different"),
    )
    assert [record.id for record in selector.offer(records)] == ["first", "different"]


def test_malformed_absolute_candidate_route_does_not_crash_selection():
    selector = NativeCandidateSelector(2)
    records = (
        _record("bad-url", "CWE-862", "GET http://[invalid/p"),
        _record("other", "CWE-862", "GET /different"),
    )
    assert selector.offer(records) == records


def test_semicolon_separates_requests_but_not_url_path_parameters():
    selector = NativeCandidateSelector(2)
    records = (
        _record("first", "CWE-79", "POST /app/modifyproduct;v=1"),
        _record("same", "CWE-79", "POST http://one.test/app/modifyproduct;v=1"),
        _record("two-requests", "CWE-79",
                "POST http://one.test/app/modifyproduct;v=1; GET /app/products"),
    )
    assert [record.id for record in selector.offer(records)] == ["first", "two-requests"]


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
