"""The native validator receives a parseable decision shape."""
from __future__ import annotations

import json
from pathlib import Path

from zero.findings.schema import Finding, FindingRecord
from zero.runtime.frozen_scope import FrozenScope, Origin, PathScope, ScopePolicy
from zero.runtime.native_validation_flow import parse_native_validation, validator_prompt


TARGET = Origin("http", "host.docker.internal", 8080)


def _scope(policy: ScopePolicy) -> FrozenScope:
    return FrozenScope("frozen scope", "scope-digest", policy, Path("/unused/snapshot"))


def test_validator_prompt_places_optional_cwe_inside_validation():
    record = FindingRecord(
        id="candidate-1",
        finding=Finding(
            title="Order read", summary="Another user's order was returned",
            endpoint="GET /orders/1", evidence="Request and response",
        ),
        dedup_hash="candidate-hash",
    )
    prompt = validator_prompt(_scope(ScopePolicy((TARGET,), ())), record)
    example = next(line for line in prompt.splitlines()
                   if line.startswith('{"validation":'))

    assert "no top-level sibling keys" in prompt
    assert set(json.loads(example)) == {"validation"}
    assert "cwe" in json.loads(example)["validation"]
    assert parse_native_validation(example).verdict == "pending"
    assert "Candidate ID: candidate-1" in prompt
    assert "Scope SHA-256: scope-digest" in prompt
    assert "Allowed target origin(s): http://host.docker.internal:8080" in prompt
    assert "GET /orders/1" in prompt
    assert "relative candidate endpoint" in prompt
    assert "Do not substitute localhost, 127.0.0.1, or about:blank" in prompt
    assert "observing existing executable content alone does not establish exploitability" in prompt
    assert "return pending and name the missing prerequisite" in prompt


def test_validator_prompt_preserves_path_scope_and_excluded_origin_guidance():
    excluded = Origin("http", "excluded.example", 8081)
    record = FindingRecord(
        id="candidate-2",
        finding=Finding(
            title="Search reflection", summary="Marker was reflected",
            endpoint="GET /app/search?q=marker", evidence="Response contained marker",
        ),
        dedup_hash="candidate-hash-2",
    )
    path_scope = _scope(ScopePolicy(
        allowed=(TARGET,), excluded=(),
        path_allowed=(PathScope(TARGET, "/app/"),),
        path_excluded=(PathScope(TARGET, "/app/private/"),),
    ))
    prompt = validator_prompt(path_scope, record)
    assert "Allowed path prefixes: http://host.docker.internal:8080/app/" in prompt
    assert "Excluded path prefixes: http://host.docker.internal:8080/app/private/" in prompt
    assert "GET /app/search?q=marker" in prompt

    origin_scope = _scope(ScopePolicy(
        allowed=(TARGET, excluded), excluded=(excluded,),
    ))
    prompt = validator_prompt(origin_scope, record)
    assert "Allowed target origin(s): http://host.docker.internal:8080\n" in prompt
    assert "Excluded target origins: http://excluded.example:8081" in prompt
