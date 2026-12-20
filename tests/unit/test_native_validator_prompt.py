"""The native validator receives a parseable decision shape."""
from __future__ import annotations

import json

from zero.findings.schema import Finding, FindingRecord
from zero.runtime.native_validation_flow import parse_native_validation, validator_prompt


def test_validator_prompt_places_optional_cwe_inside_validation():
    record = FindingRecord(
        id="candidate-1",
        finding=Finding(
            title="Order read", summary="Another user's order was returned",
            endpoint="GET /orders/1", evidence="Request and response",
        ),
        dedup_hash="candidate-hash",
    )
    prompt = validator_prompt("scope-digest", record)
    example = next(line for line in prompt.splitlines()
                   if line.startswith('{"validation":'))

    assert "no top-level sibling keys" in prompt
    assert set(json.loads(example)) == {"validation"}
    assert "cwe" in json.loads(example)["validation"]
    assert parse_native_validation(example).verdict == "pending"
    assert "Candidate ID: candidate-1" in prompt
    assert "Scope SHA-256: scope-digest" in prompt
