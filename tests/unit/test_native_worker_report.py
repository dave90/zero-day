"""Worker completion is bounded data, with no finding or execution authority."""
from __future__ import annotations

import json

import pytest

from zero.runtime.native_worker_report import (
    WORKER_REPORT_SCHEMA, WorkerReportError, parse_worker_report, validate_worker_report,
)


def test_normalized_typed_report_ignores_auxiliary_claims_and_verdicts():
    raw = {"coverage": "complete", "summary": "  Assigned work done  ", "remaining": [],
           "candidates": [{"verdict": "confirmed"}], "actor_id": "lead", "turn_id": "other"}
    report = validate_worker_report(raw)
    assert report.to_dict() == {"coverage": "complete", "summary": "Assigned work done", "remaining": []}
    assert parse_worker_report(json.dumps(raw)) == report
    assert WORKER_REPORT_SCHEMA["additionalProperties"] is False
    assert set(WORKER_REPORT_SCHEMA["required"]) == {"coverage", "summary", "remaining"}


@pytest.mark.parametrize("payload,path,code", [
    ({}, "coverage", "required"),
    ({"coverage": [], "summary": "done", "remaining": []}, "coverage", "type"),
    ({"coverage": "invalid", "summary": "done", "remaining": []}, "coverage", "enum"),
    ({"coverage": "complete", "summary": None, "remaining": []}, "summary", "type"),
    ({"coverage": "complete", "summary": " ", "remaining": []}, "summary", "empty"),
    ({"coverage": "complete", "summary": "x" * 2001, "remaining": []}, "summary", "length"),
    ({"coverage": "complete", "summary": "x\x00", "remaining": []}, "summary", "characters"),
    ({"coverage": "complete", "summary": "done", "remaining": "none"}, "remaining", "type"),
    ({"coverage": "unfinished", "summary": "done", "remaining": [7]}, "remaining.0", "type"),
    ({"coverage": "unfinished", "summary": "done", "remaining": ["x" * 501]}, "remaining.0", "length"),
    ({"coverage": "unfinished", "summary": "done", "remaining": ["x\n"]}, "remaining.0", "characters"),
    ({"coverage": "blocked", "summary": "done", "remaining": []}, "remaining", "coverage_consistency"),
    ({"coverage": "complete", "summary": "done", "remaining": ["unchecked"]}, "remaining", "coverage_consistency"),
    ({"coverage": "unfinished", "summary": "done", "remaining": ["x"] * 9}, "remaining", "length"),
])
def test_invalid_worker_report_returns_field_errors(payload, path, code):
    with pytest.raises(WorkerReportError) as caught:
        validate_worker_report(payload)
    assert any(error["path"] == path and error["code"] == code for error in caught.value.errors)
    assert len(caught.value.errors) <= 16
    assert len(json.dumps(caught.value.errors)) < 4096


@pytest.mark.parametrize("text,code", [
    ('{"coverage":"complete","summary":"one","summary":"two","remaining":[]}', "duplicate_key"),
    ('```json\n{}\n```', "json"),
    ('x' * 8193, "length"),
    ('\ud800', "encoding"),
])
def test_json_report_boundary_preserves_duplicate_and_size_rejections(text, code):
    with pytest.raises(WorkerReportError) as caught:
        parse_worker_report(text)
    assert caught.value.errors[0]["code"] == code


def test_text_report_at_byte_limit_does_not_fail_due_to_json_spacing():
    raw = {"coverage": "complete", "summary": "done", "remaining": [], "auxiliary": ""}
    text = json.dumps(raw, separators=(",", ":"))
    raw["auxiliary"] = "x" * (8192 - len(text.encode()))
    text = json.dumps(raw, separators=(",", ":"))
    assert len(text.encode()) == 8192
    assert parse_worker_report(text).summary == "done"
