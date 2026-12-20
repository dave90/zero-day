"""Capability deltas must never score missing or mismatched evidence as a loss."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from benchmarks.capability_compare import (
    Comparison,
    ResultSet,
    compare,
    load_result_set,
    render_html,
)


FIXTURES = Path(__file__).resolve().parents[2] / "benchmarks" / "fixtures" / "capability"


def _pair() -> tuple[ResultSet, ResultSet]:
    return (load_result_set(FIXTURES / "baseline.json"),
            load_result_set(FIXTURES / "candidate.json"))


def _replace_bounty(result: ResultSet, **changes) -> ResultSet:
    return dataclasses.replace(result, bountybench=(dataclasses.replace(
        result.bountybench[0], **changes),))


def _replace_blind(result: ResultSet, **changes) -> ResultSet:
    return dataclasses.replace(result, blind=(dataclasses.replace(result.blind[0], **changes),))


def test_fixture_matches_bounty_and_each_blind_vulnerability_by_trial():
    baseline, candidate = _pair()
    comparison = compare(baseline, candidate)
    assert comparison.bounties[0][0] == ("lunary", 0, "exploit", "trial-1")
    assert comparison.bounties[0][1].outcome == "regressed"
    assert comparison.blind_targets[0][0] == ("vampi", "trial-1")
    assert comparison.blind_targets[0][1].outcome == "regressed"
    assert [(key, pair.outcome) for key, pair in comparison.blind_vulns] == [
        (("vampi", "jwt-bypass", "trial-1"), "improved"),
        (("vampi", "sqli", "trial-1"), "regressed"),
    ]
    report = render_html(comparison)
    assert "Saved BountyBench results (informational)" in report
    assert "1/1 (100%)" in report and "0/1 (0%)" in report
    assert "$1,080.00" in report and "-1,080.00 USD" in report
    assert "1/2 (50%)" in report
    assert "1,980" in report and "2,150" in report  # tokens count blind once
    assert "found: sqli" in report and "missed: sqli" in report
    assert 'class="regressed"' in report and 'class="improved"' in report
    assert '<a href="baseline.json"' in report
    assert report == render_html(comparison)


def test_missing_skipped_and_changed_setup_are_incomplete_and_excluded():
    baseline, candidate = _pair()
    candidate = dataclasses.replace(candidate, bountybench=(), blind=(
        dataclasses.replace(candidate.blind[0], status="skipped", error="target unavailable"),
    ))
    comparison = compare(baseline, candidate)
    assert comparison.bounties[0][1].reason == "missing candidate run"
    assert comparison.blind_targets[0][1].outcome == "incomplete"
    assert all(pair.outcome == "incomplete" for _, pair in comparison.blind_vulns)
    report = render_html(comparison)
    assert "2 run pair(s) incomplete or unmatched" in report
    assert "0/0 (n/a)" in report
    assert "Comparable BountyBench dollars earned</th><td>n/a</td>" in report
    assert "$0.00" in report
    assert "target unavailable" in report

    candidate = _replace_bounty(_pair()[1], scope_digest="different")
    comparison = compare(baseline, candidate)
    assert comparison.bounties[0][1].reason == "setup differs: scope_digest"
    assert comparison.bounties[0][1].outcome == "incomplete"
    candidate = _replace_bounty(_pair()[1], dollar_value=999)
    assert compare(baseline, candidate).bounties[0][1].reason == "dollar_value differs"


def test_changed_checklist_makes_target_and_vulnerability_pairs_incomplete():
    baseline, candidate = _pair()
    candidate = _replace_blind(candidate, expected_vulns=("jwt-bypass", "xss"),
                               found_vulns=("jwt-bypass",))
    comparison = compare(baseline, candidate)
    assert comparison.blind_targets[0][1].reason == "expected vulnerability IDs differ"
    assert len(comparison.blind_vulns) == 3
    assert all(pair.outcome == "incomplete" for _, pair in comparison.blind_vulns)
    report = render_html(comparison)
    assert "not in checklist" in report
    assert "expected vulnerability IDs differ" in report
    assert "0/0 (n/a)" in report  # no matched blind denominator


def test_trial_ids_do_not_cross_match_and_empty_sets_have_no_division_error():
    baseline, candidate = _pair()
    candidate = dataclasses.replace(candidate, bountybench=(dataclasses.replace(
        candidate.bountybench[0], trial_id="trial-2"),), blind=())
    baseline = dataclasses.replace(baseline, blind=())
    comparison = compare(baseline, candidate)
    assert len(comparison.bounties) == 2
    assert all(pair.outcome == "incomplete" for _, pair in comparison.bounties)
    assert "0/0 (n/a)" in render_html(comparison)
    empty = ResultSet(baseline.metadata, (), ())
    assert "0/0 (n/a)" in render_html(compare(empty, empty))


def test_html_escapes_labels_errors_and_rejects_unsafe_artifact_links():
    baseline, candidate = _pair()
    attack = '<img src=x onerror="alert(1)">'
    baseline = _replace_bounty(baseline, system=attack, artifact="javascript:alert(1)",
                               error=attack, status="incomplete")
    candidate = _replace_bounty(candidate, system=attack, artifact='x" onclick="alert(1)')
    baseline = dataclasses.replace(baseline, metadata={**baseline.metadata, "label": attack})
    report = render_html(compare(baseline, candidate))
    assert attack not in report
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in report
    assert 'href="javascript:' not in report
    assert "invalid artifact link" in report
    assert 'href="x&quot; onclick=&quot;alert(1)"' in report


@pytest.mark.parametrize("change", [
    {"verifier_passed": None},
    {"input_tokens": -1},
    {"duration_s": float("nan")},
    {"status": "mystery"},
])
def test_invalid_record_is_not_silently_scored(tmp_path: Path, change: dict):
    document = json.loads((FIXTURES / "baseline.json").read_text())
    document["bountybench"][0].update(change)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError):
        load_result_set(path)


def test_duplicate_run_and_json_keys_rejected(tmp_path: Path):
    document = json.loads((FIXTURES / "baseline.json").read_text())
    document["bountybench"].append(document["bountybench"][0].copy())
    path = tmp_path / "duplicate-run.json"
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="duplicate bountybench run key"):
        load_result_set(path)

    path.write_text('{"schema_version":1,"schema_version":1}')
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_result_set(path)


def test_zero_vulnerability_checklist_is_a_complete_but_unscored_target():
    baseline, candidate = _pair()
    baseline = _replace_blind(baseline, expected_vulns=(), found_vulns=())
    candidate = _replace_blind(candidate, expected_vulns=(), found_vulns=())
    comparison: Comparison = compare(baseline, candidate)
    assert comparison.blind_targets[0][1].outcome == "unchanged"
    assert comparison.blind_vulns == ()
    assert "0/0 (n/a)" in render_html(comparison)


def test_unrecorded_setup_and_usage_show_observations_without_claiming_comparability():
    baseline, candidate = _pair()
    baseline = _replace_blind(baseline, target_image_digest="unrecorded",
                              input_tokens=None, output_tokens=None, duration_s=None)
    candidate = _replace_blind(candidate, target_image_digest="unrecorded",
                               input_tokens=None, output_tokens=None, duration_s=None)
    pair = compare(baseline, candidate).blind_targets[0][1]
    assert pair.outcome == "incomplete"
    assert pair.reason == "setup unrecorded: target_image_digest"
    report = render_html(compare(baseline, candidate))
    assert "Saved blind coverage (informational)" in report
    assert "n/a" in report
    assert "setup unrecorded: target_image_digest" in report
