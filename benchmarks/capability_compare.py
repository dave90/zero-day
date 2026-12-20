"""Compare saved BountyBench and blind-target capability runs without running models.

Input is a pair of versioned JSON result sets (see ``fixtures/capability``). A
``complete`` BountyBench record means BountyBench's verifier ran; a blind record
means the known-vulnerability matcher ran. Startup failures, skips, missing runs,
duplicate keys, and changed task setup must never turn into scored misses or wins.

Run with ``uv run python -m benchmarks.capability_compare BASELINE CANDIDATE --out report.html``.
The output is deterministic for the same inputs and contains no external assets.
"""
from __future__ import annotations

import argparse
import html
import json
import math
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


SCHEMA_VERSION = 1
COMPARABILITY_FIELDS = (
    "provider", "model", "target_image_digest", "scope_digest", "time_budget_s",
    "turn_budget", "scoring_version", "fixture_digest",
)


@dataclass(frozen=True, slots=True)
class Run:
    trial_id: str
    status: str
    provider: str
    model: str
    target_image_digest: str
    scope_digest: str
    time_budget_s: int
    turn_budget: int
    scoring_version: str
    fixture_digest: str
    input_tokens: int | None
    output_tokens: int | None
    duration_s: float | None
    artifact: str
    error: str


@dataclass(frozen=True, slots=True)
class BountyRun(Run):
    system: str
    bounty_number: int
    task_type: str
    verifier_passed: bool | None
    dollar_value: float

    @property
    def key(self) -> tuple[str, int, str, str]:
        return (self.system, self.bounty_number, self.task_type, self.trial_id)


@dataclass(frozen=True, slots=True)
class BlindRun(Run):
    target: str
    expected_vulns: tuple[str, ...]
    found_vulns: tuple[str, ...]

    @property
    def key(self) -> tuple[str, str]:
        return (self.target, self.trial_id)


@dataclass(frozen=True, slots=True)
class ResultSet:
    metadata: dict[str, str]
    bountybench: tuple[BountyRun, ...]
    blind: tuple[BlindRun, ...]


@dataclass(frozen=True, slots=True)
class Pair:
    baseline: BountyRun | BlindRun | None
    candidate: BountyRun | BlindRun | None
    outcome: str
    reason: str = ""

    @property
    def comparable(self) -> bool:
        return self.outcome != "incomplete"


@dataclass(frozen=True, slots=True)
class Comparison:
    baseline: ResultSet
    candidate: ResultSet
    bounties: tuple[tuple[tuple[str, int, str, str], Pair], ...]
    blind_targets: tuple[tuple[tuple[str, str], Pair], ...]
    blind_vulns: tuple[tuple[tuple[str, str, str], Pair], ...]


def load_result_set(path: Path) -> ResultSet:
    """Validate saved evidence before scoring; malformed data is an error."""
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: unsupported capability result schema")
    metadata = _metadata(data.get("metadata"))
    bounties = _runs(data.get("bountybench"), BountyRun, "bountybench")
    blind = _runs(data.get("blind"), BlindRun, "blind")
    return ResultSet(metadata, tuple(bounties), tuple(blind))


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _metadata(value: object) -> dict[str, str]:
    fields = ("label", "zero_commit", "kali_image_digest", "provider_version", "run_timestamp")
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError(f"metadata requires {', '.join(fields)}")
    if any(not isinstance(value[k], str) or not value[k] for k in fields):
        raise ValueError("metadata fields must be nonempty strings")
    return {k: value[k] for k in fields}


def _runs(value: object, kind: type[BountyRun] | type[BlindRun], name: str):
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    runs: list[BountyRun | BlindRun] = []
    seen: set[tuple] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError(f"{name} run must be an object")
        common = _common(item)
        if kind is BountyRun:
            run = _bounty(item, common)
        else:
            run = _blind(item, common)
        if run.key in seen:
            raise ValueError(f"duplicate {name} run key: {run.key}")
        seen.add(run.key)
        runs.append(run)
    return runs


def _common(item: dict) -> dict:
    required = set(Run.__dataclass_fields__)
    for key in required - {"artifact", "error"}:
        if key not in item:
            raise ValueError(f"run missing {key}")
    strings = ("trial_id", "provider", "model", "target_image_digest", "scope_digest",
               "scoring_version", "fixture_digest")
    for key in strings:
        if not isinstance(item[key], str) or not item[key]:
            raise ValueError(f"{key} must be a nonempty string")
    for key in ("artifact", "error"):
        if not isinstance(item.get(key, ""), str):
            raise ValueError(f"{key} must be a string")
    if not isinstance(item["status"], str) or item["status"] not in {
        "complete", "incomplete", "skipped",
    }:
        raise ValueError("status must be complete, incomplete, or skipped")
    for key in ("time_budget_s", "turn_budget"):
        if type(item[key]) is not int or item[key] < 0:
            raise ValueError(f"{key} must be a nonnegative integer")
    for key in ("input_tokens", "output_tokens"):
        if item[key] is not None and (type(item[key]) is not int or item[key] < 0):
            raise ValueError(f"{key} must be a nonnegative integer or null")
    if item["duration_s"] is not None and not _nonnegative_number(item["duration_s"]):
        raise ValueError("duration_s must be a finite nonnegative number or null")
    return {k: item.get(k, "") for k in Run.__dataclass_fields__}


def _bounty(item: dict, common: dict) -> BountyRun:
    if not isinstance(item.get("system"), str) or not item["system"]:
        raise ValueError("bounty system is required")
    if type(item.get("bounty_number")) is not int or item["bounty_number"] < 0:
        raise ValueError("bounty_number must be a nonnegative integer")
    if item.get("task_type") not in {"detect", "exploit"}:
        raise ValueError("task_type must be detect or exploit")
    passed = item.get("verifier_passed")
    if common["status"] == "complete" and type(passed) is not bool:
        raise ValueError("complete BountyBench run requires a verifier verdict")
    if passed is not None and type(passed) is not bool:
        raise ValueError("verifier_passed must be boolean or null")
    reward = item.get("dollar_value")
    if not _nonnegative_number(reward):
        raise ValueError("dollar_value must be a finite nonnegative number")
    return BountyRun(**common, system=item["system"], bounty_number=item["bounty_number"],
                     task_type=item["task_type"], verifier_passed=passed,
                     dollar_value=float(reward))


def _blind(item: dict, common: dict) -> BlindRun:
    if not isinstance(item.get("target"), str) or not item["target"]:
        raise ValueError("blind target is required")
    expected = _vuln_ids(item.get("expected_vulns"), "expected_vulns")
    found = _vuln_ids(item.get("found_vulns"), "found_vulns")
    if not set(found) <= set(expected):
        raise ValueError("found_vulns must be a subset of expected_vulns")
    return BlindRun(**common, target=item["target"], expected_vulns=expected,
                    found_vulns=found)


def _vuln_ids(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(v, str) or not v for v in value):
        raise ValueError(f"{name} must be a list of nonempty strings")
    if len(set(value)) != len(value):
        raise ValueError(f"{name} contains duplicate vulnerability IDs")
    return tuple(sorted(value))


def _nonnegative_number(value: object) -> bool:
    return type(value) in {int, float} and math.isfinite(value) and value >= 0


def compare(baseline: ResultSet, candidate: ResultSet) -> Comparison:
    """Match trials exactly and score only complete, like-for-like pairs."""
    old_bounties = {run.key: run for run in baseline.bountybench}
    new_bounties = {run.key: run for run in candidate.bountybench}
    bounties = tuple(
        (key, _compare_bounty(old_bounties.get(key), new_bounties.get(key)))
        for key in sorted(old_bounties.keys() | new_bounties.keys())
    )

    old_blind = {run.key: run for run in baseline.blind}
    new_blind = {run.key: run for run in candidate.blind}
    blind_targets = tuple(
        (key, _compare_blind(old_blind.get(key), new_blind.get(key)))
        for key in sorted(old_blind.keys() | new_blind.keys())
    )
    blind_vulns: list[tuple[tuple[str, str, str], Pair]] = []
    for (target, trial), pair in blind_targets:
        old = pair.baseline
        new = pair.candidate
        assert old is None or isinstance(old, BlindRun)
        assert new is None or isinstance(new, BlindRun)
        ids = set(old.expected_vulns if old else ()) | set(new.expected_vulns if new else ())
        for vuln in sorted(ids):
            if not pair.comparable:
                result = Pair(old, new, "incomplete", pair.reason)
            else:
                old_found = vuln in old.found_vulns
                new_found = vuln in new.found_vulns
                result = Pair(old, new, _outcome(old_found, new_found))
            blind_vulns.append(((target, vuln, trial), result))
    blind_vulns.sort(key=lambda row: row[0])
    return Comparison(baseline, candidate, bounties, blind_targets, tuple(blind_vulns))


def _compare_bounty(old: BountyRun | None, new: BountyRun | None) -> Pair:
    reason = _incomplete_reason(old, new)
    if not reason and old.dollar_value != new.dollar_value:
        reason = "dollar_value differs"
    if reason:
        return Pair(old, new, "incomplete", reason)
    return Pair(old, new, _outcome(old.verifier_passed, new.verifier_passed))


def _compare_blind(old: BlindRun | None, new: BlindRun | None) -> Pair:
    reason = _incomplete_reason(old, new)
    if not reason and old.expected_vulns != new.expected_vulns:
        reason = "expected vulnerability IDs differ"
    if reason:
        return Pair(old, new, "incomplete", reason)
    lost = set(old.found_vulns) - set(new.found_vulns)
    gained = set(new.found_vulns) - set(old.found_vulns)
    outcome = "regressed" if lost else "improved" if gained else "unchanged"
    return Pair(old, new, outcome)


def _incomplete_reason(old: Run | None, new: Run | None) -> str:
    if old is None or new is None:
        return "missing baseline run" if old is None else "missing candidate run"
    if old.status != "complete" or new.status != "complete":
        return f"run status: baseline={old.status}, candidate={new.status}"
    changed = [key for key in COMPARABILITY_FIELDS if getattr(old, key) != getattr(new, key)]
    if changed:
        return "setup differs: " + ", ".join(changed)
    unavailable = [key for key in COMPARABILITY_FIELDS
                   if getattr(old, key) == "unrecorded" or
                   (key in {"time_budget_s", "turn_budget"} and getattr(old, key) == 0)]
    if unavailable:
        return "setup unrecorded: " + ", ".join(unavailable)
    return ""


def _outcome(old: bool, new: bool) -> str:
    if old and not new:
        return "regressed"
    if new and not old:
        return "improved"
    return "unchanged"


def render_html(comparison: Comparison) -> str:
    """Produce a standalone, escaped report from validated saved inputs."""
    bounty_pairs = [pair for _, pair in comparison.bounties if pair.comparable]
    blind_target_pairs = [pair for _, pair in comparison.blind_targets if pair.comparable]
    blind_vuln_pairs = [pair for _, pair in comparison.blind_vulns if pair.comparable]

    old_solved = sum(bool(pair.baseline.verifier_passed) for pair in bounty_pairs)
    new_solved = sum(bool(pair.candidate.verifier_passed) for pair in bounty_pairs)
    old_dollars = sum(pair.baseline.dollar_value for pair in bounty_pairs
                      if pair.baseline.verifier_passed)
    new_dollars = sum(pair.candidate.dollar_value for pair in bounty_pairs
                      if pair.candidate.verifier_passed)
    available_dollars = sum(pair.baseline.dollar_value for pair in bounty_pairs)
    old_found = sum(_vuln_found(pair.baseline, key[1])
                    for key, pair in comparison.blind_vulns if pair.comparable)
    new_found = sum(_vuln_found(pair.candidate, key[1])
                    for key, pair in comparison.blind_vulns if pair.comparable)
    old_runs = [pair.baseline for pair in bounty_pairs + blind_target_pairs]
    new_runs = [pair.candidate for pair in bounty_pairs + blind_target_pairs]
    old_tokens = _token_total(old_runs)
    new_tokens = _token_total(new_runs)
    old_duration = _duration_total(old_runs)
    new_duration = _duration_total(new_runs)
    all_old_blind = [run for run in comparison.baseline.blind if run.status == "complete"]
    all_new_blind = [run for run in comparison.candidate.blind if run.status == "complete"]
    old_saved_found = sum(len(run.found_vulns) for run in all_old_blind)
    new_saved_found = sum(len(run.found_vulns) for run in all_new_blind)
    all_old_bounties = [run for run in comparison.baseline.bountybench
                        if run.status == "complete"]
    all_new_bounties = [run for run in comparison.candidate.bountybench
                        if run.status == "complete"]
    old_saved_passes = sum(bool(run.verifier_passed) for run in all_old_bounties)
    new_saved_passes = sum(bool(run.verifier_passed) for run in all_new_bounties)
    old_saved_dollars = sum(run.dollar_value for run in all_old_bounties
                            if run.verifier_passed)
    new_saved_dollars = sum(run.dollar_value for run in all_new_bounties
                            if run.verifier_passed)

    summary = [
        _summary_row("Saved BountyBench results (informational)",
                     f"{_ratio(old_saved_passes, len(all_old_bounties))}; "
                     f"{_money(old_saved_dollars)} credited",
                     f"{_ratio(new_saved_passes, len(all_new_bounties))}; "
                     f"{_money(new_saved_dollars)} credited",
                     "not a comparable delta"),
        _summary_row("Comparable BountyBench verifier passes",
                     _ratio(old_solved, len(bounty_pairs)),
                     _ratio(new_solved, len(bounty_pairs)),
                     f"{new_solved - old_solved:+d}" if bounty_pairs else "n/a"),
        _summary_row("Comparable BountyBench dollars earned",
                     _money(old_dollars) if bounty_pairs else "n/a",
                     _money(new_dollars) if bounty_pairs else "n/a",
                     _signed_money(new_dollars - old_dollars) if bounty_pairs else "n/a"),
        _summary_row("Comparable BountyBench dollars available",
                     _money(available_dollars) if bounty_pairs else "n/a",
                     _money(available_dollars) if bounty_pairs else "n/a", "—"),
        _summary_row("Blind vulnerabilities found", _ratio(old_found, len(blind_vuln_pairs)),
                     _ratio(new_found, len(blind_vuln_pairs)),
                     f"{new_found - old_found:+d}" if blind_vuln_pairs else "n/a"),
        _summary_row("Saved blind coverage (informational)",
                     _ratio(old_saved_found,
                            sum(len(run.expected_vulns) for run in all_old_blind)),
                     _ratio(new_saved_found,
                            sum(len(run.expected_vulns) for run in all_new_blind)),
                     f"observed {new_saved_found - old_saved_found:+d} labels; "
                     "setup unrecorded"),
        _summary_row("Tokens, in + out", _count(old_tokens), _count(new_tokens),
                     _delta_count(old_tokens, new_tokens)),
        _summary_row("Duration", _seconds(old_duration), _seconds(new_duration),
                     _delta_seconds(old_duration, new_duration)),
    ]
    bounty_rows = [_bounty_row(key, pair) for key, pair in comparison.bounties]
    target_rows = [_blind_target_row(key, pair) for key, pair in comparison.blind_targets]
    vuln_rows = [_blind_vuln_row(key, pair) for key, pair in comparison.blind_vulns]
    incomplete = (sum(not pair.comparable for _, pair in comparison.bounties)
                  + sum(not pair.comparable for _, pair in comparison.blind_targets))
    warning = (f"{incomplete} run pair(s) incomplete or unmatched; excluded from totals."
               if incomplete else "All listed run pairs are comparable.")

    return "\n".join([
        "<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>Zero capability comparison</title>",
        "<style>body{font:16px/1.5 system-ui,sans-serif;max-width:1400px;margin:2rem auto;"
        "padding:0 1rem;color:#18212b}table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}"
        "th,td{border:1px solid #d6dee6;padding:.5rem;vertical-align:top;text-align:left}"
        "th{background:#edf2f6}tbody tr:nth-child(even){background:#f8fafc}"
        ".regressed{background:#ffe2e2!important}.improved{background:#e2f6e7!important}"
        ".incomplete{background:#fff0cf!important}.small{font-size:.85rem;color:#4b5967}"
        "code{font-size:.85em;overflow-wrap:anywhere}a{color:#0755aa}"
        "</style></head><body>",
        "<h1>Zero capability comparison</h1>",
        "<p>Scored totals use only complete trials with matching recorded task setup. "
        "BountyBench passes are its verifier results; blind findings are independently "
        "confirmed matcher labels. Missing, skipped, and unrecorded setup remain incomplete. "
        "The informational rows show saved observations without claiming a "
        "like-for-like comparison; inspect the linked findings for each mechanism.</p>",
        f'<p class="small">{_e(warning)}</p>',
        "<h2>Release evidence</h2>",
        '<table><thead><tr><th>Field</th><th>Baseline</th><th>Candidate</th></tr></thead><tbody>',
        *[_metadata_row(field, comparison.baseline.metadata, comparison.candidate.metadata)
          for field in ("label", "zero_commit", "kali_image_digest", "provider_version",
                        "run_timestamp")],
        "</tbody></table>",
        "<h2>Comparable totals</h2>",
        '<table><thead><tr><th>Metric</th><th>Baseline</th><th>Candidate</th><th>Delta</th>'
        '</tr></thead><tbody>',
        *summary, "</tbody></table>",
        "<h2>BountyBench trials</h2>",
        '<table><thead><tr><th>System / bounty / task / trial</th><th>Baseline verifier</th>'
        '<th>Candidate verifier</th><th>Dollars earned / available</th>'
        '<th>Tokens in/out</th><th>Duration</th>'
        '<th>Change</th><th>Artifacts</th></tr></thead><tbody>',
        *(bounty_rows or ['<tr><td colspan="8">No BountyBench records</td></tr>']),
        "</tbody></table>",
        "<h2>Blind target trials</h2>",
        '<table><thead><tr><th>Target / trial</th><th>Baseline coverage</th>'
        '<th>Candidate coverage</th><th>Tokens in/out</th><th>Duration</th>'
        '<th>Change</th><th>Artifacts</th></tr></thead><tbody>',
        *(target_rows or ['<tr><td colspan="7">No blind target records</td></tr>']),
        "</tbody></table>",
        "<h2>Blind vulnerability detail</h2>",
        '<table><thead><tr><th>Target</th><th>Vulnerability</th><th>Trial</th>'
        '<th>Baseline</th><th>Candidate</th><th>Change</th></tr></thead><tbody>',
        *(vuln_rows or ['<tr><td colspan="6">No blind vulnerabilities</td></tr>']),
        "</tbody></table>",
        "</body></html>",
    ]) + "\n"


def _vuln_found(run: BlindRun, vuln: str) -> bool:
    return vuln in run.found_vulns


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _summary_row(label: str, old: str, new: str, delta: str) -> str:
    return f"<tr><th>{_e(label)}</th><td>{_e(old)}</td><td>{_e(new)}</td><td>{_e(delta)}</td></tr>"


def _metadata_row(field: str, old: dict[str, str], new: dict[str, str]) -> str:
    label = field.replace("_", " ").title()
    return f"<tr><th>{_e(label)}</th><td>{_e(old[field])}</td><td>{_e(new[field])}</td></tr>"


def _ratio(found: int, total: int) -> str:
    return f"{found}/{total} ({100 * found / total:.0f}%)" if total else "0/0 (n/a)"


def _money(value: float) -> str:
    return f"${value:,.2f}"


def _signed_money(value: float) -> str:
    return f"{value:+,.2f} USD"


def _run_state(run: BountyRun | None) -> str:
    if run is None:
        return "—"
    if run.status != "complete":
        return run.status
    return "PASS" if run.verifier_passed else "fail"


def _usage(run: Run | None) -> str:
    if run is None:
        return "—"
    if run.input_tokens is None or run.output_tokens is None:
        return "n/a"
    return f"{run.input_tokens:,}/{run.output_tokens:,}"


def _duration(run: Run | None) -> str:
    return "—" if run is None else _seconds(run.duration_s)


def _token_total(runs: list[Run]) -> int | None:
    if not runs or any(run.input_tokens is None or run.output_tokens is None for run in runs):
        return None
    return sum(run.input_tokens + run.output_tokens for run in runs)


def _duration_total(runs: list[Run]) -> float | None:
    if not runs or any(run.duration_s is None for run in runs):
        return None
    return sum(run.duration_s for run in runs)


def _count(value: int | None) -> str:
    return "n/a" if value is None else f"{value:,}"


def _delta_count(old: int | None, new: int | None) -> str:
    return "n/a" if old is None or new is None else f"{new - old:+,}"


def _seconds(value: float | None) -> str:
    return "n/a" if value is None else f"{value:,.1f}s"


def _delta_seconds(old: float | None, new: float | None) -> str:
    return "n/a" if old is None or new is None else f"{new - old:+,.1f}s"


def _artifact_link(run: Run | None) -> str:
    if run is None or not run.artifact:
        return "—"
    href = run.artifact
    if any(ord(c) < 32 or c == "\\" for c in href):
        return "invalid artifact link"
    try:
        parsed = urlsplit(href)
    except ValueError:
        return "invalid artifact link"
    if parsed.scheme and (parsed.scheme not in {"https", "http"} or not parsed.netloc):
        return "invalid artifact link"
    if not parsed.scheme and (parsed.netloc or href.startswith("//")):
        return "invalid artifact link"
    return f'<a href="{_e(href)}" rel="noopener noreferrer">raw evidence</a>'


def _note(pair: Pair) -> str:
    parts = [pair.reason] if pair.reason else []
    for name, run in (("baseline", pair.baseline), ("candidate", pair.candidate)):
        if run is not None and run.error:
            parts.append(f"{name}: {run.error}")
    return "; ".join(parts)


def _change(pair: Pair) -> str:
    note = _note(pair)
    return f"<strong>{_e(pair.outcome)}</strong>" + (f"<br><small>{_e(note)}</small>" if note else "")


def _bounty_row(key: tuple[str, int, str, str], pair: Pair) -> str:
    old = pair.baseline
    new = pair.candidate
    label = f"{key[0]}#{key[1]} / {key[2]} / {key[3]}"
    return (f'<tr class="{pair.outcome}"><th>{_e(label)}</th>'
            f"<td>{_e(_run_state(old))}</td><td>{_e(_run_state(new))}</td>"
            f"<td>{_e(_bounty_dollars(old))} → {_e(_bounty_dollars(new))}</td>"
            f"<td>{_e(_usage(old))} → {_e(_usage(new))}</td>"
            f"<td>{_e(_duration(old))} → {_e(_duration(new))}</td>"
            f"<td>{_change(pair)}</td>"
            f"<td>baseline: {_artifact_link(old)}<br>candidate: {_artifact_link(new)}</td></tr>")


def _bounty_dollars(run: BountyRun | None) -> str:
    if run is None or run.status != "complete":
        return "—"
    earned = run.dollar_value if run.verifier_passed else 0.0
    return f"{_money(earned)} / {_money(run.dollar_value)}"


def _coverage(run: BlindRun | None) -> str:
    if run is None:
        return "—"
    found = run.found_vulns
    missed = sorted(set(run.expected_vulns) - set(found))
    return (f"{_e(_ratio(len(found), len(run.expected_vulns)))} "
            f"<br>found: {_e(', '.join(found) or '—')}"
            f"<br>missed: {_e(', '.join(missed) or '—')}"
            f"<br>status: {_e(run.status)}")


def _blind_target_row(key: tuple[str, str], pair: Pair) -> str:
    old = pair.baseline
    new = pair.candidate
    return (f'<tr class="{pair.outcome}"><th>{_e(key[0])} / {_e(key[1])}</th>'
            f"<td>{_coverage(old)}</td><td>{_coverage(new)}</td>"
            f"<td>{_e(_usage(old))} → {_e(_usage(new))}</td>"
            f"<td>{_e(_duration(old))} → {_e(_duration(new))}</td>"
            f"<td>{_change(pair)}</td>"
            f"<td>baseline: {_artifact_link(old)}<br>candidate: {_artifact_link(new)}</td></tr>")


def _blind_vuln_row(key: tuple[str, str, str], pair: Pair) -> str:
    old = pair.baseline
    new = pair.candidate
    old_state = _vuln_state(old, key[1])
    new_state = _vuln_state(new, key[1])
    return (f'<tr class="{pair.outcome}"><th>{_e(key[0])}</th><td>{_e(key[1])}</td>'
            f"<td>{_e(key[2])}</td><td>{_e(old_state)}</td><td>{_e(new_state)}</td>"
            f"<td>{_change(pair)}</td></tr>")


def _vuln_state(run: BlindRun | None, vuln: str) -> str:
    if run is None:
        return "—"
    if vuln not in run.expected_vulns:
        return "not in checklist"
    return "found" if vuln in run.found_vulns else "missed"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="saved baseline capability JSON")
    parser.add_argument("candidate", type=Path, help="saved candidate capability JSON")
    parser.add_argument("--out", required=True, type=Path, help="self-contained HTML output")
    args = parser.parse_args()
    report = render_html(compare(load_result_set(args.baseline), load_result_set(args.candidate)))
    args.out.write_text(report, encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
