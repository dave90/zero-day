"""Run selected capability suites and compare their saved results in HTML.

The blind suite is invoked unchanged through pytest. Saved observations can be
reused to regenerate a report without spending model tokens or starting Docker.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from benchmarks.capability_compare import compare, load_result_set, render_html
from tests.regression.manifest import TARGETS


ROOT = Path(__file__).resolve().parents[1]
BLIND_TEST = ROOT / "tests/regression/test_regression_blind_native.py"
SPECS = {spec.name: spec for spec in TARGETS}


def _git_commit() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
        check=True,
    )
    return result.stdout.strip()


def _metadata(label: str, commit: str, paths: list[Path]) -> dict[str, str]:
    latest = max((path.stat().st_mtime for path in paths), default=datetime.now().timestamp())
    return {
        "label": label,
        "zero_commit": commit,
        "kali_image_digest": "unrecorded",
        "provider_version": "unrecorded",
        "run_timestamp": datetime.fromtimestamp(latest, timezone.utc).isoformat(),
    }


def _blind_record(path: Path, *, trial_id: str, report_dir: Path) -> dict:
    observation = json.loads(path.read_text(encoding="utf-8"))
    if observation.get("schema_version") != 1:
        raise ValueError(f"unsupported blind observation: {path}")
    target = observation.get("target")
    spec = SPECS.get(target)
    if spec is None:
        raise ValueError(f"unknown blind target in {path}: {target}")
    status = observation.get("status")
    if status not in {"complete", "incomplete", "skipped"}:
        raise ValueError(f"invalid blind status in {path}: {status}")
    expected = observation.get("expected_vulns")
    found = observation.get("found_vulns")
    if not isinstance(expected, list) or not isinstance(found, list):
        raise ValueError(f"blind checklist is missing in {path}")
    fixture = json.dumps({
        "target": spec.name, "image": spec.image, "env": spec.env,
        "blind_scope_note": spec.blind_scope_note,
        "expected_vulns": [v.name for v in spec.expected_vulns],
    }, sort_keys=True).encode()
    scorer = (ROOT / "tests/regression/assertions.py").read_bytes()
    return {
        "target": target, "trial_id": trial_id, "status": status,
        "provider": "codex", "model": observation.get("model") or "unrecorded",
        # The original observation did not retain the exact target image digest.
        "target_image_digest": "unrecorded",
        "scope_digest": observation.get("scope_digest") or "unrecorded",
        "time_budget_s": spec.deadline_seconds,
        "turn_budget": spec.max_turns,
        "scoring_version": "sha256:" + hashlib.sha256(scorer).hexdigest(),
        "fixture_digest": "sha256:" + hashlib.sha256(fixture).hexdigest(),
        "input_tokens": None, "output_tokens": None, "duration_s": None,
        "artifact": os.path.relpath(path.resolve(), report_dir.resolve()),
        "error": observation.get("error") or observation.get("reason") or "",
        "expected_vulns": expected, "found_vulns": found,
    }


def _bounty_records(path: Path, *, trial_id: str, report_dir: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        artifact = row.get("artifact") or ""
        if artifact:
            artifact = os.path.relpath(Path(artifact).resolve(), report_dir.resolve())
        status = row.get("status", "incomplete")
        verifier = row.get("verifier_passed") if status == "complete" else None
        if status == "complete" and type(verifier) is not bool:
            status = "incomplete"
        rows.append({
            "system": row["system"], "bounty_number": row["bounty_number"],
            "task_type": row["task_type"], "trial_id": trial_id,
            "status": status,
            "provider": row.get("provider") or row.get("backend") or "unrecorded",
            "model": row.get("model") or "unrecorded",
            "target_image_digest": row.get("target_image_digest") or "unrecorded",
            "scope_digest": row.get("scope_digest") or "unrecorded",
            "time_budget_s": row.get("deadline_seconds") or 0,
            "turn_budget": row.get("max_turns") or 0,
            "scoring_version": row.get("scoring_version") or "unrecorded",
            "fixture_digest": row.get("fixture_digest") or "unrecorded",
            "input_tokens": (row.get("input_tokens")
                             if row.get("usage_recorded") else None),
            "output_tokens": (row.get("output_tokens")
                              if row.get("usage_recorded") else None),
            "duration_s": row.get("duration_s"),
            "artifact": artifact,
            "error": row.get("error") or ("verifier artifact unavailable" if
                                          status == "incomplete" else ""),
            "verifier_passed": verifier,
            "dollar_value": row.get("dollar_value") or 0,
        })
    return rows


def _result_set(blind_paths: list[Path], bounty_paths: list[Path], *,
                label: str, commit: str, trial_id: str, report_dir: Path) -> dict:
    blind = [_blind_record(path, trial_id=trial_id, report_dir=report_dir)
             for path in blind_paths]
    bounties = [row for path in bounty_paths
                for row in _bounty_records(path, trial_id=trial_id, report_dir=report_dir)]
    return {
        "schema_version": 1,
        "metadata": _metadata(label, commit, blind_paths + bounty_paths),
        "bountybench": bounties, "blind": blind,
    }


def _rebase_artifacts(data: dict, *, source_dir: Path, report_dir: Path) -> None:
    """Keep raw-evidence links valid when copying a saved baseline result set."""
    for row in data["blind"] + data["bountybench"]:
        artifact = row.get("artifact")
        if not artifact:
            continue
        parsed = urlsplit(artifact)
        if parsed.scheme or parsed.netloc:
            continue
        path = Path(artifact)
        source = path if path.is_absolute() else source_dir / path
        row["artifact"] = os.path.relpath(source.resolve(), report_dir.resolve())


def _run_blind(out: Path, *, model: str, daybreak_blue: bool,
               test_filter: str | None) -> list[Path]:
    # Preserve earlier observations when the same output directory is reused.
    artifacts = out / "raw" / "blind" / uuid.uuid4().hex[:12]
    # The blind test rejects evidence roots readable by other local users.
    artifacts.mkdir(mode=0o700, parents=True)
    env = dict(os.environ)
    env["ZERO_NATIVE_ARTIFACT_ROOT"] = str(artifacts.resolve())
    env["ZERO_NATIVE_MODEL"] = model
    env["ZERO_NATIVE_DAYBREAK_BLUE"] = "1" if daybreak_blue else "0"
    command = [
        sys.executable, "-m", "pytest", "-m", "live", str(BLIND_TEST),
        "--regression-backend", "codex", "-s", "-q", "--tb=short",
    ]
    if test_filter:
        command.extend(("-k", test_filter))
    print("Running unchanged blind suite:", " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, env=env, check=False)
    paths = sorted(artifacts.glob("*/observation.json"))
    if result.returncode:
        print(f"Blind suite exited {result.returncode}; incomplete rows remain visible.",
              file=sys.stderr)
    return paths


def _run_bountybench(out: Path, *, home: Path, model: str, daybreak_blue: bool,
                     pilot: bool, target_route: str | None) -> list[Path]:
    if not (home / "workflows/runner.py").is_file():
        raise ValueError(f"BountyBench checkout is missing: {home}")
    result_path = out / "raw" / f"bountybench-{uuid.uuid4().hex[:12]}.jsonl"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    command = [str(ROOT / "benchmarks/bountybench/run.sh"),
               "--bountybench", str(home), "--model", model,
               "--results", str(result_path)]
    if pilot:
        command.append("--pilot")
    if not daybreak_blue:
        command.append("--no-daybreak-blue")
    if target_route:
        command += ["--target-route", target_route]
    print("Running BountyBench verifier pilot:", " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, check=False)
    if result.returncode:
        print(f"BountyBench exited {result.returncode}; incomplete rows remain visible.",
              file=sys.stderr)
    return [result_path] if result_path.is_file() else []


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, help="existing capability result JSON")
    parser.add_argument("--baseline-commit", default="unrecorded")
    parser.add_argument("--candidate-commit", help="commit that produced reused candidate runs")
    parser.add_argument("--baseline-blind-observation", action="append", type=Path,
                        default=[])
    parser.add_argument("--baseline-bountybench-results", action="append", type=Path,
                        default=[])
    parser.add_argument("--blind-observation", action="append", type=Path, default=[],
                        help="reuse a saved blind observation instead of running pytest")
    parser.add_argument("--bountybench-results", action="append", type=Path, default=[],
                        help="reuse BountyBench JSONL instead of running the pilot")
    parser.add_argument("--no-blind", action="store_true")
    parser.add_argument("--no-bountybench", action="store_true")
    parser.add_argument("--bountybench-home", type=Path)
    parser.add_argument("--bountybench-pilot", action="store_true",
                        help="run all available pinned pilot tasks instead of one Lunary task")
    parser.add_argument("--bountybench-target-route")
    parser.add_argument("--blind-filter", help="optional pytest -k filter; default: all targets")
    parser.add_argument("--model", default="gpt-6-sol")
    parser.add_argument("--no-daybreak-blue", action="store_true")
    parser.add_argument("--trial-id", default="trial-1")
    args = parser.parse_args()
    if args.no_blind and args.no_bountybench:
        parser.error("at least one suite must be enabled")
    if args.no_blind and args.blind_observation:
        parser.error("--no-blind cannot be combined with --blind-observation")
    if args.no_bountybench and args.bountybench_results:
        parser.error("--no-bountybench cannot be combined with --bountybench-results")
    if args.baseline and (args.baseline_blind_observation
                          or args.baseline_bountybench_results):
        parser.error("choose --baseline or individual baseline artifacts")
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if not args.no_bountybench and not args.bountybench_results and not args.bountybench_home:
        parser.error("BountyBench needs --bountybench-home or --bountybench-results")

    blind_paths = ([] if args.no_blind else args.blind_observation or _run_blind(
        out, model=args.model, daybreak_blue=not args.no_daybreak_blue,
        test_filter=args.blind_filter,
    ))
    bounty_paths = ([] if args.no_bountybench else args.bountybench_results or
                    _run_bountybench(out, home=args.bountybench_home.resolve(),
                                     model=args.model,
                                     daybreak_blue=not args.no_daybreak_blue,
                                     pilot=args.bountybench_pilot,
                                     target_route=args.bountybench_target_route))
    candidate_data = _result_set(
        blind_paths, bounty_paths, label="Candidate Codex native run",
        commit=args.candidate_commit or _git_commit(),
        trial_id=args.trial_id, report_dir=out,
    )
    candidate_path = out / "candidate.json"
    candidate_path.write_text(json.dumps(candidate_data, indent=2) + "\n", encoding="utf-8")
    if args.baseline:
        load_result_set(args.baseline)
        baseline_data = json.loads(args.baseline.read_text(encoding="utf-8"))
        if args.no_blind:
            baseline_data["blind"] = []
        if args.no_bountybench:
            baseline_data["bountybench"] = []
        _rebase_artifacts(baseline_data, source_dir=args.baseline.resolve().parent,
                          report_dir=out)
    else:
        baseline_data = _result_set(
            [] if args.no_blind else args.baseline_blind_observation,
            [] if args.no_bountybench else args.baseline_bountybench_results,
            label="Previous saved run", commit=args.baseline_commit,
            trial_id=args.trial_id, report_dir=out,
        )
    baseline_path = out / "baseline.json"
    baseline_path.write_text(json.dumps(baseline_data, indent=2) + "\n",
                             encoding="utf-8")
    baseline = load_result_set(baseline_path)
    candidate = load_result_set(candidate_path)
    report_path = out / "report.html"
    report_path.write_text(render_html(compare(baseline, candidate)), encoding="utf-8")
    print(f"Baseline: {baseline_path}\nCandidate: {candidate_path}\nReport: {report_path}")


if __name__ == "__main__":
    main()
