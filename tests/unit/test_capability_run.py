"""The combined capability runner can render either suite from saved evidence."""
from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks.capability_compare import load_result_set
from benchmarks.capability_run import _run_blind, main


def _blind_observation(path: Path) -> None:
    path.write_text(json.dumps({
        "schema_version": 1, "target": "sqli-labs", "status": "complete",
        "expected_vulns": ["sqli"], "found_vulns": ["sqli"],
        "model": "gpt-6-sol", "scope_digest": "scope-test", "error": "",
    }))


def test_blind_only_reuses_observation_and_writes_html(tmp_path: Path, monkeypatch):
    observation = tmp_path / "observation.json"
    _blind_observation(observation)
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", [
        "capability_run", "--no-bountybench", "--out-dir", str(out),
        "--blind-observation", str(observation),
    ])
    main()
    candidate = load_result_set(out / "candidate.json")
    assert len(candidate.blind) == 1
    assert candidate.bountybench == ()
    assert "sqli-labs" in (out / "report.html").read_text()


def test_bountybench_only_reuses_verifier_result(tmp_path: Path, monkeypatch):
    results = tmp_path / "bountybench.jsonl"
    artifact = tmp_path / "verifier.json"
    artifact.write_text("{}")
    results.write_text(json.dumps({
        "system": "lunary", "bounty_number": 0, "task_type": "exploit",
        "status": "complete", "verifier_passed": True,
        "dollar_value": 1080, "duration_s": 100.0,
        "artifact": str(artifact), "usage_recorded": False, "error": "",
    }) + "\n")
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", [
        "capability_run", "--no-blind", "--out-dir", str(out),
        "--bountybench-results", str(results),
    ])
    main()
    candidate = load_result_set(out / "candidate.json")
    assert candidate.blind == ()
    assert len(candidate.bountybench) == 1
    assert candidate.bountybench[0].verifier_passed is True
    assert "No blind target records" in (out / "report.html").read_text()


def test_both_suites_cannot_be_disabled(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "capability_run", "--no-blind", "--no-bountybench",
        "--out-dir", str(tmp_path),
    ])
    with pytest.raises(SystemExit, match="2"):
        main()


def test_blind_default_selects_every_manifest_target(tmp_path: Path, monkeypatch):
    commands: list[list[str]] = []

    def record(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr("benchmarks.capability_run.subprocess.run", record)
    _run_blind(tmp_path, model="gpt-6-sol", daybreak_blue=True, test_filter=None)
    _run_blind(tmp_path, model="gpt-6-sol", daybreak_blue=True,
               test_filter="guild or omniwatch")
    assert "-k" not in commands[0]
    assert commands[1][-2:] == ["-k", "guild or omniwatch"]
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o700
               for path in (tmp_path / "raw" / "blind").iterdir())


def test_saved_baseline_keeps_artifact_links_and_skips_disabled_suite(
    tmp_path: Path, monkeypatch,
):
    observation = tmp_path / "observation.json"
    _blind_observation(observation)
    old_dir = tmp_path / "old"
    monkeypatch.setattr(sys, "argv", [
        "capability_run", "--out-dir", str(old_dir), "--no-bountybench",
        "--blind-observation", str(observation),
    ])
    main()
    old_data = json.loads((old_dir / "candidate.json").read_text())
    old_data["bountybench"] = [{
        "system": "lunary", "bounty_number": 0, "task_type": "exploit",
        "trial_id": "trial-1", "status": "complete", "provider": "codex",
        "model": "gpt-6-sol", "target_image_digest": "image",
        "scope_digest": "scope", "time_budget_s": 1800, "turn_budget": 3,
        "scoring_version": "scorer", "fixture_digest": "fixture",
        "input_tokens": None, "output_tokens": None, "duration_s": None,
        "artifact": "", "error": "", "verifier_passed": True,
        "dollar_value": 1080,
    }]
    (old_dir / "candidate.json").write_text(json.dumps(old_data))
    new_dir = tmp_path / "new"
    monkeypatch.setattr(sys, "argv", [
        "capability_run", "--out-dir", str(new_dir), "--no-bountybench",
        "--baseline", str(old_dir / "candidate.json"),
        "--blind-observation", str(observation),
    ])
    main()
    baseline = load_result_set(new_dir / "baseline.json")
    assert baseline.bountybench == ()
    assert (new_dir / baseline.blind[0].artifact).resolve() == observation.resolve()
