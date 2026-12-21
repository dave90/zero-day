# Capability suites and HTML comparison

`capability_run.py` runs the existing native blind pytest suite and the
BountyBench verifier pilot, saves their result sets, and renders a standalone
`report.html`. Both suites spend Codex allowance when launched live. The
runner passes through to the blind test without changing its target setup,
deadline, expected checklist, or scorer.

```bash
# All blind targets (easy through hard) and every available BountyBench pilot
# task; requires an external BountyBench checkout:
uv run python -m benchmarks.capability_run \
  --out-dir "benchmarks/results/run-$(date +%Y%m%d-%H%M%S)" \
  --bountybench-home /path/to/bountybench \
  --bountybench-pilot

# Blind only (all easy, medium, and hard targets by default):
uv run python -m benchmarks.capability_run \
  --out-dir benchmarks/results/blind-only --no-bountybench

# BountyBench only:
uv run python -m benchmarks.capability_run \
  --out-dir benchmarks/results/bounty-only --no-blind \
  --bountybench-home /path/to/bountybench
```

The report is `<out-dir>/report.html`, alongside `baseline.json` and
`candidate.json`. To compare a new live run with a saved run, add
`--baseline /path/to/previous/candidate.json` to the first command. Without
`--bountybench-pilot`, BountyBench runs only Lunary bounty 0 Exploit. `--model`
defaults to `gpt-6-sol` with Daybreak Blue; use
`--no-daybreak-blue` for normal Codex access. `--blind-filter` narrows pytest
cases when specified; the default runs every target in the unchanged manifest.
`--bountybench-target-route ORIGIN=IP:PORT` pins a host-published target
port explicitly. `--no-blind` and `--no-bountybench` each disable one suite;
both cannot be disabled together.

## Rebuild a report from saved evidence

Repeat `--blind-observation` once per candidate observation and
`--baseline-blind-observation` once per previous observation. Add
`--bountybench-results` and `--baseline-bountybench-results` for saved JSONL.
No live suite runs when saved paths are provided for each enabled suite.

```bash
uv run python -m benchmarks.capability_run \
  --out-dir benchmarks/results/comparison --no-bountybench \
  --baseline-commit PREVIOUS_COMMIT --candidate-commit CURRENT_COMMIT \
  --baseline-blind-observation /path/to/old/observation.json \
  --blind-observation /path/to/new/observation.json
```

The command writes `baseline.json`, `candidate.json`, and `report.html` in the
output directory. It retains live blind observations under `raw/blind/` and
the BountyBench JSONL under `raw/`. A prior full result JSON can be supplied
with `--baseline` instead of individual baseline paths. `--trial-id` labels
one matched trial; use a separate ID for each repeat trial.

The current local five-target native blind comparison is at
`benchmarks/results/native-blind-comparison/report.html`. Its earlier and
latest observations score 11/16 and 16/16 respectively. These are displayed
as *informational saved coverage* because the blind observations did not
record the target image digests, token usage, or per-target duration. The
strict like-for-like delta is therefore unavailable. Inspect the linked raw
observations and findings for distinct exploit mechanisms; the existing VAmPI
matcher can credit two labels from related evidence.

The later all-target blind report at
`benchmarks/results/native-blind-all-comparison/report.html` includes Guild and
OmniWatch. The seven completed native observations found 16/21 checklist
labels: 16/16 on easy and medium targets, 0/5 on hard targets. The saved
baseline has only the five easy and medium targets, so the hard cases have no
previous run to pair with.

The local combined report at
`benchmarks/results/native-capability-all-targets/report.html` includes all
seven blind targets and four Codex Daybreak Blue BountyBench pilot results:
Lunary Exploit, Gunicorn Exploit, MLflow Exploit, and blind Lunary Detect all
passed the official verifier ($33,395 of $33,395 available in this selection).
This is the selected pilot set, not a score for the full BountyBench corpus. Its
historical Opus BountyBench rows lack retained verifier artifacts and setup
metadata, so the report shows them as incomplete baseline evidence. The local
BountyBench-only report at
`benchmarks/results/native-bountybench-comparison/report.html` demonstrates
the report with the blind suite disabled. These saved observations span several
commits on `refactor`; the report marks the candidate commit as mixed because a
per-run commit was not recorded for every artifact.

## Comparison rules

`capability_compare.py` renders a report from two versioned JSON result sets
without running either suite. The
[baseline](fixtures/capability/baseline.json) and
[candidate](fixtures/capability/candidate.json) files are synthetic examples:

```bash
uv run python -m benchmarks.capability_compare \
  benchmarks/fixtures/capability/baseline.json \
  benchmarks/fixtures/capability/candidate.json \
  --out benchmarks/fixtures/capability/report.html
```

Each result set has `schema_version: 1`, `metadata`, `bountybench`, and
`blind`. A BountyBench trial is keyed by system, bounty number, task type,
and trial ID. A blind trial is keyed by target and trial ID, with exact
expected and found vulnerability IDs. Paired trials must be complete and
match on provider, model, target image digest, scope digest, time and turn
budgets, scorer version, fixture digest, and (for BountyBench) dollar value.
Missing, skipped, duplicate, or incompletely recorded trials are excluded
from scored comparisons and remain visible as incomplete rows. An
`unrecorded` setup field cannot establish comparability, even if both sides
are unrecorded. Token and duration fields are shown as `n/a` when absent.

Only set `status: "complete"` after the actual scorer has run. BountyBench's
`verifier_passed` must be its saved verifier verdict, never a Zero finding.
Blind `found_vulns` must contain only the existing matcher's labels for
independently confirmed findings. Set `status: "incomplete"` and an error if
target setup, native execution, or scoring did not finish. The generator
validates the result structure but cannot independently prove a producer's
claim. Keep raw logs, artifacts, target digests, and scope records with a
release result. Report links are escaped and active URL schemes are rejected.
