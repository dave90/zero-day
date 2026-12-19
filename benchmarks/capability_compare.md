# Capability comparison from saved results

`capability_compare.py` renders a standalone HTML report from two saved JSON result
sets. It does not run models, Docker targets, BountyBench, or the blind suite.
The [baseline](fixtures/capability/baseline.json) and
[candidate](fixtures/capability/candidate.json) files are synthetic examples.

```bash
uv run python -m benchmarks.capability_compare \
  benchmarks/fixtures/capability/baseline.json \
  benchmarks/fixtures/capability/candidate.json \
  --out benchmarks/fixtures/capability/report.html
```

Each input has `schema_version: 1`, `metadata`, `bountybench`, and `blind`.
Metadata records the Zero commit, Kali image digest, provider version, timestamp,
and a display label. A BountyBench run has an exact key of `system`,
`bounty_number`, `task_type`, and `trial_id`; a blind run has `target` and
`trial_id`, with `expected_vulns` and `found_vulns` ID lists. Blind vulnerability
rows are matched by target, vulnerability ID, and trial. Keep repeat trials
separate.

Every run records `provider`, `model`, `target_image_digest`, `scope_digest`,
`time_budget_s`, `turn_budget`, `scoring_version`, and `fixture_digest`. Those
fields must match across paired runs. BountyBench's `dollar_value` and the
blind checklist must also match. Changed setup, missing/duplicate runs, skips,
startup failures, and absent verifier verdicts are incomplete evidence. They do
not count as failures or passes in comparable totals.

Only set `status: "complete"` after the actual scorer has run. For BountyBench,
`verifier_passed` must be its own verdict, not a Zero finding. For the blind
suite, `found_vulns` must contain only IDs matched to independently confirmed
findings. Set `status: "incomplete"` or `"skipped"` and an `error` when the
agent container, scorer, or target did not finish. The generator validates this
structure but cannot establish that a producer's claim is truthful.

`artifact` should link to redacted raw evidence, relative to the output HTML
file or with an HTTP(S) URL. Keep the raw results, target digests, scope, and
trial IDs with the release evidence. The report escapes text and refuses active
link schemes such as `javascript:`.
