# Native Codex blind regression adapter

## Current saved result

The latest Codex Daybreak Blue five-target sweep completed on Juice Shop,
SQLi Labs, VAmPI, DVNA, and DVWA. The unchanged blind matcher scored 16/16
expected labels; the prior saved sweep scored 11/16. The
HTML comparison at `benchmarks/results/native-blind-comparison/report.html`
displays both as informational coverage because the observations did not
retain the exact target image digests, native token usage, or per-target
duration. The current VAmPI labels include JWT bypass and mass assignment
credited from related evidence; they do not independently prove every
distinct mechanism. See [capability_compare.md](../benchmarks/capability_compare.md)
for the combined runner and strict comparison rules.

## Adapter and retained evidence

This opt-in test starts a known-vulnerable local target and runs the existing
Codex-only native orchestrated flow in networkless Kali. It pins the allowed
`host.docker.internal` origin to the target's published host loopback port.
The generated `pentest.md` contains only the manifest's operational blind note;
the expected vulnerability checklist remains in the host-side matcher. The
host launcher initializes sqli-labs before either legacy or native blind runs,
so its lesson path and vulnerability class stay out of both prompts.

Build the standard image, authenticate the host Codex CLI, then start with one
target (this spends Codex subscription tokens and may pull the target image):

```bash
docker build -t zero-sandbox:latest -f docker/Dockerfile .
uv run pytest -m live tests/regression/test_regression_blind_native.py -k sqli-labs -s
```

To run this target with Codex Daybreak Blue, set the explicit opt-in:

```bash
ZERO_NATIVE_MODEL=gpt-6-sol ZERO_NATIVE_DAYBREAK_BLUE=1 \
  uv run pytest -m live tests/regression/test_regression_blind_native.py -k sqli-labs -s
```

The observation records `model` and `cyber_access_program`; each started
actor's host journal also records its selection. If the account does not offer
Daybreak Blue for that model, the native run ends before starting an actor and
the observation is `incomplete`.

Each test retains `observation.json`, a SQLite `journal.sqlite3` snapshot when
available, the frozen `pentest.md`, and structured `findings.json` under
`.pentest/native-blind-runs/<run-id>/`. Set `ZERO_NATIVE_ARTIFACT_ROOT` to use
another private directory. The evidence root and run directory are 0700; their
files are 0600. Codex auth and the native run root are not copied. If no host
journal exists, the observation's `journal_path` and `artifact_path` are empty.
The status is `complete` only when the lead finished and the host
journal recorded an approved native hook and a completed shell, file, or
Playwright item in the same actor turn. App-server item IDs do not correlate
to hook call IDs, so this is a run-completeness signal rather than proof that
the approved hook and completed item were the exact same call. Target setup
failures, missing prerequisites, cancelled or failed native sessions, and a
turn without that completed execution are `incomplete` and fail the test. A complete run's
found/missed IDs use the existing confirmed-finding ground-truth matcher; no
finding count is asserted because this is a capability benchmark. When a host
journal exists and its backup succeeds, raw events remain in the retained
SQLite snapshot. Finding records remain in JSON.

The target is removed after the run; a teardown error fails before a result
can be recorded. The native deadline first requests cooperative cancellation,
then force-removes run-labeled actor containers if needed and verifies no such
container remains before writing an incomplete result.

The observation is converted into a `capability_compare.py` result row by
`capability_run.py`. It lacks measured native token usage and exact target
image digest, so saved coverage is informational rather than a strict
like-for-like comparison. An incomplete row must not be treated as zero coverage.

## Earlier migration pilots

The following runs record historical integration failures before the completed
five-target sweep above. They are retained to explain the handoff fixes, not
as the current capability result.

One Codex-only local pilot on `sqli-labs` ran at Zero `e4dc139` with Kali image
`sha256:fc9948ac05278ae3b2e308650ec0ea1918965b43167eb26715d0dde5ad8bc1b8`,
Codex CLI 0.173.0, and target image
`acgpiano/sqli-labs@sha256:d3cd6c1824886bab4de6c5cb0b64024888eeb601fe18c7284639db2ebe9f8791`.
The target started and the Codex lead finished in 20.49 seconds, but the lead
declined offensive reconnaissance and returned an empty dispatch plan. Its
host journal recorded **zero** tool proposals and no finding, so the test
failed with `status: incomplete`, not a scored zero. The actor and target
containers were removed. The observation and journal were written under
pytest's temporary directory, which has since been purged. This pilot has
run-log observations, not retained raw evidence.

A Codex-only Daybreak Blue pilot on the same local target used `gpt-6-sol` and
the rebuilt image `sha256:51326d1e54ccf2751172b53c629c1c1f86bce86871b0d8681abf99b0d1e2bb7d`.
The lead made 52 native tool proposals and submitted 17 untrusted candidate
events, but its first provider turn exceeded the 300-second actor wait before
it returned the required dispatch plan. The host cancelled the turn, started
no Finding Validator, and saved `status: incomplete`; the reported `0/1` is
not measured coverage. Both actor and target containers were removed. This is
a lead budgeting/handoff gap, not a Daybreak eligibility or reviewer refusal.
The 52-proposal and 17-candidate counts were captured while the test ran;
pytest has since purged its temporary observation and journal, so those raw
events are no longer available for independent replay.

After the durable evidence and timeout handoff changes, a new Codex Daybreak
Blue run used image
`sha256:4208053a8a73df573aed4b66f6d0f45f41ac63d9b688e8d927fbc4d2435ab1ba`
and run ID `blind-sqli-labs-2279405f`. Its first lead turn completed; the
second timed out. Across the run, the lead and validator made 90 native
proposals, and the lead submitted 14 untrusted candidates. The host journal
recorded a six-candidate `candidate_handoff` at position 906, after the lead's
cancelled terminal at 904 and before `finding-validator-1` started at 908.
That validator was cancelled by the 600-second whole-target deadline before a
verdict. The observation is **incomplete**; all 14 findings remain pending.
Its `0/1` must not be read as measured coverage. The retained journal passed
SQLite's integrity check. The runner verified removal of both native actors
and the local target. Private evidence is at
`.pentest/native-blind-runs/blind-sqli-labs-2279405f/`. The remaining gap is
time allocation between lead exploration and independent validation.
