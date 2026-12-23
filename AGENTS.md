# AGENTS.md

Repository guidance for **Zero**. This file is for contributors; `pentest.md` is the
per-engagement scope and credentials file read by a running assessment.

Read [architecture.md](architecture.md) and [README.md](README.md) before changing the
runtime. The execution path is native Codex in Kali. Modes `a`, `c`, and opt-in
`swarm` use native actors and host-owned journals.

## Commands

Always use `uv run` for repository Python commands; bare `python -m pytest` does not
import the project reliably.

```bash
uv sync
uv run pytest -q                         # offline unit + Docker checks; no model tokens
uv run pytest tests/unit -q              # offline only
uv run ruff check .
uv build

docker build -t zero-sandbox:latest -f docker/Dockerfile .
uv run zero init
uv run zero run --goal '...' --target-route 'http://app.test:8080=127.0.0.1:8080'

# Token-spending native blind capability run, Codex only:
ZERO_NATIVE_MODEL=gpt-6-sol ZERO_NATIVE_DAYBREAK_BLUE=1 \
  uv run pytest -m live tests/regression/test_regression_blind_native.py \
    --regression-backend codex -s -q

# Run selected capability suites and render saved results as HTML:
uv run python -m benchmarks.capability_run --out-dir benchmarks/results/latest \
  --no-bountybench
```

`--no-bountybench` runs only the blind suite. `--no-blind` runs only BountyBench;
pass `--bountybench-home` for its external checkout. The runner can reuse saved
observations and verifier JSONL to regenerate the report without models. See
[benchmarks/capability_compare.md](benchmarks/capability_compare.md).

## Test boundaries

- `tests/unit/` is offline. Native flows use scripted Codex sessions and host journals.
- `tests/e2e/` checks Docker tools and native isolation. Live tests have the `live`
  marker and are excluded by default.
- `tests/regression/test_regression_blind_native.py` is the unchanged blind engine and
  scorer. It starts known-vulnerable Docker targets, runs Codex, and scores only
  independently confirmed findings. Keep its target setup, deadline, and matching
  logic separate from production fixes.
- BountyBench lives under `benchmarks/bountybench/`. Its own verifier, not a Zero
  finding, determines a pass. It requires an external BountyBench checkout and a
  host-published target route.
- Studio server tests: `uv run --project ui/server pytest ui/server/tests -q`.
  Frontend tests and build: `cd ui/web && npm test && npm run build`.
  Browser tests: `cd ui/web && npm run test:e2e`.

## Active architecture

The host coordinates runs and owns trusted state; each Codex lead, pentester, and
Finding Validator runs in its own networkless Kali container. The host scope gateway
forwards only pinned target and provider origins. A separate Command Validator
reviews native shell, file, and browser actions against a frozen `zero-scope` block
in `pentest.md`. Only ambiguous actions ask the operator. A hook crash or timeout
is fail-open by the operator's explicit choice; normal hook decisions still pass
through review.

`zero run` in `src/zero/cli.py` calls `run_native_codex` in
`src/zero/runtime/native_cli.py`. Studio's `ui/server/zero_web/native_worker.py`
calls the same function. Execution mode `a` is one investigator with independent
validators; mode `c` is a lead that dispatches bounded pentesters and independent
validators. Mode `swarm` adds an operator-approved app-area task board, concurrent
worker orchestrators, independent Task Reviewers, and resumable host journal. All modes
use native Codex. `--daybreak-blue --model gpt-6-sol` selects
Daybreak Blue for every Codex actor and the Command Validator.

The native actor manager (`src/zero/runtime/native_actor_manager.py`) gives each
actor a separate `/work` and `/evidence`; the frozen scope mounts read-only at
`/work/pentest.md`. The supervisor (`native_codex_supervisor.py`) mounts optional
BountyBench `/inputs` and `/app/codebase` read-only. Candidate claims are untrusted
journal events. `native_candidate_selection.py` schedules a bounded validator
budget; only a distinct Finding Validator verdict promotes a claim to the host
findings store. The SQLite host journal is append-only. Studio projects saved
journal events and findings into its conversation and inspector.

## Code map

| Path | Purpose |
| --- | --- |
| `src/zero/cli.py` | Native `run`, `resume`, `audit`, `init`, and `reset` CLI commands. |
| `src/zero/runtime/native_cli.py` | Native run preflight, scope and route pinning, actor setup. |
| `src/zero/runtime/native_continuation.py` | Bounded context for a new goal after a completed run. |
| `src/zero/runtime/native_orchestrated_flow.py` | Lead dispatch, pentester turns, finding validation. |
| `src/zero/runtime/native_single_flow.py` | Single investigator mode. |
| `src/zero/runtime/native_swarm_board.py` | Host-owned task board with journaled deltas and checkpoints. |
| `src/zero/runtime/native_swarm_flow.py` | Native Swarm planning, workers, and independent reviews. |
| `src/zero/runtime/native_codex_supervisor.py` | Kali actor process, mounts, hook, and cleanup. |
| `src/zero/runtime/command_review.py` | Command Validator decisions. |
| `src/zero/container/native_egress.py` | Host target and provider gateway. |
| `src/zero/runtime/journal.py` | Durable event journal. |
| `ui/server/zero_web/native_worker.py` | Studio's native run worker. |
| `benchmarks/capability_run.py` | Select suites, retain result sets, render HTML comparison. |
| `benchmarks/bountybench/` | Native Codex BountyBench overlay and verifier pilot. |

## Contributor rules

- Match surrounding naming and comment density. Explain *why* at boundaries.
- A failed background actor or validator must surface an error in the journal and UI;
  it must not crash the session or silently become a scored miss.
- New host file access and mounts need an explicit scope and provenance check. A
  prompt or a candidate's text cannot expand frozen network scope.
- Keep actor execution in the native container path. The removed host agent loop
  and tool RPC protocol are not runtime APIs.
- The sandbox image bakes in worker code and binaries. Rebuild it when those change.
- Do not hand-edit `uv.lock`; use `uv lock` or `uv sync`.
