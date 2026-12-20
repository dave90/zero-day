# Zero architecture

This document describes the active native Codex execution path. The historical host agent loop, tool RPC wrappers, Ralph, and Swarm modules remain in the repository for later work; `zero run` and new Studio sessions do not launch them.

## Entry points

- `src/zero/cli.py`: `zero run` prepares a `NativeRunSettings` value and calls `run_native_codex`. `zero init` scaffolds a scope file and finding directories.
- `ui/server/zero_web/app.py`: Studio validates a run request, requires pinned routes, checks Codex and Docker, and creates a native session.
- `ui/server/zero_web/sessions.py`: one worker process per Studio session; it launches `zero_web.native_worker`, consumes versioned IPC, mirrors the journal, and verifies actor cleanup before sealing artifacts.
- `src/zero/runtime/native_cli.py`: shared host setup for CLI and Studio. It freezes the scope, pins routes, starts the Command Validator connection and actor manager, and chooses the single or orchestrated flow.

Only Codex is supported by this path. Studio and the CLI each create a bounded, one goal run. Mode `c` dispatches pentesters from a lead plan; mode `a` has one investigator. Both use independent Finding Validators. Ralph and Swarm are not selectable. Recorded legacy audit replay is not an execution mode.

## Host and container boundary

The host owns the frozen scope, Command Validator, actor manager, SQLite runtime journal, candidate selection, finding projection, and Studio service. Each native actor runs its own Codex app server and tools in a private Kali container. The engagement directory is never mounted into those containers. A run stages a read only `pentest.md` snapshot, a private writable work directory, and a separate evidence directory. Actor identities, session IDs, turn limits, and result provenance are assigned by the host.

`src/zero/container/native_layout.py` builds and verifies the mount layout. `src/zero/runtime/native_codex_supervisor.py` launches actor containers and connects their stdio workers. `src/zero/runtime/native_actor_manager.py` controls concurrency and lifecycle. `src/zero/runtime/native_worker.py` emits ordered runtime events over the supervised channel. `src/zero/runtime/stdio_collector.py` commits them to `RuntimeJournal` before acknowledgement. Container process output is an observation, never a host verdict.

The host does not run a pending native tool action if Docker startup fails. The runtime closes its owned actors and reports incomplete cleanup as a failure. A Studio session remains in `stopping` until Docker cleanup and artifact recovery can be verified.

## Scope, routes, and review

`pentest.md` contains exactly one fenced `zero-scope` JSON block. Version 1 names allowed and excluded origins. Version 2 names slash terminated path prefixes under explicit origins. `src/zero/orchestrator/frozen_scope.py` parses and snapshots the file before any actor starts; edits during a run apply only to a later run. Every allowed origin needs a host pinned `ORIGIN=IP:PORT` route. The pinned target and Codex provider routes are separate.

Actor containers have no direct network route. `src/zero/container/native_egress.py` handles target and provider traffic through a host gateway. The gateway checks the frozen origin and path policy and inspects HTTPS target requests. This is the hard network boundary; prompts and candidate text do not expand it.

`src/zero/runtime/codex_review_setup.py` installs the native action review hook. `src/zero/runtime/command_review.py` classifies each proposed native action using the frozen scope and an independent host Codex Command Validator. Allowed actions proceed, excluded actions stop, and ambiguous actions require an operator decision. The review decision and untrusted tool observation are separate journal events. `src/zero/runtime/native_codex_auth.py` stages the selected Codex login for actor and reviewer sessions.

## Investigation and findings

`src/zero/runtime/native_single_flow.py` runs mode `a`; `native_orchestrated_flow.py` runs mode `c`. The lead chooses bounded pentester tasks. Pentesters submit candidate claims through the native MCP handoff. `candidate_submission.py` journals those claims; a claim is not a finding verdict. `native_candidate_selection.py` allocates the finite validator budget across sources, routes, and categories. It is only a scheduling hint; the candidate's stated severity or CWE never confirms it.

`native_validation_flow.py` gives each selected candidate to an independent Finding Validator. `finding_projector.py` maps the original claim, validator rationale, and verdict into the host finding store. Verdicts are `confirmed`, `rejected`, or `pending`. A timed out pentester can still contribute host sealed candidates that were submitted before its cutoff. The orchestrated flow can finish with a warning when another independent pentester completed and remaining peers timed out; it retains validated results and records the warning.

The host journal is `src/zero/runtime/journal.py`. Its native messages are versioned in `protocol.py`. Studio projects committed rows through `ui/server/zero_web/native_bridge.py` and mirrors bounded actor files through `native_evidence.py`. The frontend consumes the same session snapshot and event stream as other Studio views.

## Verification

- `uv run pytest -q` runs offline unit and Docker integration checks without a model call.
- `uv run ruff check .` checks Python style.
- `uv run --project ui/server pytest ui/server/tests -q` checks Studio service behavior.
- `npm --prefix ui/web test`, `npm --prefix ui/web run build`, and `npm --prefix ui/web run test:e2e` check the frontend and Chromium journey.
- `tests/regression/test_regression_blind_native.py` runs opt in, token spending Codex capability checks against known vulnerable Docker targets. Its setup, deadline, and scoring logic are separate from the production runtime and were not changed by the entry point cutover.
- `benchmarks/capability_run.py` selects the blind suite and external BountyBench
  verifier pilot, reuses saved evidence when supplied, and renders an HTML
  comparison. BountyBench's native adapter mounts its task brief and target
  codebase read-only into each actor; the external verifier still scores the
  submitted `exploit.sh`.

See [CLI.md](CLI.md) for operator commands and [refactor.md](refactor.md) for the original design record.
