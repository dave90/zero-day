# Zero architecture

This document describes the native Codex execution path. The opt-in `swarm`
mode uses a host-owned board and isolated native actors.

## Entry points

- `src/zero/cli.py`: `zero run` prepares a `NativeRunSettings` value and calls `run_native_codex`. `zero init` scaffolds a scope file and finding directories.
- `ui/server/zero_web/app.py`: Studio validates a run request, requires pinned routes, checks Codex and Docker, and creates a native session.
- `ui/server/zero_web/sessions.py`: one worker process per Studio session; it launches `zero_web.native_worker`, consumes versioned IPC, mirrors the journal, and verifies actor cleanup before sealing artifacts.
- `src/zero/runtime/native_cli.py`: shared host setup for CLI and Studio. It freezes the scope, pins routes, starts the Command Validator connection and actor manager, and chooses the single, orchestrated, or Swarm flow.

Only Codex is supported. Mode `c` remains the default and dispatches pentesters from a lead plan; mode `a` has one investigator. Opt-in mode `swarm` inventories app surfaces, requires independent plan review and exact operator approval, then assigns bounded tasks to concurrent worker orchestrators. Workers may dispatch Pentester children. Independent Task Reviewers decide task closure; Finding Validators decide candidate verdicts. Studio preserves historical Ralph and Swarm artifacts in sealed history but cannot resume them as native Swarm state.

## Host and container boundary

The host owns the frozen scope, Command Validator, actor manager, SQLite runtime journal, candidate selection, finding projection, and Studio service. Each native actor runs its own Codex app server and tools in a private Kali container. The engagement directory is never mounted into those containers. A run stages a read only `pentest.md` snapshot, a private writable work directory, and a separate evidence directory. Actor identities, session IDs, turn limits, and result provenance are assigned by the host.

`src/zero/container/native_layout.py` builds and verifies the mount layout. `src/zero/runtime/native_codex_supervisor.py` launches actor containers and connects their stdio workers. `src/zero/runtime/native_actor_manager.py` controls concurrency and lifecycle. `src/zero/runtime/native_worker.py` emits ordered runtime events over the supervised channel. `src/zero/runtime/stdio_collector.py` commits them to `RuntimeJournal` before acknowledgement. Container process output is an observation, never a host verdict.

The host does not run a pending native tool action if Docker startup fails. The runtime closes its owned actors and reports incomplete cleanup as a failure. A Studio session remains in `stopping` until Docker cleanup and artifact recovery can be verified.

## Scope, routes, and review

`pentest.md` contains exactly one fenced `zero-scope` JSON block. Version 1 names allowed and excluded origins. Version 2 names slash terminated path prefixes under explicit origins. `src/zero/runtime/frozen_scope.py` parses and snapshots the file before any actor starts; edits during a run apply only to a later run. Every allowed origin needs a host pinned `ORIGIN=IP:PORT` route. The pinned target and Codex provider routes are separate.

Actor containers have no direct network route. `src/zero/container/native_egress.py` handles target and provider traffic through a host gateway. The gateway checks the frozen origin and path policy and inspects HTTPS target requests. This is the hard network boundary; prompts and candidate text do not expand it.

`src/zero/runtime/codex_review_setup.py` installs the native action review hook. `src/zero/runtime/command_review.py` classifies each proposed native action using the frozen scope and an independent host Codex Command Validator. Allowed actions proceed, excluded actions stop, and ambiguous actions require an operator decision. The review decision and untrusted tool observation are separate journal events. `src/zero/runtime/native_codex_auth.py` stages the selected Codex login for actor and reviewer sessions.

The review treats an allowed-origin equality check in browser route-guard code or an origin-only Python `removeprefix` operation as data, while still checking actual request URLs. Playwright stays on actor-local stdio through a browser proxy. Its read-only `browser_inspect_click` tool reports a unique HTTP link or native form destination and a selector for the observed element. The agent passes that selector as `target` and the exact `destination_url` to `browser_click`; the hook checks the URL against frozen scope and the proxy rechecks both selector and destination before forwarding the click. A changed destination or opaque element reference is refused for this path; a missing, nonunique, or non-HTTP destination such as a `javascript:` link still requires operator review. Page JavaScript may intercept an otherwise native click, so the proxy is not a network scope boundary; the host gateway checks actual requests. Studio shows operator requests in Approvals and offers a five-minute decision window; unanswered actions are denied and recorded as operator review timeouts. Finding submissions send metadata to the host: their claimed endpoint is checked against scope, while URLs quoted in evidence are not treated as network requests. Redirect-following clients must constrain redirects or make a separate request after inspecting the response.

Codex hook crashes and timeouts are fail-open by explicit operator choice. This
limits the guarantee provided by action review; the separate host scope gateway
continues to enforce pinned network destinations.

## Investigation and findings

`src/zero/runtime/native_single_flow.py` runs mode `a`; `native_orchestrated_flow.py` runs mode `c`. The lead chooses bounded pentester tasks. Pentesters submit candidate claims through the native MCP handoff. `candidate_submission.py` journals those claims; a claim is not a finding verdict. `native_candidate_selection.py` allocates the finite validator budget across sources, routes, and categories. It is only a scheduling hint; the candidate's stated severity or CWE never confirms it.

`native_validation_flow.py` gives each selected candidate to an independent Finding Validator. `finding_projector.py` maps the original claim, validator rationale, and verdict into the host finding store. Verdicts are `confirmed`, `rejected`, or `pending`. A timed out pentester can still contribute host sealed candidates that were submitted before its cutoff. The orchestrated flow can finish with a warning when another independent pentester completed and remaining peers timed out; it retains validated results and records the warning.

`native_swarm_board.py` owns the surface inventory, app area epics, task leases, evidence dossiers, review history, and revision approvals. Every transition is a host journal event. The board writes state deltas between periodic full checkpoints, with a 16 MiB decoded state bound; replay accepts earlier full snapshot events. `native_swarm_flow.py` runs the lead, workers, Pentester children, planning reviewers, Task Reviewers, and Finding Validators in isolated native actors. The scheduler refills a free worker slot after each completed task, subject to closed dependencies, nonoverlapping surfaces, and actor limits. The lead maps newly discovered surfaces to new tasks in an existing app area when the approved goal and criteria stay intact. Material plan changes return to the operator. A task cannot close from a worker claim alone, and an epic remains open while discovered surfaces have no mapped task.

Every Swarm task must cover at least one inventory surface or unexplored gap in its own app area. The host rejects an invalid lead proposal, records the reason on the board, and asks the lead for a revision. Planning stops after five attempts if no valid plan is produced; only valid plans reach independent review and operator approval.

An interrupted Swarm run resumes through `zero resume --journal PATH` or Studio's **Resume run** action. The original journal and frozen scope are reused, while resumed actors receive a fresh run root and new identities. The host verifies run labeled Docker cleanup before resuming. Task attempts and the global actor and finding validation budgets carry across crash restarts. When a Studio Swarm run ends with an incomplete approved board, a conversation follow-up or **Resume run** continues that session and approved plan. This explicit continuation journals a fresh bounded attempt window for unfinished tasks while retaining their earlier attempts and evidence. A historical incomplete board can be selected and resumed once the current session has ended and its native actors are clean; the engagement then points to the resumed session.

After a completed goal, CLI `--interactive` or a Studio conversation follow-up starts a new native run. `native_continuation.py` carries bounded prior journal context; finding contents are not inserted into the prompt. Studio selects files attributed to the prior source run and stages copies outside the engagement directory. The actor sees those copies through a read-only mount and can call `zero_findings.list_prior_findings` and `zero_findings.read_prior_finding` to fetch only the files it needs. A question about recorded findings takes a single native readout turn whose Command Validator permits only those two read tools. An explicit retest request uses the configured investigation flow. The new run freezes and checks its own scope. Studio keeps the new session in the same conversation. A resumed Swarm run retains its inherited context in the host manifest. Studio seals each resume generation to a separate history directory so a later generation cannot change a previously sealed snapshot. Recovery checks the exact current generation's recorded path and directory before accepting a seal. The artifact API accepts only a generation path recorded for that exact session, and Studio uses the selected generation for both file browsing and report download. Finding artifacts are attributed by source run ID so files left in the engagement work directory do not appear as a new session's results. The native journal supplies Studio's Audit view; its task board projection retains the latest 200 transitions and labels that limit.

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

See [CLI.md](CLI.md) for operator commands.
