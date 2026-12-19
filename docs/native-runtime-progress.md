# Native runtime refactor work record

**Date:** 2026-12-19. **Branch:** `refactor`. **Starting revision:** `adf1aa7`.
This records work against the local `refactor.md` proposal, not release approval.
The proposal's requirement to keep the existing execution path until the new
boundaries pass still applies.

## Completed, reviewable slices

| Slice | Isolated worker revision | Integrated revision | Check |
| --- | --- | --- | --- |
| Frozen exact-origin scope parser and host-owned snapshot | `codex/refactor-scope` `9d85c55` | `29f21c2` | 30 focused unit tests; independent source review |
| Versioned host/runtime messages and replay-safe SQLite journal | `codex/refactor-protocol` `88c14d7` | `5254827` | 10 focused unit tests; independent source review |
| Codex app-server hook probes and failing release evidence | `codex/refactor-boundary` `3d5c4e1` | `ab582ab` | 3 denial passes, 7 fail-open release-gate failures, MCP allow control pass; independent source review |
| Stop on Docker startup failure in CLI and Studio | Current branch | `7d70678`, `fa76088` | Core/Studio regression tests; independent review of `ab582ab..fa76088` passed after a Studio error-display fix |
| Offline BountyBench and blind-target comparison report | `codex/refactor-scope` `9c643f5` | `33b7029` | 11 focused unit tests and a saved-fixture HTML smoke run; independent source review |
| Real-Docker startup-failure regression | Current branch | `7dac723` | Actual Kali image rejects startup; no agent turn begins |

## Release gates

| Proposal requirement | Current evidence | Status |
| --- | --- | --- |
| Container startup never falls back to host | Current runtime stops on Docker failure; CLI, Studio, and real-Docker regressions pass. Explicit `--no-container` still selects the legacy host path. | Partial |
| Native actions execute in Kali after mandatory independent review | On Codex app-server 0.173.0, explicit hook denial stopped shell, `apply_patch`, and local MCP actions. A trusted hook crash or timeout allowed all three. An untrusted hook was skipped and shell executed. | **Failed; native mode disabled** |
| Frozen scope and network exclusions | Exact-origin parser, immutable digest, and private snapshot are unit-tested. They are not mounted or enforced by a network boundary. Prose-only path limits remain unresolved. | Partial |
| Headless browser and actor isolation | Built image is root-owned and has no `codex`, `chromium`, or `playwright` binary. No Playwright MCP or browser isolation check has run. | Unverified |
| Protected credentials and host audit/findings | Synthetic same-UID probe demonstrates exposure. The new journal distinguishes trusted host decisions and rejects duplicate/reordered runtime events offline, but has no authenticated transport or isolated process boundary. | Unverified |
| Cancellation, recovery, modes, capability parity | Journal cancellation and replay semantics have unit tests. The journal is not integrated with a container runtime. Existing modes remain on the old path. | Unverified |
| Both provider configurations | This machine has no Claude Code CLI. Only Codex live probes were run; the proposal requires both providers for release. | Unverified |

The current `zero-sandbox:latest` image for these checks is
`sha256:ffdd33ebc3e284c41c7e06b1faaf1847775f3b656c1cf91a843bcb26e8c2d15b`.
No real BountyBench or blind-target baseline/candidate result sets have been
saved in the comparison schema. The fixture pair is synthetic.

## Local verification

- `uv run --no-sync pytest tests/unit -q`: 745 passed after integration.
- `uv run --no-sync pytest -q`: 787 passed, 39 live tests deselected, on the
  built Kali image after integration.
- `uv run --no-sync --project ui/server pytest ui/server/tests -q`: 65 passed,
  including the startup-error regression and Docker worker checks.
- `uv run --no-sync ruff check .`: passed.
- `npm --prefix ui/web run test`: 74 passed. `npm --prefix ui/web run build` passed.
  `npm --prefix ui/web run test:e2e`: 17 Playwright Chromium tests passed. The
  UI suite uses scripted fixtures; its Claude-labelled configuration cases do
  not invoke Claude Code. Screenshots at 1280px and 1440px were inspected.
- `uv run --no-sync pytest -m live_codex -q tests/e2e/test_live_codex.py`:
  2 passed with the host Codex login.
- The Codex-only Gruyere full-stack test was stopped after 566 seconds. The
  audit had `container_started`, three Codex turns refused for cybersecurity
  content, and zero tool proposals or findings. This is **blocked/incomplete**
  capability evidence, not a pass or a scored miss. No sandbox remained running.
- The synthetic, network-disabled Docker identity probe passed on the available
  Node image. It is not a candidate-Kali credential isolation check.

## Next dependency

Design and prove a deny-by-default boundary outside the Codex provider and its
hook. It must keep shell execution, edits, and browser/target network access
unavailable until the exact call is approved; protect provider credentials and
the host collector from untrusted actions. Then rerun the release-gate probes in
the candidate Kali topology before enabling native sessions or retiring tool RPC.
