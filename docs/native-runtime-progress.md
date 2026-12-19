# Native runtime refactor work record

**Date:** 2026-12-19. **Branch:** `refactor`. **Starting revision:** `adf1aa7`.
This records work against the local `refactor.md` proposal, not release approval.
The operator accepted Codex's hook crash/timeout behavior and the same login-file
trust model as direct Codex use; those are explicit changes to the proposal's
release criteria. CLI and Studio still use the existing execution path while
native review, scope networking, and runtime integration are unfinished.

## Completed, reviewable slices

| Slice | Isolated worker revision | Integrated revision | Check |
| --- | --- | --- | --- |
| Frozen exact-origin scope parser and host-owned snapshot | `codex/refactor-scope` `9d85c55` | `29f21c2` | 30 focused unit tests; independent source review |
| Versioned host/runtime messages and replay-safe SQLite journal | `codex/refactor-protocol` `88c14d7` | `5254827` | 10 focused unit tests; independent source review |
| Codex app-server hook probes and failing release evidence | `codex/refactor-boundary` `3d5c4e1` | `ab582ab` | 3 denial passes, 7 fail-open release-gate failures, MCP allow control pass; independent source review |
| Stop on Docker startup failure in CLI and Studio | Current branch | `7d70678`, `fa76088` | Core/Studio regression tests; independent review of `ab582ab..fa76088` passed after a Studio error-display fix |
| Offline BountyBench and blind-target comparison report | `codex/refactor-scope` `9c643f5` | `33b7029` | 11 focused unit tests and a saved-fixture HTML smoke run; independent source review |
| Real-Docker startup-failure regression | Current branch | `7dac723` | Actual Kali image rejects startup; no agent turn begins |
| Codex app-server `AgentSession` adapter | `codex/refactor-appserver` `2ca2aef` | `d920809`..`d723442` | Scripted actor/turn/tool/cancel tests; Codex-only text turns on host and in Kali. Real turns now work without an adapter opt-in flag; threads remain read-only. |
| Isolated native scope, evidence mounts, and host stdio journal | `codex/refactor-layout` `3f4f6ab` | `37bc864`..`5815f72` | Independent review passed; 10 focused unit and 3 Docker boundary/collector checks passed on the candidate image. These are candidate components, not the production launcher. |
| Kali Codex + Playwright MCP candidate | `codex/refactor-browser` `3505ce5` | `d4f7adc`, `70f069d` | Independent review passed; 3 Docker checks exercise JavaScript, screenshot, download, trace, cookie persistence, and actor profile separation. |
| Codex OS-boundary feasibility | `codex/refactor-enforcement` `20f4b2e` | `48b5627`..`4901f21` | Independent review passed as a probe. Static Codex bypasses a missing preload guard; Landlock is unavailable on this Docker kernel. No OS guard was installed. |

## Release gates

| Proposal requirement | Current evidence | Status |
| --- | --- | --- |
| Container startup never falls back to host | Current runtime stops on Docker failure; CLI, Studio, and real-Docker regressions pass. Explicit `--no-container` still selects the legacy host path. | Partial |
| Native actions execute in Kali after independent review | Codex app-server 0.173.0 stops shell, `apply_patch`, and local MCP actions on explicit hook denial. Hook crash/timeout allows them; the operator accepted this risk. A real normal-path Command Validator hook is being built. The adapter's Kali smoke is text-only/read-only. | Partial; no native action path wired |
| Frozen scope and network exclusions | Exact-origin parser and private snapshot are unit-tested. The snapshot stays read-only under `/work/pentest.md` in a Kali Docker probe; the host audit directory is not mounted. No hard scoped egress is installed yet. | Partial |
| Headless browser and actor isolation | Rebuilt Kali has pinned Codex, Playwright MCP, and Chromium. MCP JavaScript, screenshot, download, trace and actor-cookie tests pass. The same-UID shell could still read another actor's profile in a shared mount. | Partial |
| Host audit/findings and credential model | The host journal accepts only ordered runtime observations; Docker stdio persists before ack. A different UID cannot forge the coordinator stdout in a synthetic probe; the same UID can. The operator accepted Codex's existing login-file trust model. No production supervisor or finding projection is wired yet. | Partial |
| Cancellation, recovery, modes, capability parity | Adapter cancellation and journal replay/cancellation have scripted tests. CLI and Studio still use the old path; Swarm, Ralph and native findings have not migrated. | Unverified |
| Both provider configurations | This machine has no Claude Code CLI. Live validation used Codex only as requested. Claude support in the proposal is not verified. | Unverified |

The rebuilt `zero-sandbox:latest` image for the default-enabled Codex adapter
smoke is `sha256:47165edc5859277dae4be8eef689f18c72a7fd1fb7d50b18b63dbbaf5fa1aef0`
(linux/arm64). The earlier checks used
`sha256:ffdd33ebc3e284c41c7e06b1faaf1847775f3b656c1cf91a843bcb26e8c2d15b`.
No real BountyBench or blind-target baseline/candidate result sets have been
saved in the comparison schema. The fixture pair is synthetic.

## Earlier local verification (before the Kali browser and adapter integration)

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

## Integrated checks on the rebuilt image

- `uv run --no-sync pytest -q`: 818 passed, 41 live tests deselected at `0085fbf`.
- `uv run --no-sync pytest -q` on the six new native Docker checks: 6 passed
  against the integrated standard image tag after the browser-test tag fix.
- Studio backend 65 passed; frontend Vitest 74 passed, production build passed,
  and Playwright UI 17 passed. The UI suite uses scripted fixtures and never
  invokes Claude Code. Screenshots at 1280px, 1920px and the Codex create/run
  dialog were visually inspected without a layout regression.
- Codex-only live checks on the integrated branch: existing backend 2 passed,
  adapter host/Kali text turns 2 passed, normal hook denial for shell/edit/MCP
  3 passed. The Kali turn was rerun after the adapter opt-in was removed and
  used the image-baked source without a host source override.

## Next dependency

Connect the normal Codex hook to a separate Command Validator, enforce the frozen
origin policy at the network boundary, and run a Kali-resident coordinator whose
events and findings are persisted by the host. Then migrate CLI/Studio callers
and the remaining actor types. The accepted hook and credential tradeoffs do not
establish scoped egress, host event integrity, cancellation, or finding parity.
