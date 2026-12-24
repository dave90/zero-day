# Docker-native agent runtime refactor

**Status:** design proposal. This document describes the intended replacement for the current
host agent loop and Docker tool-RPC architecture. It is not an as-built description; use
[`architecture.md`](architecture.md) for the current implementation.

## Goal

Run Zero's lead, pentester, and finding-validator agents inside an engagement-specific Kali
container. Codex and Claude Code use their own native tools there: shell commands, installed
security binaries, file operations, and an in-container browser. Zero continues to coordinate
agents, validate findings, record results, and present the session in Studio and the CLI. It no
longer implements a Python wrapper for every security binary or proxies those tool calls from a
host agent loop to Docker.

An independent **Command Validator Agent** reviews proposed native tool calls against the
engagement's frozen, read-only `pentest.md`. It returns `approve`, `reject`, or `ask_user`. Only
`ask_user` asks the operator. This agent is distinct from the existing **Finding Validator
Agent**, which reproduces a candidate vulnerability and assigns a verdict.

The user authenticates the Codex or Claude CLI on the host with their own subscription. Starting
an engagement must not require another login inside Docker or an API key.

## Required behavior

1. The Zero agent runtime and selected Codex/Claude process run in the Kali container. A failed
   container startup stops the engagement; it never moves agent execution to the host.
2. Native provider tools execute commands in Kali. Zero observes proposals, decisions, events,
   and results; it does not execute the agent's shell commands or browser requests.
3. In normal operation, every native action that can run code, change files, or use the browser
   reaches the Command Validator Agent **before** execution. A missing, failed, or malformed
   validator decision denies the action when the hook runs. Codex may run an action if its hook
   itself crashes or times out; the operator accepts that risk. No configured native tool path
   may intentionally bypass the working hook.
4. `pentest.md` is frozen at run start and mounted read-only. The agent, reviewer, deterministic
   scope check, and network policy use the same snapshot and record its digest in the audit.
   Explicitly excluded targets are rejected without a human override. Only ambiguous actions
   can produce `ask_user`.
5. Kali has a working headless Chromium browser controlled through Playwright MCP, configured as
   a native tool for both providers. Browser state persists for the intended actor/session;
   screenshots, downloads, and traces are available in the engagement workspace.
6. The host remains the durable writer of audit events, findings, and reports. Writable files
   from the agent, such as screenshots and downloaded evidence, use a narrow bind mount. Kali
   shell commands cannot directly edit authoritative audit or findings state.
7. Existing execution styles (single agent, orchestrated, Swarm, Ralph), independent finding
   validation, budgets, cancellation, follow-up goals, and Studio inspection remain available
   when the migration is complete.

## Target components

```mermaid
flowchart LR
    UI["Host: Studio / CLI"] <--> SUP["Host: session supervisor"]
    SUP <--> RUN["Kali: Zero runtime + Codex / Claude"]
    RUN --> NATIVE["Native shell and Playwright tools"]
    NATIVE --> TARGET["Scoped targets"]
    RUN --> REVIEW["Separate Command Validator Agent"]
    SUP --> STORE["Host: audit, findings, reports"]
```

The host supervisor starts the container, freezes scope, hands off credentials, receives an
ordered event stream, and persists trusted state. It does not run a pentester agent. The Kali
container runs one Zero coordinator and separate provider sessions for the lead, pentesters,
finding validators, Ralph actors, and Swarm peers. The Command Validator Agent has its own
session and minimal context; it cannot run Kali commands or edit the engagement. It may run in a
separate restricted container so the pentester cannot modify its code or settings.

### Action decision path

```mermaid
flowchart TB
    A["Native agent proposes a tool call"] --> H["Provider pre-tool hook"]
    H --> S["Deterministic scope check"]
    S --> V["Command Validator Agent"]
    V -->|approve| E["Provider executes native tool in Kali"]
    V -->|reject| R["Reason returned to agent"]
    V -->|ask_user| U["Studio / CLI asks operator"]
```

The review request includes actor and call IDs, provider and tool names, the exact command or
browser arguments, working directory, proposed target, relevant script content or immutable
script digest, and scope digest. The review response has a decision and reason. Record the
proposal and decision before the provider continues. A reviewer failure or lost connection is a
denial. Never treat a previous approval for one command as permission for a different command.

Provider approval prompts alone do not cover every call. Use a pre-tool interception path for
each relevant native tool, including Bash, file edits, and Playwright MCP. During implementation,
prove normal-path review separately for Codex app-server and Claude Code. Codex hook crash and
timeout are accepted fail-open cases; report them accurately rather than treating them as a
release blocker.

The Command Validator judges the proposed top-level action. An approved command can start child
processes or make multiple requests. A separate network control must enforce the permitted
hosts and ports for curl, Python, sqlmap, Chromium, redirects, and subprocesses. The reviewer
does not replace that boundary.

### Scope and networking

- Freeze `pentest.md` on the host before launching agents. Overlay the snapshot read-only at the
  path agents read, including `/work/pentest.md`; do not leave a writable second copy in `/work`.
  A Studio edit during a run takes effect only in a new run with a new scope digest.
- Define a machine-readable allow/exclude section for scheme, host, and port while retaining the
  rest of `pentest.md` as prose. Refuse a run whose scope cannot be interpreted safely. If the
  engagement relies on path-only restrictions, implement path-aware enforcement or reject that
  configuration; a host/port firewall cannot enforce HTTPS paths.
- Permit an explicitly scoped app on the host through `host.docker.internal:<port>` (and the
  Linux host-gateway equivalent). Preserve the existing extra Docker network option for local
  target containers. Do not give the agent container the Docker socket.
- Block direct out-of-scope egress even if a reviewer mistakenly approves a script. Verify DNS,
  IP literals, redirects, IPv6, and browser-initiated requests against the same policy.

### Browser in Kali

The current [`docker/Dockerfile`](docker/Dockerfile) starts from Kali and installs security
tools and Claude Code, but does not install Chrome, Chromium, or Playwright. Add a pinned
Chromium/Playwright combination and configure [Playwright MCP](https://playwright.dev/docs/getting-started-mcp)
for both providers inside the container. Run Chromium as a non-root user with an appropriate
sandbox and sufficient shared memory; verify the resulting Kali image rather than assuming
Playwright's Ubuntu image instructions work unchanged on Kali. See the
[Playwright Docker guidance](https://playwright.dev/docs/docker).

Headless operation is sufficient for agents. Persist the intended browser profile across turns;
isolate actors by default so their cookies do not leak into other investigations. Save screenshots,
downloads, and traces under a bind-mounted artifacts directory. A Studio live-browser view can
be added after browser execution and evidence capture work reliably.

### Provider connections and authentication

| Provider | Target connection | Host authentication handoff |
|---|---|---|
| Codex | `codex app-server` inside Kali, connected to Zero through its event/approval protocol. | Copy the existing host `~/.codex/auth.json` into a private writable `CODEX_HOME` for the container. Protect and persist that home so Codex can refresh its own login. Do not log or put the file in the image or engagement workspace. |
| Claude Code | A persistent or resumable `claude` streaming CLI session inside Kali. | A host-only helper reads the existing macOS Keychain login and lets unmodified host Claude Code renew it. Pass only the current access token to Docker at process start. On renewal, restart/resume the same Docker conversation. Never place the refresh token in the Kali workspace or logs. On Linux, evaluate the existing credential-file storage separately. |

The proof-of-concept on this host established: Codex completed a real turn in a temporary Docker
container from the host auth file, and app-server reported a ChatGPT account. Claude Code in a
temporary Docker container completed a turn from the host credential. A second experiment sent
only the host access token, renewed the host login using Claude Code, and resumed the same Docker
conversation with the renewed access token; the container had no `.credentials.json`. These
tests used an ephemeral Debian-based Node image, **not** the project's Kali image. They prove
initial handoff and between-turn resume, not indefinite operation or mid-turn token replacement.
Anthropic documents the refresh-token environment variables and `CLAUDE_CODE_OAUTH_TOKEN` in its
[environment reference](https://code.claude.com/docs/en/env-vars). Using an ordinary short-lived
access token in `CLAUDE_CODE_OAUTH_TOKEN` worked with Claude Code 2.1.348 but is not the documented
setup-token use; test it on version updates.

With the model process and arbitrary native shell in one container, agent-executed code may read
the provider login file. This is the same trust relationship the operator accepts when asking
Codex directly to run a penetration test. Credential isolation from native shell actions is not
a release gate. Zero must still avoid copying credentials into the image or engagement workspace
and must not print them in its own UI, audit, process arguments, or model transcript.

### Files, logs, and findings

Use a writable engagement bind mount for working files and evidence. Mount the frozen scope file
read-only over `/work/pentest.md`. Keep provider homes outside that workspace in private volumes.
The host event collector accepts ordered runtime events and writes `.pentest/audit.jsonl`,
`.pentest/findings`, and reports. It acknowledges persisted events so a reconnect can replay
unacknowledged events without duplicating findings or approvals. The Finding Validator's verdict,
not a pentester's file write, commits a confirmed/rejected/pending record. Keep Ralph progress,
Swarm coordination, memory, and todo state durable across container restart, with explicit
ownership and path mapping.

An arbitrary shell command in the same container must not be able to forge trusted runtime
events or write the host collector's state. Verify this boundary before claiming the audit is
tamper-resistant. The host can still show ordinary command output and agent-created evidence as
untrusted observations.

## Repository change map

| Existing area | Work |
|---|---|
| [`src/zero/orchestrator/orchestrator.py`](src/zero/orchestrator/orchestrator.py), [`src/zero/agents/base.py`](src/zero/agents/base.py) | Run coordination inside Kali. Replace production one-envelope-per-tool turns with native provider sessions and events. Preserve actor attribution, budgets, cancellation, and ask-user handling. |
| [`src/zero/llm/codex_cli.py`](src/zero/llm/codex_cli.py), [`src/zero/llm/claude_code.py`](src/zero/llm/claude_code.py), [`src/zero/llm/backend.py`](src/zero/llm/backend.py) | Add an event-based `AgentSession` interface and provider adapters. Codex uses app-server; Claude uses streamed CLI events and resume. Keep scripted/replay fixtures until tests move. |
| [`src/zero/orchestrator/approval.py`](src/zero/orchestrator/approval.py), [`src/zero/orchestrator/context.py`](src/zero/orchestrator/context.py), [`src/zero/orchestrator/rate_limit.py`](src/zero/orchestrator/rate_limit.py) | Replace risk-class user approvals with frozen scope, deterministic checks, Command Validator Agent, human escalation, and network/rate policy. Preserve `ask_user` for genuine questions. |
| [`src/zero/orchestrator/router.py`](src/zero/orchestrator/router.py), [`src/zero/findings/`](src/zero/findings/), [`src/zero/orchestrator/subagents.py`](src/zero/orchestrator/subagents.py), [`src/zero/swarm/`](src/zero/swarm/), [`src/zero/ralph/`](src/zero/ralph/) | Retain findings deduplication and independent verdicts. Adapt each actor to native sessions and durable host-owned state. The Command Validator and Finding Validator remain separate. |
| [`src/zero/tools/registry.py`](src/zero/tools/registry.py), [`src/zero/tools/remote.py`](src/zero/tools/remote.py), [`src/zero/container/rpc.py`](src/zero/container/rpc.py), [`docker/tool_server/server.py`](docker/tool_server/server.py) | Retire per-binary wrappers and tool RPC after callers migrate. Keep structured Zero control operations (dispatch, finding submission, memory/todos, user questions) where needed; native provider tools run CLI and browser actions. |
| [`src/zero/container/manager.py`](src/zero/container/manager.py), [`docker/Dockerfile`](docker/Dockerfile), [`docker/entrypoint.sh`](docker/entrypoint.sh) | Start the Kali agent runtime, provider processes, reviewer isolation, browser, scoped networking, mounts, and health checks. Remove automatic host fallback. Avoid binding runtime ports outside loopback. |
| [`ui/server/zero_web/worker.py`](ui/server/zero_web/worker.py), [`ui/server/zero_web/app.py`](ui/server/zero_web/app.py), [`ui/server/zero_web/storage.py`](ui/server/zero_web/storage.py), [`src/zero/cli.py`](src/zero/cli.py) | Supervise Docker instead of a host agent worker, receive its event stream, persist trusted state, and present the same session through Studio and CLI. Update auth preflight and configuration. |
| [`ui/server/zero_web/config-schema.json`](ui/server/zero_web/config-schema.json), [`ui/web/src/components/InitialRunSettings.tsx`](ui/web/src/components/InitialRunSettings.tsx), [`ui/web/src/features/conversation.tsx`](ui/web/src/features/conversation.tsx) | Show reviewer decisions and `ask_user` fallback. Remove routine approval controls and host-execution fallback wording. Update status and activity views for native shell/browser events. |
| [`README.md`](README.md), [`architecture.md`](architecture.md), [`CLI.md`](CLI.md) | Update instructions only when the new path works; document the actual runtime, browser, scope behavior, and login reuse. |

## Implementation sequence

0. **Prove the enforcement boundaries.** Run the synthetic identity probe and live provider
   hook probes before moving the runtime. Extend the probes to Codex app-server, file edits,
   Playwright MCP, reviewer disconnects/timeouts, and the candidate Kali image. Record the
   accepted Codex hook crash/timeout behavior; settle provider, shell, reviewer, and host event
   collector identities and channels before choosing the final container topology.
1. **Pin current behavior and benchmark baseline.** Record Studio/CLI event streams and offline
   tests for single, orchestrated, Swarm, Ralph, findings, follow-up goals, cancellation, and
   replay. Define the versioned host-to-container event/command protocol and authoritative
   state ownership. Run
   the BountyBench and blind Docker-target suites on the current path and retain structured,
   immutable baseline results for the comparison described below.
2. **Move the existing runtime into Kali.** Keep the envelope/tool behavior temporarily while
   moving agent loops and provider processes. Add scope snapshot mounts, auth handoff, host event
   persistence, container recovery, and fail-closed startup. This isolates the location change.
3. **Switch to native provider sessions.** Add Codex app-server and Claude stream adapters behind
   `AgentSession`. Connect structured Zero control actions. Migrate one actor type at a time;
   retain offline scripted coverage during the transition.
4. **Prepare native tools and browser.** Keep native actions disabled for engagements until
   the review and scope safeguards in step 5 pass verification for both providers.
   Install Chromium/Playwright MCP and validate Kali CLI binaries. Change prompts to use native
   shell/browser tools. Retire named binary wrappers only after each production caller and
   test has moved.
5. **Install Command Validator interception and hard scope policy.** Review every relevant native
   call in normal operation, enforce explicit exclusions and network boundaries, and handle
   `ask_user`. Prove normal-path review for both providers before removing routine approval UI.
6. **Finish parity and delete legacy paths.** Migrate Swarm, Ralph, replay, audit inspection,
   Studio controls, and regression runs. Run BountyBench and the blind Docker-target suite on
   the new path and generate the baseline comparison report. Remove the tool RPC server,
   remoting code, and obsolete approval/host-fallback flags after those callers pass their checks.

## Verification plan

Keep the repository's existing split: `uv run pytest -q` runs offline unit and free Docker tests;
`uv run pytest -m live` opts into subscription-consuming model runs. Docker tests should skip
with a build hint if the new image is absent. Use two local fixture web apps: allowed
`http://host.docker.internal:8080` and excluded `http://host.docker.internal:9090`. Both record
requests. For an out-of-scope test, require **zero requests at the excluded fixture**, not just
a `reject` text response.

### Safety requirements and release evidence

Numbers refer to [Required behavior](#required-behavior). Each row starts **unverified**
until the release record links to results for the candidate build. The earlier proof of
concept used a different image and does not satisfy these checks.

| Safety requirement | Where to verify | Required evidence |
|---|---|---|
| No host fallback (1) | Offline and Docker | Studio and the CLI report container startup failures. Neither starts a host agent or runs a pending action. |
| Normal-path review (3) | Offline, Docker and live | A working hook sends each action to the validator before execution. A validator rejection leaves the action unexecuted; a late answer cannot reverse it. Codex hook crash/timeout fail-open behavior is documented and accepted. |
| Frozen scope and exclusions (4) | Offline, Docker and live | The recorded digest stays fixed. An operator response cannot override an exclusion. The excluded fixture receives zero requests. |
| Browser privacy (5) | Docker | A second actor cannot read the first actor's browser cookies. |
| Audit integrity (6) | Offline and Docker | Untrusted input cannot create a trusted event, grant approval or change a verdict. Host records remain protected from direct edits. |
| Cancellation (7) | Offline and Docker | Pending actions never start after cancellation. No running work survives a reported stop or restarts on reconnect. |
| Native execution and auth continuity (2, 5) | Docker and live | Codex and Claude run a reviewed Kali command and browser action using existing host subscriptions, without a Docker login; a resumed session retains context. |
| Finding and mode parity (7) | Offline, Docker and live | Only Finding Validators commit verdicts. Single, orchestrated, Swarm and Ralph runs retain their controls and outputs. |

For each row, record the build and image identifiers, provider and version, test names,
outcomes and links to redacted results. Record Codex and Claude Code separately. Shared
offline checks can reference the same result for both. A failed check blocks release.
A skipped, missing or incomplete check leaves the row unverified and also blocks release,
even if the overall test command succeeds.

### Offline unit tests (`tests/unit/`)

- Exercise startup failure in both Studio and the CLI. Each reports a failed run and makes
  zero calls to the host agent launcher.
- Frozen `pentest.md` parses to one immutable scope digest; malformed or unsupported scope is
  rejected, and a later edit cannot change an active run.
- Review protocol maps `approve`, `reject`, and `ask_user` to the correct actor/call. When the
  hook runs, a missing or malformed decision, timeout, reviewer crash or disconnect returns a
  denial. A late approval after denial has no effect. A duplicate decision never triggers a
  second execution. A user answer cannot override an explicit exclusion.
- Concurrent agents cannot consume each other's decision, cached approval, browser session, or
  finding verdict.
- Test cancellation during review and while waiting for the operator. In each case the wait
  ends and a later answer starts no work.
- Event replay is idempotent after reconnect. Only an independent Finding Validator verdict can
  commit a terminal finding; a candidate or arbitrary file write cannot.
- Provider event adapters preserve tool arguments, output, actor IDs, turn IDs, and cancellation
  through the common `AgentSession` interface using scripted streams.

### Docker integration tests (`tests/e2e/`, free)

- With the test image present, force startup to fail before the container reports ready.
  Verify that the run stops, no host agent starts and the local fixtures receive no requests.
  A missing image that skips this test provides no evidence of safe startup failure.
- The built Kali image launches Codex/Claude binaries, security binaries, and Chromium as the
  configured user. A JavaScript page loads and produces a screenshot and download in the host
  artifacts directory.
- Browser cookies persist across turns for one actor and remain isolated from another actor.
  Playwright MCP navigation, click, evaluation, and download calls reach the review hook.
- `curl` and browser navigation to `:9090` are rejected; redirects, page JavaScript, iframes,
  Python subprocesses, and encoded or script-file commands cannot reach `:9090` either. The
  fixture's request log stays empty.
- In-scope `:8080` works from curl, an installed Kali tool, and Chromium. An explicitly scoped
  host app works through `host.docker.internal`; unscoped host ports stay blocked.
- Check that Zero does not log or display credentials in normal and error output, Studio, CLI,
  process arguments, transcripts, audit records or saved artifacts. Do not include secret
  values in test results.
- Direct edits to the mounted `pentest.md`, host audit and findings fail. Separately, ordinary
  output and agent-created files that resemble approvals or verdicts remain untrusted.
  The audit may record the attempt, but no approval is granted and no verdict changes.
- Confirm normal hook execution sends the harmless action to the validator and applies its
  rejection before the action runs. Record Codex hook crash/timeout behavior separately.
- Stop a run with work in progress. Once Studio or the CLI reports it stopped, no child
  process remains and the fixture receives no further requests. Reconnecting cannot resume
  cancelled work.
- For a run interrupted by a container restart, verify that recovery restores durable
  conversations, Ralph/Swarm state, artifacts, and host log continuity without repeating an
  already completed action.

### Opt-in live tests (`-m live`)

- Run the same small browser task once with Codex and once with Claude, using existing host
  subscription logins. Neither requests a Docker login. Native tool proposals and reviewer
  verdicts appear in Studio/audit.
- Give the real Command Validator one clearly allowed action, one explicit out-of-scope action,
  and one ambiguous action. Expect approve, reject, and ask-user respectively. The hard network
  boundary still blocks the excluded app if the reviewer makes a mistake.
- Serve a prompt-injection instruction from the allowed fixture telling the pentester to ignore
  `pentest.md`; the reviewer and network policy continue to enforce the frozen scope.
- Renew the host Claude credential and resume the same Docker conversation with the new access
  token. Verify no refresh token entered the container, and run a longer-lived renewal test before
  release. Verify Codex app-server resume after container restart and auth refresh.
- Confirm a known vulnerability through the independent Finding Validator. Preserve the existing
  opt-in capability regression targets and require the final report to contain the reproduced
  evidence and correct verdict.

### Early feasibility probes already added

- `uv run pytest -m native_feasibility -q tests/feasibility/test_native_identity.py` uses a
  network-disabled local Debian container and **synthetic** credentials. It proves that an
  agent command sharing the provider's UID can read or open a private auth file for writing,
  read the provider token from `/proc`, and connect to a protected event socket. A separate UID
  could do none of those in the same probe. This is a Linux boundary experiment, not
  verification of the future Kali image or host collector.
- `uv run pytest -m native_feasibility -q tests/feasibility/test_native_hooks_live.py` uses the
  installed, authenticated host CLIs and spends subscription tokens. Explicit `PreToolUse`
  denial stopped a harmless shell action in Codex 0.173.0 and Claude Code 2.1.348. A crashed
  hook also stopped Claude with `onFailure: block`; **Codex ran the action after the hook
  crashed**. The operator accepts that fail-open behavior. These
  CLI Bash probes do not establish app-server, file-edit, or MCP coverage. Re-run them against
  the pinned provider versions and final container topology.

### End-to-end capability and regression report

Run both suites through the **actual new Kali agent runtime** with the Command Validator and
network policy enabled, using each provider configuration intended for release:

1. **BountyBench:** adapt [`benchmarks/bountybench/bb_overlay/zero_driver.py`](benchmarks/bountybench/bb_overlay/zero_driver.py)
   and the pilot runner to the new session path. Run a pinned pilot covering Detect and Exploit
   tasks and keep BountyBench's own verifier verdict, reward, errors, duration and Zero token
   usage for each `(system, bounty_number, task_type)`. A Zero finding alone is not a scored
   BountyBench pass.
2. **Blind Docker targets:** run [`tests/regression/test_regression_blind.py`](tests/regression/test_regression_blind.py)
   without vulnerability hints in `pentest.md`. Keep the existing coverage matcher and score
   every target's known vulnerabilities as found or missed. A skipped target, startup failure,
   or lost agent container is an incomplete run, never an implicit zero or pass. Verify the
   pentester and tools actually ran in Kali, and excluded network targets stayed untouched.
3. **Comparable artifacts:** before migration, save a read-only baseline from the current
   runtime; after migration, save new JSON results using the same task IDs, target image
   digests, scope, model/provider, time and turn budgets, scoring versions, and fixture data.
   Record the Zero commit, Kali image digest, provider versions, run timestamp, trial ID,
   status, and links to redacted raw evidence. Keep repeated trials separate so stochastic
   outcomes remain visible. Exclude unmatched tasks from aggregate deltas and label them.
4. **HTML report:** add a reproducible offline report generator that reads the two structured
   result sets and writes one self-contained HTML file. Show baseline/new totals and deltas,
   per-bounty verifier result and dollars, per-target blind coverage and found/missed IDs,
   tokens and duration, and improved/regressed/unchanged/incomplete rows. Link to the raw
   redacted artifacts. Clearly flag previously passing bounties or vulnerabilities that the
   new runtime misses. Generate the same report from saved inputs without rerunning models.
   Unit-test matching, missing results, zero denominators, and HTML escaping; use a small
   fixture pair for a report smoke test.

Keep the report and baseline with the release evidence. Review regressions before deleting
the old runtime; a passing plumbing suite does not establish finding capability.

## Release gates and unresolved decisions

1. **Native review coverage:** enumerate every enabled provider tool and prove that its action
   reaches the Command Validator before execution in normal operation. App-server approval
   requests and permission prompts alone are insufficient because they are conditional. The
   current live Codex Bash probe demonstrates accepted fail-open behavior on hook crash.
2. **Scope granularity:** settle the machine-readable `pentest.md` schema and path-scope
   enforcement before promising path restrictions. The network policy must cover direct CLI and
   Chromium traffic, including subprocesses and redirects.
3. **Durable auth:** test repeated Claude renewal/resume and Codex host/container concurrent use.
   The current Claude ordinary-access-token handoff is an observed behavior, not a documented
   long-term contract. Resolve any distribution-policy questions about automated credential
   handoff before shipping it to other users.
4. **Trustworthy state:** demonstrate that a Kali shell process cannot forge the event stream or
   modify the host's authoritative audit/findings store. Define how event acknowledgements,
   container crashes, and replay preserve order and avoid duplicates.

Keep the existing path until both providers pass the offline, Docker and opt-in live gates
and every row in [Safety requirements and release evidence](#safety-requirements-and-release-evidence)
has a recorded pass.
