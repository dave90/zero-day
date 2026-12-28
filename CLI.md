# Zero CLI

The terminal entry point is `zero run`. It starts a native Codex assessment in Kali and exits when the run finishes. In mode `c`, add `--interactive` to keep the same lead conversation available during work and after each completed goal. Type a message or follow-up goal, or `/exit` to close the session. In single-agent and Swarm modes, each follow-up starts a new run with bounded prior journal context. The new actor can list and read copies of saved finding files through read-only tools as needed. There is no separate legacy or replay execution command.

## Prepare an engagement

From a dedicated engagement directory:

```bash
uv run --project /path/to/zero-day zero init
```

`init` creates `pentest.md` and `.pentest/findings/` without replacing an existing scope file. Replace the example origin in the fenced `zero-scope` block. Version 1 allows whole origins. Version 2 allows slash terminated path prefixes and exclusions. Add goals, credentials, and engagement limits in prose outside the JSON block. The runtime freezes the entire file before the first actor starts.

Every allowed, non excluded origin needs one pinned route. For example:

```bash
uv run --project /path/to/zero-day zero run \
  --goal "Assess authorization and injection within scope" \
  --target-route 'https://app.example:443=203.0.113.10:443'
```

The right side must be a literal IP and port reachable from the host gateway. Repeat `--target-route` for multiple origins. Routes must match the `zero-scope` allow list exactly. The example IP above is documentation only; use your target's authorized dial address.

## Execution settings

| Option | Purpose |
| --- | --- |
| `--execution-mode c` | Orchestrated lead, delegated pentesters, and independent Finding Validators. Default. |
| `--execution-mode a` | One investigator with independent Finding Validators. |
| `--execution-mode swarm` | Opt-in app area plan, concurrent Swarm workers, independent Task Reviewers, and Finding Validators. |
| `--model ID` | Pin a Codex model for all actors and the Command Validator. Omitting it uses the account default. |
| `--daybreak-blue` | Request Daybreak Blue on every turn. Selects `gpt-6-sol` if no model is supplied. |
| `--max-pentesters N` | Maximum delegated pentesters in mode `c`. Default 166. |
| `--max-concurrent N` | Maximum concurrent actor containers. Default 100. |
| `--max-validations N` | Maximum independently validated candidates. Default 334 in mode `c`, 500 in modes `a` and `swarm`. |
| `--lead-timeout SECONDS`, `--pentester-timeout SECONDS`, `--validator-timeout SECONDS` | Optional continuous elapsed-time limits per actor. Omit for no timeout. |
| `--max-workers N`, `--max-children-per-task N`, `--max-task-attempts N` | Swarm worker concurrency, optional delegated Pentester limit, and task retry limit. Defaults 20, no per-task child limit, and 5 respectively. Child limits accept any nonnegative integer; 0 disables children. |
| `--swarm-worker-timeout SECONDS`, `--task-reviewer-timeout SECONDS`, `--plan-reviewer-timeout SECONDS` | Optional elapsed-time limits for Swarm actors. Omit for no timeout. |
| `--startup-timeout SECONDS` | Container startup deadline. Default 60; separate from agent execution time. |
| `--review-timeout SECONDS` | Optional elapsed-time limit per Command Validator review. Omit for no timeout. |
| `--image TAG` | Kali image. Default `zero-sandbox:latest`. |
| `--run-root PATH` | Fresh private host path for this run. Generated automatically when omitted. |
| `--auth-source FILE` | Existing Codex login file. Defaults to `~/.codex/auth.json`. |
| `--interactive` | Mode `c` keeps the same lead available for messages and later goals under the frozen scope. Enter `/exit` to close it. Other modes prompt for a new native run after completion. |

The mode-c orchestrator timer pauses during child/operator waits and between goals. Other agents count continuous elapsed time. Counters do not reset between Codex turns or follow-up goals. The CLI shows elapsed seconds for running actors in a terminal and final durations in redirected output. See [Agent timers](docs/agent-timers.html).

Studio exposes one run-wide specialist budget (default 500) and divides it between pentesters and Finding Validators in mode `c`. The CLI exposes the two limits separately through `--max-pentesters` and `--max-validations`.

Use `uv run zero run --help` for the complete option list. `zero reset` removes `.pentest/` after confirmation; it does not delete `pentest.md` or the private run directory printed by `zero run`.

## Swarm plan and recovery

Start Swarm with `zero run --execution-mode swarm` and the same scope and target route options above. The lead inventories observed surfaces, drafts app area epics and tasks, and receives an independent planning review. The CLI prints the exact plan and any change diff, then waits up to five minutes for `approve`, `revise`, or `abort`. With no response, the host automatically approves that reviewed revision and records `operator-timeout` in the journal. A revision asks for written feedback and returns to the lead. No worker starts until a reviewed revision is approved.

While Swarm runs in an interactive terminal, type `/status` to ask for board progress or enter a message to request a plan or priority edit. Material changes appear at another plan checkpoint before they take effect. The CLI prints journaled board transitions and a final summary of closed, incomplete, and untested tasks. Finding verdicts are reported separately from task coverage.

Read the latest board or one task's dossier and transition history without starting actors:

```bash
uv run --project /path/to/zero-day zero board --journal /path/to/run-id.sqlite3
uv run --project /path/to/zero-day zero board --journal /path/to/run-id.sqlite3 --task read
```

If the host exits before Swarm finishes, use the journal path printed by the original run:

```bash
uv run --project /path/to/zero-day zero resume --journal /path/to/run-id.sqlite3
```

Resume verifies cleanup of run labeled containers, reuses the saved frozen scope and pinned routes, and starts remaining work with fresh actor directories. It never reads edits made later to the engagement's `pentest.md` as an expansion of that run's scope.

`--interactive` is also available with Swarm. After the board completes, enter a new goal to start a separate native run. Enter `/audit` at the prompt to inspect the last 20 committed events or `/exit` to finish. The new run receives bounded historical context and performs its own scope and route checks; it does not reopen the completed board. An interrupted Swarm run retains that context in its resume manifest.

## Review the result

Agent questions print suggested answers when provided and always accept custom
text. For an ambiguous action, enter `yes` to approve, `no` to deny, or written
guidance to decline that proposal and return your instructions to the actor.
Custom replies are limited to 8,000 characters. A revised action passes through
scope and command review again.

The command prints its run ID, frozen scope digest, host SQLite journal path, outcome, actor statuses, and finding verdicts. Candidate evidence is untrusted until an independent Finding Validator confirms it. A completed assessment does not guarantee exhaustive vulnerability discovery. Keep the private run directory and journal if you need to inspect or retain evidence.

Read committed native audit events without starting actors:

```bash
uv run --project /path/to/zero-day zero audit --journal /path/to/run-id.sqlite3
uv run --project /path/to/zero-day zero audit --journal /path/to/run-id.sqlite3 --actor lead --last 20
```

`--kind` filters an exact event kind. The command prints recent matching events as JSON lines in journal order. Studio's **Activity → Audit** view offers search and pagination over the full native journal.

The root test suite is offline by default: `uv run pytest -q`. The blind capability benchmark is opt in and uses the unchanged target and scoring logic in `tests/regression/`. See [README.md](README.md#development-checks).
For an HTML comparison of saved blind and BountyBench results, run
`uv run python -m benchmarks.capability_run --out-dir benchmarks/results/current
--bountybench-home /path/to/bountybench`. See
[benchmarks/capability_compare.md](benchmarks/capability_compare.md) for
`--no-blind`, `--no-bountybench`, and saved-evidence options.
