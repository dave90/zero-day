# Zero Studio

Studio is Zero's local browser interface. A Starlette service stores attacks and session events in SQLite; a React frontend shows scope, activity, findings, and saved artifacts. New sessions run native Codex in Kali. See the [main quick start](../README.md#quick-start) and [CLI guide](../CLI.md).

## Install and launch

From the repository root:

```bash
uv sync --project ui/server
npm --prefix ui/web ci
docker build -t zero-sandbox:latest -f docker/Dockerfile .
npm --prefix ui/web run build
uv run --project ui/server zero-web
```

Open `http://127.0.0.1:4318`. `zero-web --port 4321 --data-root /path/to/workspace` chooses another loopback port and local data directory. Run one service per data directory. The service checks Codex authentication, Docker, and the selected image before starting an assessment. Opening the page alone makes no model call.

For frontend development, `./ui/dev.sh` starts the service on 4318 and Vite on 4319. On Windows, run `uv run --project ui/server zero-web --dev-origin http://127.0.0.1:4319` and `npm --prefix ui/web run dev -- --port 4319 --strictPort` in separate terminals.

## Create and run an attack

1. Click **New attack**, enter an authorized target and the first goal.
2. Use **Fill from template** or paste `pentest.md` text containing exactly one `zero-scope` block. The builder uses version 2 path rules and requires slash terminated paths. Review the generated scope and credentials before saving.
3. Choose **Orchestrated**, **Single agent**, or **Swarm**, a model, and optional agent timeouts in seconds. The model picker lists each model that your Codex catalog marks as available for **Daybreak Blue**, including newer models as access becomes available. New blank attacks prefer Daybreak Blue with `gpt-6-sol` when supported, then the first supported Daybreak model; otherwise they use the Codex account default. Saved templates and explicit model choices keep their selection. Zero checks Daybreak account access before starting a run.
4. Public targets resolve and pin automatically. Under **Configure → Scope & context → Target connection**, enter a route (`ORIGIN=IP:PORT`) for each allowed origin when using a local app or a specific network endpoint. Routes are saved with the attack and apply to its next run.
5. Click **Create attack and run** or **Only create attack** to save a draft. A failed startup keeps the saved attack so its configuration can be corrected and retried.

Swarm plan prompts display a five-minute countdown. After a successful independent planning review, an unanswered initial plan or later revision is automatically approved by the host after 300 seconds. Approve, request a revision, or abort before the deadline to override the timer. Automatic approvals are journaled as `operator-timeout`; the timer continues if the browser is closed. Cancelling the run closes the prompt without approving it.

Studio leaves all agent timeouts blank by default, meaning no time limit. Each agent displays elapsed seconds. The persistent orchestrator pauses during child waits, operator questions or approvals, and idle time between goals; other agents count continuously. Configure optional limits under **Agent timeouts**; see [Agent timers](../docs/agent-timers.html). Studio allows at most 100 concurrent actor containers and a run-wide specialist budget of 500. Orchestrated mode allocates up to 166 Pentesters and 334 Finding Validators from that budget; these are ceilings, and actors start only when the plan or a candidate needs them. Selecting Swarm shows its agent limits beside the mode choice in New attack and Configure. By default it runs up to 20 worker orchestrators at once and allows up to 5 attempts per task. Each worker launches Pentester children one at a time, with no per-task child limit by default. Leave **Pentester children per task** blank for no per-task limit; an explicit nonnegative value sets a limit, and 0 disables children. The approved plan determines the actual number of tasks and agents. Independent Task Reviewers check completed tasks, and up to 500 Finding Validators can start for candidate findings across the run. Every actor shares the 100-container concurrency limit.

In **Agents**, elapsed seconds come from host-journaled actor start and finish times. A blank timeout displays **No timeout**. Refreshing Studio or sending a follow-up goal does not reset an existing actor’s timer. Native child actors appear under their parent even when the parent has finished. In Swarm, the planning lead can finish while host coordination and worker tasks continue; the lead row labels this state. Pentester and Finding Validator objectives come from their host-issued assignments. Memory and Todos live in the Agents inspector, without duplicate Workspace sections. The Memory tab shows the actor's saved messages, and Todos shows recorded Swarm assignments or the orchestrated dispatch plan and objective. These are journal projections; Codex private context is not exposed. Inspect pending and recorded decisions in **Approvals**, the complete event trail in **Activity**, and saved evidence in **Workspace**. A prominent pending-decision button opens Approvals; ambiguous native actions have a five-minute operator window with a visible countdown. Before a simple HTTP link or form click, the agent can inspect its destination and have it verified against scope without an operator prompt. A `javascript:` link runs page code without a verifiable HTTP destination, so it still asks the operator when the agent clicks it. If unanswered, the host denies that action and records `operator review timed out`; the agent may continue with other steps. Change pinned routes under **Configure → Scope & context**.

Approvals distinguishes the host decision from a matching provider tool observation. A provider completion is reported as such; an approved action without a tool observation is labeled unobserved once its actor turn ends. Approval alone does not establish execution. Provider turn failures include an error message in the journal and Studio when Codex supplies one.

The active session accepts one goal. Follow agent messages in **Conversation**, including Markdown tables; three animated dots appear while work is running and disappear when the session ends. A sent message appears immediately as pending while Studio starts the next run; a failed start restores the draft. Inspect action and plan decisions in **Approvals**, independent verdicts in **Findings**, committed native events in **Activity → Audit**, and the saved scope and evidence in **Workspace**. After a goal completes, a follow-up in the same conversation starts a new native session with bounded prior journal context. A question about recorded findings uses one native lead, which lists and reads saved finding files through read-only tools; their contents are not inserted into the prompt. The Findings tab and Validation inspector show all saved records for the engagement alongside new results, with source labels and download attribution to the original run. An explicit request to test, verify, or investigate a finding uses the configured assessment flow and can dispatch pentesters. The new session freezes its own scope and routes. The service waits for verified actor cleanup before marking it closed. Saved templates copy setup, not conversations or findings. Historical sessions remain readable; the new session form has no legacy runtime choice. Session snapshots retain their per-run finding counts even when the engagement view shows all saved findings.

Conversation counts pending candidates separately from independent verdicts. When an orchestrated goal has unresolved work, its yellow warning shows a brief incomplete-assessment notice; the full assessment remains in the conversation, including for older saved sessions. Findings shows other records with the same endpoint and CWE without treating them as duplicates. A validator score without a CVSS 4.0 vector is **Unscored** in the view and Markdown export, including exports from older saved files; sealed source files are not rewritten. The scope context helper distinguishes advisory freeform notes from the frozen `zero-scope` block enforced by the host gateway.

Studio offers native Swarm as an opt-in run with an operator plan checkpoint, live task board, and resume action. The **Swarm coordination** tab beside **Agents** appears only for native Swarm sessions; it shows the task board, worker messages, and Resume run action for an incomplete board once no other session is active. Worker discovery reports awaiting plan coverage review appear in a collapsible group for each app area, with a count and reporter. Each proposed task must cover a surface or unexplored gap in its app area. If the lead proposes an invalid plan, Studio records the rejection and gives the lead up to five attempts to correct it before the run fails; only valid plans reach the operator checkpoint. The board view keeps the latest 200 transitions in memory and labels that limit; the complete committed transition history remains available in **Activity → Audit**. Each completed or interrupted generation seals its files in a distinct immutable history directory. Recovery verifies the current generation's seal before treating it as preserved. In **Workspace → Runs & snapshots**, select a sealed generation to inspect its files and download its report; while a resumed run is active, the default view shows its live files.

An incomplete Swarm board remains part of its original session. Sending a conversation message after that session ends continues the saved plan and open tasks instead of starting a new plan. The continuation keeps earlier evidence and attempt counts and makes at least five attempts available for each unfinished task by default. **Resume run** offers the same continuation without a message. Choose **Start a new goal** in the composer when a separate question or assessment should use a fresh run. If another session was started, select the earlier board in **Workspace → Runs & snapshots**; it can resume after the current session ends and cleanup succeeds. A completed board still starts a new native run for a follow-up goal.

## Persistence and boundaries

Agent questions always include a text box alongside any suggested answers.
Native action approvals also offer **Send guidance**: this declines the current
action and sends the instructions back to the requesting agent. The approve and
deny buttons remain available. Plan checkpoints retain their revision feedback
box. Custom answers and guidance are limited to 8,000 characters.

Studio binds to loopback, requires a local CSRF token for mutations, and stores attack workspaces under its data root (`ui/.local/` by default). It runs one supervised native worker per active session. The worker projects committed host journal rows to Studio events and mirrors bounded actor files into the attack history. The model's terminal message alone does not certify a finding; only a Finding Validator's host recorded verdict does.

The host freezes `pentest.md` for each run. Actor containers have private writable directories and no direct target network route. The host gateway applies the frozen scope to pinned target traffic. A Command Validator reviews native actions and asks the operator when a decision is ambiguous. Stopping or deleting an attack affects only its owned worker and actor containers.

## Tests

```bash
uv run --project ui/server pytest ui/server/tests -q
npm --prefix ui/web test
npm --prefix ui/web run build
npm --prefix ui/web run test:e2e
```

The service and frontend unit suites are offline. Playwright uses an isolated local service and Chromium. Build dependencies and the browser binary explicitly before running the suite. Live Codex assessments and the opt in blind capability benchmark are separate from these offline UI checks.
