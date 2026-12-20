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
3. Choose **Orchestrated** or **Single agent**, a Codex model if needed, and turn budgets. **Daybreak Blue** pins `gpt-6-sol` when no model is chosen.
4. Enter a pinned `ORIGIN=IP:PORT` route for every allowed target origin. The right side is a literal IP and port. Routes apply to the run being started.
5. Click **Create attack and run** or **Only create attack** to save a draft. A failed startup keeps the saved attack so its configuration can be corrected and retried.

The active session accepts one goal. Follow agent and review activity in **Conversation**; inspect independent verdicts in **Findings** and the saved scope and evidence in **Files**. The service waits for verified actor cleanup before marking a session closed. A later session may use a new scope and routes. Saved templates copy setup, not conversations or findings. Historical sessions remain readable; the new session form has no legacy runtime choice.

Ralph, Swarm, Claude execution, and recorded audit replay are outside the native session path. Studio does not offer their controls for a new run.

## Persistence and boundaries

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
