# Zero

Zero is a local, Codex powered web application assessment tool. Codex runs inside a Kali Docker container with native shell and browser tools. A host supervisor freezes the engagement scope, reviews actions, records an append only journal, and assigns independent Finding Validators to candidate vulnerabilities.

Use Zero only for targets you are authorized to assess.

## Quick start

Install Python 3.11+, `uv`, Docker, and an authenticated `codex` CLI. Studio also needs Node.js 22.12+.

```bash
uv sync
uv sync --project ui/server
npm --prefix ui/web ci
docker build -t zero-sandbox:latest -f docker/Dockerfile .
npm --prefix ui/web run build
uv run --project ui/server zero-web
```

Open `http://127.0.0.1:4318`. Opening Studio does not start a model or target request. Create an attack, enter a target and goal, and use **Fill from template** to build a `pentest.md` with a `zero-scope` block. Enter one pinned `ORIGIN=IP:PORT` route for each allowed origin before starting. Studio offers orchestrated, single agent, and opt-in Swarm runs. All run Codex in Kali.

### Terminal run

```bash
mkdir -p /tmp/zero-engagement
cd /tmp/zero-engagement
uv run --project /path/to/zero-day zero init
```

Edit `pentest.md` to name the exact allowed origins or path prefixes. The starter origin is an example and must be replaced. Version 1 scopes whole origins; version 2 scopes slash terminated path prefixes:

````markdown
```zero-scope
{"version": 2, "allow": [{"origin": "https://app.example:443", "path_prefix": "/assessment/"}], "exclude": []}
```
````

Then run with a route that pins that origin to a literal reachable IP and port:

```bash
uv run --project /path/to/zero-day zero run \
  --goal "Assess the authorized application and validate reproducible findings" \
  --target-route 'https://app.example:443=203.0.113.10:443'
```

`zero run` uses orchestrated mode by default. `--execution-mode a` selects one investigator with independent validators. `--execution-mode swarm` starts an operator-approved plan and concurrent task board; the CLI pauses for plan review. `zero resume --journal PATH` continues an interrupted Swarm run from its saved board and frozen scope. In Studio, a message after an incomplete Swarm run continues its approved plan and open tasks in the same session, with a fresh bounded attempt window. In orchestrated mode, Studio and CLI `--interactive` retain the same lead conversation after a goal finishes. Send guidance while children work, or enter another goal when the lead is idle. Explicitly end the session to close its actors. Single-agent and Swarm CLI follow-ups start a new native run with bounded journal context. Saved findings are available through read-only list and read tools, so their full contents are not inserted into the prompt. `--daybreak-blue --model gpt-6-sol` requests Daybreak Blue on each Codex turn and checks access before starting an actor. Agent timeouts are optional seconds with no default limit. See [CLI.md](CLI.md) for budgets and other flags.

## Runtime and evidence

The agent and its native tools run inside networkless Kali actor containers. A host gateway forwards only pinned provider and target origins, enforces the frozen `zero-scope` policy, and handles HTTPS inspection. A host Command Validator reviews proposed native actions; ambiguous actions ask the operator. The host records runtime events in SQLite and owns finding verdicts. A pentester can submit a candidate, but only an independent Finding Validator can confirm or reject it.

The Codex review hook is fail-open on a hook crash or timeout by the operator's
explicit choice. Normal hook decisions still pass through review. The frozen
scope gateway continues to restrict network destinations independently.

The host engagement directory is not mounted into an actor container. Each run gets a fresh private work directory, immutable `pentest.md` snapshot, and separate evidence and journal paths. The CLI prints the journal path; `zero audit --journal PATH` reads its committed native events. Studio mirrors journal events, findings, and run artifacts into the attack workspace. Ending a session verifies container cleanup before marking it closed.

Scope and pinned routes are required. A run stops when the Docker image, Codex authentication, provider connection, or target routing preflight fails. Zero does not fall back to host tool execution.

## Development checks

All Python commands use `uv run`:

```bash
uv run pytest -q
uv run ruff check .
uv run --project ui/server pytest ui/server/tests -q
npm --prefix ui/web test
npm --prefix ui/web run build
npm --prefix ui/web run test:e2e
```

The default root pytest run excludes live tests. The Docker checks need the image built above. Live capability tests spend Codex allowance and must be selected explicitly. The blind regression benchmark remains in `tests/regression/`; its target setup and scoring are separate from the runtime entry points.

To run the Codex blind suite and every locally available task in the external
BountyBench verifier pilot, then render an HTML comparison:

```bash
uv run python -m benchmarks.capability_run \
  --out-dir benchmarks/results/current \
  --bountybench-home /path/to/bountybench \
  --bountybench-pilot
```

Open `benchmarks/results/current/report.html` after the run. Add
`--baseline /path/to/previous/candidate.json` to compare with a saved run.
The blind suite selects all seven targets by default, from easy through hard.
Pass `--no-bountybench` for blind only or `--no-blind` for BountyBench only.
Previously saved observations can be compared without rerunning either suite.
See [benchmarks/capability_compare.md](benchmarks/capability_compare.md) and
[benchmarks/bountybench/README.md](benchmarks/bountybench/README.md).

[architecture.md](architecture.md) describes the native boundaries.
[Native control tools](docs/native-control-tools.md) documents actor permissions,
durable state, and conversational orchestration. [ui/README.md](ui/README.md)
covers Studio operation and tests.
