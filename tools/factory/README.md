# Factory development tooling

This CLI lives in `tools/factory` inside Zero's repository and keeps its own uv
project. It does not change the application package or runtime prompts.

From the repository root:

```bash
uv run --project tools/factory factory --help
uv run --project tools/factory factory docs check
uv run --project tools/factory factory docs impact
uv run --project tools/factory factory verify --suite all --dry-run
```

For the shorter command, run `uv tool install --editable ./tools/factory` from the
root. Installing the CLI does not change model authentication or agent settings.

Development skills are checked into `.agents/skills`; `.claude/skills` links there.
Open Codex or Claude Code in this checkout. See the main
[README installation and usage section](../../README.md#development-skills-and-factory-cli)
for `$zero-develop` / `/zero-develop` and the other four workflows. No copying into
personal skill directories is needed. All three CLI commands are available through
the `uv run --project tools/factory factory` prefix even without a global install.

## Use the CLI from a development agent

The skills explain when to run commands, how to select checks, and how to interpret
results. The CLI executes checks and returns observations. Global options go
before the subcommand:

```bash
factory --repo /path/to/zero-day verify --suite all --dry-run
factory --repo /path/to/zero-day verify --suite unit
factory --repo /path/to/zero-day verify --suite e2e
factory --repo /path/to/zero-day --json docs check
factory --repo /path/to/zero-day docs impact
factory --repo /path/to/zero-day docs impact --paths ui/web/src/features/configuration.tsx
```

`--repo` accepts a checkout or a directory inside one and resolves its Git root.
Without it the current directory is used. `--json` produces structured output.
There are no workspace, fixture, Codex, evidence, or gate subcommands.

### Verification profiles

| Profile | Checks |
| --- | --- |
| `unit` (default) | Core, factory, and service tests excluding live/Docker cases; frontend unit tests; core/service Python lint. |
| `e2e` | Non-live core E2E; frontend build; Studio Playwright tests with scripted model adapters. |
| `all` | Both profiles. No live assessment or model calls are selected. |

The profile definitions are fixed in the installed factory package. There is no
arbitrary shell-command configuration or passthrough pytest marker override. Run
`--dry-run` to inspect the exact argv before execution. Repository test code and
npm scripts still execute with the caller's permissions: factory is a test runner,
not an isolation or network-security boundary. Use a trusted development checkout.

Prepare Zero's dependencies explicitly, following its README: `uv sync` at the
root, `uv sync --project ui/server`, `npm --prefix ui/web ci`, and the required
Playwright browser installation. E2E Docker checks require the current built image
and daemon. Factory uses `uv run --no-sync`; it does not install dependencies,
build the sandbox image, change global access settings, or spend model tokens.

The existing browser harness owns fixed port 4320. Run one verification job per
checkout at a time, away from active user sessions. An occupied port is not a
reason to kill an unrelated process. `--timeout` bounds each check (default 900
seconds); factory terminates its owned process group after completion or timeout.

Each run creates a new artifact directory outside the tested checkout, under
`$XDG_STATE_HOME/zero-dev-factory/runs` (default `~/.local/state/zero-dev-factory/runs`).
Use `--output /external/path/new-run` to choose a new, nonexistent directory.
Artifacts include `result.json`, a PR-ready `report.md`, per-check logs, JUnit
files, and Playwright artifacts when produced. No PR comment is published.
Review logs for sensitive test output before attaching them to a PR.

The source fingerprint includes tracked and non-ignored untracked files, including
dirty work and deletions. It hashes symlink text, not external targets. It does not
fingerprint every installed dependency, external file, or container image. Source
changes during a run make its result stale; saved results describe that snapshot
only and must be rerun after subsequent changes.

| Exit | Meaning |
| --- | --- |
| `0` | Requested deterministic checks passed, or a read-only plan/impact completed. Inspect the command and status; dry-run never means tests passed. |
| `1` | A check failed. |
| `2` | Incomplete, blocked, stale, or inconclusive: e.g. required skips, missing prerequisites, timeout, or missing JUnit evidence. |

Required skipped tests remain visible and make verification incomplete. Factory
does not rerun until green, weaken assertions, or infer correctness from an exit
code without test-case evidence. It does not prove that the chosen tests cover
every requirement. Final functional journeys are coordinated by the runtime and
Studio skills and reported separately.

### Non-deterministic blind observations

This version **imports blind results; it does not execute autonomous blind or
real-host assessments**. An external evaluator can supply this JSON shape:

```json
{
  "schema_version": 1,
  "model": "actual-model-used",
  "configuration": {"mode": "record-the-actual-configuration"},
  "budget": {"record": "actual-turn-time-or-token-budget"},
  "source_revision": "actual-tested-source-reference",
  "results": [
    {
      "name": "observed-case-name",
      "status": "inconclusive",
      "observation": "Describe the actual observed result and its limitations."
    }
  ]
}
```

This is a schema example, not an evaluation result. Attach an actual report with:

```bash
factory --repo /path/to/zero-day verify --suite unit --blind-report /path/to/observations.json
```

The supplied metadata is retained in `blind.json` and the report clearly labels
the observations non-deterministic, informational, and not independently verified
by factory. Blind outcomes do not change the deterministic exit status. A
reproducible software defect they expose still needs a normal regression fix.

### Final CLI and Studio journeys

Use zero-verify-runtime and zero-verify-studio for the actual user journey: launch
an isolated instance, drive the affected controls, inspect resulting state, retain
evidence, and stop owned processes. The skills cover software operation and
supervised benign connection checks, not autonomous target assessment.

For a separately authorized external-host smoke check, provide the destination
and functional acceptance criteria per run. No target URL is embedded in the
skills or CLI. One successful journey supports the tested configuration and
environment; it is not proof of overall correctness or assessment effectiveness.

## Repository documentation

Open the repository [HTML index](../../docs/index.html), which links to the
existing Markdown runtime and Studio guides. The maintained source is in
ROOT/docs. Package resource links point to that tree and ROOT/.agents/skills.
The component map currently groups source paths under the root index; dedicated
HTML component pages have not yet replaced the Markdown guides.

Factory selects ROOT/docs when ROOT/docs/index.html exists, otherwise its packaged
guides. It prints the selected directory. Override it explicitly when needed:

```bash
factory --repo /path/to/zero-day --docs-root /path/to/docs docs check
factory --repo /path/to/zero-day --docs-root /path/to/docs docs impact --base main
```

`docs check` checks explicit HTML structure, local links/anchors, directory indexes,
navigation, root reachability, component-map pages, and data-source references.
It does not contact external URLs, execute page scripts, run documented commands,
or establish factual accuracy. `docs impact` considers staged, unstaged,
untracked, deleted, and renamed files. It shows unmapped paths and related
components as review suggestions, not mandatory edits.

The mapping is docs/components.json, version 1. Each component has an id, an HTML
page, source-path prefixes relative to the target repo, and optional related IDs.
Maintain it when components move. Use an explicit --paths list to inspect a
planned change without Git history.

All five skills require reading the index and relevant component docs before
work, reconciling claims against source, and updating affected docs afterward or
giving a specific no-change rationale. They distinguish proposed and implemented
behavior. Installing skills cannot mechanically guarantee that an agent reads or
understands a page; review and execution evidence remain necessary. A team may
maintain its shared rule in the repository AGENTS.md. Factory does not modify
agent guidance or personal settings automatically.

## Develop this package

```bash
uv run --project tools/factory python -m unittest discover -s tools/factory/tests -v
uv build tools/factory
```

Tests exercise broken links and anchors, containment, component impact, dirty
Git snapshots, test failure/skip reporting, timeouts, stale results, and blind
report separation using temporary fixtures. They do not call live models or
targets. Repository skills are under [`.agents/skills`](../../.agents/skills/).

The workflow is informed by [Pocock's grill-with-docs](https://github.com/mattpocock/skills/tree/main/skills/engineering/grill-with-docs)
and [pstack's verification-skill pattern](https://github.com/backnotprop/pstack/tree/main/skills/create-verification-skill).
The instructions and implementation here are scoped to Zero software development.
