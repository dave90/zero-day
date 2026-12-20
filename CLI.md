# Zero CLI

The terminal entry point is `zero run`. It starts one native Codex assessment in Kali and exits when the run finishes. There is no separate legacy or replay execution command.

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
| `--execution-mode c` | Orchestrated lead, up to three pentesters, and independent Finding Validators. Default. |
| `--execution-mode a` | One investigator with independent Finding Validators. |
| `--model ID` | Pin a Codex model for all actors and the Command Validator. Omitting it uses the account default. |
| `--daybreak-blue` | Request Daybreak Blue on every turn. Selects `gpt-6-sol` if no model is supplied. |
| `--max-pentesters N` | Maximum delegated pentesters in mode `c`. Default 3. |
| `--max-concurrent N` | Maximum concurrent actor containers. Default 3. |
| `--max-validations N` | Maximum independently validated candidates. Default 6. |
| `--lead-max-turns N`, `--pentester-max-turns N`, `--validator-max-turns N` | Per actor model turn budgets. Default 1 each. |
| `--turn-timeout SECONDS` | Maximum wait for a model turn. Default 900. |
| `--review-timeout SECONDS` | Command Validator response timeout. Default 90. |
| `--image TAG` | Kali image. Default `zero-sandbox:latest`. |
| `--run-root PATH` | Fresh private host path for this run. Generated automatically when omitted. |
| `--auth-source FILE` | Existing Codex login file. Defaults to `~/.codex/auth.json`. |

Use `uv run zero run --help` for the complete option list. `zero reset` removes `.pentest/` after confirmation; it does not delete `pentest.md` or the private run directory printed by `zero run`.

## Review the result

The command prints its run ID, frozen scope digest, host SQLite journal path, outcome, actor statuses, and finding verdicts. Candidate evidence is untrusted until an independent Finding Validator confirms it. A completed assessment does not guarantee exhaustive vulnerability discovery. Keep the private run directory and journal if you need to inspect or retain evidence.

The root test suite is offline by default: `uv run pytest -q`. The blind capability benchmark is opt in and uses the unchanged target and scoring logic in `tests/regression/`. See [README.md](README.md#development-checks).
For an HTML comparison of saved blind and BountyBench results, run
`uv run python -m benchmarks.capability_run --out-dir benchmarks/results/current
--bountybench-home /path/to/bountybench`. See
[benchmarks/capability_compare.md](benchmarks/capability_compare.md) for
`--no-blind`, `--no-bountybench`, and saved-evidence options.
