# Codex native single-goal command

> Historical migration record. The active command is `zero run`; see
> [CLI.md](../CLI.md). References below to `zero native-run` and an active
> legacy `zero run` describe the earlier integration stage.

`zero native-run` connects the native control loops to a user-facing command.
The default `--execution-mode a` starts one Codex lead in Kali. Explicit
`--execution-mode c` starts a lead that can dispatch up to `--max-pentesters`
concurrent investigation actors, bounded by `--max-concurrent`. Both modes
accept candidate findings through the reviewed MCP tool and start independent
Finding Validators for candidates up to `--max-validations`. A separate host
Codex session acts as the Command Validator. The host keeps the journal in a
private 0700 directory next to the run root (`<run-root>-host/`) and findings in
`<engagement>/.pentest/findings/`.

The engagement's `pentest.md` needs one `zero-scope` block. For a local HTTP
target, for example:

````markdown
```zero-scope
{"version":2,"allow":[{"origin":"http://host.docker.internal:8080","path_prefix":"/instance/"}],"exclude":[]}
```
````

Run from a host with authenticated Codex, Docker, and the built
`zero-sandbox:latest` image:

```bash
uv run zero native-run \
  --engagement-dir /path/to/engagement \
  --run-root /private/tmp/zero-run-001 \
  --target-route http://host.docker.internal:8080=127.0.0.1:8080 \
  --goal 'Inspect the scoped instance'
```

`--auth-source` selects the Codex login used by both the host Command
Validator and the Kali actors. The host reviewer receives a temporary private
`CODEX_HOME` with a copy of that login; the copy is removed after the run.

To select Codex Daybreak Blue for the lead, every dispatched actor, and the
Command Validator, add `--daybreak-blue --model gpt-6-sol`. `--daybreak-blue`
uses `gpt-6-sol` when `--model` is omitted. The host checks the authenticated
Codex model catalog before starting any Kali actor; if the selected model does
not offer Daybreak Blue, the run stops. The same access program is requested on
every Codex turn. The host `session_started` journal event records the selected
model and access program for each actor.

For an orchestrated pass, add `--execution-mode c --max-pentesters 3
--max-concurrent 3`. The lead's final message must be one JSON object with
`pentester_goals`, an array of delegated goals. An empty array is a valid
no-dispatch result. Findings are submitted through the MCP control tool, not
in that final JSON. Each actor uses a separate Kali container and frozen scope.
Native actors use one Codex model turn by default. `--lead-max-turns`,
`--pentester-max-turns`, and `--validator-max-turns` set separate upper limits
from 1 to 100. An actor requests another turn in its same container and Codex
session by returning exactly “I need another turn to continue this
investigation.” as its final message; any
other final message ends its investigation. The lead in mode c must return its
exact JSON dispatch plan on the final turn. Exhausting a budget after another
continuation request fails that actor and leaves submitted findings pending.

The run root must be new, private, and outside the engagement. The target route
pins every allowed origin to a host-reachable IP and port; routes are checked
before Codex starts. The Kali actors have no direct network and the host gateway
enforces the frozen scope. Target HTTPS uses a temporary certificate authority
inside the actor, inspects SNI, Host, and path in the gateway, and verifies the
upstream certificate while dialing the pinned IP. Codex provider CONNECT uses
the same host-owned CA: the gateway checks the CONNECT authority, SNI, and
decrypted Host, then verifies upstream TLS while dialing a public IP pinned at
run startup. Provider HTTP/1.1 responses stream through the gateway, including
SSE and WebSocket upgrades. An HTTP alias or relay can change origin semantics,
so it requires separate scope review before use. Upstream certificates must
chain to the host's trusted roots; untrusted local certificates fail the run's
target request.

`native-run` reports the run ID, scope digest, journal path, mode, pentester
statuses, outcome, and any host findings. It does not replace the existing
interactive `zero run`, Swarm, or Ralph entry points. Studio has an explicit
native route. Raw-socket target
tools, provider conversation resume, and full mode parity remain outstanding.
Codex hook crash and timeout
behavior remains the accepted fail-open case; a working hook denies missing or
malformed Command Validator decisions.

The reusable `run_native_codex(NativeRunSettings(...))` host helper accepts an
optional caller run ID, an `on_ready(run_id, journal_path, actor_sessions)`
callback, and an `asyncio.Event` cancellation signal. It calls `on_ready` after
the private journal and actor manager exist and before the lead turn begins.
`actor_sessions` contains the lead, every possible Finding Validator stream,
and, in mode c, each planned pentester stream. Some actors may never start.
The callback lets Studio attach its journal projector without missing the
first event.

An integrated Codex-only smoke run on the Kali image completed in 15 seconds.
The host journal recorded `printf hello` as a Bash proposal, a frozen-scope
allowance, a separate real Codex Command Validator approval, and a completed
tool action with exit code 0. That revision printed `no_findings`; the current
label is `no_candidates` because zero submissions do not prove the target is
clean. No native actor container remained. This checks the CLI connection and
cleanup, not vulnerability detection.

An orchestrated Codex-only control-flow smoke ran with
`--execution-mode c --max-pentesters 0` in a fresh engagement. The lead returned
exactly `{"pentester_goals":[]}` in 8.44 seconds; the CLI reported
`no_candidates`. The host journal recorded the lead and session closure, with
no tool proposal, target request, or finding. No native actor container
remained. The scratch evidence is at
`/private/tmp/zero-native-c-smoke.kGOujR`. This checks mode-c startup, plan
parsing, and cleanup; it does not check pentester dispatch or target work.
