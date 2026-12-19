# Codex native single-goal command

`zero native-run` connects the candidate native control loop to a user-facing
command. It starts one Codex lead in Kali, accepts candidate findings through
the reviewed MCP tool, and starts an independent Finding Validator for each
candidate up to `--max-validations`. A separate host Codex session acts as the
Command Validator. The host keeps the journal in a private 0700 directory next
to the run root (`<run-root>-host/`) and findings in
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

The run root must be new, private, and outside the engagement. The target route
pins every allowed origin to a host-reachable IP and port; routes are checked
before Codex starts. The Kali actors have no direct network and the host gateway
enforces the frozen scope. HTTPS path prefixes fail at preflight because an
opaque CONNECT tunnel cannot reveal the request path. An HTTP alias or relay
can change origin semantics, so it requires separate scope review before use.

`native-run` reports the run ID, scope digest, journal path, outcome, and any
host findings. It does not replace the existing interactive `zero run`, Studio,
Swarm, or Ralph entry points. Raw-socket target tools, provider conversation
resume, and full mode parity remain outstanding. Codex hook crash and timeout
behavior remains the accepted fail-open case; a working hook denies missing or
malformed Command Validator decisions.

The reusable `run_native_codex(NativeRunSettings(...))` host helper accepts an
optional caller run ID, an `on_ready(run_id, journal_path, actor_sessions)`
callback, and an `asyncio.Event` cancellation signal. It calls `on_ready` after
the private journal and actor manager exist and before the lead turn begins.
`actor_sessions` contains the lead and every possible Finding Validator stream,
including validators that may never start. The callback lets Studio attach its
journal projector without missing the first event.

An integrated Codex-only smoke run on the Kali image completed in 15 seconds.
The host journal recorded `printf hello` as a Bash proposal, a frozen-scope
allowance, a separate real Codex Command Validator approval, and a completed
tool action with exit code 0. The CLI reported `no_findings` at that revision;
the current label is `no_candidates`. No native actor container remained. This
checks the CLI connection and cleanup, not vulnerability detection.
