# Candidate native Codex session

This records an early one-actor candidate. The current explicit native CLI and
Studio routes use this supervisor through the actor manager; see
[native runtime progress](native-runtime-progress.md) for integrated evidence.

`NativeCodexSessionSupervisor` is an explicit, one-actor host API. The caller
supplies a prepared `NativeLayout`, a
host-only `RuntimeJournal`, an independent `CommandValidatorAgent`, a Codex
login source, and exact target/provider routes. The candidate starts a Kali
container with no network namespace route, a read-only root, root coordinator
UID, `no-new-privileges`, and only `CAP_SETUID`/`CAP_SETGID`. The coordinator
starts the Codex app-server as UID/GID 10001 with zero capabilities.

The host keeps the authoritative scope snapshot outside writable mounts. It
binds an identical 0444 copy read-only over `/work/pentest.md`, then checks its
digest as UID 10001 before starting the worker. `/work` and `/evidence` are the
only host writable mounts; their permissions are opened to the actor while the
private host run root remains 0700, then restored after container removal.
The Codex login is copied into a private host staging directory outside
`/work`, streamed into `/codex-home` tmpfs without appearing in Docker argv or
logs. The source path must resolve outside both the engagement and native run
directories. The host staging copy is removed after startup. Container removal
destroys the tmpfs copy. `/codex-home` is root-owned sticky 1777. The actor owns
only `auth.json`; root owns 0444 `hooks.json` and 0644 `config.toml`, so actor
UID 10001 cannot edit, unlink, or rename the hook and trust configuration.

Before a turn, the host starts `ScopeGateway` and `DockerExecEgressRelay` for
target HTTP and explicit provider CONNECT routes, and a separate
`DockerExecReviewBridge`. The bridge binds each normal PreToolUse proposal,
scope decision, and Command Validator verdict into the host journal before
replying. The worker announces `actor_started` only after Codex initializes,
lists exactly the installed hook, records its trust hash, and starts a thread.
The provider uses `danger-full-access` inside this constrained container, as
the networkless Kali probe required for proxy-aware shell traffic. Its root-owned
`config.toml` also registers one Playwright MCP process for the actor. The
launcher uses that actor's private `/evidence/browser` profile and artifact
directories, with explicit Chromium binary lookup and proxy settings. The
Playwright process and browser use the same gateway as shell traffic.

App-server `tool_started` and `tool_completed` items become
`agent_tool_observation` runtime records with only item metadata. They are
untrusted observations with no fabricated correlation to the hook's
`tool_use_id`; only the host hook decisions authorize normal actions. On
cancellation, the supervisor first fences affirmative hook replies, then
commits the journal cancel command. A cancelled turn is not reported stopped
until the container has been removed. A previously delivered approval may
still execute during teardown. Failed startup removes the container and staged
credentials; failed turn delivery closes the session. Docker removal failure
leaves the journal session open for a cleanup retry. A channel-close failure
after confirmed Docker removal is surfaced after the journal records
`session_closed`.

Validation on Docker Desktop arm64 used the rebuilt
`zero-native-browser-supervisor:candidate` image:

```bash
ZERO_NATIVE_IMAGE=zero-native-browser-supervisor:candidate uv run pytest tests/e2e/test_native_codex_session.py -q
ZERO_NATIVE_IMAGE=zero-native-browser-supervisor:candidate uv run pytest -m live_codex tests/feasibility/test_native_codex_supervisor_live.py -q
ZERO_NATIVE_IMAGE=zero-native-browser-supervisor:candidate uv run pytest -m live_codex tests/feasibility/test_native_codex_browser_supervisor_live.py -q
```

The no-token Docker test uses a fake Codex app-server process but the real
worker, hook client, host review bridge, journal, and egress relay. A reviewed
synthetic action reached allowed `:8080`, followed an excluded redirect that
the gateway denied before `:9090` received any request, then tested
cancellation and container removal. The existing opt-in real Codex test
completed one text-only turn through the same supervisor and provider API
route. It made no target request or native tool call. The supervised Codex-only
browser test used local synthetic `:8080` and `:9090` fixtures. Its host
journal recorded approval for the
Playwright navigation before the allowed page received a request. The excluded
iframe and JavaScript image received zero requests, and the actor persisted a
PNG under its private evidence directory. The Command Validator in that test
is scripted; it does not measure a model's review judgment. The separate
combined Kali feasibility test covers a reviewed Bash action without this
supervisor.

At this candidate stage, the user accepted Codex's normal hook
crash/timeout fail-open behavior and direct login-file trust model. That
gateway could not give raw-socket tools access to allowed targets or inspect
HTTPS target SNI behind CONNECT, and had the documented HTTP parser limits.
The integrated gateway now inspects target and provider TLS; raw-socket
access remains unavailable under the exact-origin policy. The browser test
proves the normal reviewed hook path on Docker Desktop;
Linux bind-mount ownership and hook crash/timeout behavior remain outside this
proof. Findings projection, legacy audit, CLI and Studio migration are separate
work.
