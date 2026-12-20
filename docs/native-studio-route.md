# Native Codex Studio service route

> Historical route and UI selection record. New Studio sessions use native
> Codex only; legacy selection is gone. See [ui/README.md](../ui/README.md)
> for current operation.

Studio can launch a Docker-native Codex lead in single-agent or bounded
orchestrated mode through its session API. The
request must explicitly select `native_codex` and provide one pinned TCP route
for every allowed origin in the frozen `zero-scope` block:

```json
{
  "config": {
    "backend": "codex",
    "execution_mode": "a",
    "container": true,
    "goal": "Inspect the scoped app"
  },
  "runtime": "native_codex",
  "target_routes": ["http://fixture.test:8080=127.0.0.1:8080"],
  "idempotency_key": "one-client-generated-key"
}
```

Send this body to `POST /api/v1/engagements/{id}/sessions` with the usual CSRF
header. The JSON example shows the required configuration fields; a real call
must include the complete versioned `config` from `/api/v1/config-schema`.
Set `execution_mode` to `c` to let the lead dispatch pentesters. Studio caps
the native run at three pentesters and three independent Finding Validators,
and honors smaller `max_total_subagents` and `max_subagents` limits. Swarm and
Ralph cannot be combined with this route.
The native lead, pentester, and Finding Validator turn budgets are separate
configuration fields (`native_lead_max_turns`, `native_pentester_max_turns`,
`native_validator_max_turns`). Each defaults to one and accepts 1–100. Actors
continue in the same Kali container and Codex session only after the exact
final message “I need another turn to continue this investigation.”;
exhausting a budget leaves submitted
candidates pending. The current Zero runtime's turn controls remain separate.
The **Create attack and run** form and the next-session composer offer an
explicit native runtime choice and pinned route inputs. A closed native
session defaults to native for its next session and retains the prior routes;
choosing the current Zero runtime is explicit. The selection applies to one
session, not every later run in the attack workspace. A running native session
accepts one goal. A later API request must explicitly choose its runtime;
omitting it after a native session is rejected rather than silently starting
legacy mode.

The service starts a separate host worker. That worker invokes the native
Codex runner, which freezes `pentest.md`, starts networkless Kali actors within
the configured budget, and uses a separate real Codex Command Validator.
Studio receives the host-private journal path and planned
lead/pentester/validator session IDs over its
worker IPC. It opens its own SQLite connection and projects only committed
native rows to its existing snapshot and SSE stream. The startup API
acknowledges only after a journaled Kali container start; worker exit drains
the remaining rows before closing the Studio run. Each actor has a run-owned
Docker label before startup reaches the journal. Studio verifies removal of
labeled actors before publishing a terminal lifecycle; a restarted service
fences incomplete native runs before serving requests. Recovery waits for an
owned worker's journal drain, or for an orphaned worker lock to release. It
then removes labeled containers, replays committed journal rows from durable
cursors, mirrors final actor files, and seals history. A failed check leaves
the session `stopping` and blocks replacement or deletion until a later retry
succeeds. A service refresh reopens the saved snapshot and native cursors.
Deleting the attack removes its owned native run, journal, and lock directories
after worker teardown.

This route is one-shot. Follow-up messages, Swarm, Ralph, and Claude are not
supported by this Studio selector. HTTPS target routes use the inspected
gateway with a temporary CA; the pinned upstream must present a certificate
trusted for the scoped origin.
The `no_candidates` result means no candidate event was submitted, not that an
assessment found no vulnerability. Legacy Studio launches remain the default.

## Observed Codex smoke

An isolated service run on 2026-12-19 used a disposable Studio store and
`http://fixture.test:8080` pinned to `127.0.0.1:8080`. The goal requested only
local `printf hello`; the actor made **no HTTP target request**. Codex proposed
`sha256sum /work/pentest.md && head -c 2500 /work/pentest.md`, then
`printf hello`. For each action, the host journal recorded scope `allow`, a
separate real Codex Command Validator `approve`, and tool observations. Studio
returned HTTP 201 at start, projected the lead's answer and native review
activity, saved the scope digest, and ended with lifecycle `closed` and no
error. The lead's cursor reached journal position 56. No `zero-native-*`
container remained. This demonstrates Studio routing, review, persistence,
and teardown for harmless native shell actions; it does not establish target
HTTP reachability or finding capability. The scratch store remains at
`/var/folders/s6/h3q52cwj6dz9fdp0g_mgcv3r0000gn/T/zero-studio-native-smoke-o2i2lxkn`.
