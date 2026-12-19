# Candidate Codex login checkpoint

`NativeCodexSessionSupervisor` seeds a private `codex-auth-state/auth.json`
under its host-owned `NativeLayout.run_root` from the operator's existing Codex
login. The directory is `0700`, the file is `0600`, and neither is mounted in
Kali. The supervisor copies the bytes into `/codex-home/auth.json` in container
tmpfs for the actor. The host source login is never overwritten.

After each terminal actor turn and during normal teardown, the supervisor
reads only that container auth file through a bounded Docker stdio command.
The bytes do not appear in process arguments, UI events, the runtime journal,
or review logs. The host validates a nonempty JSON object and replaces its
private checkpoint atomically. An invalid refresh leaves the last valid host
copy intact and surfaces an error. A failed turn checkpoint closes the actor
container. Hook and MCP configuration files remain root-owned separately from
the actor-owned auth file.

A new supervisor can reuse the same `NativeLayout` with a **new session ID**
after the prior container closes. It stages the latest private checkpoint,
preserving a Codex refresh across that container restart. The no-token Docker
test proves one post-turn checkpoint, a later teardown checkpoint, new-container
reuse, and an invalid-refresh failure with synthetic credentials. It also
checks that `/work`, `/evidence`, and the original host login do not receive the
refreshed file.

This is auth continuity, not full conversation recovery. The current session
supervisor rejects a reused journal session ID and does not restore a Codex
thread after a process crash. A hard crash before the next turn or teardown
checkpoint can lose the most recent refresh; the prior valid checkpoint
remains. The private run root must be retained by a future resume manager.
