# Candidate native actor manager

`NativeActorManager` is a host API for several reviewed Codex actor sessions.
It freezes one `pentest.md` snapshot and SHA-256 digest when constructed. Each
lead, pentester, or finding-validator actor gets a distinct session ID, Docker
container, private run root, `/work`, and `/evidence`. Actor IDs never become
directory names. The manager copies the frozen snapshot into each actor root;
later edits to the engagement brief do not change a running pool's policy.

The caller supplies one `CommandValidatorAgent` bound to that digest. The
reviewer has its own session and serializes its review turns. A finding
validator is an actor in the pool, not that reviewer. The caller also owns the
shared host `RuntimeJournal` and reviewer lifetime. Every actor is still
launched by `NativeCodexSessionSupervisor`, with its hook, networkless gateway,
provider UID boundary, host event collection, and Docker removal semantics.

`max_concurrent` bounds live actor containers, `max_total_actors` optionally
bounds starts over the whole run, and `turn_budgets` limits starts by role.
The manager allows one active turn per actor. `close_actor()` and `close()`
wait for Docker teardown; `close()` attempts every actor even if one removal
fails and can be retried. A cancelled turn is considered closed only after the
supervisor has removed its container. The returned handle exposes actor and
session IDs for a candidate-finding and validator handoff.

`commit_finding_verdict()` is a host-only handoff. It requires the candidate
event to belong to a completed lead or pentester turn in this manager and the
validator to be a separately registered `finding_validator` actor with a
completed turn. The manager derives both session IDs itself; a caller cannot
name a different session. It writes the host verdict through
`NativeFindingProjector`, then replays the journal to the host findings store.
The verdict records the validator actor, session, and turn. Replay checks that
the validator's completed event followed the candidate and preceded the host
verdict. Identical retries are idempotent; conflicting retries are rejected.

The no-token Docker test starts lead and pentester concurrently with separate
fake Codex app-server processes. It checks distinct writable mounts and
containers, serialized shared reviewer turns, host journal actor/turn identity,
allowed `:8080` traffic, zero excluded `:9090` requests, and teardown. The
fake provider tests the runtime boundary without claiming model judgment.

This is a pool, not the orchestrated control loop. It does not choose actor
goals or finding validators, dispatch new actors, resume a run, enforce a
whole-run time or token budget, parse validator model output, or route
CLI/Studio modes. A trusted host caller must supply a structured `Validation`
derived from the independently run validator. The candidate-submission path
must emit `candidate_finding` from the Kali coordinator; it is developed in a
separate slice. Native tool coverage and the documented hook and gateway
limits still apply to every actor.
