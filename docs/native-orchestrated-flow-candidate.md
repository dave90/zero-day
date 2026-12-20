# Candidate native orchestrated flow

> Historical candidate description. This flow now powers orchestrated
> `zero run` and Studio sessions. See [architecture.md](../architecture.md)
> for the current behavior and evidence.

`NativeOrchestratedFlow` is a one-run host API built on `NativeActorManager`.
It starts one lead Codex actor in Kali. The lead investigates with reviewed
native tools, submits candidates through the finding MCP, and ends with one
strict JSON dispatch plan: `{"pentester_goals": ["..."]}`. The host bounds the
number and size of goals. Lead prose cannot create a finding or verdict.
The exact final message “I need another turn to continue this investigation.”
can request another turn within the
configured role budget before the lead produces that plan.

The host starts pentester actors for the delegated goals, up to the manager's
concurrent container limit. Each actor has its own container and working
directory. Candidate events acknowledged by the host journal are projected as
pending evidence, including when a later actor turn fails or is cancelled.
Only a completed investigating turn can receive a validator verdict.
Cross-actor duplicates share one canonical finding. A completed run with an
empty plan and no candidates is a `no_candidates` result; it does not claim a
complete or clean assessment.

For each pending canonical finding, the host starts a separate Finding
Validator actor. The shared native validator runner accepts one exact JSON
`Validation` from a completed validator turn. The manager binds its verdict
to the submitted candidate, actor, session, and turn before updating the host
finding store. Malformed text, failed validator turns, and unused validation
budget leave candidates pending. The Command Validator remains a separate
session used for native action review; it never assigns finding verdicts.

Cancellation stops active turns and drains the actor pool before the flow
returns. Actor start and turn budgets come from the manager; this flow adds
dispatch and validation limits. A failed lead plan or pentester turn reports
`failed`, retaining already projected pending findings for inspection.

The offline tests use journaled fake supervisors. They cover parallel
pentesters, no-finding completion, cross-actor deduplication, independent
verdicts, malformed output, actor limits, timeout, cancellation, and cleanup.
The dedicated native CLI and explicit Studio native route select this API.
It does not yet provide iterative lead dispatch, follow-up goals, Swarm or Ralph parity,
conversation resume, or a live Codex finding result on Gruyere. The target
action Command Validator and scoped networking gaps in
`native-runtime-progress.md` still apply.
