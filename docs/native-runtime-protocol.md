# Native runtime protocol · version 1 foundation

`zero.runtime` defines the planned host/container message boundary. It is not
connected to the current host agent loop, Docker tool RPC, CLI, or Studio worker.
The existing [Studio contract](../ui/contracts.md) remains a separate UI journal.

## Messages and ownership

| Message | Writer | Required identity | Purpose |
| --- | --- | --- | --- |
| `RuntimeEvent` | Container runtime | Session, run, actor, event, sequence; turn/call for actions | Untrusted observations: text, action proposals/results, candidate findings, errors. |
| `HostEvent` | Host supervisor, scope guard, Command Validator, operator, Finding Validator | Session, run, actor, event; turn/call where applicable | Authoritative lifecycle, scope/review decisions, and finding verdicts. |
| `HostCommand` | Host supervisor | Session, run, command; turn/call where applicable | Start/follow-up, answer, final action decision, cancel, stop. |

An action proposal carries the exact native tool arguments, working directory,
and scope digest. A host scope decision references its proposal and digest. A
reviewer decision follows an `allow` or `ambiguous` scope result. An explicit
`exclude` result permits only a final rejection. `ask_user` is valid only for
an ambiguous result, and a later operator approval applies to that same call.
The journal accepts an action-start event only after the matching final approval.
`RuntimeEvent` cannot contain a review decision or finding verdict.

The collector should write `RuntimeEvent` through `append_runtime` only and
must never expose `append_host` to container-originated requests. A separate
host call site must create `HostEvent` after it checks its own actor identity.
`finding_verdict` belongs to the independent Finding Validator; a candidate
event is only an observation. The host remains the writer of the findings
projection and legacy audit log when the collector is integrated.

## Replay and cancellation

Runtime sequence starts at 1 per session. The host accepts exactly the next
sequence or an identical already committed event. An altered retry or a gap
fails without changing state. The returned acknowledgement means the SQLite
transaction committed. Host events have a separate global journal position and
do not consume runtime sequence numbers. A reconnect resends from the last
acknowledged runtime sequence and reads host journal positions for projection.

Commands have stable IDs. A duplicate with identical content is the same
delivery; a changed duplicate is rejected. The runtime must also de-duplicate
commands because receipt is at least once. `cancel_turn` atomically records a
host cancellation event and fence. Later action proposals and starts for that
turn fail, and late answers or decisions cannot reopen it. Already-running
actions can report a result; the runtime still has to stop the process and
emit its outcome before a supervisor reports the turn stopped. A closed
session rejects further runtime events and commands.

The database belongs outside every writable container mount. SQLite uses WAL
and full synchronous commits. A production collector must authenticate its
transport peer, keep host-only API paths unreachable from the pentester shell,
compare the proposed digest with the frozen host snapshot, enforce the actual
provider hook and network boundary, and stop running work on cancellation.
This module does **not** establish those properties by itself. It also does not
replace the Studio event projection, audit writer, or findings store.
