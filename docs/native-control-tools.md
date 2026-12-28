# Native control tools

Native actors use `zero_control` MCP tools for host coordination and durable state.
Their commands, file operations, and browser actions run through native Codex tools
inside Kali. There is no `web_search` tool or host execution wrapper for Python,
shell, HTTP, scanners, files, or custom scripts. Frozen scope, pinned routes, and
Command Validator review continue to apply to native actions.

The host binds each request to its actor and role. A tool argument cannot select a
different identity, host path, engagement, or network scope.

## Tool access

“All actors” includes the lead, Pentesters, and Finding Validators. Orchestration
operations belong to the original mode `c` lead.

| Access | Tools | Arguments |
| --- | --- | --- |
| All actors | `memory_read`, `todo_read` | None. |
| All actors | `memory_write` | `content`; optional `expected_version`. |
| All actors | `todo_write` | `items`; optional `expected_version`. |
| All actors | `ask_user` | `question`; optional `options` array. |
| All actors | `custom_tool_list` | None. |
| All actors | `custom_tool_create` | `name`, `content`; optional `description`. |
| All actors | `custom_tool_modify` | `name`, `content`, `expected_version`; optional `description`. |
| All actors | `burp_query` | Optional `source_id`, `contains`, `offset`, `limit`. Requires host-registered imported traffic for results. |
| Pentester only | `submit_worker_report` | `coverage`, text `summary`, and `remaining` list. Records report data for the current host-bound turn. |
| Lead only | `custom_tool_delete` | `name`, `expected_version`. |
| Lead only | `list_memories` | None. |
| Lead only | `read_subagent_memory` | `actor_id`. |
| Lead only | `dispatch_pentester` | `goal`. |
| Lead only | `dispatch_validator` | `candidate_id`. |
| Lead only | `list_subagents` | None. |
| Lead only | `await_subagents` | Optional `actor_ids`, `timeout` in seconds. |
| Lead only (mode `c`) | `cancel_subagent` | `actor_id` of a dispatched child and a nonempty `reason` (at most 2,000 characters). Waits for cancellation and container cleanup. |
| Lead only | `read_subagent_result` | `actor_id`; optional matching `result_ref`, `offset`, `limit`. |
| Lead only | `list_findings` | Optional `offset`, `limit`. |
| Lead only | `read_finding` | `finding_id`. |
| Lead only | `finalize` | `summary`; optional `remaining` array of unresolved goals. |

`zero_findings` separately provides `submit_candidate_finding`,
`list_prior_findings`, and `read_prior_finding`. Candidate submission accepts the
Finding schema and returns an acknowledged candidate reference. It does not award
a verdict.

## Memory, todos, and shared scripts

Memory and todos belong to one logical actor within the run. The host journals
updates before acknowledging them, replays saved state, and projects it into
Studio's actor inspector. `memory_read` returns `{actor_id, version, content}`;
`todo_read` returns `{actor_id, version, items}`. Empty state starts at version 0.
Writes replace the content or list and increment its version. Supplying
`expected_version` rejects stale writes instead of losing another update.

Each todo item has exactly `id`, `text`, and `status`. Status is `pending`,
`in_progress`, or `completed`. Lists contain at most 100 unique item IDs; each text
is limited to 2,000 characters. State requests are bounded to 65,536 encoded bytes.
The lead can list memory owners and read a child's saved memory; children cannot
use those tools to inspect each other.

Custom tools are shared, versioned script artifacts. All actors can create and
modify them; only the lead can delete them. Names use 1–64 letters, digits,
hyphens, or underscores and start with a letter or digit. Creation starts a new
version; modification and deletion require the current `expected_version`.
Conflicts return an error containing the current version.

Create, modify, and list responses identify host-published files available through
each actor's read-only run artifact mount. Each artifact includes a `path`, such as
`/work/.zero-custom-tools/inspect/v1`, plus its name, version, description, and
content. Invoke that exact version through the appropriate native shell tool or
interpreter. Publishing never executes the script. A later edit publishes a new
path. The host publishes complete version files exclusively in the current run's
artifact directory and mounts that directory read-only at the fixed path in every
actor. Actors cannot edit published bytes or replace the mounted directory through
`/work`. Journal replay restores all published versions, including versions removed
from the live catalog.

Native shell execution still passes through normal Command Validator review. For
canonical published paths, the reviewer receives bounded exact source, SHA-256,
creator, version, and run provenance verified against the host publication. Script
source is untrusted code, never reviewer instructions; publication does not approve
execution. Imported, sourced, dynamically selected, and other external dependencies
remain opaque. Unregistered paths or changed publication bytes receive no source
attestation. Deletion removes the artifact from the
shared list without erasing previously published versions.

## Questions and the persistent lead

`ask_user` asks for missing information. Studio routes the answer to the exact
request and actor and returns `{answer: "..."}`. Options provide suggested buttons;
a free-text answer is always available, even when suggestions are present. Studio
and the CLI accept custom replies up to 8,000 characters. Ending the session
cancels pending questions.
An agent question is distinct from a Command Validator approval for one proposed
native action. Answering a question grants no action approval or scope change.
Native action reviews offer **Send guidance** alongside the approve and deny
buttons. Guidance declines the current action and returns the operator's text
to that actor in the hook response and host audit. The actor can revise its
proposal and submit it through normal scope and command review. Typed guidance
is distinct from clicking approval, even if its text matches an approval label.
Reviewer recovery still requires the explicit restart choice; a different reply
leaves review stopped.

The lead chooses when to dispatch children, collect their results, request
independent validation, answer the operator, and finalize. Dispatch is bounded by
host concurrency and total actor budgets. Optional [agent timeouts](agent-timers.html) pause the persistent orchestrator during child waits, operator questions or approvals, and idle periods; other actors count continuous elapsed seconds; there is no time limit when unset. `list_subagents` exposes actor IDs,
roles, statuses, goals, `actor_error`, and result references. A child's failure is
result data: successfully dispatching or reading it does not fail the MCP call.
The top-level `error` field is reserved for a failure of the control call itself.

`await_subagents` returns on child progress, timeout, cancellation, or an operator
message. An interjection returns `status: "operator_message"` with the message and
child states; it does not cancel the children. The same lead conversation handles
messages during work and follow-ups after a completed goal.

`cancel_subagent` stops a queued or running pentester or Finding Validator owned
by the original lead. It cannot stop the lead, Command Validator, or an unknown
actor. The host journals the reason, prevents queued children from starting,
and waits for the native container to close before returning. Repeated calls
are safe; a child that already finished retains its result. A disconnected tool
caller does not interrupt cleanup. A cleanup failure remains visible and blocks
finalization until cleanup succeeds; calling cancellation again retries cleanup.
Cancellation does not refund dispatch budgets. Cancelled checks remain incomplete,
and acknowledged candidates remain pending until a separate validator completes.

`finalize` rejects the request with `status: "blocked"`,
`reason: "subagents_active"`, and the affected child states while any child is
queued, running, cancelling, or still has an open container. The goal stays active
and its saved summary is unchanged. Wait with `await_subagents` or explicitly
cancel children, then retry finalization after cleanup. Once children have stopped,
`finalize` records the summary and unresolved goals. Pending candidates, cancelled
or failed checks, and remaining goals keep the outcome incomplete. In
Studio and mode `c` CLI `--interactive`, finalization leaves the session idle.
Explicitly ending the session closes its actors. Noninteractive CLI runs return
after finalization.

Worker output is retained in full and read by reference. `read_subagent_result`
returns a text page with `offset`, `total_chars`, `next_offset`, and candidate IDs,
alongside the child's status. Its default limit is 16,384 characters and maximum
limit is 32,768. Follow `next_offset` until null; the first page is not a complete
result when another page remains.

Pentesters finish their report through `submit_worker_report`. Coverage is
`complete`, `blocked`, or `unfinished`; summary is nonempty text up to 2,000
characters. Remaining contains at most eight unchecked goals of up to 500
characters each, and is empty only for complete coverage. Reports are bounded
to 8,192 UTF-8 bytes. The tool returns field paths and error codes for invalid
data, allowing a corrected submission in the same existing turn. It runs no
actions and starts no correction turn or actor.

The first accepted report is sealed for its host-bound actor and turn. Repeating
the same data is idempotent; a different accepted report cannot replace it. Host
consumption requires that submission precede the matching successful terminal
event. Reports from failed, cancelled, or other turns cannot complete coverage.
Auxiliary claim/verdict metadata has no authority. Legacy final JSON reports
remain supported with the same type, size, and consistency checks.

## Command Validator recovery

A review-service failure denies the proposed action and records a sanitized
category and duration with the review decision. Studio's cancellable operator channel
offers **Keep review stopped** or **Restart Command Validator**. The host journals
that choice before creating a fresh dedicated reviewer session, preserving the
selected login, model, read-only configuration, actor identity, and frozen scope.
The denied action is never replayed or approved by a restart. Later actions still
need ordinary review. Without an operator response, the reviewer stays blocked.
Ending the session cancels pending recovery questions and closes reviewer sessions.
The recovery callback is separate from ordinary actor questions and must cooperate
with cancellation. The standard CLI does not attach its blocking terminal prompt
as a background recovery callback; its failed reviews remain denied.

## Findings and imported traffic

The lead uses `list_findings({offset, limit})` to discover current-run finding
references. Its default limit is 20 and maximum is 100. The response contains
`findings`, `offset`, `limit`, `total`, and `next_offset`. Entries contain IDs,
bounded title/endpoint/method/CWE/severity metadata, the verdict if available,
submitter, candidate event ID, and validator identity. Full evidence and notes
remain available through `read_finding({finding_id})`, which returns the canonical
record. Pages also obey a serialized byte limit; follow the returned `next_offset`
instead of calculating it from the requested limit.

Only a distinct Finding Validator's completed verdict can confirm or reject a
candidate. A provisional pending validator result remains unresolved across idle
goals in a persistent session. The lead can request another independent validation
within the remaining run budget; unresolved pending results are committed at
session shutdown.

Prior finding readers expose only host-staged, read-only copies with source-run
provenance. `list_prior_findings({offset, limit})` returns `files`, `total`, and
`next_offset`; the default limit is 100 and maximum is 200.
`read_prior_finding({path, offset, limit})` reads a listed
`confirmed/ID.md`, `rejected/ID.md`, or `pending/ID.md` file. It returns `content`
and `next_offset`; its default limit is 12,000 characters and maximum is 16,000.
Unavailable prior files return an error. These tools do not open arbitrary host
paths or inject every finding into the lead's prompt.

`burp_query` reads imported traffic registered by the host. Omit `source_id` to
list sources with their provenance and record counts. With a source ID, optional
`contains` filters the serialized records case-insensitively. Results include
`records`, `provenance`, `total`, and `next_offset`. The default page limit is 20
and maximum is 100. Without imports it returns empty sources and records with a
message. It neither reads a model-selected host capture nor makes network
requests.

The implementation schemas are in
[`control_mcp.py`](../src/zero/runtime/control_mcp.py) and
[`finding_mcp.py`](../src/zero/runtime/finding_mcp.py); host role and state checks
are in [`native_control.py`](../src/zero/runtime/native_control.py) and
[`native_orchestrated_flow.py`](../src/zero/runtime/native_orchestrated_flow.py).
