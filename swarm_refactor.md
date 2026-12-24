# Swarm refactor

**Status:** design proposal. This document describes the intended new `swarm` execution mode,
not the current implementation. See [architecture.md](architecture.md) for the active runtime.

## Goal

Replace the historical Ralph and Swarm modes with one `swarm` workflow. It combines Ralph's
recon, epic and task planning, operator review, durable progress, and completion checks with
Swarm's concurrent worker orchestrators, coordination, and shared evidence. The result is one
plan and one task board for the whole engagement.

The lead orchestrator manages the board and assigns work. Each Swarm worker owns a bounded task
and may delegate focused investigation to Pentester agents. Workers submit evidence and request
completion review; they cannot close their own tasks. An independent Task Reviewer either closes
the task or returns it with specific missing work. Finding Validators remain independent and
decide whether candidate vulnerabilities are real.

This mode must run on the **native Codex path** described in [architecture.md](architecture.md).
The historical Ralph and Swarm code is still in the repository, but neither is launched by
`zero run` or new Studio sessions. The new mode should reuse their design ideas, not combine
their old host agent loops or revive the tool RPC runtime.

## Shape of the plan

Planning starts with bounded recon of the allowed application and an inventory of observed APIs,
routes, components, user flows, and trust boundaries. The analyzer groups that inventory into
epics by **section of the app**: for example, Auth API, Orders API, admin console, and uploads.
An epic is not an attack category such as XSS or access control. Each observed surface item maps
to an epic, and the plan records areas that could not yet be enumerated.

Each epic contains tasks sized for one worker orchestrator: a bounded app surface and an
investigation goal with observable completion criteria. A task may require several Pentester
subtasks, but it should be narrow enough for a reviewer to judge from evidence. Finding a bug is
not required for completion; well-evidenced negative tests and exhausted hypotheses count as
coverage.

Example:

| Level | Example | Completion evidence |
| --- | --- | --- |
| Epic | Orders API | Its observed routes and trust boundaries are covered by closed tasks. |
| Task | Assess cross-account reads and updates of orders | Tested roles, request paths, expected and observed outcomes, and evidence for allowed and denied cases. |

Every epic and task has a stable ID, title, description, priority, and acceptance criteria. Tasks
also record their epic, dependencies, assigned worker, status, review history, and links to
evidence and candidate findings. The inventory-to-epic-to-task mapping makes missing coverage
visible during planning and epic closure.

## Workflow

```mermaid
flowchart LR
    R["Recon and draft epics/tasks"] --> U["Operator reviews and revises plan"]
    U --> B["Approved task board"]
    B --> A["Lead assigns task"]
    A --> W["Worker investigates and delegates"]
    W --> V["Task submitted for review"]
    V -->|complete| C["Task closed"]
    V -->|missing work| A
    W --> F["Candidate finding"]
    F --> FV["Independent Finding Validator"]
```

1. **Plan.** The analyzer inventories the app, drafts surface-based epics, and decomposes them
   into tasks. A planning reviewer checks that observed surface items are covered, epics do not
   overlap unnecessarily, and tasks have testable completion criteria. A failed automated review
   produces revision feedback; it does not silently approve an incomplete plan.
2. **Review with the operator.** Studio shows the epics, their tasks, coverage mapping, and
   acceptance criteria. The operator can discuss the draft with the lead in chat: add, split,
   merge, reprioritize, or rewrite epics and tasks. The lead returns a revised plan and a visible
   diff. Approval applies to an exact plan revision. Work starts only after that revision is
   approved.
3. **Assign.** The lead selects ready tasks using priority, dependencies, worker capacity, and
   overlap with active work. A worker may ask for a task or decline an assignment, but only the
   lead assigns or reassigns it. One task has at most one active worker lease. Workers can still
   send direct or group messages to the lead and other workers, and share evidence as in the
   historical Swarm design.
4. **Investigate.** The assigned worker orchestrates the task, dispatches bounded Pentester
   agents when useful, records attempted and unattempted work, and links concrete evidence to
   the task. The worker may request a Finding Validator for a candidate; the host schedules an
   independent actor and records the result. Task completion does not wait for the end of the
   engagement to start finding validation.
5. **Submit and review.** When the worker believes the task criteria are met, it moves the task
   to `to_verify` with an evidence dossier. The lead schedules an independent Task Reviewer.
   That reviewer cannot be the task's worker or one of its children. It checks the dossier and
   spot-checks its claims against available artifacts. It returns `complete` or `needs_work`,
   with a specific reason and next action. Only a successful review closes the task. Reviewer
   failure or timeout leaves it awaiting review for retry.
6. **Finish or continue.** A task needing more work returns to the assigned worker or the ready
   queue with the review comments intact. The lead closes an epic only when all of its tasks are
   closed and its observed surface and acceptance criteria are covered. A run finishes when all
   epics are closed and in-flight work and validations are resolved. If a budget or deadline is
   reached first, the report names incomplete tasks and the reasons they remain open.

## Task board rules

The host owns the board. Agent messages and local files are inputs, not authoritative status
changes. Status changes, ownership, plan revisions, and review decisions are durable events.

| Task status | Meaning | Allowed next step |
| --- | --- | --- |
| `not_started` | Approved work is ready or waiting for a dependency or worker. | Lead assigns it to a worker. |
| `in_progress` | One worker owns a live lease and is gathering evidence. | Worker submits it for review; lead may reassign it after release or lease expiry. |
| `to_verify` | A versioned evidence submission awaits Task Review. | Reviewer closes it or returns actionable gaps. |
| `closed` | Independent review accepted the completion evidence. | Reopen only through an explicit plan revision or a new coverage gap. |

Assignment and review are separate from status. On `needs_work`, the task becomes `in_progress`
if the worker keeps the assignment, or `not_started` if the lead requeues it. Blockers and
dependencies are recorded as fields rather than extra statuses, so an incomplete task remains
visible on the four-column board. A worker cannot set `closed`, and the lead cannot close a task
without a Task Reviewer verdict bound to that task's current revision and evidence submission.
The lead also cannot confirm a finding; only a Finding Validator can do that.

The lead derives epic progress from child tasks. Closing every listed task is necessary but not
sufficient if the inventory shows an uncovered route or the epic's acceptance criteria remain
unmet. The lead must add or revise tasks for that gap before closing the epic.

## Evidence and review

Each task has a host-owned dossier that survives worker changes and run recovery. It records the
task and plan revision, worker and child agent IDs, surface tested, methods and roles exercised,
positive and negative results, unresolved hypotheses, artifact references, candidate finding
IDs, and prior reviewer comments. Claims should point to concrete requests, responses, traces,
screenshots, or other retained evidence rather than relying on an agent summary.

The Task Reviewer judges **coverage of the task's acceptance criteria**. The Finding Validator
judges **one candidate vulnerability** and records its finding verdict independently. A task
can close with no confirmed finding. Finding rejection may still support coverage if the attempt
was real and documented. Candidate findings must have a recorded validation outcome or an
explicit pending reason before the task is closed; unreviewed candidates cannot disappear inside
a completion summary.

## Changes during execution

The approved plan is a starting inventory, not a claim that recon found every surface. Workers
may report a new route, flow, or trust boundary to the lead. The lead updates the coverage map
and creates a task in an existing epic when the new work fits its approved goal. A new epic,
removal of planned work, or material change to acceptance criteria produces a plan revision for
operator review. Unrelated approved tasks may continue while that revision is pending.

The operator can also talk to the lead during execution to change priorities or request task
and epic edits. Every applied edit increments the plan revision and appears in the board history.
If an edit changes an active task's goal or completion criteria, the lead pauses or releases its
assignment and gives the worker the new task revision before work resumes. A reviewer never
closes a task against stale criteria. Status questions can be answered from board state without
pausing active workers.

Plan edits do not change the engagement's frozen `pentest.md` scope or pinned routes. Testing a
new origin or path outside that snapshot requires a new run with a new scope snapshot.

## Roles and authority

| Role | Responsibility | Cannot do |
| --- | --- | --- |
| Operator | Review and revise the plan; steer priorities and scope for later runs. | Treat plan approval as tool or scope approval. |
| Lead orchestrator | Manage the board, assign work, coordinate workers, schedule Task Review, and report progress. | Self-confirm findings or close tasks without review. |
| Swarm worker orchestrator | Own one task at a time, communicate with peers, delegate bounded investigation, and submit evidence. | Self-assign or close a task. |
| Pentester | Investigate a focused delegated question and submit evidence or candidates. | Change the board or issue verdicts. |
| Task Reviewer | Independently judge a task submission against its criteria and evidence. | Confirm a vulnerability or change the approved task criteria. |
| Finding Validator | Reproduce or reject a candidate vulnerability. | Decide task or epic completion. |
| Command Validator | Review native actions under the frozen scope, as in the active runtime. | Decide findings or task completion. |

The host supervisor creates actors, assigns identities, enforces global and per-task budgets,
and records provenance. Worker orchestrators request child agents through that supervisor; they
do not start containers directly. Each native actor retains its own isolated Kali environment.
The board, messages, and evidence references provide coordination across actors without a
shared writable engagement mount.

## Studio and CLI experience

Studio should show the live board grouped by epic, with four task columns, owner, priority,
dependency or blocker, review state, and completion count. Opening a task shows its criteria,
evidence dossier, child activity, finding links, reviewer feedback, and history. The conversation
lets the operator discuss the plan and current work with the lead; proposed revisions are shown
as structured changes before approval. Board changes and messages update live from the host
journal so the UI can recover the same state after reconnecting.

The CLI should expose the same plan checkpoint, board progress, task details, and operator
questions in text. Studio and CLI must use the same host board and transition rules; UI text is
only a projection of durable state.

## Recovery, limits, and reporting

Worker leases prevent duplicate active ownership. If a worker crashes or its lease expires, the
lead requeues its task with the dossier intact. If a Task Reviewer fails, `to_verify` remains
open for retry. Cancellation stops child actors, preserves committed evidence and findings, and
records unfinished work. Each task has bounded attempts and time, and the run has global actor,
turn, validation, and deadline budgets. Exhausting a budget leaves an explicit incomplete task
with its blocker or review feedback; it never becomes `closed` by default.

The final report groups coverage by app area and records closed, open, and unverified tasks,
their evidence, and reviewer reasons. Confirmed, rejected, and pending findings remain a
separate section with their own verdict provenance. The report should make it clear whether an
area was tested without findings or was never adequately tested.

## Implementation direction and acceptance

Build the new `swarm` mode on the native host supervisor and runtime journal. Extend native actor
roles and host orchestration for worker orchestrators and Task Reviewers. Add one authoritative
plan and board store, then project it to Studio and CLI. Retire historical Ralph and Swarm
entry points, flags, state mutations, and UI affordances after the new path covers their intended
workflow. Existing Ralph and Swarm artifacts should remain readable as historical records;
they should not be silently treated as resumable state for the new board. The existing `a` and
`c` native modes can remain separate until a later decision changes them.

The refactor is complete when an offline scripted run can prove the full lifecycle: plan and
operator revision, lead assignment, concurrent worker progress, evidence handoff, Task Review
rejection and retry, accepted task and epic closure, finding validation independent of task
review, crash recovery, and a report that distinguishes tested, incomplete, and untested areas.
Native integration checks should prove actor isolation, scope enforcement, cancellation, and
Studio/CLI board recovery through the actual host journal.
