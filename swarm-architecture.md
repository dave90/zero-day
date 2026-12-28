# Swarm architecture

Proposed requirements draft for human-reviewed planning and approval.

## 1. Plan creation and approval

The planning process must produce a human-reviewable plan of epics and tasks that
accounts for the penetration test requested by the operator. The plan must be
grounded in the operator's request and `pentest.md` and remain within authorized
scope.

### Functional requirements

1. The plan must identify the operator's goals, authorized scope, exclusions,
   constraints, and available context. Assumptions and inferences must not
   silently expand scope or override exclusions or constraints.
2. Input conflicts, ambiguity, and missing information must be surfaced for
   resolution.
3. Every requested area and objective must be addressed by planned epics and tasks
   or explicitly marked unresolved.
4. Unknowns, assumptions, prerequisites, blockers, and coverage gaps must be
   visible, with their effects and required operator decisions. Conditions
   preventing completion, including dependencies and missing inputs, must be
   recorded as prerequisites or blockers.
5. Each task must define its planned work, acceptance criteria (definition of
   done), and required supporting evidence. A finding alone does not establish
   completion of all task criteria.
6. The creator must propose a versioned plan containing the epics, tasks, task
   completion criteria, and gaps.
7. An independent reviewer must assess the plan against the operator's request
   and `pentest.md`, covering scope compliance, requirement coverage, clarity of
   task acceptance criteria and evidence requirements, and treatment of assumptions,
   unknowns, prerequisites, and blockers.
8. Reviewer feedback must return to the creator for revision and independent
   re-review, following the loop inspired by the separate Ralph workflow.
   Feedback, revisions, and review outcomes must be retained per version, with
   changes and unresolved issues visible. Review must not silently waive
   requirements or conceal issues.
9. The exact independently reviewed version, review outcome, remaining gaps, and
   unresolved requirements must be presented to the operator for decision.
10. Initial execution requires approval of the exact presented, independently
    reviewed plan version, recorded against that version. Approval comes from operator
    acceptance or automatically after five minutes without an operator response
    following presentation. Revision requests and rejection prevent timeout
    approval. Operator feedback leaves the version unapproved and requests revision
    and independent re-review. Updates during execution follow the Plan updates
    workflow below.
11. The operator must be able to accept the plan with disclosed gaps, request
    revisions, or reject it. Requested revisions must pass through the creator
    and independent review loop before resubmission.
12. A complete plan must account for every stated operator requirement through
    planned epics and tasks or explicit unresolved entries, with gaps clear enough
    for operator decision. Review and approval establish the disposition of
    stated requirements and disclosed gaps; they neither guarantee discovery of
    every unknown application area nor prove exhaustive coverage.

### High-level workflow

Blocks are participants; arrows show numbered actions and exchanged information.
Approval ends planning.
Timeout approval is automatic and does not represent explicit operator approval.
The Plan agent and the independent plan reviewer are two distinct AI agents; the
operator is the human participant.

```mermaid
flowchart TD
    operator["Operator"]
    planner["Plan agent"]
    reviewer["Independent plan reviewer"]

    operator -->|1. Start: request + pentest.md| planner
    planner -->|2. Draft plan: board, epics, tasks| reviewer
    reviewer -->|3. Review feedback / revise and repeat 2–3| planner
    reviewer -->|4. Reviewed plan, outcome and gaps| operator
    operator -->|5a. Revision feedback / repeat 2–4| planner
    operator -->|5b. Approve exact version: operator or 5-minute no-response timeout — End| planner
```

1. The operator provides the request and `pentest.md` within authorized scope to
   the Plan agent.
2. The Plan agent creates or revises the draft plan containing the board, epics,
   and tasks, then submits it to the independent plan reviewer.
3. The reviewer evaluates the draft; if revision is needed, feedback returns to
   the Plan agent and steps 2–3 repeat.
4. The reviewer presents the reviewed version, review outcome, and remaining gaps
   to the operator.
5. The operator may request changes, returning to the Plan agent and repeating
   planning and independent review before reconsideration, reject the plan, or
   approve the exact reviewed version. Five minutes without any operator
   response automatically approves that version; approval ends planning.

### Board structure

This proposed planning data model refines the requirements above; it does not
describe an implemented contract.

The **board** is the versioned planning artifact containing the operator goal and
input references, authorized scope, exclusions, constraints, epics and tasks,
visible unknowns and gaps, and review and approval records linked to plan
versions. It is data, not an agent or diagram component.

An **epic** groups related tasks around one operator objective or authorized
assessment area. Epic closure is derived from all its tasks being closed;
unresolved coverage remains explicit. A finding alone does not establish epic
completion.

| Epic field | Information |
| --- | --- |
| Identifier | Unique reference within the board. |
| Title | Short name for the objective or area. |
| Description / purpose | Intended coverage and why it is required. |
| Scope / boundaries | Applicable authorized scope, exclusions, and constraints. |
| Assumptions / prerequisites / gaps | Assumptions, required inputs, and unresolved coverage, including their effects. |

A **task** is a bounded, reviewable unit of planned work within an epic, with a
clear definition of done and verifiable completion conditions.

| Task field | Information |
| --- | --- |
| Identifier | Unique reference within the board. |
| Parent epic | Reference to the containing epic. |
| Title | Short name for the planned work. |
| Description / limits | Intended work and its boundaries. |
| Authorized scope / exclusions | Applicable scope, exclusions, and constraints. |
| Prerequisites / dependencies / inputs | Required information, related task references, and input sources for planning visibility. |
| Acceptance criteria | Definition of done: observable completion conditions and supporting evidence, independent of whether a finding is identified. |
| Expected supporting evidence | Evidence required by each criterion; planned evidence requirements are distinct from evidence collected later. |
| Assumptions / blockers / gaps | Assumptions, impediments, unresolved questions, and coverage gaps, with their effects and required decisions. |
| Work log | Chronological entries recording timestamp, author/agent, action summary, observations/results, and evidence or artifact references; may include blockers and unresolved questions. Records actual work, preserves prior entries, and may be empty during planning. |

Work-log observations alone do not establish task completion.

Acceptance criteria must specify observable conditions and evidence rather than
vague instructions such as “investigate thoroughly.”
A completed task can record a finding or no finding; blocked or inconclusive work
must remain explicit and must not be represented as a successful test.

- Epics and tasks must align with operator goals and authorized scope, with
  uncovered objectives explicitly unresolved.
- Each task belongs to one epic, derived from its Parent epic reference; task
  acceptance criteria govern task completion.
- Unavailable information must be explicit rather than silently invented.

## 2. Swarm execution

### Operational workflow

When execution begins, the Communication agent and the swarm of agents become
active automatically. In this workflow, the Communication agent's role is to handle
communication with the operator; it is the only agent that communicates directly
with the operator. The swarm agents (for example, 10, 20, or 50) autonomously take
tasks from the approved board and work concurrently.

Swarm agents communicate directly with one another to share context and coordinate
work. Communication supports **one-to-one** direct messages, **one-to-N** messages
to a selected group, **N-to-N** exchanges among group members like a group chat,
and **broadcasts** to all other active swarm agents. Agents can create temporary
groups around shared work. This follows the peer communication model on `main`,
which supports direct, group, and broadcast messages with retained inboxes.

Task ownership is not exclusive: one or more swarm agents can work on the same
task together. Every task requires independent review before it can be closed.

Each task has one of four statuses:

| Status | Meaning |
| --- | --- |
| Pending | The initial state: the task is on the board waiting for one or more agents to take it. Tasks returned by a reviewer also enter this state with feedback attached. |
| In progress | One or more swarm agents are working on the task. Other agents can join the work. |
| In review | The contributing agents have submitted the task for closure, and it is awaiting or undergoing independent review. |
| Completed | An independent reviewer has confirmed that the task's acceptance criteria are satisfied. The task is closed. |

The task board must enforce these transition permissions: swarm agents may move a
task from **Pending** to **In progress** and submit it from **In progress** to
**In review**. Only the assigned independent task reviewer may move a task from
**In review** to **Completed** or back to **Pending** with feedback. Swarm agents
cannot close any task, including tasks they did not contribute to, or make the
reviewer's return-to-Pending decision. The board must reject unauthorized status
changes based on the acting agent's identity and role.

Every task status change is automatically broadcast to all swarm agents.

Blocks are participants; arrows show communication, numbered actions, and task
status changes. The Communication agent and swarm become active automatically at
step 1. Operator communication remains available throughout the workflow.
The independent task reviewer is distinct from every agent that contributed to
the task. The numbers correspond to the steps below.

```mermaid
flowchart TD
    operator["Operator"]
    communication["Communication agent"]
    swarm["Swarm agents: 10, 20, or 50 peers"]
    reviewer["Independent task reviewer"]

    operator <-->|Questions, instructions and updates| communication
    communication <-->|Operator communication| swarm
    swarm -->|2. Take or join task: Pending to In progress / broadcast status change to all peers| swarm
    swarm -->|3. Work together: one-to-one, one-to-N, N-to-N and broadcast| swarm
    swarm -->|4. Submit task and evidence: In review / broadcast status change to all peers| reviewer
    reviewer -->|5a. Reviewer closes task: Completed / broadcast status change to all peers| swarm
    reviewer -->|5b. Reviewer returns task: Pending + feedback / broadcast to all peers / 6. Repeat work and review| swarm
```

1. **Become active.** Execution automatically activates both the Communication
   agent and the swarm. The Communication agent handles operator communication while
   the swarm begins working autonomously from the approved board.
2. **Take or join a task.** Available swarm agents take a **Pending** task from
   the board, moving it to **In progress**, or join agents already working on an
   **In progress** task. Multiple agents can contribute to the same task. The board
   broadcasts each status change to all swarm agents.
3. **Work together.** Agents carry out their tasks, communicate with one another
   as needed, and record their work and supporting evidence in the task work log.
   Questions or updates for the operator pass through the Communication agent.
4. **Submit for review.** When all contributing agents agree the task is ready,
   they submit the task and supporting evidence to an independent reviewer agent
   and move the task to **In review**, triggering a broadcast to all swarm agents.
   The reviewer must be distinct from every agent that worked on the task. Swarm
   agents have no permission to close tasks.
5. **Review completion.** The reviewer checks whether the work and evidence
   satisfy the task's acceptance criteria. If they do, the reviewer closes the task
   by moving it to **Completed**. Otherwise, the reviewer returns it to **Pending**
   with feedback attached and its prior work log and evidence retained.
   Either transition triggers a broadcast to all swarm agents, including the
   feedback when the task is returned.
6. **Repeat the cycle.** Agents use status broadcasts and the board to identify
   remaining or returned tasks, take or join work, address any reviewer feedback,
   and submit completed work for independent review again. The cycle continues
   until all tasks are **Completed** or execution is stopped, with unresolved work
   visible on the board.

### Operator communication

The Communication agent is the operator's point of contact with the swarm. When
the operator asks a question, it gathers the information needed to answer from
the board, conversations with specific swarm agents, or both, then responds to the
operator. It can read task statuses, work logs, reviewer feedback, and supporting
evidence, and contact the agents working on relevant tasks for additional context.

Blocks are participants; arrows show numbered actions and exchanged information.
Board inspection and agent conversations are used as needed. The board is a data
source inspected by the Communication agent. Swarm agents reply through the
Communication agent, which remains the only agent communicating directly with
the operator.

```mermaid
flowchart TD
    operator["Operator"]
    communication["Communication agent"]
    agent["Relevant swarm agent"]

    operator -->|1. Ask a question| communication
    communication -->|2. Inspect board information as needed| communication
    communication -->|3. Start a conversation as needed| agent
    agent -->|4. Return information / repeat 3–4 for clarification| communication
    communication -->|5. Answer the operator| operator
```

1. **Receive the question.** The operator asks the Communication agent for
   information about the assessment or ongoing work.
2. **Consult the board.** As needed, the Communication agent reads relevant board
   information to understand the current work and retrieve recorded results.
3. **Contact relevant agents.** As needed, it starts a conversation with a
   particular swarm agent, or separate conversations with multiple relevant
   agents, to obtain information or clarification.
4. **Gather responses.** The contacted agents return the requested information.
   The Communication agent can ask follow-up questions until it has the available
   context needed to respond.
5. **Reply to the operator.** The Communication agent combines the retrieved
   information into an answer, making any missing or unresolved information clear.

### Plan updates

Any swarm agent can propose a board update with a reason. An independent reviewer,
distinct from the proposer, checks scope, duplicates, acceptance criteria, and
evidence requirements, returning feedback for revision and re-review as needed.

- **New task or epic:** the reviewer can merge it automatically within the goals
  and scope authorized by the initial plan approval.
- **Edit to an existing task or epic:** the Communication agent presents the exact
  reviewed change and its effects to the operator. The operator can approve the
  exact change or give feedback, leaving it unapproved. Feedback stops the approval
  timer and passes through the Communication agent and reviewer
  back to the proposing swarm agent. The revised proposal repeats independent
  review and presentation to the operator. Approval is explicit or follows five
  minutes without any response after presentation. Rejection prevents approval.
  Additions that replace or change existing work follow this same path.

The board permits only the reviewer to apply updates through these approval paths;
swarm agents can only propose them. Each applied update creates a new plan version,
preserves work and review history, and is broadcast to all swarm agents. Unaffected
work continues while proposed changes await approval.

```mermaid
flowchart TD
    proposer["Proposing swarm agent"]
    reviewer["Independent plan update reviewer"]
    communication["Communication agent"]
    operator["Operator"]
    swarm["Swarm agents"]

    proposer -->|1. Propose update + reason| reviewer
    reviewer -->|2. Reviewer or operator revision feedback / revise and repeat 1–5| proposer
    reviewer -->|3a. Approve new task or epic: merge and broadcast| swarm
    reviewer -->|3b. Reviewed edit| communication
    communication -->|4. Present exact reviewed edit| operator
    operator -->|Approve OR give feedback: unapproved / rejection stops proposal| communication
    communication -->|5. Feedback for revision OR approval: explicit or 5-minute no-response timeout| reviewer
    reviewer -->|6. Apply approved edit and broadcast| swarm
```

## 3. Agent MCP interface

The host exposes a shared MCP interface with tools restricted by agent role. The
following tools are proposed contracts for the workflows above.

### Agents

1. **Plan agent:** creates and revises the initial plan.
2. **Independent plan reviewer:** reviews the initial plan and requests revisions.
3. **Communication agent:** handles operator questions, answers, feedback, and
   approval requests during execution.
4. **Swarm agents:** collaborate on tasks and propose board updates.
5. **Independent task reviewer:** decides whether a task is completed or returned
   to Pending.
6. **Independent plan update reviewer:** reviews board proposals and applies
   authorized additions or edits.

The proposing swarm agent is a swarm agent acting as a proposal's author. The
operator is human, not an agent.

### Shared tools

All roles receive these tools within their authorized context:

| MCP tool | Purpose |
| --- | --- |
| `context_read` | Read the operator request, frozen scope, and constraints. |
| `board_read` | Read plan versions, epics, tasks, work logs, proposals, and review records. |
| `evidence_read` | Retrieve authorized supporting evidence by reference. |
| `agent_list` | Identify available agents and their roles. |
| `message_send` | Send a direct, group, or broadcast message to agents. |
| `inbox_read`, `event_wait` | Receive messages, review assignments, and board notifications. |

### Tools by agent

Each role receives the shared tools plus the following capabilities:

| Agent | MCP tools and permissions |
| --- | --- |
| Plan agent | `plan_draft_write` creates or revises a versioned draft; `plan_submit_review` submits that exact version for independent review. Neither tool changes the active board. During initial planning, `operator_inbox_read` and `operator_reply` support direct communication with the operator. |
| Independent plan reviewer | `plan_review_record` returns revision feedback or marks the exact version ready for operator approval. During initial planning, `approval_present` and `approval_read` support the operator approval flow in section 1. |
| Communication agent | During execution, `operator_inbox_read` receives questions and feedback; `operator_reply` answers the operator; `approval_present` presents an independently reviewed edit; `approval_read` retrieves the recorded decision, feedback, and timer state. |
| Swarm agents | `task_join` starts a Pending task or joins an In progress task; `task_log_append` records work and evidence references; `task_submit_review` moves a task to In review after all contributors agree. `group_create` and `group_update` manage collaboration groups. `board_update_propose` and `board_update_revise` submit or revise the agent's proposals. |
| Independent task reviewer | `task_review_decide` records a verdict and atomically moves an assigned In review task to Completed or Pending, with feedback required for return. |
| Independent plan update reviewer | `board_update_review` records feedback or a review outcome; `board_update_apply` merges a reviewed addition under the initial authorization or an exact reviewed edit with recorded operator approval. |

### Host enforcement

- The host authenticates agent identity and enforces role permissions and reviewer
  independence. Messages cannot grant authority. Swarm agents cannot close tasks
  or apply board proposals.
- During execution, only the Communication agent accesses the operator channel;
  swarm agents cannot communicate directly with the operator. During initial
  planning, the direct exchanges in section 1 are permitted. Operator decisions
  come from the authenticated operator interface;
  agents cannot manufacture approval. The host starts the five-minute timer after
  presentation and applies the response rules defined above.
- Reviews, approvals, and mutations reference exact versions. Stale updates must
  be reviewed against the current version before application. The host activates
  the initial plan only after approval.
- Board writes retain history and generate the required broadcasts automatically.
  Task collaboration permits multiple contributors; a task reviewer must be
  independent of all of them. Failed operations return explicit errors, and
  retries must not duplicate changes or approval requests.

## 4. Deep dive

The following topics capture architectural decisions and remaining questions for
the implementation handoff. They concern observable behavior, authority, and guarantees;
internal classes and implementation structure remain developer decisions.

### Failure and recovery

Run recovery is available only after the initial plan has been approved. A failure,
stop, or interruption during initial planning requires planning to restart; an
unapproved draft cannot be recovered as an executable run.

After initial approval, the conversation and run state must be preserved. The
operator can send a message in the same conversation to continue communication or
request continuation of a previous run. The Communication agent recovers the saved
context, and the swarm resumes unfinished work from the last recorded state under
the latest approved plan and scope. A pending, unapproved plan update cannot replace
that approved version during recovery.

Recovery retains the board, task statuses, work logs, evidence, proposals, reviews,
and approval records. Completed tasks remain completed; interrupted work remains
incomplete and still requires independent review before closure. The Communication
agent informs the operator of the failure, recovery outcome, and any blockers
preventing continuation.

### Shared task responsibility

Agents working on the same task must communicate, coordinate their contributions,
and share results. All contributing agents must agree that the task is ready before
it is submitted for independent review. They select one contributor to submit the
combined work and supporting evidence on behalf of the group, with their agreement
recorded in the task work log. Without agreement, the task remains In progress.
The reviewer must be independent of every contributing agent.

### Operator feedback and approval timing

Approval and feedback are mutually exclusive outcomes. The operator either
approves the exact reviewed plan or change, or provides feedback that leaves it
unapproved. There is no approval-with-feedback option. Feedback is recorded and
returned for revision and independent re-review before presentation again.

The five-minute timer starts when the reviewed version is presented. Any operator
response stops that timer; only an explicit approval or five minutes without any
response grants approval. A revised version requires a new presentation and timer.
Delivery confirmation and pending timer behavior after disconnection or restart
remain to be defined.

### Event delivery and waiting

Define whether missed broadcasts are retained and delivered after an agent
reconnects, and how duplicate or out-of-order notifications are handled. Clarify
what an event wait observes and how timeout or interruption is reported. A timeout
must not imply that the awaited review or status change has occurred.

### Run completion

The run is complete when all tasks on the board have status **Completed**. Stopping
or interrupting execution while tasks remain unfinished does not complete the run.

### Communication by phase

During initial planning, the operator can communicate directly with the Plan agent
and participate in the review and approval flow described in section 1. During
execution, all operator communication passes through the Communication agent.
The operator does not communicate one-to-one with swarm agents; questions,
responses, and feedback are relayed through the Communication agent.
