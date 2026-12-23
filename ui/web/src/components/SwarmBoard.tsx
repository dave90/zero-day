import { useState } from "react";

type Spec = {
  id: string;
  title: string;
  description: string;
  priority: number;
  acceptance_criteria: string[];
  epic_id?: string;
  dependencies?: string[];
  surface_ids?: string[];
};
type Task = {
  spec: Spec;
  status: string;
  assigned_worker: string | null;
  attempts: number;
  blocker: string;
  dossier: Record<string, unknown> | null;
  review_history: { decision: string; reason: string; next_action: string;
                    reviewer_id: string }[];
};
type Epic = { spec: Spec; closed: boolean; coverage_reason: string };
export type SwarmBoardState = {
  revision: number;
  approved_revision: number | null;
  phase: string;
  tasks: Record<string, Task>;
  epics: Record<string, Epic>;
  plan: { inventory: { id: string; description: string; epic_id: string }[];
          gaps: { id: string; description: string; epic_id: string }[] } | null;
  discoveries?: { id?: string; description: string; epic_id: string;
                  source?: string; task_id?: string; resolved: boolean }[];
  messages?: { id: string; sender: string; recipients: string[]; text: string }[];
};

const columns = [
  ["not_started", "Not started"],
  ["in_progress", "In progress"],
  ["to_verify", "To verify"],
  ["closed", "Closed"],
] as const;

function entries(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string =>
    typeof entry === "string") : [];
}

export function SwarmBoard({ board, history = [], historyTruncated = false, onResume,
  resumeBlocked }: {
  board: SwarmBoardState;
  history?: { operation: string; detail: Record<string, unknown>; timestamp: number }[];
  historyTruncated?: boolean;
  onResume?: () => void;
  resumeBlocked?: string;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const task = selected ? board.tasks[selected] : null;
  const allTasks = Object.values(board.tasks);
  const closed = allTasks.filter((item) => item.status === "closed").length;
  return (
    <section className="swarm-board" aria-label="Swarm task board">
      <div className="swarm-board-heading">
        <div>
          <strong>Swarm task board</strong>
          <span>Plan revision {board.approved_revision ?? board.revision} · {board.phase}</span>
        </div>
        <div className="row">
          <span>{closed}/{allTasks.length} tasks closed</span>
          {onResume && <button type="button" className="button" onClick={onResume}>
            Resume run
          </button>}
          {resumeBlocked && <span className="secondary">{resumeBlocked}</span>}
        </div>
      </div>
      {Object.values(board.epics).map((epic) => {
        const tasks = allTasks.filter((item) => item.spec.epic_id === epic.spec.id);
        const discoveries = board.discoveries?.filter((item) =>
          item.epic_id === epic.spec.id && !item.resolved) || [];
        return (
          <div className="swarm-epic" key={epic.spec.id}>
            <div className="swarm-epic-heading">
              <div>
                <strong>{epic.spec.title}</strong>
                <span>Priority {epic.spec.priority} · {tasks.filter((item) =>
                  item.status === "closed").length}/{tasks.length} closed</span>
              </div>
              <span>{epic.closed ? "Covered" : "Open"}</span>
            </div>
            <div className="swarm-columns">
              {columns.map(([status, title]) => (
                <div className="swarm-column" key={status}>
                  <h4>{title}</h4>
                  {tasks.filter((item) => item.status === status).map((item) => (
                    <button type="button" className="swarm-task" key={item.spec.id}
                      onClick={() => setSelected(item.spec.id)}>
                      <strong>{item.spec.title}</strong>
                      <span>P{item.spec.priority} · {item.assigned_worker || "Unassigned"}</span>
                      {item.blocker && <small>{item.blocker}</small>}
                    </button>
                  ))}
                </div>
              ))}
            </div>
            {discoveries.length > 0 && (
              <details className="swarm-discoveries">
                <summary>
                  <span className="swarm-discovery-heading">
                    <strong>Discovery reports to review</strong>
                    <small>Worker reports awaiting plan coverage review</small>
                  </span>
                  <span className="swarm-discovery-count">
                    {discoveries.length} {discoveries.length === 1 ? "report" : "reports"}
                  </span>
                </summary>
                <ol className="swarm-discovery-list">
                  {discoveries.map((item, index) => <li key={item.id || `${item.description}:${index}`}>
                    {(item.source || item.task_id) && <small>
                      {item.source && <>Reported by {item.source}</>}
                      {item.source && item.task_id && " · "}
                      {item.task_id && <>Task {item.task_id}</>}
                    </small>}
                    <p>{item.description}</p>
                  </li>)}
                </ol>
              </details>
            )}
          </div>
        );
      })}
      {!!board.messages?.length && (
        <section className="swarm-coordination" aria-label="Swarm coordination">
          <h3>Coordination</h3>
          <ul>{board.messages.slice(-12).map((message) =>
            <li key={message.id}>
              <strong>{message.sender} → {message.recipients.join(", ")}</strong>
              <span>{message.text}</span>
            </li>)}</ul>
        </section>
      )}
      {task && (
        <div className="swarm-task-detail" role="region" aria-label="Task details">
          <div className="swarm-detail-heading">
            <h3>{task.spec.title}</h3>
            <button type="button" onClick={() => setSelected(null)}>Close</button>
          </div>
          <p>{task.spec.description}</p>
          <p>Owner: {task.assigned_worker || "None"} · Attempts: {task.attempts} ·
            Dependencies: {task.spec.dependencies?.join(", ") || "None"}</p>
          <h4>Acceptance criteria</h4>
          <ul>{task.spec.acceptance_criteria.map((criterion) =>
            <li key={criterion}>{criterion}</li>)}</ul>
          <h4>Covered surfaces</h4>
          <ul>{(task.spec.surface_ids || []).map((id) => {
            const item = [...(board.plan?.inventory || []), ...(board.plan?.gaps || [])]
              .find((surface) => surface.id === id);
            return <li key={id}>{item?.description || id}</li>;
          })}</ul>
          {task.dossier && (
            <>
              <h4>Evidence dossier</h4>
              {(["surface_tested", "methods_and_roles", "positive_results",
                "negative_results", "unresolved_hypotheses", "artifacts",
                "candidate_ids", "child_agent_ids"] as const).map((key) => {
                const values = entries(task.dossier?.[key]);
                return values.length ? <div key={key}>
                  <strong>{key.replaceAll("_", " ")}</strong>
                  <ul>{values.map((value, index) => <li key={index}>{value}</li>)}</ul>
                </div> : null;
              })}
              {Object.entries(task.dossier.finding_outcomes || {}).map(([id, outcome]) => {
                const verdict = outcome as { verdict: string; reason: string };
                return <p key={id}>Finding {id}: {verdict.verdict} · {verdict.reason}</p>;
              })}
            </>
          )}
          {task.review_history.length > 0 && (
            <>
              <h4>Task Reviews</h4>
              <ul>{task.review_history.map((review, index) =>
                <li key={index}><strong>{review.decision}</strong> by {review.reviewer_id}: {review.reason}
                  {review.next_action && <> Next: {review.next_action}</>}</li>)}</ul>
            </>
          )}
          {history.filter((item) => item.detail.task_id === task.spec.id).length > 0 && (
            <>
              <h4>History</h4>
              <ul>{history.filter((item) => item.detail.task_id === task.spec.id)
                .map((item, index) => <li key={index}>{item.operation}</li>)}</ul>
            </>
          )}
          {historyTruncated && <p className="notice amber">
            Showing the latest 200 board transitions. Earlier task history is in
            Activity → Audit.
          </p>}
        </div>
      )}
    </section>
  );
}
