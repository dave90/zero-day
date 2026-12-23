import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { api, resource } from "../api/client";
import type { Session } from "../api/types";
import { useViewState } from "../api/view-state";
import { Badge, Empty, ErrorBox, Loading, displayTime } from "../components/common";
import { DecisionCard } from "./decisions";

interface ApprovalRecord {
  id: string;
  timestamp: number;
  actor_id: string;
  outcome: "approved" | "denied";
  stage: string;
  decision: string;
  reason: string;
  tool: string;
  call_id: string;
  turn_id: string;
  arguments: Record<string, unknown>;
  execution: "not_approved" | "awaiting_observation" | "provider_started" |
    "provider_completed" | "provider_failed" | "outcome_unknown" | "unobserved";
}
interface ApprovalPage {
  items: ApprovalRecord[];
  counts: { approved: number; denied: number };
  next_offset: number | null;
}

const executionLabels: Record<ApprovalRecord["execution"], string> = {
  not_approved: "The action was denied.",
  awaiting_observation: "Awaiting a provider tool observation.",
  provider_started: "Provider reports this tool started.",
  provider_completed: "Provider reports this tool completed.",
  provider_failed: "Provider reports this tool failed.",
  outcome_unknown: "The actor turn ended without a completed tool observation.",
  unobserved: "No tool execution was observed before the actor turn ended.",
};

export function Approvals({ eid, session }: { eid: string; session?: Session }) {
  const [filter, setFilter] = useViewState(eid + ".approvals.filter", "all");
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [filter, session?.id]);
  const pending = Object.values(session?.snapshot.interactions || {});
  const historyFilter = filter === "approved" || filter === "denied" ? filter : "all";
  const { data, error, isPending } = useQuery({
    queryKey: ["approvals", eid, session?.id, historyFilter, offset],
    queryFn: () => api<ApprovalPage>(resource(eid, "approvals", session?.id) +
      (session?.id ? "&" : "?") +
      new URLSearchParams({ decision: historyFilter, offset: String(offset) })),
    enabled: !!session,
    refetchInterval: 3000,
  });
  const showPending = filter === "all" || filter === "pending";
  const showHistory = filter !== "pending";
  return (
    <div className="panel-page approvals-page">
      <div className="page-heading">
        <div>
          <div className="eyebrow">HOST REVIEW RECORD</div>
          <h2>Approvals</h2>
          <p>Review actions that need your decision and inspect recorded host decisions. Approval permits an action; provider tool observations are shown separately. An unanswered timed review is denied.</p>
        </div>
        <ShieldCheck size={24} />
      </div>
      <div className="filter-toolbar">
        <div className="segmented" aria-label="Filter approvals">
          {(["all", "pending", "approved", "denied"] as const).map((choice) => (
            <button key={choice} className={filter === choice ? "selected" : ""}
              aria-pressed={filter === choice} onClick={() => setFilter(choice)}>
              {choice[0].toUpperCase() + choice.slice(1)}
              {choice === "pending" && pending.length > 0 && ` ${pending.length}`}
              {choice === "approved" && data && ` ${data.counts.approved}`}
              {choice === "denied" && data && ` ${data.counts.denied}`}
            </button>
          ))}
        </div>
      </div>
      {showPending && pending.length > 0 && session && (
        <section className="approval-pending" aria-label="Pending approvals">
          <h3>Needs your decision</h3>
          {pending.map((request) => <DecisionCard key={request.id}
            request={request} sid={session.id} />)}
        </section>
      )}
      {showHistory && <>
        {data && <p className="approval-counts">
          <Badge tone="olive">{data.counts.approved} approved</Badge>
          <Badge tone="red">{data.counts.denied} denied</Badge>
        </p>}
        <ErrorBox error={error} />
        {!session ? <Empty title="No session yet">
          <p>Start an assessment to see its reviewed actions.</p>
        </Empty> : isPending ? <Loading /> : data?.items.length ? (
          <ol className="approval-history" aria-label="Approval history">
            {data.items.map((item) => <li key={item.id} className="approval-record">
              <div className="row spread">
                <strong>{item.tool || "Reviewed action"}</strong>
                <Badge tone={item.outcome === "approved" ? "olive" : "red"}>
                  {item.outcome}
                </Badge>
              </div>
              <div className="native-activity-meta">
                <span>{item.stage === "operator" ? "Operator" :
                  item.stage === "scope" ? "Scope guard" : "Command Validator"}</span>
                <span>Actor <code>{item.actor_id}</code></span>
                <span>Call <code>{item.call_id}</code></span>
                <time>{displayTime(item.timestamp)}</time>
              </div>
              {item.outcome === "approved" && <p className="field-help">
                {executionLabels[item.execution] || executionLabels.awaiting_observation}
              </p>}
              {item.reason && <p>{item.reason}</p>}
              {Object.keys(item.arguments).length > 0 && <details>
                <summary>Proposed arguments</summary>
                <pre>{JSON.stringify(item.arguments, null, 2)}</pre>
              </details>}
            </li>) }
          </ol>
        ) : <Empty title="No matching decisions">
          <p>Host decisions appear here as the run progresses.</p>
        </Empty>}
        {!!data?.items.length && <div className="pagination">
          <span className="field-help">{offset + 1}–{offset + data.items.length}</span>
          <button className="button" disabled={!offset}
            onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</button>
          <button className="button" disabled={data.next_offset == null}
            onClick={() => setOffset(data.next_offset || 0)}>Next</button>
        </div>}
      </>}
      {filter === "pending" && !pending.length && <Empty title="Nothing awaiting a decision">
        <p>New operator questions and plan checkpoints will appear here.</p>
      </Empty>}
    </div>
  );
}
