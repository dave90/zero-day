import { useEffect, useState } from "react";
import { ShieldCheck, Check, X, MessageCircle, FileText } from "lucide-react";
import { action } from "../api/client";
import type { Interaction } from "../api/types";
import { questionDrafts } from "../api/view-state";
import { PlanOutline } from "../components/PlanOutline";
import { Badge, ErrorBox } from "../components/common";

export function DecisionCard({
  request,
  sid,
}: {
  request: Interaction;
  sid: string;
}) {
  const [answer, setAnswer] = useState(
      questionDrafts.get(sid + request.id) || "",
    ),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!request.expires_at) return;
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, [request.expires_at]);
  const secondsLeft = request.expires_at == null ? null
    : Math.max(0, Math.ceil(request.expires_at - now));
  async function resolve(choice: string, custom = false) {
    setBusy(true);
    setError("");
    try {
      const kind =
        request.kind === "approval_prompt"
          ? "approvals"
          : request.kind === "ask_user"
            ? "questions"
            : "plans";
      const body =
        kind === "approvals"
          ? { decision: choice }
          : kind === "questions"
            ? {
                answer: choice,
                ...(custom && { custom: true }),
                actor_id: request.actor_id,
                ...(request.call_id && { call_id: request.call_id }),
              }
            : {
                decision: choice,
                feedback: answer,
                revision: request.revision,
              };
      await action(sid, `${kind}/${request.id}`, body);
      questionDrafts.delete(sid + request.id);
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }
  const approval = request.kind === "approval_prompt",
    plan = request.kind === "plan_checkpoint",
    actionReview = !approval && !plan && Boolean(request.tool && request.call_id);
  return (
    <section
      className="decision-card"
      aria-label={
        approval
          ? "Tool approval"
          : plan
            ? "Plan checkpoint"
            : "Operator question"
      }
    >
      <div className="decision-top">
        <span className="decision-symbol">
          {approval ? (
            <ShieldCheck size={17} />
          ) : plan ? (
            <FileText size={17} />
          ) : (
            <MessageCircle size={17} />
          )}
        </span>
        <div>
          <strong>
            {approval
              ? "Your approval is needed"
              : plan
                ? "Review the assessment plan"
                : "A question for you"}
          </strong>
          <small>
            {request.actor_id} · {request.id.slice(0, 12)}
          </small>
        </div>
        <Badge tone="amber">
          {approval
            ? "Awaiting decision"
            : plan
              ? "Plan checkpoint"
              : request.blocking
                ? "Blocking"
                : "Non-blocking"}
        </Badge>
      </div>
      <div className="decision-content">
        {approval ? (
          <>
            <div className="row">
              <code className="tool-name">{request.tool}</code>
              <Badge>{request.risk_level}</Badge>
              <Badge>{request.execution_location}</Badge>
            </div>
            {request.reason && <p>{request.reason}</p>}
            <pre>{JSON.stringify(request.args, null, 2)}</pre>
          </>
        ) : plan ? (
          <>
            <p>
              Only this plan revision will be approved. Task completion remains
              a reviewer decision.
            </p>
            {secondsLeft !== null && <p className="decision-expiry">
              {secondsLeft > 0
                ? `Automatically approves in ${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")} unless you respond.`
                : "Approval time reached; waiting for the host to resolve this plan."}
            </p>}
            {request.review_feedback && <p>Planning review: {request.review_feedback}</p>}
            <PlanOutline plan={request.plan || {}}
              previous={request.previous_plan} />
          </>
        ) : (
          <>
            <p>{request.question}</p>
            {secondsLeft !== null && <p className="decision-expiry">
              {secondsLeft > 0
                ? `Unanswered action denied in ${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")} or when this turn ends.`
                : "Decision time expired; waiting for the host to close this request."}
            </p>}
            {request.tool && request.args && (
              <>
                <div className="row">
                  <code className="tool-name">{request.tool}</code>
                  <Badge>Native action</Badge>
                  <Badge>{request.execution_location}</Badge>
                </div>
                {request.reason && <p>{request.reason}</p>}
                <small>
                  Call {request.call_id} · {request.cwd} · Scope{" "}
                  {request.scope_digest}
                </small>
                <pre>{JSON.stringify(request.args, null, 2)}</pre>
              </>
            )}
          </>
        )}
        {actionReview && <p>Send guidance to decline this action and ask the agent to revise it.</p>}
        {!approval && (
          <textarea
            aria-label={plan ? "Plan revision feedback" : actionReview ? "Your guidance" : "Your answer"}
            maxLength={8000}
            disabled={busy || secondsLeft === 0}
            value={answer}
            onChange={(e) => {
              setAnswer(e.target.value);
              questionDrafts.set(sid + request.id, e.target.value);
            }}
            placeholder={
              plan ? "Describe the changes you’d like…" : actionReview ? "Tell the agent what to change…" : "Type your answer…"
            }
            rows={3}
          />
        )}
        <ErrorBox error={error} />
      </div>
      <div className="decision-actions">
        {approval ? (
          <>
            <button
              className="button"
              disabled={busy}
              onClick={() => resolve("no")}
            >
              <X size={14} />
              Deny
            </button>
            {request.session_grant_allowed && (
              <button
                className="button"
                disabled={busy}
                onClick={() => resolve("always")}
              >
                Allow tool this session
              </button>
            )}
            <button
              className="button primary"
              disabled={busy}
              onClick={() => resolve("yes")}
            >
              <Check size={14} />
              Allow once
            </button>
          </>
        ) : plan ? (
          <>
            <button
              className="button"
              onClick={() => resolve("abort")}
              disabled={busy || secondsLeft === 0}
            >
              Abort plan
            </button>
            <button
              className="button"
              disabled={busy || !answer.trim() || secondsLeft === 0}
              onClick={() => resolve("revise")}
            >
              Request revision
            </button>
            <button
              className="button primary"
              onClick={() => resolve("approve")}
              disabled={busy || secondsLeft === 0}
            >
              Approve plan
            </button>
          </>
        ) : (
          <>
            {request.options?.map((option) => (
              <button
                className="button"
                disabled={busy || secondsLeft === 0}
                key={option}
                onClick={() => resolve(option)}
              >
                {option}
              </button>
            ))}
            <button
              className="button primary"
              disabled={busy || !answer.trim() || secondsLeft === 0}
              onClick={() => resolve(answer, true)}
            >
              {actionReview ? "Send guidance" : "Send answer"}
            </button>
          </>
        )}
      </div>
    </section>
  );
}
