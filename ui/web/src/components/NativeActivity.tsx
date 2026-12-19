import { ShieldCheck, Terminal } from "lucide-react";
import type { NativeActivity } from "../api/types";
import { Badge } from "./common";

function reviewTitle(item: NativeActivity): string {
  if (item.stage === "proposal") return "Hook proposal observed";
  const subject =
    {
      scope: "Scope guard",
      reviewer: "Command Validator",
      operator: "Operator",
    }[item.stage || ""] || "Review";
  const decision =
    {
      allow: "allowed target",
      exclude: "denied action",
      ambiguous: "needs operator review",
      approve: "approved action",
      reject: "denied action",
      ask_user: "requested operator review",
    }[item.decision || ""] ||
    item.decision ||
    "recorded decision";
  return `${subject}: ${decision}`;
}

export function NativeActivityGroup({
  activity,
}: {
  activity: NativeActivity[];
}) {
  if (!activity.length) return null;
  return (
    <section className="native-activity" aria-label="Native review activity">
      <div className="native-activity-heading">
        <ShieldCheck size={16} />
        <div>
          <strong>Native review activity</strong>
          <small>Recorded decisions and provider observations</small>
        </div>
      </div>
      <ol className="native-activity-list">
        {activity.map((item) => {
          const review = item.kind === "native_review";
          const denied =
            review && ["exclude", "reject"].includes(item.decision || "");
          return (
            <li
              key={item.id}
              className={`native-activity-row${denied ? " denied" : ""}`}
            >
              <div className="native-activity-top">
                {review ? <ShieldCheck size={14} /> : <Terminal size={14} />}
                <strong>
                  {review
                    ? reviewTitle(item)
                    : `Provider reported ${item.event || "tool activity"}`}
                </strong>
                <Badge tone={denied ? "red" : review ? "amber" : ""}>
                  {review
                    ? item.authority === "host_decision"
                      ? "Host decision"
                      : "Untrusted proposal"
                    : "Untrusted telemetry"}
                </Badge>
              </div>
              <div className="native-activity-meta">
                <span>
                  Actor <code>{item.actor_id}</code>
                </span>
                <span>
                  Turn <code>{item.turn_id}</code>
                </span>
                {item.call_id && (
                  <span>
                    Call <code>{item.call_id}</code>
                  </span>
                )}
                {item.proposal_event_id && (
                  <span>
                    Proposal <code>{item.proposal_event_id}</code>
                  </span>
                )}
              </div>
              {review ? (
                <>
                  {item.tool && (
                    <div className="native-activity-detail">
                      Tool <code>{item.tool}</code>
                    </div>
                  )}
                  {item.reason && <p>{item.reason}</p>}
                  {item.final && <small>Final review decision</small>}
                  {item.stage === "proposal" && item.arguments && (
                    <details>
                      <summary>Exact proposed arguments</summary>
                      <pre>{JSON.stringify(item.arguments, null, 2)}</pre>
                    </details>
                  )}
                </>
              ) : (
                <>
                  <div className="native-activity-meta">
                    {item.provider_turn_id && (
                      <span>
                        Provider turn <code>{item.provider_turn_id}</code>
                      </span>
                    )}
                    {item.item_id && (
                      <span>
                        Item <code>{item.item_id}</code>
                      </span>
                    )}
                    {item.item_type && (
                      <span>
                        Type <code>{item.item_type}</code>
                      </span>
                    )}
                    {item.status && (
                      <span>
                        Status <code>{item.status}</code>
                      </span>
                    )}
                    {item.exit_code !== null &&
                      item.exit_code !== undefined && (
                        <span>
                          Exit <code>{item.exit_code}</code>
                        </span>
                      )}
                  </div>
                  <small>No verified link to a hook call.</small>
                </>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
