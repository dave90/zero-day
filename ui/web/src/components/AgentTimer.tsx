import { useEffect, useState } from "react";
import type { Actor, Session } from "../api/types";

export function orchestratorTimerActor(actor: Actor, session?: Session): Actor {
  if (actor.id !== "lead" || session?.config.execution_mode !== "c" || actor.finished_at != null)
    return actor;
  if (actor.timer_paused)
    return { ...actor, state: session.snapshot.lifecycle === "idle" ? "idle" : "waiting" };
  // Old runs did not journal pause durations. Freeze their idle display at the
  // last completed lead response rather than counting the time since then.
  if (actor.timer_elapsed_seconds == null && session.snapshot.lifecycle === "idle") {
    const completedAt = session.snapshot.messages.reduce((latest, message) =>
      message.actor === "lead" && message.complete && message.role === "assistant"
        ? Math.max(latest, message.timestamp) : latest, 0);
    return { ...actor, state: "idle", timer_paused: true,
      ...(actor.started_at != null && completedAt > 0 ? {
        timer_elapsed_seconds: Math.max(0, completedAt - actor.started_at),
        timer_observed_at: completedAt,
      } : {}),
    };
  }
  return actor;
}

export function AgentTimer({ actor }: { actor: Actor }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    setNow(Date.now() / 1000);
    if (actor.started_at == null || actor.finished_at != null || actor.timer_paused) return;
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [actor.started_at, actor.finished_at, actor.timer_paused, actor.timer_observed_at]);
  let seconds = actor.timer_elapsed_seconds;
  if (seconds == null && actor.started_at != null)
    seconds = (actor.finished_at ?? now) - actor.started_at;
  else if (seconds != null && actor.finished_at == null && !actor.timer_paused)
    seconds += Math.max(0, now - (actor.timer_observed_at ?? now));
  const elapsed = seconds == null ? null : Math.floor(Math.max(0, seconds));
  return <span className="mono agent-time">
    {elapsed == null ? "Elapsed unavailable" : `Elapsed: ${elapsed} s`}
    {actor.timeout_seconds == null ? " · No timeout" : ` / ${actor.timeout_seconds} s`}
    {actor.timer_paused && " · Waiting"}
  </span>;
}
