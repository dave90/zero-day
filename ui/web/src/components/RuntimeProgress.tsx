import type { SessionState } from "../api/types";
import { runtimeStatus } from "../api/runtime-status";

export function RuntimeProgress({
  state,
  connected,
}: {
  state: SessionState;
  connected: boolean;
}) {
  const status = runtimeStatus(state);
  if (!status.running) return null;

  const label = connected ? status.label : "Live updates disconnected; reconnecting";
  return (
    <div className="runtime-progress" role="status" title={label}>
      <span className="sr-only">{label}</span>
      <span className="runtime-progress-dot" aria-hidden="true" />
      <span className="runtime-progress-dot" aria-hidden="true" />
      <span className="runtime-progress-dot" aria-hidden="true" />
    </div>
  );
}
