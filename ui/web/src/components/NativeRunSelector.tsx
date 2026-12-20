import type { Config } from "../api/types";

export type RunRuntime = "legacy" | "native_codex";

export function pinnedRoutes(text: string): string[] {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

export function daybreakConfig(config: Config, enabled: boolean): Config {
  const model = String(config.model ?? "").trim();
  return {
    ...config,
    native_daybreak_blue: enabled,
    model: enabled && (!model || model.toLowerCase().startsWith("claude"))
      ? "gpt-6-sol" : config.model,
  };
}

export function nativeRunError(config: Config, routes: string): string {
  if (config.backend !== "codex" ||
      (config.execution_mode !== "a" && config.execution_mode !== "c") ||
      Number(config.swarm_size) !== 1 || config.ralph || !config.container) {
    return "Native runs require Codex, Single agent or Orchestrated, and Docker without Swarm or Ralph.";
  }
  if (config.native_daybreak_blue &&
      (!String(config.model ?? "").trim() ||
        String(config.model).toLowerCase().startsWith("claude"))) {
    return "Daybreak Blue requires an explicit Codex model.";
  }
  const parsed = pinnedRoutes(routes);
  if (!parsed.length) return "Add a pinned route for every allowed target origin.";
  if (parsed.length > 32 || parsed.some((route) => route.length > 500)) {
    return "Use at most 32 pinned routes, each under 500 characters.";
  }
  return "";
}

export function NativeRunSelector({
  id,
  label,
  runtime,
  onRuntimeChange,
  routes,
  onRoutesChange,
  config,
  onConfigChange,
}: {
  id: string;
  label: string;
  runtime: RunRuntime;
  onRuntimeChange: (runtime: RunRuntime) => void;
  routes: string;
  onRoutesChange: (routes: string) => void;
  config: Config;
  onConfigChange: (config: Config) => void;
}) {
  const error = runtime === "native_codex" ? nativeRunError(config, routes) : "";
  return (
    <fieldset className="native-run-selector">
      <legend>Execution runtime</legend>
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        value={runtime}
        onChange={(event) => onRuntimeChange(event.target.value as RunRuntime)}
      >
        <option value="legacy">Current Zero runtime</option>
        <option value="native_codex">
          Native Codex in Kali · {config.execution_mode === "c" ? "orchestrated" : "single agent"}
        </option>
      </select>
      {runtime === "native_codex" && (
        <div className="native-run-details">
          <p className="field-help">
            Codex and its reviewed tools run in Kali. The engagement context
            needs a <code>zero-scope</code> block with allowed origins. This
            session accepts one goal{config.execution_mode === "c"
              ? " and dispatches up to three pentesters with independent finding validators."
              : "."}
          </p>
          <p className="field-help">
            Native turn limits: lead {String(config.native_lead_max_turns ?? 1)},
            pentester {String(config.native_pentester_max_turns ?? 1)}, Finding
            Validator {String(config.native_validator_max_turns ?? 1)}. Actors
            request another turn explicitly. Set these limits in Configure or
            the new attack form; the current runtime has separate limits.
          </p>
          <label className="toggle-row" htmlFor={`${id}-daybreak-blue`}>
            <input
              id={`${id}-daybreak-blue`}
              type="checkbox"
              checked={!!config.native_daybreak_blue}
              onChange={(event) => onConfigChange(daybreakConfig(config, event.target.checked))}
            />
            Daybreak Blue
          </label>
          <p className="field-help">
            Requests the Daybreak Blue cyber access program on every native
            Codex turn. Enabling it selects gpt-6-sol when no Codex model is
            pinned. The run checks model eligibility before any actor starts.
          </p>
          <label htmlFor={`${id}-routes`}>
            Pinned target routes · one ORIGIN=IP:PORT per line
          </label>
          <textarea
            id={`${id}-routes`}
            value={routes}
            onChange={(event) => onRoutesChange(event.target.value)}
            rows={3}
            placeholder="http://app.example:8080=127.0.0.1:8080"
            spellCheck={false}
          />
          <p className="field-help">
            Include exactly the allowed origins from <code>zero-scope</code>.
            Use a literal IP for each reachable endpoint. The gateway inspects
            HTTPS target Host and path before forwarding to the pinned endpoint.
          </p>
          {error && <p className="native-run-error" role="status">{error}</p>}
        </div>
      )}
    </fieldset>
  );
}
