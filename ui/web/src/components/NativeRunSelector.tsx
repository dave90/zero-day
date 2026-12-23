import type { Config } from "../api/types";

export function pinnedRoutes(text: string): string[] {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

export function nativeRunError(config: Config, routes: string): string {
  if (config.execution_mode !== "a" && config.execution_mode !== "c" &&
      config.execution_mode !== "swarm") {
    return "Select Single agent, Orchestrated, or Swarm.";
  }
  if (config.execution_mode === "swarm" && Number(config.max_subagents ?? 100) < 2) {
    return "Swarm needs at least two concurrent actor slots.";
  }
  if (config.native_daybreak_blue &&
      (!String(config.model ?? "").trim() ||
        String(config.model).toLowerCase().startsWith("claude"))) {
    return "Daybreak Blue requires an explicit Codex model.";
  }
  const parsed = pinnedRoutes(routes);
  if (parsed.length > 32 || parsed.some((route) => route.length > 500)) {
    return "Use at most 32 pinned routes, each under 500 characters.";
  }
  return "";
}

export function NativeRunSelector({
  id,
  routes,
  onRoutesChange,
  config,
}: {
  id: string;
  routes: string;
  onRoutesChange: (routes: string) => void;
  config: Config;
}) {
  const error = nativeRunError(config, routes);
  return (
    <fieldset className="native-run-selector">
      <legend>Target connection</legend>
      <div className="native-run-details">
          <p className="field-help">
            Zero runs agents in isolated Kali containers. To reach a target,
            Zero pins each site allowed in <code>pentest.md</code> to an IP
            address before agents start. Public sites are resolved automatically.
          </p>
          <label htmlFor={`${id}-routes`}>
            Pinned target routes (optional for public sites)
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
            For a local app or a specific endpoint, enter one route per allowed
            origin, such as <code>http://app.test:8080=127.0.0.1:8080</code>.
            The scope file still controls which requests Zero may send.
          </p>
          {error && <p className="native-run-error" role="status">{error}</p>}
      </div>
    </fieldset>
  );
}
