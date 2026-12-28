import type { Config, Schema } from "../api/types";

export function swarmAgentLimits(config: Config) {
  const requestedWorkers = Number(config.native_swarm_max_workers ?? 20);
  const concurrentActors = Number(config.max_subagents ?? 100);
  return {
    requestedWorkers,
    workers: Math.min(requestedWorkers, Math.max(1, concurrentActors - 1)),
    childrenPerTask: config.native_swarm_children_per_task == null
      ? null : Number(config.native_swarm_children_per_task),
    concurrentActors,
    validators: Number(config.max_total_subagents ?? 500),
  };
}

export function SwarmAgentSettings({
  config,
  schema,
  onChange,
  idPrefix,
}: {
  config: Config;
  schema: Schema;
  onChange: (config: Config) => void;
  idPrefix: string;
}) {
  const limits = swarmAgentLimits(config);
  return (
    <fieldset className="initial-settings-section swarm-agent-settings">
      <legend>Swarm agents</legend>
      <p className="field-help">
        Up to {limits.workers} worker {limits.workers === 1 ? "orchestrator" : "orchestrators"} at once.{" "}
        {limits.childrenPerTask === null
          ? "No per-task Pentester limit; children run one at a time."
          : `Each task can request up to ${limits.childrenPerTask} Pentesters, run one at a time.`}{" "}
        The approved plan determines how many tasks and agents actually run.
      </p>
      {limits.workers < limits.requestedWorkers && (
        <p className="field-help">
          The {limits.concurrentActors}-actor container limit reduces the configured worker count
          {" "}from {limits.requestedWorkers} to {limits.workers}.
        </p>
      )}
      <div className="form-grid initial-budget-grid">
        {([
          ["native_swarm_max_workers", 1, 100],
          ["native_swarm_children_per_task", 0, undefined],
          ["native_swarm_task_attempts", 1, 20],
        ] as const).map(([key, min, max]) => {
          const field = schema.fields.find((item) => item.key === key)!;
          return (
            <label key={key} htmlFor={`${idPrefix}-${key}`}>
              {field.label}
              <input
                id={`${idPrefix}-${key}`}
                type="number"
                min={min}
                max={max}
                step={1}
                required={field.default !== null}
                placeholder={field.default === null ? "No limit" : undefined}
                value={String(config[key] ?? "")}
                onChange={(event) => onChange({
                  ...config,
                  [key]: event.target.value === "" ? field.default === null ? null : "" : Number(event.target.value),
                })}
              />
              <small className="field-help">{field.help}</small>
            </label>
          );
        })}
      </div>
      <p className="field-help">
        Task Reviewers start for completed tasks. Finding Validators start for candidate findings,
        {" "}with a run-wide limit of {limits.validators}. All roles share the
        {" "}{limits.concurrentActors}-container concurrency limit.
      </p>
    </fieldset>
  );
}
