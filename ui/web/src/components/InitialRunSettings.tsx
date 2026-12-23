import type { Config, Schema } from "../api/types";
import { ModelSelect, modelConfig } from "./ModelSelect";
import { SwarmAgentSettings } from "./SwarmAgentSettings";

export function InitialRunSettings({
  config,
  schema,
  onChange,
}: {
  config: Config;
  schema: Schema;
  onChange: (config: Config) => void;
}) {
  const update = (key: string, value: Config[string]) =>
    onChange({ ...config, [key]: value });
  const field = (key: string) => schema.fields.find((f) => f.key === key)!;

  return (
    <div className="initial-run-settings">
      {config.execution_mode === "swarm" && (
        <SwarmAgentSettings config={config} schema={schema}
          onChange={onChange} idPrefix="new" />
      )}
      <fieldset className="initial-settings-section">
        <legend>Codex model</legend>
        <label className="initial-setting-label" htmlFor="config-model">Model</label>
        <ModelSelect
          value={String(config.model ?? "")}
          daybreakBlue={!!config.native_daybreak_blue}
          onChange={(choice) => onChange(modelConfig(config, choice))}
        />
        <p className="field-help">The selected model runs inside Kali for every actor.</p>
      </fieldset>
      <fieldset className="initial-settings-section">
        <legend>Investigation budgets</legend>
        <div className="form-grid initial-budget-grid">
          {[
            config.execution_mode === "swarm"
              ? "native_swarm_lead_max_turns" : "native_lead_max_turns",
            ...(config.execution_mode === "swarm" ? ["native_swarm_worker_max_turns"] : []),
            "native_pentester_max_turns",
            "native_validator_max_turns",
            "max_subagents",
            "max_total_subagents",
            "llm_timeout",
          ].map((key) => (
            <label key={key} htmlFor={"new-" + key}>
              {field(key).label}
              <input
                id={"new-" + key}
                type="number"
                min={1}
                max={key === "max_subagents" ? 100
                  : key === "max_total_subagents" ? 500
                  : key.startsWith("native_") ? 100 : undefined}
                step={1}
                required
                value={String(config[key] ?? "")}
                onChange={(event) => update(
                  key, event.target.value === "" ? "" : Number(event.target.value),
                )}
              />
            </label>
          ))}
        </div>
        <p className="field-help">
          Concurrent actors limits containers running at once. The specialist
          budget {config.execution_mode === "swarm"
            ? "limits Finding Validators" : "limits pentesters and Finding Validators"} across the run.
          Turn budgets and timeout apply to each actor turn.
        </p>
      </fieldset>
    </div>
  );
}
