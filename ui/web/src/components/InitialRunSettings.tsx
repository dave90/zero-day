import type { Config, Schema } from "../api/types";
import { ModelSelect } from "./ModelSelect";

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
      <fieldset className="initial-settings-section">
        <legend>Codex model</legend>
        <label className="initial-setting-label" htmlFor="config-model">Model</label>
        <ModelSelect
          value={String(config.model ?? "")}
          onChange={(model) => update("model", model)}
        />
        <p className="field-help">The selected model runs inside Kali for every actor.</p>
      </fieldset>
      <fieldset className="initial-settings-section">
        <legend>Investigation budgets</legend>
        <div className="form-grid initial-budget-grid">
          {[
            "native_lead_max_turns",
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
                min={key === "max_total_subagents" ? 0 : 1}
                max={key.startsWith("native_") ? 100 : undefined}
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
          Orchestrated runs use up to three pentesters and six independent finding
          validators. Turn budgets limit each actor; the timeout bounds one turn.
        </p>
      </fieldset>
    </div>
  );
}
