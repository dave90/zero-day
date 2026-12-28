import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Copy,
  Check,
  SlidersHorizontal,
  Layers,
  User,
} from "lucide-react";
import { api } from "../api/client";
import type { Config, Schema, ConfigField } from "../api/types";
import { currentConfig } from "../api/config";
import { ModelSelect, modelConfig } from "../components/ModelSelect";
import { NativeRunSelector, nativeRunError } from "../components/NativeRunSelector";
import { SwarmAgentSettings, swarmAgentLimits } from "../components/SwarmAgentSettings";
import { Dialog, ErrorBox, Loading } from "../components/common";
const GROUPS: Record<string, string[]> = {
  Execution: ["goal"],
  "Scope & context": ["files_root"],
  "Agents & budgets": ["max_subagents", "max_total_subagents"],
  "Agent timeouts": [
    "native_lead_timeout", "native_pentester_timeout", "native_validator_timeout",
    "native_swarm_worker_timeout", "native_task_reviewer_timeout",
    "native_plan_reviewer_timeout", "native_review_timeout",
  ],
  Model: ["model"],
  Sandbox: ["container_image"],
};
export function preset(c: Config, mode: string): Config {
  return {
    ...c,
    execution_mode: mode === "single" ? "a" : mode === "swarm" ? "swarm" : "c",
  };
}
export function ModeCards({
  config,
  onChange,
}: {
  config: Config;
  onChange: (c: Config) => void;
}) {
  const selected = config.execution_mode === "a" ? "single" :
    config.execution_mode === "swarm" ? "swarm" : "orchestrated";
  const swarm = swarmAgentLimits(config);
  return (
    <div className="mode-grid">
      {[
        {
          id: "orchestrated",
          title: "Orchestrated",
          text: "One lead. Focused specialists.",
          Icon: Layers,
        },
        {
          id: "swarm",
          title: "Swarm",
          text: selected === "swarm"
            ? `Up to ${swarm.workers} workers at once · ${swarm.childrenPerTask === null ? "No per-task Pentester limit" : `${swarm.childrenPerTask} Pentesters per task`}`
            : "One plan. Concurrent workers. Independent task review.",
          Icon: Layers,
        },
        {
          id: "single",
          title: "Single agent",
          text: "One investigator + validators.",
          Icon: User,
        },
      ].map(({ id, title, text, Icon }) => (
        <button
          key={id}
          type="button"
          className={`mode-card ${selected === id ? "selected" : ""}`}
          onClick={() => onChange(preset(config, id))}
          aria-pressed={selected === id}
        >
          <Icon size={19} />
          <strong>{title}</strong>
          <small>{text}</small>
          {selected === id && <Check className="mode-check" size={14} />}
        </button>
      ))}
    </div>
  );
}
export function ConfigSheet({
  initial,
  initialRoutes = [],
  onClose,
  onSave,
  running = false,
}: {
  initial: Config;
  initialRoutes?: string[];
  onClose: () => void;
  onSave: (cfg: Config, routes: string[]) => Promise<void>;
  running?: boolean;
}) {
  const { data: schema } = useQuery({
    queryKey: ["schema"],
    queryFn: () => api<Schema>("/config-schema"),
  });
  const [config, setConfig] = useState<Config>(initial),
    [routes, setRoutes] = useState(initialRoutes.join("\n")),
    [group, setGroup] = useState("Execution"),
    [error, setError] = useState(""),
    [command, setCommand] = useState(""),
    [saving, setSaving] = useState(false),
    [copied, setCopied] = useState(false);
  useEffect(() => {
    if (schema) setConfig((c) => currentConfig(schema, c));
  }, [schema]);
  useEffect(() => {
    let live = true;
    const t = setTimeout(
      () =>
        api<{ command: string }>("/config/validate", "POST", config)
          .then((r) => {
            if (live) {
              setCommand(r.command);
              setError("");
            }
          })
          .catch((e) => {
            if (live) setError(e.message);
          }),
      200,
    );
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [config]);
  const applyConfig = setConfig;
  const update = (f: ConfigField, value: Config[string]) =>
    applyConfig({ ...config, [f.key]: value });
  async function save() {
    setSaving(true);
    try {
      await api("/config/validate", "POST", config);
      const routeError = nativeRunError(config, routes);
      if (routeError) throw new Error(routeError);
      await onSave(config, routes.split(/\r?\n/).map((route) => route.trim()).filter(Boolean));
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  return (
    <Dialog title="Run configuration" onClose={onClose} wide>
      <div className="config-subtitle">
        {running
          ? "These settings apply to your next session. The active session keeps its configuration."
          : "Set the working style, boundaries, and budget for this assessment."}
      </div>
      {!schema ? (
        <Loading />
      ) : (
        <div className="config-layout">
          <nav className="config-nav" aria-label="Configuration sections">
            {Object.keys(GROUPS).map((g, i) => (
              <button
                key={g}
                className={group === g ? "selected" : ""}
                onClick={() => setGroup(g)}
              >
                <span>0{i + 1}</span>
                {g}
              </button>
            ))}
          </nav>
          <div className="config-fields">
            <div className="section-heading">
              <SlidersHorizontal size={17} />
              <h3>{group}</h3>
            </div>
            {group === "Execution" && <>
              <ModeCards config={config} onChange={applyConfig} />
              {config.execution_mode === "swarm" && (
                <SwarmAgentSettings config={config} schema={schema}
                  onChange={applyConfig} idPrefix="config" />
              )}
            </>}
            {group === "Scope & context" && <>
              <p className="notice">
                The zero-scope block in pentest.md sets the frozen target boundary.
              </p>
              <NativeRunSelector id="config-target" routes={routes}
                onRoutesChange={setRoutes} config={config} />
            </>}
            {group === "Agents & budgets" && (
              <p className="notice">
                Concurrent actors limits containers running at once. The total
                specialist budget caps pentesters and Finding Validators in
                Orchestrated mode. In Swarm, it caps Finding Validators.

              </p>
            )}
            {group === "Model" && (
              <p className="notice">
                The selected Codex model applies to every actor in the next session.
              </p>
            )}
            {group === "Agent timeouts" && <p className="notice">
              The orchestrator counts running seconds and pauses during child waits,
              operator questions, and idle time. Other agents count continuous
              elapsed seconds. Leave blank for no timeout.
            </p>}
            {GROUPS[group].filter((key) => group !== "Agent timeouts" ||
              config.execution_mode === "swarm" ||
              !["native_swarm_worker_timeout", "native_task_reviewer_timeout",
                "native_plan_reviewer_timeout"].includes(key)).map((k) => {
              const f = schema.fields.find((f) => f.key === k)!;
              const value = config[k];
              return (
                <div className="config-field" key={k}>
                  <div className="field-label">
                    <label htmlFor={"config-" + k}>{f.label}</label>
                    {f.flag && <code>{f.flag}</code>}
                  </div>
                  {k === "model" ? (
                    <ModelSelect
                      value={String(value ?? "")}
                      daybreakBlue={!!config.native_daybreak_blue}
                      onChange={(choice) => applyConfig(modelConfig(config, choice))}
                    />
                  ) : f.type === "boolean" ? (
                    <label className="toggle-row">
                      <input
                        id={"config-" + k}
                        type="checkbox"
                        checked={!!value}
                        onChange={(e) => update(f, e.target.checked)}
                      />
                      <span>{value ? "Enabled" : "Disabled"}</span>
                    </label>
                  ) : f.type === "select" ? (
                    <select
                      id={"config-" + k}
                      value={String(value ?? "")}
                      onChange={(e) => update(f, e.target.value)}
                    >
                      {f.choices.map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      id={"config-" + k}
                      type={f.type === "number" ? "number" : "text"}
                      min={k === "native_swarm_children_per_task" ? 0 : 1}
                      max={k === "max_subagents" ? 100
                        : k === "max_total_subagents" ? 500
                        : undefined}
                      step={1}
                      value={
                        String(value ?? "")
                      }
                      placeholder={
                        k === "model"
                          ? "Account default"
                          : f.default === null
                            ? k.endsWith("_timeout") ? "No timeout"
                              : k === "native_swarm_children_per_task" ? "No limit" : "Automatic / unset"
                            : ""
                      }
                      onChange={(e) =>
                        update(
                          f,
                          f.type === "number"
                            ? e.target.value === ""
                              ? null
                              : Number(e.target.value)
                            : e.target.value,
                        )
                      }
                    />
                  )}
                  <p className="field-help">
                    {k === "model"
                      ? "Model discovery lists catalog options without starting a model turn. Codex checks model access when the run starts."
                      : f.help}
                  </p>
                </div>
              );
            })}
            <div className="command-section">
              <div className="row spread">
                <h3>CLI command</h3>
                <button
                  className="text-button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(command);
                    setCopied(true);
                  }}
                >
                  {copied ? <Check size={14} /> : <Copy size={14} />}{" "}
                  {copied ? "Copied" : "Copy"}
                </button>
              </div>
              <pre>
                {command ||
                  "Resolve configuration errors to generate a command."}
              </pre>
            </div>
          </div>
        </div>
      )}
      <div className="dialog-footer">
        <ErrorBox error={error} />
        <button
          className="button subtle"
                  onClick={() => {
            if (schema) setConfig(schema.defaults);
          }}
        >
          Reset defaults
        </button>
        <div className="spacer" />
        <button className="button" onClick={onClose}>
          Cancel
        </button>
        <button
          className="button primary"
          disabled={saving || !!error}
          onClick={save}
        >
          {saving ? "Saving…" : "Save configuration"}
        </button>
      </div>
    </Dialog>
  );
}
