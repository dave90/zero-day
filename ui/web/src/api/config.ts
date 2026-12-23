import type { Config, Schema } from "./types";

export function currentConfig(schema: Schema, saved?: Config): Config {
  const config: Config = {};
  for (const [key, fallback] of Object.entries(schema.defaults)) {
    config[key] = saved?.[key] === undefined ? fallback : saved[key];
  }
  if (config.execution_mode !== "a" && config.execution_mode !== "c" &&
      config.execution_mode !== "swarm")
    config.execution_mode = "c";
  if (typeof config.model === "string" && config.model.toLowerCase().startsWith("claude"))
    config.model = "";
  if (typeof config.max_subagents === "number")
    config.max_subagents = Math.min(100, Math.max(1, config.max_subagents));
  if (typeof config.max_total_subagents === "number")
    config.max_total_subagents = Math.min(500, Math.max(1, config.max_total_subagents));
  return config;
}
