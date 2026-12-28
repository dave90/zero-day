import { describe, it, expect } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { ModeCards, preset } from "../src/features/configuration";
import type { Config } from "../src/api/types";
import { nativeRunError } from "../src/components/NativeRunSelector";
import { DAYBREAK_MODEL_OPTION, daybreakModelOption, modelConfig } from "../src/components/ModelSelect";
const config: Config = {
  execution_mode: "c",
  backend: "codex",
  swarm_size: 1,
  ralph: false,
  ralph_resume: false,
  container: true,
};
describe("mode configuration", () => {
  it("selects the native single-agent and orchestrated modes", () => {
    expect(preset(config, "single")).toMatchObject({
      backend: "codex",
      execution_mode: "a",
    });
    expect(preset(preset(config, "single"), "orchestrated").execution_mode).toBe("c");
  });
  it("offers three labeled, keyboard accessible mode presets", () => {
    let updated = config;
    render(
      <ModeCards
        config={config}
        onChange={(c) => {
          updated = c;
        }}
      />,
    );
    expect(screen.getAllByRole("button")).toHaveLength(3);
    expect(screen.getByRole("button", { name: /Swarm/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Ralph/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Single agent/ }));
    expect(updated.execution_mode).toBe("a");
    expect(updated.backend).toBe("codex");
    fireEvent.click(screen.getByRole("button", { name: /Swarm/ }));
    expect(updated.execution_mode).toBe("swarm");
    cleanup();
  });
  it("shows the effective Swarm worker limit in the mode choice", () => {
    render(<ModeCards config={{ ...config, execution_mode: "swarm",
      native_swarm_max_workers: 4, native_swarm_children_per_task: 3,
      max_subagents: 3 }} onChange={() => {}} />);
    expect(screen.getByRole("button", { name: /Swarm/ }))
      .toHaveTextContent("Up to 2 workers at once · 3 Pentesters per task");
    cleanup();
  });
  it("pins an explicit model when Daybreak Blue is enabled", () => {
    const enabled = modelConfig({ ...config, model: "claude-opus-5[1m]" }, DAYBREAK_MODEL_OPTION);
    expect(enabled).toMatchObject({ native_daybreak_blue: true, model: "gpt-6-sol" });
    expect(modelConfig(enabled, "gpt-6-sol").native_daybreak_blue).toBe(false);
    expect(modelConfig(enabled, daybreakModelOption("gpt-6.1-sol")))
      .toMatchObject({ model: "gpt-6.1-sol", native_daybreak_blue: true });
    expect(nativeRunError({ ...enabled, model: "" }, "http://app=127.0.0.1:80"))
      .toMatch(/explicit Codex model/);
  });
});
