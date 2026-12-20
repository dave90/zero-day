import { describe, it, expect } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { ModeCards, preset } from "../src/features/configuration";
import type { Config } from "../src/api/types";
import { daybreakConfig, nativeRunError } from "../src/components/NativeRunSelector";
const config: Config = {
  execution_mode: "c",
  backend: "codex",
  swarm_size: 1,
  ralph: false,
  ralph_resume: false,
  container: true,
};
describe("mode configuration", () => {
  it("normalizes all mutually exclusive execution paths", () => {
    const swarm = preset(config, "swarm");
    expect(swarm.swarm_size).toBe(2);
    expect(preset(swarm, "ralph")).toMatchObject({
      swarm_size: 1,
      ralph: true,
      execution_mode: "c",
    });
    expect(preset(swarm, "single")).toMatchObject({
      backend: "codex",
      execution_mode: "a",
      ralph: false,
      swarm_size: 1,
    });
    expect(preset(config, "single").execution_mode).toBe("a");
  });
  it("offers four labeled, keyboard accessible mode presets", () => {
    let updated = config;
    render(
      <ModeCards
        config={config}
        onChange={(c) => {
          updated = c;
        }}
      />,
    );
    expect(screen.getAllByRole("button")).toHaveLength(4);
    expect(screen.queryByRole("button", { name: /MCP delegated/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Single agent/ }));
    expect(updated.execution_mode).toBe("a");
    expect(updated.backend).toBe("codex");
    cleanup();
  });
  it("pins an explicit model when Daybreak Blue is enabled", () => {
    const enabled = daybreakConfig({ ...config, model: "claude-opus-5[1m]" }, true);
    expect(enabled).toMatchObject({ native_daybreak_blue: true, model: "gpt-6-sol" });
    expect(daybreakConfig(enabled, false).native_daybreak_blue).toBe(false);
    expect(nativeRunError({ ...enabled, model: "" }, "http://app=127.0.0.1:80"))
      .toMatch(/explicit Codex model/);
  });
});
