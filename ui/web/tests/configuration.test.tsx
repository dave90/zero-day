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
  it("selects the native single-agent and orchestrated modes", () => {
    expect(preset(config, "single")).toMatchObject({
      backend: "codex",
      execution_mode: "a",
    });
    expect(preset(preset(config, "single"), "orchestrated").execution_mode).toBe("c");
  });
  it("offers two labeled, keyboard accessible mode presets", () => {
    let updated = config;
    render(
      <ModeCards
        config={config}
        onChange={(c) => {
          updated = c;
        }}
      />,
    );
    expect(screen.getAllByRole("button")).toHaveLength(2);
    expect(screen.queryByRole("button", { name: /Swarm|Ralph/ })).toBeNull();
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
