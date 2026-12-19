import { useState } from "react";
import { describe, it, expect } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { ModeCards, preset } from "../src/features/configuration";
import type { Config } from "../src/api/types";
const config: Config = {
  execution_mode: "c",
  backend: "codex",
  swarm_size: 1,
  ralph: false,
  ralph_resume: false,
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
  it("toggles Ralph swarm without losing its size or resume preference", () => {
    function Harness() {
      const [value, setValue] = useState<Config>({
        ...config,
        ralph: true,
        ralph_resume: true,
        swarm_size: 3,
      });
      return <ModeCards config={value} onChange={setValue} />;
    }
    render(<Harness />);
    const toggle = screen.getByRole("checkbox", { name: "Use swarm" });
    expect(toggle).toBeChecked();
    expect(screen.getByRole("spinbutton", { name: "Swarm size" })).toHaveValue(
      3,
    );
    fireEvent.click(screen.getByRole("button", { name: /Ralph/ }));
    expect(toggle).toBeChecked();
    fireEvent.click(toggle);
    expect(screen.queryByRole("spinbutton")).toBeNull();
    fireEvent.click(toggle);
    expect(screen.getByRole("spinbutton")).toHaveValue(3);
    expect(
      preset(
        { ...config, ralph: true, swarm_size: 4, ralph_resume: true },
        "ralph",
      ),
    ).toMatchObject({ swarm_size: 4, ralph_resume: true });
    cleanup();
  });
});
