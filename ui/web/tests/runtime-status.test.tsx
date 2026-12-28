import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { emptyState, reduceEvent } from "../src/api/reducer";
import { runtimeStatus } from "../src/api/runtime-status";
import { RuntimeProgress } from "../src/components/RuntimeProgress";
import type { Event, SessionState } from "../src/api/types";

afterEach(cleanup);
const running = (): SessionState => ({
  ...emptyState(),
  lifecycle: "active",
  activity: "thinking",
  actors: {
    orchestrator: {
      id: "orchestrator",
      state: "active",
      subkind: "orchestrator",
    },
    p: {
      id: "p",
      parent_id: "orchestrator",
      state: "running",
      subkind: "pentester",
    },
    v: {
      id: "v",
      parent_id: "orchestrator",
      state: "running",
      subkind: "validator",
    },
    done: {
      id: "done",
      parent_id: "orchestrator",
      state: "done",
      subkind: "pentester",
    },
  },
  tools: {
    t: { call_id: "t", tool: "sqlmap", actor_id: "p", state: "tool_running" },
  },
});

describe("assessment progress", () => {
  it("explains automatic recovery while keeping interrupted history usable", () => {
    const state = { ...emptyState(), lifecycle: "stopping",
      effective: { recovery_pending: true } };
    expect(runtimeStatus(state).label).toBe("Recovering session");
    expect(runtimeStatus(state).detail).toContain("retries automatically");
    expect(runtimeStatus({ ...state, lifecycle: "interrupted" }).detail)
      .toContain("Send a message to continue");
  });

  it("shows actual child work and tools instead of only thinking", () => {
    const status = runtimeStatus(running());
    expect(status.label).toBe("Assessment running");
    expect(status.detail).toContain("1 pentester · 1 validator active");
    expect(status.detail).toContain("In progress: sqlmap");
  });

  it("a completed message does not mark a still-active goal finished", () => {
    const event = {
      schema_version: 1,
      seq: 1,
      kind: "agent_text_end",
      payload: {},
      message_id: "m",
      run_id: "r",
    } as Event;
    const state = reduceEvent(running(), event);
    expect(runtimeStatus(state).running).toBe(true);
    expect(runtimeStatus(state).label).toBe("Assessment running");
  });

  it("makes idle completion explicit while ignoring the root's stale active actor snapshot", () => {
    const state = {
      ...emptyState(),
      lifecycle: "idle",
      activity: "thinking",
      actors: { orchestrator: { id: "orchestrator", state: "active" } },
    };
    render(
      <RuntimeProgress
        state={state}
        connected
      />,
    );
    expect(runtimeStatus(state).label).toBe("Goal finished");
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(document.querySelector(".runtime-progress-dot")).toBeNull();
  });

  it("keeps background validation visible after the main goal goes idle", () => {
    const state = { ...running(), lifecycle: "idle" };
    expect(runtimeStatus(state).label).toBe("Background work running");
    expect(runtimeStatus(state).running).toBe(true);
  });

  it("labels an idle incomplete assessment with its unresolved checks", () => {
    const state = { ...emptyState(), lifecycle: "idle", effective: { outcome: "incomplete" } };
    expect(runtimeStatus(state).label).toBe("Goal closed with unresolved checks");
    expect(runtimeStatus(state).detail).toContain("Review the assessment report");
    expect(runtimeStatus(state).running).toBe(false);
    expect(runtimeStatus({ ...running(), lifecycle: "idle", effective: state.effective }).label)
      .toBe("Background work running");
  });

  it("prioritizes a background agent's pending approval even while the main agent is idle", () => {
    const state = { ...running(), lifecycle: "idle" };
    state.interactions.approval = {
      id: "approval",
      kind: "approval_prompt",
      actor_id: "v",
    };
    expect(runtimeStatus(state).label).toBe("Waiting for your decision");
    expect(runtimeStatus(state).detail).toContain("validator");
    expect(runtimeStatus(state).running).toBe(false);
  });

  it("shows three running dots while the assessment is active", () => {
    render(
      <RuntimeProgress
        state={running()}
        connected
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Assessment running");
    expect(document.querySelectorAll(".runtime-progress-dot")).toHaveLength(3);
  });

  it("labels lost updates and removes the indicator on terminal states", () => {
    const { rerender } = render(
      <RuntimeProgress state={running()} connected={false} />,
    );
    expect(screen.getByRole("status")).toHaveTextContent(/Live updates disconnected/);
    for (const lifecycle of ["closed", "interrupted", "failed"]) {
      rerender(
        <RuntimeProgress
          state={{ ...running(), lifecycle }}
          connected={false}
        />,
      );
      expect(document.querySelector(".runtime-progress-dot")).toBeNull();
      expect(screen.queryByRole("status")).not.toBeInTheDocument();
    }
  });
});
