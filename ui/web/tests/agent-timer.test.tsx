import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AgentTimer } from "../src/components/AgentTimer";

afterEach(() => { cleanup(); vi.useRealTimers(); });

it("keeps non-orchestrator seconds continuous with no default timeout", () => {
  vi.useFakeTimers();
  vi.setSystemTime(100_000);
  const actor = { id: "pentester-1", state: "running", started_at: 100, timeout_seconds: null };
  const view = render(<AgentTimer actor={actor} />);
  expect(screen.getByText("Elapsed: 0 s · No timeout")).toBeVisible();
  act(() => { vi.advanceTimersByTime(2000); });
  view.rerender(<AgentTimer actor={{ ...actor, state: "idle" }} />);
  act(() => { vi.advanceTimersByTime(3000); });
  expect(screen.getByText("Elapsed: 5 s · No timeout")).toBeVisible();
});

it("shows a specified timeout and freezes the final elapsed seconds", () => {
  vi.useFakeTimers();
  vi.setSystemTime(100_000);
  const actor = { id: "validator", state: "running", started_at: 100, timeout_seconds: 10 };
  const view = render(<AgentTimer actor={actor} />);
  act(() => { vi.advanceTimersByTime(10_000); });
  view.rerender(<AgentTimer actor={{ ...actor, state: "timed_out", finished_at: 110 }} />);
  act(() => { vi.advanceTimersByTime(20_000); });
  expect(screen.getByText("Elapsed: 10 s / 10 s")).toBeVisible();
});

it("freezes an orchestrator clock while waiting and resumes its accumulated seconds", () => {
  vi.useFakeTimers();
  vi.setSystemTime(100_000);
  const actor = { id: "lead", state: "running", started_at: 1, timeout_seconds: 60,
    timer_elapsed_seconds: 10, timer_observed_at: 100, timer_paused: false };
  const view = render(<AgentTimer actor={actor} />);
  act(() => { vi.advanceTimersByTime(2000); });
  expect(screen.getByText("Elapsed: 12 s / 60 s")).toBeVisible();
  view.rerender(<AgentTimer actor={{ ...actor, timer_elapsed_seconds: 12,
    timer_observed_at: 102, timer_paused: true }} />);
  act(() => { vi.advanceTimersByTime(60_000); });
  expect(screen.getByText("Elapsed: 12 s / 60 s · Waiting")).toBeVisible();
  view.rerender(<AgentTimer actor={{ ...actor, timer_elapsed_seconds: 12,
    timer_observed_at: 162, timer_paused: false }} />);
  act(() => { vi.advanceTimersByTime(3000); });
  expect(screen.getByText("Elapsed: 15 s / 60 s")).toBeVisible();
});
