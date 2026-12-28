import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { action } from "../src/api/client";
import { questionDrafts } from "../src/api/view-state";
import { DecisionCard } from "../src/features/decisions";

vi.mock("../src/api/client", () => ({ action: vi.fn() }));
beforeEach(() => {
  vi.mocked(action).mockReset().mockResolvedValue({});
  questionDrafts.clear();
});
afterEach(() => { cleanup(); vi.useRealTimers(); });

it("shows the plan auto-approval countdown and leaves approval to the host", () => {
  vi.useFakeTimers();
  const now = Date.now() / 1000;
  render(<DecisionCard sid="session" request={{ id: "plan", kind: "plan_checkpoint",
    actor_id: "lead", revision: 1, plan: {}, expires_at: now + 300 }} />);
  expect(screen.getByText(/Automatically approves in 5:00/)).toBeVisible();
  fireEvent.change(screen.getByRole("textbox", { name: "Plan revision feedback" }), {
    target: { value: "Please revise" },
  });
  expect(screen.getByRole("button", { name: "Request revision" })).toBeEnabled();
  act(() => vi.advanceTimersByTime(300_000));
  expect(screen.getByText(/Approval time reached/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Approve plan" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Abort plan" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Request revision" })).toBeDisabled();
  expect(action).not.toHaveBeenCalled();
});

it("accepts a custom answer alongside suggested answers, including old saved questions", async () => {
  render(<DecisionCard sid="session" request={{ id: "question", kind: "ask_user",
    actor_id: "pentester-1", question: "Which account?", options: ["Reader", "Writer"],
    free_form: false }} />);
  expect(screen.getByRole("button", { name: "Reader" })).toBeVisible();
  const input = screen.getByRole("textbox", { name: "Your answer" });
  fireEvent.change(input, { target: { value: "Use the auditor account instead" } });
  fireEvent.click(screen.getByRole("button", { name: "Send answer" }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("session", "questions/question", {
    actor_id: "pentester-1", answer: "Use the auditor account instead", custom: true,
  }));
});

it("keeps approval buttons and sends typed guidance distinctly from an approval", async () => {
  render(<DecisionCard sid="session" request={{ id: "review", kind: "ask_user",
    actor_id: "pentester-2", question: "Approve this action?", free_form: false,
    options: ["Deny action", "Approve this action"], tool: "Bash", call_id: "call-1",
    args: { command: "pwd" } }} />);
  expect(screen.getByRole("button", { name: "Approve this action" })).toBeVisible();
  fireEvent.change(screen.getByRole("textbox", { name: "Your guidance" }), {
    target: { value: "Approve this action" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Send guidance" }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("session", "questions/review", {
    actor_id: "pentester-2", call_id: "call-1", answer: "Approve this action", custom: true,
  }));
});

it("still sends a suggested answer with one click", async () => {
  render(<DecisionCard sid="session" request={{ id: "question", kind: "ask_user",
    actor_id: "lead", question: "Which account?", options: ["Reader", "Writer"] }} />);
  fireEvent.click(screen.getByRole("button", { name: "Reader" }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("session", "questions/question", {
    actor_id: "lead", answer: "Reader",
  }));
});
