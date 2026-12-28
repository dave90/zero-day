import { afterEach, beforeAll, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { emptyState } from "../src/api/reducer";
import type { Session } from "../src/api/types";
import { Agents } from "../src/features/evidence";

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(cleanup);

it("shows elapsed seconds, journaled memory, and recorded tasks", () => {
  const longUpdate = "I mapped the login route and checked how the page responds to an anonymous request. The saved journal keeps this complete update for later review.";
  const session: Session = {
    id: "session",
    engagement_id: "attack",
    created_at: 1,
    run_id: "run",
    context_revision: 1,
    context: "",
    history_path: null,
    runtime: "native_codex",
    config: { execution_mode: "c", goal: "Assess the target", native_lead_timeout: 25 },
    snapshot: {
      ...emptyState(),
      lifecycle: "closed",
      actors: { lead: { id: "lead", subkind: "orchestrator", state: "done", started_at: 1000, finished_at: 1001 } },
      messages: [
        { id: "update", role: "assistant", actor: "lead", text: longUpdate,
          complete: true, timestamp: 1, run_id: "run" },
        { id: "plan", role: "assistant", actor: "lead",
          text: JSON.stringify({ pentester_goals: ["Check login", "Check upload"] }),
          complete: true, timestamp: 2, run_id: "run" },
      ],
    },
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <Agents session={session} eid="attack" sid="session" selected="lead" onSelect={() => {}} />
    </QueryClientProvider>,
  );

  expect(screen.getAllByText("Elapsed: 1 s · No timeout")[0]).toBeVisible();
  expect(screen.getByText("Elapsed time")).toBeVisible();
  expect(screen.queryByText(/Codex turns/)).toBeNull();
  expect(screen.getByText(/The orchestrator clock pauses during child waits/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "memory" }));
  expect(screen.getByText(/Full agent messages saved in this run/)).toBeVisible();
  expect(screen.getByText(longUpdate)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "todos" }));
  expect(screen.getByText("Check login")).toBeVisible();
  expect(screen.getByText("Check upload")).toBeVisible();
});

it("shows saved pentester and validator assignments as working objectives", () => {
  const session: Session = {
    id: "session", engagement_id: "attack", created_at: 1, run_id: "run",
    context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", config: { execution_mode: "c", goal: "Assess the target" },
    snapshot: { ...emptyState(), lifecycle: "closed", actors: {
      "pentester-1": { id: "pentester-1", subkind: "pentester", state: "done" },
      "finding-validator-1": { id: "finding-validator-1", subkind: "validator", state: "done" },
    } },
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["actor-objectives", "attack", "session"], {
    "pentester-1": "Check login authorization.",
    "finding-validator-1": "Independently validate: Login bypass · GET /login",
  });
  const view = (selected: string) => <QueryClientProvider client={client}>
    <Agents session={session} eid="attack" sid="session" selected={selected}
      onSelect={() => {}} />
  </QueryClientProvider>;
  const rendered = render(view("pentester-1"));
  expect(screen.getAllByText("Check login authorization.").length).toBeGreaterThan(0);
  rendered.rerender(view("finding-validator-1"));
  expect(screen.getAllByText("Independently validate: Login bypass · GET /login").length)
    .toBeGreaterThan(0);
  expect(screen.queryByText("No objective recorded")).toBeNull();
});

it("keeps running Swarm children under their parents when a parent finishes", () => {
  const session: Session = {
    id: "session", engagement_id: "attack", created_at: 1, run_id: "run",
    context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", config: { execution_mode: "swarm", goal: "Assess the target" },
    snapshot: { ...emptyState(), lifecycle: "active", actors: {
      lead: { id: "lead", subkind: "orchestrator", state: "done", started_at: 1000, finished_at: 1001 },
      "worker-1": { id: "worker-1", subkind: "swarm_worker", parent_id: "lead",
        state: "done", started_at: 1000, finished_at: 1001 },
      "worker-2": { id: "worker-2", subkind: "swarm_worker", parent_id: "lead",
        state: "running", started_at: 1000, finished_at: 1001 },
      "worker-3": { id: "worker-3", subkind: "swarm_worker", parent_id: "lead",
        state: "done", started_at: 1000, finished_at: 1001 },
      "worker-4": { id: "worker-4", subkind: "swarm_worker", parent_id: "lead",
        state: "running", started_at: 1000, finished_at: 1001 },
      "pentester-1": { id: "pentester-1", subkind: "pentester", parent_id: "worker-1",
        state: "running", started_at: 1000, finished_at: 1001 },
    } },
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = (current: Session) => <QueryClientProvider client={client}>
    <Agents session={current} eid="attack" sid="session" selected={null}
      onSelect={() => {}} />
  </QueryClientProvider>;
  const ids = () => screen.getAllByRole("button", { name: /Elapsed:/ })
    .map((button) => button.querySelector("strong span")?.textContent);
  const rendered = render(view(session));
  expect(ids()).toEqual(["lead", "worker-1", "pentester-1", "worker-2",
    "worker-4", "worker-3"]);
  expect(screen.getByText("Planning finished")).toBeVisible();
  expect(screen.getByText("Plan actor finished · Host coordination continues"))
    .toBeVisible();
  const workerGroup = screen.getByRole("region", { name: "Agent worker-1" });
  expect(workerGroup).toContainElement(screen.getByRole("button", {
    name: /pentester pentester-1/,
  }));
  fireEvent.click(screen.getByRole("button", { name: "Collapse agents under worker-1" }));
  expect(workerGroup.querySelector("#native-agents-worker-1")).not.toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Expand agents under worker-1" }));
  expect(workerGroup.querySelector("#native-agents-worker-1")).toBeVisible();

  const updated = { ...session, snapshot: { ...session.snapshot, actors: {
    ...session.snapshot.actors,
    "worker-2": { ...session.snapshot.actors["worker-2"], state: "done" },
    "worker-3": { ...session.snapshot.actors["worker-3"], state: "running" },
  } } } as Session;
  rendered.rerender(view(updated));
  expect(ids()).toEqual(["lead", "worker-1", "pentester-1", "worker-3",
    "worker-4", "worker-2"]);
});

it("renders durable native memory and todo state for a selected actor", () => {
  const session: Session = {
    id: "session", engagement_id: "attack", created_at: 1, run_id: "run",
    context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", config: { execution_mode: "c" },
    snapshot: { ...emptyState(), lifecycle: "idle", actors: {
      lead: { id: "lead", subkind: "orchestrator", state: "idle",
        memory: "Saved notes about account settings", memory_version: 3,
        todos: [{ id: "settings", text: "Review account settings", status: "in_progress" },
          { id: "profile", text: "Review profile", status: "completed" }], todo_version: 2 },
    } },
  };
  render(<QueryClientProvider client={new QueryClient()}>
    <Agents session={session} eid="attack" sid="session" selected="lead" onSelect={() => {}} />
  </QueryClientProvider>);
  fireEvent.click(screen.getByRole("button", { name: "memory" }));
  expect(screen.getByText("Saved notes about account settings")).toBeVisible();
  expect(screen.getByText("Version 3")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "todos" }));
  expect(screen.getByText("Review account settings")).toBeVisible();
  expect(screen.getByText("in progress")).toBeVisible();
  expect(screen.getByText("completed")).toBeVisible();
});
