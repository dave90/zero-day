import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { emptyState } from "../src/api/reducer";
import type { Attack, Session } from "../src/api/types";
import { AssistantMessageBody, Conversation } from "../src/features/conversation";

afterEach(cleanup);

it("renders a saved findings readout as a table without executing HTML", () => {
  render(<AssistantMessageBody text={
    "Confirmed findings:\n\n" +
    "| Finding | Route | Severity |\n" +
    "|---|---|---|\n" +
    "| Stored XSS | `/feed.gtl` | Unscored |\n" +
    "| Reflected XSS | `/snippets.gtl?uid=…` | Unscored |\n\n" +
    "<script>alert('unsafe')</script>"
  } />);

  const table = screen.getByRole("table");
  expect(table.querySelectorAll("tbody tr")).toHaveLength(2);
  expect(screen.getByRole("columnheader", { name: "Finding" })).toBeVisible();
  expect(screen.getByRole("cell", { name: "Stored XSS" })).toBeVisible();
  expect(document.querySelector("script")).toBeNull();
});

it("counts pending candidates separately from independent verdicts", () => {
  const config = { execution_mode: "a" as const, goal: "Assess" };
  const attack: Attack = {
    id: "attack", name: "Example", target: "https://app.example", archived: false,
    created_at: 1, context_revision: 1, session_id: "session", config,
    draft: "", view: "conversation",
  };
  const session: Session = {
    id: "session", engagement_id: "attack", config, created_at: 1,
    run_id: "run", context_revision: 1, context: "", history_path: null,
    snapshot: { ...emptyState(), lifecycle: "closed", findings: {
      first: { verdict: "pending" }, second: { verdict: "pending" },
      third: { verdict: "confirmed" },
    } },
  };
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <Conversation attack={attack} session={session} config={config}
      draft="" onDraft={() => {}} onConfigure={() => {}}
      onOpenFindings={() => {}} onStarted={() => {}} onError={() => {}} />
  </QueryClientProvider></MemoryRouter>);
  expect(screen.getByRole("button", { name: /3 finding records/ }))
    .toHaveTextContent("3 finding records · 1 independent verdict · 2 pending");
});

it.each(["active", "idle"])("keeps the native orchestrator composer available while %s", (lifecycle) => {
  const config = { execution_mode: "c", goal: "Assess" };
  const attack: Attack = {
    id: "attack", name: "Example", target: "https://app.example", archived: false,
    created_at: 1, context_revision: 1, session_id: "session", config,
    draft: "", view: "conversation",
  };
  const session: Session = {
    id: "session", engagement_id: "attack", config, created_at: 1,
    run_id: "run", context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", snapshot: { ...emptyState(), lifecycle, messages: [{
      id: "answer", role: "assistant", actor: "finding-validator-42",
      text: "Independent result remains visible", complete: true, timestamp: 1, run_id: "run",
    }] },
  };
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <Conversation attack={attack} session={session} config={config}
      draft="Follow up on the remaining work" onDraft={() => {}} onConfigure={() => {}}
      onOpenFindings={() => {}} onStarted={() => {}} onError={() => {}} />
  </QueryClientProvider></MemoryRouter>);
  expect(screen.getByRole("textbox", { name: "Assessment goal or message" })).toBeEnabled();
  expect(screen.getByRole("button", { name: "Send message" })).toBeEnabled();
  expect(screen.getByText("Independent result remains visible")).toBeVisible();
});

it("keeps the draft through recovery and enables continuing the interrupted conversation", () => {
  const config = { execution_mode: "c", goal: "Assess" };
  const attack: Attack = {
    id: "recovery", name: "Example", target: "https://app.example", archived: false,
    created_at: 1, context_revision: 1, session_id: "interrupted", config,
    draft: "please continue", view: "conversation",
  };
  const session: Session = {
    id: "interrupted", engagement_id: "recovery", config, created_at: 1,
    run_id: "run", context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", snapshot: { ...emptyState(), lifecycle: "stopping",
      effective: { recovery_pending: true } },
  };
  const client = new QueryClient();
  const view = (current: Session) => <MemoryRouter>
    <QueryClientProvider client={client}>
      <Conversation attack={attack} session={current} config={config}
        draft={attack.draft} onDraft={() => {}} onConfigure={() => {}}
        onOpenFindings={() => {}} onStarted={() => {}} onError={() => {}} />
    </QueryClientProvider>
  </MemoryRouter>;
  const { rerender } = render(view(session));
  expect(screen.getByRole("button", { name: "Recovering session" })).toBeDisabled();
  expect(screen.getByRole("textbox", { name: "Assessment goal or message" }))
    .toHaveValue("please continue");
  rerender(view({ ...session, snapshot: { ...session.snapshot,
    lifecycle: "interrupted", effective: { recovery_pending: false, cleanup_verified: true } } }));
  expect(screen.getByRole("button", { name: "Continue conversation" })).toBeEnabled();
  expect(screen.getByRole("textbox", { name: "Assessment goal or message" }))
    .toBeEnabled();
});

it.each(["idle", "closed"])("keeps a saved assessment out of the incomplete warning while %s", (lifecycle) => {
  const report = "Assessment completed with confirmed findings and unresolved validation. ".repeat(30);
  const config = { execution_mode: "c", goal: "Assess" };
  const attack: Attack = {
    id: "warning", name: "Example", target: "https://app.example", archived: false,
    created_at: 1, context_revision: 1, session_id: "warning-session", config,
    draft: "", view: "conversation",
  };
  const session: Session = {
    id: "warning-session", engagement_id: "warning", config, created_at: 1,
    run_id: "run", context_revision: 1, context: "", history_path: null,
    runtime: "native_codex", snapshot: { ...emptyState(), lifecycle,
      effective: { outcome: "incomplete" }, warning: report, messages: [{
        id: "report", role: "assistant", actor: "lead", text: report,
        complete: true, timestamp: 1, run_id: "run",
      }],
    },
  };
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <Conversation attack={attack} session={session} config={config}
      draft="" onDraft={() => {}} onConfigure={() => {}}
      onOpenFindings={() => {}} onStarted={() => {}} onError={() => {}} />
  </QueryClientProvider></MemoryRouter>);
  const warning = document.querySelector(".run-warning")!;
  expect(warning).toHaveTextContent(
    "Assessment incomplete: some checks or findings remain unresolved. See the report above for details.",
  );
  expect(warning.textContent!.length).toBeLessThan(160);
  expect(warning).not.toHaveTextContent(report.trim());
  expect(document.querySelector(".agent-message .markdown")).toHaveTextContent(report.trim());
});
