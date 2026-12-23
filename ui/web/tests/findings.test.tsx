import { useState } from "react";
import { afterEach, beforeAll, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { Finding } from "../src/api/types";
import { Findings } from "../src/features/evidence";

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
afterEach(cleanup);

it("links historical records sharing an endpoint and CWE without calling them duplicates", () => {
  const finding = (id: string, sessionId: string, title: string): Finding => ({
    id, session_id: sessionId, verdict: "confirmed", submitted_by: "lead",
    created_at: id === "new" ? 2 : 1, duplicate_of: null, artifact_id: id,
    finding: { title, summary: "Observed script execution", endpoint: "GET /home",
      method: "GET", cwe: "CWE-79", severity_hint: "medium", evidence: "evidence",
      notes: "" },
    validation: { verdict: "confirmed", rationale: "Observed execution",
      reproducer: "Open /home", cvss40_score: 0, cvss40_vector: "",
      additional_evidence: "", cwe: "CWE-79" },
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["artifacts", "assessment", "run-new", undefined], []);
  function View() {
    const [selected, setSelected] = useState<string | null>(null);
    return <Findings eid="assessment" sid="run-new" fromPriorSession
      findings={[finding("old", "run-old", "Old observation"),
        finding("new", "run-new", "Retest observation")]}
      isPending={false} error={null} selected={selected} onSelect={setSelected} />;
  }
  render(<QueryClientProvider client={client}><View /></QueryClientProvider>);
  expect(screen.getAllByText("1 other record on this endpoint and CWE")).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: /Retest observation/ }));
  expect(screen.getByText("Other records on this endpoint and CWE")).toBeVisible();
  expect(screen.getByRole("button", { name: /old · Old observation · confirmed · Prior assessment/ }))
    .toBeVisible();
});
