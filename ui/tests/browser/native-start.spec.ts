import { test, expect, type Page } from "../../web/test-support";

async function closedNativeFixture(
  page: Page, executionMode: "a" | "c" = "a", daybreak = false,
  onConfigSave?: (config: Record<string, unknown>) => void,
  warning = "",
  longHistory = false,
  savedFindings: { id: string; verdict: string; source_run_id?: string }[] = [],
  findingsSource = "",
  findingsReadout?: boolean,
  lifecycle: "closed" | "active" | "idle" = "closed",
  outcome = "",
) {
  const attack = {
    id: "native-start-fixture", name: "Native start fixture",
    target: "http://fixture.example:8080", archived: false, created_at: 1,
    context_revision: 1, session_id: "prior-native-session",
    config: {
      execution_mode: executionMode, goal: "Initial goal",
      native_lead_timeout: 2, native_pentester_timeout: 3,
      native_validator_timeout: 4,
      native_daybreak_blue: daybreak, model: daybreak ? "gpt-6-sol" : "",
      max_subagents: 3, max_total_subagents: 9, llm_timeout: 900,
      container_image: "zero-sandbox:latest", files_root: "zero_files",
    },
    draft: "", view: "conversation",
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
  };
  const session = {
    id: attack.session_id, engagement_id: attack.id, config: attack.config,
    runtime: "native_codex", target_routes: [
      "http://fixture.example:8080=127.0.0.1:8080",
    ],
    created_at: 1, run_id: "run-1", context_revision: 1,
    context: "# Frozen scope", history_path: "engagements/native-start-fixture/history/prior-native-session",
    findings_readout: findingsReadout ?? !!findingsSource,
    findings_source_session_id: findingsSource || null,
    snapshot: {
      seq: 2, lifecycle, activity: "idle", run_id: "run-1",
      messages: [
        { id: "lead-answer", role: "assistant", actor: "lead",
          text: "The first native goal finished.", complete: true,
          timestamp: 1, run_id: "run-1" },
        ...(outcome === "incomplete" ? [{
          id: "assessment-report", role: "assistant", actor: "lead", text: warning,
          complete: true, timestamp: 2, run_id: "run-1",
        }] : []),
        ...(longHistory ? Array.from({ length: 40 }, (_, index) => ({
          id: `history-${index}`, role: "assistant", actor: "lead",
          text: `Saved investigation update ${index + 1}. ${"Detailed evidence. ".repeat(12)}`,
          complete: true, timestamp: index + 2, run_id: "run-1",
        })) : []),
        ...(executionMode === "c" ? [
          { id: "pentester-answer", role: "assistant", actor: "pentester-1",
            text: "Pentester evidence is visible.", complete: true,
            timestamp: 2, run_id: "run-1" },
          { id: "validator-answer", role: "assistant", actor: "finding-validator-1",
            text: "Validator rationale is visible.", complete: true,
            timestamp: 3, run_id: "run-1" },
          { id: "later-validator-answer", role: "assistant", actor: "finding-validator-42",
            text: "Fourth validator rationale is visible.", complete: true,
            timestamp: 4, run_id: "run-1" },
        ] : []),
      ],
      actors: executionMode === "c" ? {
        lead: { id: "lead", subkind: "orchestrator", state: lifecycle === "active" ? "running" : "idle",
          started_at: Date.now() / 1000 - 1, finished_at: lifecycle === "closed" ? Date.now() / 1000 : null,
          timeout_seconds: null },
        "pentester-1": { id: "pentester-1", subkind: "pentester", state: "done", turn: 1 },
        "finding-validator-1": { id: "finding-validator-1", subkind: "validator",
                                 state: "done", turn: 1 },
        "finding-validator-42": { id: "finding-validator-42", subkind: "validator",
                                 state: "done", turn: 1 },
      } : {},
      tools: {}, interactions: {}, native_activity: [],
      effective: { runtime: "native_codex", cleanup_verified: true, outcome },
      phase: "", error: "", warning, findings: {},
    },
  };
  let startBody: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/models") return route.fulfill({ json: {
      models: [{ id: "gpt-6-sol", name: "gpt-6-sol", description: "Fixture model",
        daybreak_blue: true }],
      source: "codex_app_server", configured_default: "gpt-6-sol", warning: "",
    } });
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}` &&
        route.request().method() === "PATCH") {
      attack.config = route.request().postDataJSON().config;
      attack.target_routes = route.request().postDataJSON().target_routes;
      onConfigSave?.(attack.config);
      return route.fulfill({ json: attack });
    }
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/runs`)
      return route.fulfill({ json: [session,
        { id: "middle-session", run_id: "run-middle" },
        { id: "older-session", run_id: "run-old" },
      ] });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    if (path === `/api/v1/engagements/${attack.id}/findings`) {
      return route.fulfill({ json: savedFindings.map((finding) => ({
        ...finding,
        source_run_id: finding.source_run_id ||
          (findingsSource ? "run-old" : "run-1"),
      })) });
    }
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/sessions` &&
        route.request().method() === "POST") {
      startBody = route.request().postDataJSON();
      return route.fulfill({ json: { session_id: "next-session" }, status: 201 });
    }
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await expect(page.getByText("The first native goal finished.")).toBeVisible();
  return () => startBody;
}

test("a closed native run displays its partial validation warning", async ({ page }) => {
  await closedNativeFixture(
    page, "c", false, undefined, "Peer validator timed out after partial validation",
  );
  await expect(page.locator(".runtime-progress")).toHaveCount(0);
  await expect(page.locator(".runtime-card")).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Swarm coordination" })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Run warning:" })).toContainText(
    "Peer validator timed out after partial validation",
  );
  await expect(page.getByRole("button", { name: "Start assessment" })).toBeVisible();
});

test("returning to Conversation opens at the latest message", async ({ page }) => {
  await closedNativeFixture(page, "a", false, undefined, "", true);
  const scroll = page.locator(".conversation-scroll");
  const distanceFromEnd = () => scroll.evaluate((element) =>
    element.scrollHeight - element.clientHeight - element.scrollTop);
  await expect.poll(distanceFromEnd).toBeLessThan(5);
  await scroll.evaluate((element) => { element.scrollTop = 0; });
  await expect.poll(() => scroll.evaluate((element) => element.scrollTop)).toBe(0);
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Agents" }).click();
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Conversation" }).click();
  await expect.poll(distanceFromEnd).toBeLessThan(5);
});

test("validation inspector counts saved findings while snapshot has no finding events", async ({ page }) => {
  await closedNativeFixture(page, "a", false, undefined, "", false, [
    { id: "one", verdict: "confirmed" },
    { id: "two", verdict: "confirmed" },
    { id: "three", verdict: "pending" },
  ], "older-session");
  const counts = page.locator(".validation-counts");
  await expect(counts).toContainText("2confirmed");
  await expect(counts).toContainText("1pending");
  await expect(counts).toContainText("0rejected");
  await expect(page.getByText("Includes saved verdicts across this engagement.")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Findings" })).toContainText("3");
});

test("a retest keeps prior findings visible with their original download source", async ({ page }) => {
  const prior = {
    id: "prior-finding", verdict: "confirmed", session_id: "older-session",
    artifact_id: "saved-artifact", submitted_by: "pentester-1",
    created_at: 1, duplicate_of: null,
    finding: { title: "Saved upload finding", summary: "Saved evidence",
      endpoint: "GET /upload", method: "GET", cwe: "CWE-434",
      severity_hint: "high", evidence: "Reproduced", notes: "" },
    validation: null,
  };
  await closedNativeFixture(page, "a", false, undefined, "", false,
    [prior], "older-session", false, "active");
  await expect(page.locator(".validation-counts")).toContainText("1confirmed");
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Findings" }).click();
  await expect(page.getByText("Saved upload finding")).toBeVisible();
  await expect(page.getByText("Prior assessment", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /Saved upload finding/ }).click();
  await expect(page.getByRole("link", { name: "Export finding" }))
    .toHaveAttribute("href", /session_id=older-session/);
});

test("findings from three run generations remain visible", async ({ page }) => {
  const record = (id: string, title: string, source_run_id: string) => ({
    id, verdict: "confirmed", source_run_id,
    artifact_id: `artifact-${id}`, submitted_by: "pentester-1",
    created_at: 1, duplicate_of: null,
    finding: { title, summary: "Saved evidence", endpoint: "GET /profile",
      method: "GET", cwe: "CWE-200", severity_hint: "medium",
      evidence: "Reproduced", notes: "" },
    validation: null,
  });
  await closedNativeFixture(page, "a", false, undefined, "", false, [
    record("first", "First run finding", "run-old"),
    record("second", "Second run finding", "run-middle"),
    record("third", "Current run finding", "run-1"),
  ], "middle-session", false, "active");
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Findings" }).click();
  await expect(page.getByText("First run finding")).toBeVisible();
  await expect(page.getByText("Second run finding")).toBeVisible();
  await expect(page.getByText("Current run finding")).toBeVisible();
  await page.getByRole("button", { name: /First run finding/ }).click();
  await expect(page.getByRole("link", { name: "Export finding" }))
    .toHaveAttribute("href", /session_id=older-session/);
});

test("a closed native session starts another native run with its pinned routes", async ({ page }) => {
  const startBody = await closedNativeFixture(page);
  await expect(page.getByText("Target connection", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Scope & context/ }).click();
  await expect(page.getByRole("textbox", { name: /Pinned target routes/ })).toHaveValue(
    "http://fixture.example:8080=127.0.0.1:8080",
  );
  await page.getByRole("textbox", { name: /Pinned target routes/ }).fill(
    "http://fixture.example:8080=127.0.0.2:8080",
  );
  await page.getByRole("button", { name: "Save configuration" }).click();
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Scope & context/ }).click();
  await expect(page.getByRole("textbox", { name: /Pinned target routes/ })).toHaveValue(
    "http://fixture.example:8080=127.0.0.2:8080",
  );
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("textbox", { name: "Assessment goal or message" }).fill("Next scoped goal");
  await page.screenshot({ path: "test-results/studio-native-start.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    target_routes: ["http://fixture.example:8080=127.0.0.2:8080"],
    config: { execution_mode: "a", goal: "Next scoped goal" },
  });
});

test("send acknowledges a slow startup immediately and restores the draft on failure", async ({ page }) => {
  await closedNativeFixture(page);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/v1/engagements/native-start-fixture/sessions", async (route) => {
    await gate;
    await route.fulfill({ status: 500, json: { detail: "Startup failed" } });
  });
  const composer = page.getByRole("textbox", { name: "Assessment goal or message" });
  await composer.fill("Follow-up about saved findings");
  await page.getByRole("button", { name: "Start assessment" }).click();
  try {
    await expect(page.locator(".pending-message")).toContainText(
      "Follow-up about saved findings",
    );
    await expect(composer).toHaveValue("");
    await expect(page.locator(".pending-message")).toContainText("Sending…");
  } finally {
    release();
  }
  await expect(page.locator(".pending-message")).toHaveCount(0);
  await expect(composer).toHaveValue("Follow-up about saved findings");
});

test("retrying continuation clears the previous startup error", async ({ page }) => {
  await closedNativeFixture(page);
  let attempts = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/v1/engagements/native-start-fixture/sessions", async (route) => {
    attempts += 1;
    if (attempts === 1) {
      return route.fulfill({ status: 400, json: { error: "Sandbox image unavailable" } });
    }
    await gate;
    await route.fulfill({ status: 201, json: { session_id: "next-session" } });
  });
  const composer = page.getByRole("textbox", { name: "Assessment goal or message" });
  await composer.fill("Validate the saved pending findings");
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect(page.getByRole("alert")).toContainText("Sandbox image unavailable");
  await expect(composer).toHaveValue("Validate the saved pending findings");
  await page.getByRole("button", { name: "Start assessment" }).click();
  try {
    await expect(page.locator(".pending-message")).toContainText("Sending…");
    await expect(page.getByRole("alert")).toHaveCount(0);
  } finally {
    release();
  }
  await expect.poll(() => attempts).toBe(2);
  await expect(page.getByText("Sandbox image unavailable", { exact: true })).toHaveCount(0);
});

test("a closed session has no legacy execution choice", async ({ page }) => {
  await closedNativeFixture(page, "a", true);
  await expect(page.getByRole("combobox", { name: "Runtime for next session" })).toHaveCount(0);
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Scope & context/ }).click();
  await expect(page.getByRole("textbox", { name: /Pinned target routes/ })).toBeVisible();
});

test("next native run can select Daybreak Blue and an explicit model", async ({ page }) => {
  const startBody = await closedNativeFixture(page);
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Model/ }).click();
  await page.getByLabel("Codex model", { exact: true })
    .selectOption("__zero_daybreak_blue__");
  await page.getByRole("button", { name: "Save configuration" }).click();
  await expect(page.getByRole("button", { name: /codex.*gpt-6-sol.*Daybreak Blue/i }))
    .toBeVisible();
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Next Daybreak goal");
  await page.screenshot({ path: "test-results/studio-native-daybreak.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    config: { native_daybreak_blue: true, model: "gpt-6-sol" },
  });
});

test("native session label shows its Daybreak Blue selection", async ({ page }) => {
  await closedNativeFixture(page, "a", true);
  await expect(page.getByRole("button", { name: /codex.*gpt-6-sol.*Daybreak Blue/i }))
    .toBeVisible();
});

test("Configure saves Daybreak Blue and its explicit Codex model", async ({ page }) => {
  let saved: Record<string, unknown> | undefined;
  await closedNativeFixture(page, "a", false, (config) => { saved = config; });
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Model/ }).click();
  await page.getByLabel("Codex model", { exact: true })
    .selectOption("__zero_daybreak_blue__");
  await page.getByRole("button", { name: "Save configuration" }).click();
  await expect.poll(() => saved).toMatchObject({
    native_daybreak_blue: true, model: "gpt-6-sol",
  });
});

test("an orchestrated native session retains bounded mode for its next run", async ({ page }) => {
  const startBody = await closedNativeFixture(page, "c");
  await expect(page.getByText("Pentester evidence is visible.")).toBeVisible();
  await expect(page.getByText("Validator rationale is visible.", { exact: true })).toBeVisible();
  await expect(page.getByText("Fourth validator rationale is visible.", { exact: true })).toBeVisible();
  await expect(page.locator(".inspector-agent")).toHaveCount(4);
  await page.getByRole("button", { name: "Agents", exact: true }).click();
  await expect(page.getByText("pentester-1").first()).toBeVisible();
  await expect(page.getByText("finding-validator-1").first()).toBeVisible();
  await page.getByRole("button", { name: "Conversation", exact: true }).click();
  await expect(page.getByText("Target connection", { exact: true })).toHaveCount(0);
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Next orchestrated goal");
  await page.screenshot({ path: "test-results/studio-native-orchestrated.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
    config: {
      execution_mode: "c", goal: "Next orchestrated goal",
      native_lead_timeout: 2, native_pentester_timeout: 3,
      native_validator_timeout: 4,
    },
  });
});

// Persistent orchestration uses the current session even after a goal is idle.
test("an idle native lead accepts a follow-up and displays actors beyond early slots", async ({ page }) => {
  await closedNativeFixture(page, "c", false, undefined, "", false, [], undefined, false, "idle");
  let message: Record<string, unknown> | undefined;
  await page.route("**/api/v1/sessions/prior-native-session/messages", async (route) => {
    message = route.request().postDataJSON();
    return route.fulfill({ json: { outcome: "queued" } });
  });
  const composer = page.getByRole("textbox", { name: "Assessment goal or message" });
  await expect(composer).toBeEnabled();
  await composer.fill("Explain the remaining work");
  await page.getByRole("button", { name: "Send message", exact: true }).click();
  await expect.poll(() => message).toMatchObject({ text: "Explain the remaining work" });
  await expect(composer).toHaveValue("");
  await expect(page.getByText("Guidance queued for the agent. In-flight tools continue.")).toBeVisible();
});

test("a running native lead accepts an operator interjection", async ({ page }) => {
  await closedNativeFixture(page, "c", false, undefined, "", false, [], "", false, "active");
  let received: unknown;
  await page.route("**/api/v1/sessions/prior-native-session/messages", async (route) => {
    received = route.request().postDataJSON();
    return route.fulfill({ json: { outcome: "queued" } });
  });
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Focus on the account settings first");
  await page.getByRole("button", { name: "Send message", exact: true }).click();
  await expect.poll(() => received).toMatchObject({ text: "Focus on the account settings first" });
});

test("orchestrator elapsed seconds pause while idle and survive reload", async ({ page }) => {
  await closedNativeFixture(page, "c", false, undefined, "", false, [], "", false, "idle");
  const timer = page.locator(".agent-time").first();
  const seconds = async () => Number((await timer.innerText()).match(/Elapsed: (\d+) s/)?.[1]);
  await expect(timer).toContainText("No timeout");
  await expect(timer).toContainText("Waiting");
  const before = await seconds();
  await page.clock.install();
  await page.clock.fastForward(60_000);
  expect(await seconds()).toBe(before);
  await page.reload();
  await expect(timer).toContainText("Waiting");
  expect(await seconds()).toBe(before);
  await expect(page.getByText(/Codex turns/)).toHaveCount(0);
});

test("a saved incomplete assessment keeps its report outside the compact warning", async ({ page }) => {
  const assessment = "Full assessment: confirmed findings, coverage, and unresolved validation. ".repeat(40);
  await closedNativeFixture(page, "c", false, undefined, assessment, false, [], "", false, "idle", "incomplete");
  const warning = page.locator(".run-warning");
  await expect(warning).toHaveText(
    "Run warning: Assessment incomplete: some checks or findings remain unresolved. See the report above for details.",
  );
  await expect(page.locator(".agent-message .markdown").filter({ hasText: assessment.trim() })).toHaveCount(1);
  expect((await warning.innerText()).length).toBeLessThan(160);
  await page.reload();
  await expect(warning).toContainText("Assessment incomplete: some checks or findings remain unresolved.");
  await expect(warning).not.toContainText("Full assessment:");
});
