import { test, expect, type Page } from "../../web/test-support";

async function closedNativeFixture(
  page: Page, executionMode: "a" | "c" = "a", daybreak = false,
  onConfigSave?: (config: Record<string, unknown>) => void,
  warning = "",
) {
  const attack = {
    id: "native-start-fixture", name: "Native start fixture",
    target: "http://fixture.example:8080", archived: false, created_at: 1,
    context_revision: 1, session_id: "prior-native-session",
    config: {
      backend: "codex", execution_mode: executionMode, swarm_size: 1,
      ralph: false, container: true, goal: "Initial goal",
      native_lead_max_turns: 2, native_pentester_max_turns: 3,
      native_validator_max_turns: 4,
      native_daybreak_blue: daybreak, model: daybreak ? "gpt-6-sol" : "",
    },
    draft: "", view: "conversation",
  };
  const session = {
    id: attack.session_id, engagement_id: attack.id, config: attack.config,
    runtime: "native_codex", target_routes: [
      "http://fixture.example:8080=127.0.0.1:8080",
    ],
    created_at: 1, run_id: "run-1", context_revision: 1,
    context: "# Frozen scope", history_path: "engagements/native-start-fixture/history/prior-native-session",
    snapshot: {
      seq: 2, lifecycle: "closed", activity: "idle", run_id: "run-1",
      messages: [
        { id: "lead-answer", role: "assistant", actor: "lead",
          text: "The first native goal finished.", complete: true,
          timestamp: 1, run_id: "run-1" },
        ...(executionMode === "c" ? [
          { id: "pentester-answer", role: "assistant", actor: "pentester-1",
            text: "Pentester evidence is visible.", complete: true,
            timestamp: 2, run_id: "run-1" },
          { id: "validator-answer", role: "assistant", actor: "finding-validator-1",
            text: "Validator rationale is visible.", complete: true,
            timestamp: 3, run_id: "run-1" },
        ] : []),
      ],
      actors: executionMode === "c" ? {
        lead: { id: "lead", subkind: "orchestrator", state: "done", turn: 1 },
        "pentester-1": { id: "pentester-1", subkind: "pentester", state: "done", turn: 1 },
        "finding-validator-1": { id: "finding-validator-1", subkind: "validator",
                                 state: "done", turn: 1 },
      } : {},
      tools: {}, interactions: {}, native_activity: [],
      effective: { runtime: "native_codex", cleanup_verified: true },
      phase: "", error: "", warning, findings: {},
    },
  };
  let startBody: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/models") return route.fulfill({ json: {
      models: [{ id: "gpt-6-sol", name: "gpt-6-sol", description: "Fixture model" }],
      source: "codex_cache", configured_default: "gpt-6-sol", warning: "",
    } });
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}` &&
        route.request().method() === "PATCH") {
      onConfigSave?.(route.request().postDataJSON().config);
      return route.fulfill({ json: attack });
    }
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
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
  await expect(page.getByRole("status").filter({ hasText: "Run warning:" })).toContainText(
    "Peer validator timed out after partial validation",
  );
  await expect(page.getByRole("button", { name: "Start assessment" })).toBeVisible();
});

test("a closed native session starts another native run with its pinned routes", async ({ page }) => {
  const startBody = await closedNativeFixture(page);
  const runtime = page.getByRole("combobox", { name: "Runtime for next session" });
  await expect(runtime).toHaveValue("native_codex");
  await expect(page.getByRole("textbox", { name: /Pinned target routes/ })).toHaveValue(
    "http://fixture.example:8080=127.0.0.1:8080",
  );
  await page.getByRole("textbox", { name: "Assessment goal or message" }).fill("Next scoped goal");
  await page.screenshot({ path: "test-results/studio-native-start.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    runtime: "native_codex",
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
    config: { backend: "codex", execution_mode: "a", goal: "Next scoped goal" },
  });
});

test("switching a closed native session to the current runtime is explicit", async ({ page }) => {
  const startBody = await closedNativeFixture(page, "a", true);
  await page.getByRole("combobox", { name: "Runtime for next session" }).selectOption("legacy");
  await expect(page.getByRole("textbox", { name: /Pinned target routes/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /codex.*Daybreak Blue/i }))
    .toHaveCount(0);
  await page.getByRole("textbox", { name: "Assessment goal or message" }).fill("New current-runtime goal");
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    runtime: "legacy", config: { goal: "New current-runtime goal", native_daybreak_blue: false },
  });
  expect(startBody()).not.toHaveProperty("target_routes");
});

test("next native run can select Daybreak Blue and an explicit model", async ({ page }) => {
  const startBody = await closedNativeFixture(page);
  await page.getByRole("checkbox", { name: "Daybreak Blue" }).check();
  await expect(page.getByRole("checkbox", { name: "Daybreak Blue" })).toBeChecked();
  await expect(page.getByRole("button", { name: /codex.*gpt-6-sol.*Daybreak Blue/i }))
    .toBeVisible();
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Next Daybreak goal");
  await page.screenshot({ path: "test-results/studio-native-daybreak.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    runtime: "native_codex",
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
  await page.getByRole("button", { name: /Native Codex turn budgets/ }).click();
  await page.locator("#config-native_daybreak_blue").check();
  await page.getByRole("button", { name: /Model & sessions/ }).click();
  await expect(page.getByLabel("Model", { exact: true })).toHaveValue("gpt-6-sol");
  await page.getByRole("button", { name: "Save configuration" }).click();
  await expect.poll(() => saved).toMatchObject({
    native_daybreak_blue: true, model: "gpt-6-sol",
  });
});

test("an orchestrated native session retains bounded mode for its next run", async ({ page }) => {
  const startBody = await closedNativeFixture(page, "c");
  await expect(page.getByText("Pentester evidence is visible.")).toBeVisible();
  await expect(page.getByText("Validator rationale is visible.")).toBeVisible();
  await expect(page.getByText(/Native turn limits: lead 2, pentester 3/)).toBeVisible();
  await expect(page.locator(".inspector-agent")).toHaveCount(3);
  await page.getByRole("button", { name: "Agents", exact: true }).click();
  await expect(page.getByText("pentester-1").first()).toBeVisible();
  await expect(page.getByText("finding-validator-1").first()).toBeVisible();
  await page.getByRole("button", { name: "Conversation", exact: true }).click();
  await expect(page.getByRole("combobox", { name: "Runtime for next session" }))
    .toHaveValue("native_codex");
  await expect(page.getByRole("combobox", { name: "Runtime for next session" }))
    .toContainText("orchestrated");
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Next orchestrated goal");
  await page.screenshot({ path: "test-results/studio-native-orchestrated.png" });
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(startBody).toMatchObject({
    runtime: "native_codex",
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
    config: {
      execution_mode: "c", goal: "Next orchestrated goal",
      native_lead_max_turns: 2, native_pentester_max_turns: 3,
      native_validator_max_turns: 4,
    },
  });
});
