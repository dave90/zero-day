import { test, expect } from "../../web/test-support";

const plan = {
  goal: "Assess orders",
  inventory: [{ id: "orders_read", description: "GET /orders/:id", epic_id: "orders" }],
  gaps: [],
  epics: [{ id: "orders", title: "Orders API", description: "Order routes",
    priority: 1, acceptance_criteria: ["All observed routes assessed"] }],
  tasks: [{ id: "read", epic_id: "orders", title: "Read isolation",
    description: "Compare two accounts", priority: 1,
    acceptance_criteria: ["Allowed and denied reads captured"],
    dependencies: [], surface_ids: ["orders_read"] }],
};

function fixture(lifecycle: "active" | "closed") {
  const attack = {
    id: "native-swarm-fixture", name: "Native Swarm fixture",
    target: "http://fixture.example:8080", archived: false, created_at: 1,
    context_revision: 1, session_id: "native-swarm-session",
    config: { backend: "codex", execution_mode: "swarm", goal: "Assess orders",
      max_subagents: 3, max_total_subagents: 9, container_image: "zero-sandbox:latest" },
    draft: "", view: "conversation",
  };
  const board = {
    revision: 2, approved_revision: 1,
    phase: lifecycle === "active" ? "plan_review" : "incomplete",
    plan, pending_plan: lifecycle === "active" ? plan : null,
    epics: { orders: { spec: plan.epics[0], closed: false, coverage_reason: "" } },
    tasks: { read: { spec: plan.tasks[0], spec_revision: 1,
      status: "to_verify", assigned_worker: "worker-1", attempts: 1,
      blocker: lifecycle === "active" ? "" : "Task Reviewer timed out",
      dossier: { surface_tested: ["GET /orders/42"], methods_and_roles: ["A and B"],
        positive_results: [], negative_results: ["B received 403"],
        unresolved_hypotheses: [], artifacts: ["/evidence/order-403.txt"],
        candidate_ids: ["candidate-1"], child_agent_ids: [],
        finding_outcomes: { "candidate-1": {
          verdict: "pending", reason: "Validator budget exhausted",
        } } },
      review_history: [] } },
    discoveries: [
      { id: "discovery-1", epic_id: "orders", source: "worker-1", task_id: "read",
        description: "GET /orders/export has a separate response", resolved: false },
      { id: "discovery-2", epic_id: "orders", source: "worker-1", task_id: "read",
        description: "GET /orders/42 was added to the plan", resolved: true },
    ],
    messages: [{ id: "note-1", sender: "worker-1", recipients: ["workers"],
      text: "Account B was denied access" }],
  };
  const session = {
    id: attack.session_id, engagement_id: attack.id, config: attack.config,
    runtime: "native_codex", created_at: 1, run_id: "run-1",
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
    context_revision: 1, context: "# Frozen scope", history_path: "sealed",
    history_snapshots: [] as { path: string; resume_generation: number }[],
    snapshot: {
      seq: 4, lifecycle, activity: "idle", run_id: "run-1",
      messages: [], actors: {}, tools: {}, native_activity: [],
      interactions: lifecycle === "active" ? {
        "plan-request": { id: "plan-request", kind: "plan_checkpoint", actor_id: "lead",
          revision: 2, plan, previous_plan: plan, review_feedback: "Coverage mapped",
          expires_at: Date.now() / 1000 + 300 },
      } : {},
      swarm_board: board,
      swarm_history: [{ operation: "task_submitted", detail: { task_id: "read" },
        timestamp: 2 }],
      effective: { runtime: "native_codex", cleanup_verified: lifecycle === "closed" },
      phase: "", error: "", warning: "", findings: {},
    },
  };
  return { attack, session };
}

test("Swarm plan approval and task evidence are visible", async ({ page }) => {
  const { attack, session } = fixture("active");
  let approved: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/plans/plan-request`) {
      approved = route.request().postDataJSON();
      return route.fulfill({ json: { answered: true } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/runs`)
      return route.fulfill({ json: [session] });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    if (path === `/api/v1/engagements/${attack.id}/approvals`)
      return route.fulfill({ json: { items: [], counts: { approved: 0, denied: 0 },
        next_offset: null } });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  const views = page.getByRole("navigation", { name: "Engagement views" });
  await expect(views.getByRole("button", { name: "Swarm coordination" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Swarm task board" })).toHaveCount(0);
  await views.getByRole("button", { name: "Swarm coordination" }).click();
  const board = page.getByRole("region", { name: "Swarm task board" });
  await expect(board).toContainText("Read isolation");
  const discoveries = board.locator(".swarm-discoveries");
  await expect(discoveries.getByText("1 report")).toBeVisible();
  await expect(discoveries.getByText("GET /orders/export has a separate response"))
    .toBeHidden();
  await discoveries.locator("summary").click();
  await expect(discoveries).toContainText("Reported by worker-1 · Task read");
  await expect(discoveries.getByText("GET /orders/export has a separate response"))
    .toBeVisible();
  await expect(discoveries).not.toContainText("GET /orders/42 was added to the plan");
  await discoveries.locator("summary").click();
  await expect(discoveries.getByText("GET /orders/export has a separate response"))
    .toBeHidden();
  await page.setViewportSize({ width: 1440, height: 500 });
  const scroll = page.locator(".panel-page");
  await expect.poll(() => scroll.evaluate((element) =>
    element.scrollHeight - element.clientHeight)).toBeGreaterThan(0);
  await scroll.hover();
  await page.mouse.wheel(0, 500);
  await expect.poll(() => scroll.evaluate((element) => element.scrollTop))
    .toBeGreaterThan(0);
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(board.getByRole("region", { name: "Swarm coordination" }))
    .toContainText("Account B was denied access");
  await board.getByRole("button", { name: /Read isolation/ }).click();
  await expect(page.getByRole("region", { name: "Task details" }))
    .toContainText("B received 403");
  await expect(page.getByRole("region", { name: "Task details" }))
    .toContainText("Validator budget exhausted");
  await views.getByRole("button", { name: /Approvals/ }).click();
  const checkpoint = page.getByRole("region", { name: "Plan checkpoint" });
  await expect(checkpoint).toContainText("Coverage mapped");
  await expect(checkpoint).toContainText("Orders API");
  await expect(checkpoint).toContainText("Automatically approves in");
  await checkpoint.getByRole("button", { name: "Approve plan" }).click();
  await expect.poll(() => approved).toMatchObject({ decision: "approve", revision: 2 });
  await views.getByRole("button", { name: "Workspace" }).click();
  await expect(page.getByRole("navigation", { name: "Workspace sections" })
    .getByRole("button", { name: "Historical Ralph artifacts" })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Workspace sections" })
    .getByRole("button", { name: "Swarm coordination" })).toHaveCount(0);
  await views.getByRole("button", { name: "Swarm coordination" }).click();
  await expect(page.getByRole("region", { name: "Swarm task board" }))
    .toContainText("Read isolation");
  await expect(page.getByRole("button", { name: "Respond now" })).toHaveCount(0);
});

test("Resumed session keeps earlier sealed generation browsable", async ({ page }) => {
  const { attack, session } = fixture("closed");
  const first = `engagements/${attack.id}/history/${session.id}`;
  const second = `${first}-resume-1`;
  session.history_path = second;
  session.history_snapshots = [
    { path: first, resume_generation: 0 },
    { path: second, resume_generation: 1 },
  ];
  let selectedSnapshot = "";
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/runs`)
      return route.fulfill({ json: [session] });
    if (path === `/api/v1/engagements/${attack.id}/artifacts`) {
      selectedSnapshot = url.searchParams.get("history_snapshot") || "";
      return route.fulfill({ json: [
        { id: selectedSnapshot === first ? "old" : "new",
          path: selectedSnapshot === first ? "zero_files/old.txt" : "zero_files/new.txt",
          size: 5, modified_at: 1, sealed: true },
        { id: selectedSnapshot === first ? "report-old" : "report-new",
          path: ".pentest/report.md", size: 5, modified_at: 1, sealed: true },
      ] });
    }
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/workspace?section=Runs%20%26%20snapshots`);
  await page.getByRole("combobox", { name: "Sealed snapshot generation" })
    .selectOption(first);
  await expect.poll(() => selectedSnapshot).toBe(first);
  const reportLink = page.getByRole("link", { name: "Report", exact: true });
  await expect(reportLink).toHaveAttribute("href", /report-old/);
  const reportHref = await reportLink.getAttribute("href");
  expect(new URL(reportHref!, "http://127.0.0.1").searchParams.get("history_snapshot"))
    .toBe(first);
  await page.getByRole("button", { name: "Context files" }).click();
  await expect(page.getByRole("button", { name: /zero_files\/old.txt/ })).toBeVisible();
  await page.getByRole("button", { name: "Runs & snapshots" }).click();
  await page.getByRole("combobox", { name: "Sealed snapshot generation" })
    .selectOption("");
  await expect(reportLink).toHaveAttribute("href", /report-new/);
  const latestHref = await reportLink.getAttribute("href");
  expect(new URL(latestHref!, "http://127.0.0.1").searchParams.has("history_snapshot"))
    .toBe(false);
});

test("Native Activity reads the host audit journal", async ({ page }) => {
  const { attack, session } = fixture("closed");
  let requestedKind = "";
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/logs`) {
      requestedKind = url.searchParams.get("kind") || "";
      return route.fulfill({ json: { items: [{
        line: '{"event":"session_started","actor_id":"lead"}',
        record: { event: "session_started", actor_id: "lead" },
        source: "native host journal", truncated: false,
      }], next_offset: null, available: true } });
    }
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/activity`);
  await expect.poll(() => requestedKind).toBe("audit");
  await expect(page.getByText("native host journal")).toBeVisible();
  await expect(page.getByRole("button", { name: "Model I/O" })).toHaveCount(0);
});

test("Incomplete Swarm board offers same-session resume", async ({ page }) => {
  const { attack, session } = fixture("closed");
  let resumes = 0;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/resume`) {
      resumes++;
      return route.fulfill({ json: { outcome: "resumed", session_id: session.id } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/swarm`);
  await page.getByRole("button", { name: "Resume run" }).click();
  await expect.poll(() => resumes).toBe(1);
});

test("Conversation continues an incomplete Swarm board in the same session", async ({ page }) => {
  const { attack, session } = fixture("closed");
  let resumeText = "";
  let newSessions = 0;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/resume`) {
      resumeText = route.request().postDataJSON().text;
      return route.fulfill({ json: { outcome: "resumed", session_id: session.id } });
    }
    if (path === `/api/v1/engagements/${attack.id}/sessions` &&
        route.request().method() === "POST") {
      newSessions++;
      return route.fulfill({ json: { session_id: "unexpected-new-session" } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Continue the open tasks");
  await page.getByRole("button", { name: "Continue Swarm plan" }).click();
  await expect.poll(() => resumeText).toBe("Continue the open tasks");
  expect(newSessions).toBe(0);
});

test("Operator can explicitly start a new goal from an incomplete Swarm board", async ({ page }) => {
  const { attack, session } = fixture("closed");
  let start: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/engagements/${attack.id}/sessions` &&
        route.request().method() === "POST") {
      start = route.request().postDataJSON();
      return route.fulfill({ json: { session_id: "new-goal-session" } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await page.getByRole("button", { name: "Start a new goal" }).click();
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Explain the saved findings");
  await page.getByRole("button", { name: "Start assessment" }).click();
  await expect.poll(() => start?.start_new_goal).toBe(true);
});

test("Historical Swarm board cannot resume from its tab", async ({ page }) => {
  const { attack, session } = fixture("closed");
  attack.session_id = "new-current-session";
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/swarm?session=${session.id}`);
  await expect(page.getByRole("region", { name: "Swarm task board" }))
    .toContainText("Read isolation");
  await expect(page.getByRole("button", { name: "Resume run" })).toHaveCount(0);
});

test("Historical incomplete Swarm board can resume after the current run ends", async ({ page }) => {
  const { attack, session } = fixture("closed");
  attack.session_id = "new-current-session";
  const current = { ...session, id: attack.session_id };
  let resumed = 0;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/resume`) {
      resumed++;
      attack.session_id = session.id;
      return route.fulfill({ json: { outcome: "resumed", session_id: session.id } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/runs`)
      return route.fulfill({ json: [current, session] });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/swarm?session=${session.id}`);
  await page.getByRole("button", { name: "Resume run" }).click();
  await expect.poll(() => resumed).toBe(1);
});

test("Active Swarm accepts operator guidance in the conversation", async ({ page }) => {
  const { attack, session } = fixture("active");
  session.snapshot.interactions = {};
  session.snapshot.swarm_board.phase = "execution";
  let message: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/messages`) {
      message = route.request().postDataJSON();
      return route.fulfill({ json: { outcome: "queued" } });
    }
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await page.getByRole("textbox", { name: "Assessment goal or message" })
    .fill("Please compare the admin role too");
  await page.getByRole("button", { name: "Send message" }).click();
  await expect.poll(() => message).toMatchObject({ text: "Please compare the admin role too" });
});
