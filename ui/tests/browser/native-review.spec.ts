// Scripted Studio display fixture for native review and provider telemetry.
import { test, expect } from "../../web/test-support";

for (const customReply of [false, true]) {
test(`Studio displays native review provenance and accepts ${customReply ? "custom guidance" : "suggested approval"}`, async ({
  page,
}) => {
  const attack = {
    id: "native-review-fixture",
    name: "Native review fixture",
    target: "https://fixture.example",
    archived: false,
    created_at: 1,
    context_revision: 1,
    session_id: "native-review-session",
    config: { backend: "codex", execution_mode: "a", goal: "Review fixture" },
    draft: "",
    view: "conversation",
  };
  const nativeActivity = [
    {
      id: "proposal",
      timestamp: 1,
      kind: "native_review",
      actor_id: "lead",
      turn_id: "turn-1",
      call_id: "call-1",
      proposal_event_id: "hook-1",
      stage: "proposal",
      authority: "untrusted_observation",
      tool: "Bash",
      arguments: { command: "curl https://excluded.fixture.example" },
      final: false,
    },
    {
      id: "scope",
      timestamp: 2,
      kind: "native_review",
      actor_id: "lead",
      turn_id: "turn-1",
      call_id: "call-1",
      proposal_event_id: "hook-1",
      stage: "scope",
      authority: "host_decision",
      decision: "exclude",
      reason: "explicitly excluded target",
      final: true,
    },
    {
      id: "provider",
      timestamp: 3,
      kind: "native_provider_tool_observation",
      actor_id: "lead",
      turn_id: "turn-1",
      call_id: null,
      event: "tool_completed",
      provider_turn_id: "provider-1",
      item_id: "item-1",
      item_type: "commandExecution",
      status: "completed",
      exit_code: 0,
    },
  ];
  const session = {
    id: "native-review-session",
    runtime: "native_codex",
    engagement_id: attack.id,
    config: attack.config,
    created_at: 1,
    run_id: "run-1",
    context_revision: 1,
    context: "# Fixture",
    history_path: null,
    snapshot: {
      seq: 3,
      lifecycle: "idle",
      activity: "idle",
      run_id: "run-1",
      messages: [
        {
          id: "message-1",
          role: "assistant",
          actor: "pentest",
          text: "Review the native action below.",
          complete: true,
          timestamp: 1,
          run_id: "run-1",
        },
      ],
      actors: {},
      tools: {},
      interactions: {
        "operator-1": {
          id: "operator-1",
          kind: "ask_user",
          actor_id: "lead",
          question: "Approve only the exact action shown below?",
          options: ["Deny action", "Approve this action"],
          free_form: false,
          blocking: true,
          tool: "Bash",
          args: { command: "curl https://ambiguous.fixture.example" },
          call_id: "call-2",
          cwd: "/work",
          scope_digest: "a".repeat(64),
          reason: "Target URL is ambiguous",
          execution_location: "container",
          expires_at: Date.now() / 1000 + 300,
        },
      },
      native_activity: nativeActivity,
      effective: {},
      phase: "",
      error: "",
      findings: {},
    },
  };
  let answerBody: Record<string, unknown> | undefined;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === `/api/v1/sessions/${session.id}/questions/operator-1`) {
      answerBody = route.request().postDataJSON();
      return route.fulfill({ json: { answered: true } });
    }
    if (path === "/api/v1/engagements")
      return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`)
      return route.fulfill({ json: attack });
    if (
      path === `/api/v1/engagements/${attack.id}/conversation` ||
      path === `/api/v1/engagements/${attack.id}/artifacts`
    )
      return route.fulfill({ json: [] });
    if (path === `/api/v1/engagements/${attack.id}/approvals`) {
      const decision = new URL(route.request().url()).searchParams.get("decision");
      const items = [
        { id: "scope", timestamp: 2, actor_id: "lead", outcome: "denied",
          stage: "scope", decision: "exclude", reason: "explicitly excluded target",
          tool: "Bash", call_id: "call-1", turn_id: "turn-1",
          arguments: { command: "curl https://excluded.fixture.example" } },
        { id: "approved", timestamp: 4, actor_id: "lead", outcome: "approved",
          stage: "reviewer", decision: "approve", reason: "within scope",
          tool: "Bash", call_id: "call-3", turn_id: "turn-1", arguments: {},
          execution: "unobserved" },
      ];
      return route.fulfill({ json: {
        items: items.filter((item) => !decision || decision === "all" ||
          item.outcome === decision), counts: { approved: 1, denied: 1 }, next_offset: null,
      } });
    }
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({
        contentType: "text/event-stream",
        body: ": fixture\n\n",
      });
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await expect(page.getByRole("region", { name: "Native review activity" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Tool approval" })).toHaveCount(
    0,
  );
  await expect(page.getByRole("region", { name: "Operator question" })).toHaveCount(0);
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: /Approvals/ }).click();
  await page.getByRole("button", { name: "Denied 1" }).click();
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Conversation" }).click();
  const reviewAlert = page.getByRole("button", { name: "Review pending decisions" });
  await expect(reviewAlert).toContainText("1 decision awaits your review");
  await reviewAlert.click();
  await expect(page.getByRole("button", { name: "Pending 1" }))
    .toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "All", exact: true }).click();
  const history = page.getByRole("list", { name: "Approval history" });
  await expect(history).toContainText("explicitly excluded target");
  await page.getByRole("button", { name: "Approved 1" }).click();
  await expect(history).toContainText("within scope");
  await expect(history).toContainText("No tool execution was observed before the actor turn ended.");
  await expect(history).not.toContainText("explicitly excluded target");
  await page.getByRole("button", { name: "Denied 1" }).click();
  await expect(history).toContainText("explicitly excluded target");
  await expect(history).not.toContainText("within scope");
  await page.getByRole("button", { name: "Pending 1" }).click();
  const question = page.getByRole("region", { name: "Operator question" });
  await expect(question).toBeVisible();
  await expect(question).toContainText(/Unanswered action denied in 4:/);
  await expect(question).toContainText(
    "curl https://ambiguous.fixture.example",
  );
  await expect(question).toContainText("call-2");
  await expect(
    question.getByRole("button", { name: "Approve this action" }),
  ).toBeVisible();
  await question.scrollIntoViewIfNeeded();
  await page.screenshot({
    path: `test-results/studio-native-operator-question-${customReply ? "custom" : "choice"}.png`,
  });
  await expect(question.getByRole("textbox", { name: "Your guidance" })).toBeVisible();
  if (customReply) {
    await question.getByRole("textbox", { name: "Your guidance" })
      .fill("Use the reader account and make a read-only request instead.");
    await question.getByRole("button", { name: "Send guidance" }).click();
  } else {
    await question.getByRole("button", { name: "Approve this action" }).click();
  }
  await expect
    .poll(() => answerBody)
    .toMatchObject({
      answer: customReply ? "Use the reader account and make a read-only request instead." : "Approve this action",
      ...(customReply && { custom: true }),
      call_id: "call-2",
    });
  await page.getByRole("navigation", { name: "Engagement views" })
    .getByRole("button", { name: "Conversation" }).click();
  await expect(
    page.getByText(
      /Frozen scope and network routing apply to native actions\. This session accepts one goal\./,
    ),
  ).toBeVisible();
});
}

test("a closed native session keeps native as the next-run choice", async ({ page }) => {
  const attack = {
    id: "native-one-shot-fixture", name: "Native one-shot fixture",
    target: "http://fixture.example:8080", archived: false, created_at: 1,
    context_revision: 1, session_id: "native-one-shot-session",
    config: { backend: "codex", execution_mode: "a", goal: "Initial goal",
              swarm_size: 1, ralph: false, container: true },
    draft: "Follow up", view: "conversation",
  };
  const session = {
    id: attack.session_id, engagement_id: attack.id, config: attack.config,
    runtime: "native_codex", created_at: 1, run_id: "run-1",
    target_routes: ["http://fixture.example:8080=127.0.0.1:8080"],
    context_revision: 1, context: "# Frozen scope", history_path: "sealed",
    snapshot: {
      seq: 2, lifecycle: "closed", activity: "idle", run_id: "run-1",
      messages: [{ id: "lead-answer", role: "assistant", actor: "lead",
                   text: "Native answer", complete: true, timestamp: 1, run_id: "run-1" }],
      actors: {}, tools: {}, interactions: {}, native_activity: [], effective: {
        runtime: "native_codex", execution_location: "container", cleanup_verified: true,
      }, phase: "", error: "", findings: {},
    },
  };
  let starts = 0;
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
    if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
    if (path === `/api/v1/engagements/${attack.id}/conversation` ||
        path === `/api/v1/engagements/${attack.id}/artifacts`)
      return route.fulfill({ json: [] });
    if (path === `/api/v1/sessions/${session.id}/snapshot`)
      return route.fulfill({ json: session });
    if (path === `/api/v1/sessions/${session.id}/events`)
      return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
    if (path === `/api/v1/engagements/${attack.id}/sessions`) {
      starts++;
      return route.fulfill({ status: 422, json: { error: "Explicit runtime required" } });
    }
    return route.continue();
  });
  await page.goto(`/attacks/${attack.id}/conversation`);
  await expect(page.getByText("Native answer")).toBeVisible();
  await expect(page.getByText("Target connection", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Runtime for next session" })).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "Assessment goal or message" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Start assessment" })).toBeEnabled();
  await expect(page.getByText(/The next goal starts a new run with the saved scope and target connection/)).toBeVisible();
  await expect(page.getByText(/Scope is advisory/)).toHaveCount(0);
  expect(starts).toBe(0);
});
