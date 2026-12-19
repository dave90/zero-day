// Scripted Studio display fixture for native review and provider telemetry.
import { test, expect } from "../../web/test-support";

test("Studio displays native review provenance and operator questions", async ({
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
  const activity = page.getByRole("region", { name: "Native review activity" });
  await expect(activity).toBeVisible();
  await expect(activity).toContainText("Hook proposal observed");
  await expect(activity).toContainText("Scope guard: denied action");
  await expect(activity).toContainText("Host decision");
  await expect(activity).toContainText("Untrusted telemetry");
  await expect(activity).toContainText("call-1");
  await expect(activity).toContainText("turn-1");
  await expect(page.getByRole("region", { name: "Tool approval" })).toHaveCount(
    0,
  );
  const question = page.getByRole("region", { name: "Operator question" });
  await expect(question).toBeVisible();
  await expect(question).toContainText(
    "curl https://ambiguous.fixture.example",
  );
  await expect(question).toContainText("call-2");
  await expect(
    question.getByRole("button", { name: "Approve this action" }),
  ).toBeVisible();
  await question.scrollIntoViewIfNeeded();
  await page.screenshot({
    path: "test-results/studio-native-operator-question.png",
  });
  await question.getByRole("button", { name: "Approve this action" }).click();
  await expect
    .poll(() => answerBody)
    .toMatchObject({
      answer: "Approve this action",
      call_id: "call-2",
    });
  await expect(
    page.getByText(
      "Frozen scope and network routing apply to native actions. Review the recorded decisions and evidence.",
    ),
  ).toBeVisible();
  await activity.scrollIntoViewIfNeeded();
  await page.screenshot({ path: "test-results/studio-native-review.png" });
});
