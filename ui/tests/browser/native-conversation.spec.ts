import { test, expect } from "../../web/test-support";
import { emptyState } from "../../web/src/api/reducer";
import type { Session } from "../../web/src/api/types";

for (const historical of [false, true]) {
  test(`native memory and todos remain inspectable in ${historical ? "history" : "the open conversation"}`, async ({ page }) => {
    const attack = {
      id: "persistent-fixture", name: "Persistent fixture", target: "http://fixture.test",
      archived: false, created_at: 1, context_revision: 1, session_id: "current-session",
      config: { execution_mode: "c", goal: "Review fixture" }, draft: "", view: "conversation",
    };
    const sid = historical ? "history-session" : "current-session";
    const session: Session = {
      id: sid, engagement_id: attack.id, runtime: "native_codex", config: attack.config,
      created_at: 1, run_id: "run-1", context_revision: 1, context: "# Scope",
      history_path: historical ? "sealed" : null,
      snapshot: { ...emptyState(), lifecycle: historical ? "closed" : "idle", actors: {
        lead: { id: "lead", subkind: "orchestrator", state: "idle", turn: 2,
          memory: "Saved account settings notes", memory_version: 2,
          todos: [{ id: "settings", text: "Review account settings", status: "in_progress" }],
          todo_version: 3 },
      }, messages: [{ id: "answer", role: "assistant", actor: "lead", complete: true,
        text: "The goal is complete; the saved checklist remains available.", timestamp: 1, run_id: "run-1" }],
      interactions: historical ? {} : {
        "account-question": { id: "account-question", kind: "ask_user", actor_id: "lead",
          question: "Which fixture account should I use?", free_form: false,
          options: ["Writer account", "Administrator account"], blocking: true },
      } },
    };
    let answer: Record<string, unknown> | undefined;
    await page.route("**/api/v1/**", async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/v1/engagements") return route.fulfill({ json: [attack] });
      if (path === `/api/v1/engagements/${attack.id}`) return route.fulfill({ json: attack });
      if (path === `/api/v1/engagements/${attack.id}/runs`) return route.fulfill({ json: [session] });
      if (path.endsWith("/actor-objectives")) return route.fulfill({ json: {} });
      if (path.endsWith("/conversation") || path.endsWith("/artifacts") || path.endsWith("/findings"))
        return route.fulfill({ json: [] });
      if (path.endsWith("/approvals")) return route.fulfill({ json: {
        items: [], counts: { approved: 0, denied: 0 }, next_offset: null,
      } });
      if (path === `/api/v1/sessions/${sid}/snapshot`) return route.fulfill({ json: session });
      if (path === `/api/v1/sessions/${sid}/events`)
        return route.fulfill({ contentType: "text/event-stream", body: ": fixture\n\n" });
      if (path === `/api/v1/sessions/${sid}/questions/account-question`) {
        answer = route.request().postDataJSON();
        return route.fulfill({ json: { answered: true } });
      }
      return route.continue();
    });
    const selection = historical ? `?session=${sid}` : "";
    await page.goto(`/attacks/${attack.id}/conversation${selection}`);
    await expect(page.getByText("The goal is complete; the saved checklist remains available.")).toBeVisible();
    await page.goto(`/attacks/${attack.id}/agents?actor=lead${historical ? `&session=${sid}` : ""}`);
    await page.getByRole("button", { name: "memory", exact: true }).click();
    await expect(page.getByText("Saved account settings notes")).toBeVisible();
    await page.getByRole("button", { name: "todos", exact: true }).click();
    await expect(page.getByText("Review account settings", { exact: true })).toBeVisible();
    await expect(page.getByText("in progress", { exact: true })).toBeVisible();
    await page.goto(`/attacks/${attack.id}/workspace${selection}`);
    const workspace = page.getByRole("navigation", { name: "Workspace sections" });
    await expect(workspace.getByRole("button", { name: "Agent memory", exact: true })).toHaveCount(0);
    await expect(workspace.getByRole("button", { name: "Agent todos", exact: true })).toHaveCount(0);
    await workspace.getByRole("button", { name: "Custom tools", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Custom tools", exact: true })).toBeVisible();
    await workspace.getByRole("button", { name: "Runs & snapshots", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Runs & snapshots", exact: true })).toBeVisible();
    if (!historical) {
      await page.goto(`/attacks/${attack.id}/approvals`);
      const question = page.getByRole("region", { name: "Operator question" });
      await expect(question).toContainText("Which fixture account should I use?");
      await expect(question).not.toContainText("Unanswered action denied");
      await expect(question.getByRole("button", { name: "Writer account", exact: true })).toBeVisible();
      await question.getByRole("textbox", { name: "Your answer" }).fill("Read-only fixture account");
      await question.getByRole("button", { name: "Send answer" }).click();
      await expect.poll(() => answer).toMatchObject({
        actor_id: "lead", answer: "Read-only fixture account",
      });
    }
  });
}
