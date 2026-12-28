import { test, expect } from "../../web/test-support";

async function openNewAttack(page: import("@playwright/test").Page, name: string) {
  await page.goto("/");
  await page.getByRole("button", { name: "New attack", exact: true }).first().click();
  await page.getByLabel("Attack name", { exact: true }).fill(name);
  await page.getByLabel("Target / start URL").fill("https://fixture.example/assessment/");
  await page.getByLabel("First goal", { exact: true }).fill("Review cross-account access.");
}

async function generateScope(page: import("@playwright/test").Page) {
  await page.getByRole("button", { name: "Fill from template" }).click();
  const builder = page.getByRole("group", { name: "Build pentest.md" });
  await page.getByLabel("Additional in-scope URLs").fill("not a URL");
  await builder.getByRole("button", { name: "Generate pentest.md" }).click();
  await expect(builder.getByRole("alert")).toContainText("Additional in-scope URLs");
  await page.getByLabel("Additional in-scope URLs")
    .fill("https://api.fixture.example/v1/");
  await page.getByLabel("Out-of-scope URLs")
    .fill("https://fixture.example/assessment/billing/");
  await builder.getByRole("button", { name: "Generate pentest.md" }).click();
  const context = page.getByLabel("Engagement context pentest.md", { exact: true });
  await expect(context).toContainText('"version": 2');
  await expect(context).toContainText('"path_prefix": "/assessment/"');
  await expect(context).toContainText('"path_prefix": "/assessment/billing/"');
  return context.inputValue();
}

test("new attacks save a generated native scope and Codex budgets", async ({ page }) => {
  const name = `Native scope ${Date.now()}`;
  await openNewAttack(page, name);
  const context = await generateScope(page);
  await page.getByLabel("Lead timeout (seconds)", { exact: true }).fill("2");
  await page.getByLabel("Pentester timeout (seconds)", { exact: true }).fill("3");
  await page.getByLabel("Finding Validator timeout (seconds)", { exact: true }).fill("4");
  await page.getByRole("button", { name: "Only create attack" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  const id = page.url().split("/attacks/")[1].split("/")[0];
  const attack = await (await page.request.get(`/api/v1/engagements/${id}`)).json();
  const saved = await (await page.request.get(`/api/v1/engagements/${id}/context`)).json();
  const schema = await (await page.request.get("/api/v1/config-schema")).json();
  expect(saved.content).toBe(context);
  expect(attack.session_id).toBeNull();
  expect(attack.config).toMatchObject({
    execution_mode: "c", native_lead_timeout: 2,
    native_pentester_timeout: 3, native_validator_timeout: 4,
  });
  expect(Object.keys(attack.config).sort()).toEqual(Object.keys(schema.defaults).sort());
});

test("Swarm agent limits are visible and persist in Configure", async ({ page }) => {
  const name = `Swarm limits ${Date.now()}`;
  await openNewAttack(page, name);
  await page.getByRole("button", { name: /^Swarm / }).click();
  const agents = page.getByRole("group", { name: "Swarm agents" });
  await expect(agents).toContainText("Up to 20 worker orchestrators at once");
  await expect(agents).toContainText("No per-task Pentester limit");
  await expect(agents.getByRole("spinbutton", { name: /Pentester children per task/ }))
    .toHaveValue("");
  await expect(agents.getByRole("spinbutton", { name: /Swarm task attempts/ }))
    .toHaveValue("5");
  await agents.getByRole("spinbutton", { name: /Swarm concurrent workers/ }).fill("4");
  await agents.getByRole("spinbutton", { name: /Pentester children per task/ }).fill("25");
  await page.getByRole("spinbutton", { name: /^Max concurrent actors/ }).fill("3");
  await expect(agents).toContainText("reduces the configured worker count from 4 to 2");
  await page.getByRole("button", { name: "Only create attack" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Configure run" }).click();
  const savedAgents = page.getByRole("group", { name: "Swarm agents" });
  await expect(savedAgents.getByRole("spinbutton", { name: /Swarm concurrent workers/ }))
    .toHaveValue("4");
  await expect(savedAgents.getByRole("spinbutton", { name: /Pentester children per task/ }))
    .toHaveValue("25");
  await expect(savedAgents).toContainText("Up to 2 worker orchestrators at once");
  await savedAgents.getByRole("spinbutton", { name: /Swarm concurrent workers/ }).fill("5");
  await savedAgents.getByRole("spinbutton", { name: /Pentester children per task/ }).fill("");
  await page.getByRole("button", { name: "Save configuration" }).click();
  await page.reload();
  await page.getByRole("button", { name: "Configure run" }).click();
  await expect(page.getByRole("group", { name: "Swarm agents" })
    .getByRole("spinbutton", { name: /Swarm concurrent workers/ })).toHaveValue("5");
  await expect(page.getByRole("group", { name: "Swarm agents" })
    .getByRole("spinbutton", { name: /Pentester children per task/ })).toHaveValue("");
  await expect(page.getByRole("group", { name: "Swarm agents" }))
    .toContainText("No per-task Pentester limit");
});

test("create and run sends pinned routes and keeps the attack on startup failure", async ({ page }) => {
  let startBody: Record<string, unknown> | undefined;
  await page.route("**/api/v1/engagements/*/sessions", (route) => {
    startBody = route.request().postDataJSON();
    return route.fulfill({
      status: 422, json: { error: "Synthetic sandbox readiness failure" },
    });
  });
  const name = `Native startup ${Date.now()}`;
  await openNewAttack(page, name);
  await generateScope(page);
  await page.getByRole("textbox", { name: /Pinned target routes/ })
    .fill("https://fixture.example:443=127.0.0.1:443\nhttps://api.fixture.example:443=127.0.0.2:443");
  await page.getByRole("combobox", { name: "Model" })
    .selectOption("__zero_daybreak_blue__");
  await expect(page.getByRole("button", { name: "Create attack and run" })).toBeEnabled();
  await page.getByRole("button", { name: "Create attack and run" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Synthetic sandbox readiness failure");
  expect(startBody).toMatchObject({
    target_routes: [
      "https://fixture.example:443=127.0.0.1:443",
      "https://api.fixture.example:443=127.0.0.2:443",
    ],
    config: {
      execution_mode: "c", native_daybreak_blue: true,
      model: "gpt-6-sol", goal: "Review cross-account access.",
    },
  });
  const attacks = await (await page.request.get("/api/v1/engagements")).json();
  expect(attacks.filter((attack: { name: string }) => attack.name === name)).toHaveLength(1);
  expect(attacks.find((attack: { name: string }) => attack.name === name).session_id).toBeNull();
});

test("agent timeouts default to unlimited and can be saved, changed, and cleared", async ({ page }) => {
  const name = `Agent timers ${Date.now()}`;
  await openNewAttack(page, name);
  const lead = page.getByLabel("Lead timeout (seconds)", { exact: true });
  await expect(lead).toHaveValue("");
  await expect(lead).toHaveAttribute("placeholder", "No timeout");
  await expect(page.getByText(/max turns/i)).toHaveCount(0);
  await lead.fill("120");
  await page.getByLabel("Pentester timeout (seconds)", { exact: true }).fill("240");
  await page.getByRole("button", { name: "Only create attack" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Agent timeouts/ }).click();
  await expect(page.getByLabel("Lead timeout (seconds)", { exact: true })).toHaveValue("120");
  await expect(page.getByLabel("Pentester timeout (seconds)", { exact: true })).toHaveValue("240");
  await page.getByLabel("Lead timeout (seconds)", { exact: true }).fill("");
  await page.getByLabel("Pentester timeout (seconds)", { exact: true }).fill("300");
  await page.getByRole("button", { name: "Save configuration" }).click();
  await page.reload();
  await page.getByRole("button", { name: "Configure run" }).click();
  await page.getByRole("button", { name: /Agent timeouts/ }).click();
  await expect(page.getByLabel("Lead timeout (seconds)", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("Pentester timeout (seconds)", { exact: true })).toHaveValue("300");
  await expect(page.getByLabel("Finding Validator timeout (seconds)", { exact: true })).toHaveValue("");
});
