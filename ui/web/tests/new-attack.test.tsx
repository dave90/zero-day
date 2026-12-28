import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import fields from "../../server/zero_web/config-schema.json";
import type {
  AttackTemplate,
  Config,
  ConfigField,
  ModelCatalog,
  Schema,
} from "../src/api/types";
import { NewAttack } from "../src/features/attacks";
import { uploadFile } from "../src/api/client";
import { defaultFirstGoal } from "../src/templates/first-goal";
import { daybreakModelOption } from "../src/components/ModelSelect";

const apiMock = vi.hoisted(() => vi.fn());
vi.mock("../src/api/client", () => ({
  api: apiMock,
  uploadFile: vi.fn(),
  key: () => "creation-run-key",
}));
const schema: Schema = {
  version: 1,
  fields: fields as ConfigField[],
  defaults: Object.fromEntries(
    fields.map((field) => [field.key, field.default]),
  ),
};
const catalog: Pick<ModelCatalog, "models" | "source" | "configured_default" | "warning"> = {
  models: [
    {
      id: "fixture-model",
      name: "Fixture model",
      description: "Offline model",
    },
  ],
  source: "codex_cache",
  configured_default: "fixture-model",
  warning: "",
};
const template: AttackTemplate = {
  id: "saved-template",
  name: "Saved setup",
  target: "https://template.example",
  context: "# Template context",
  created_at: 1,
  config: {
    ...schema.defaults,
    model: "saved-model",
    goal: "Template goal",
    max_turns: 42,
    pentester_timeout: 32,
    validator_timeout: 22,
    max_subagents: 12,
    auto_approve: ["active"],
    scope_host: ["template.example"],
  },
};

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});
function setup(initialTemplate?: AttackTemplate,
               modelCatalog: typeof catalog | Promise<typeof catalog> = catalog) {
  apiMock.mockImplementation(
    async (path: string, method?: string, body?: unknown) => {
      if (path === "/templates") return [template];
      if (path.startsWith("/models?")) return modelCatalog;
      if (path === "/engagements" && method === "POST")
        return { id: "new-attack", ...(body as object) };
      throw new Error("Unexpected API request: " + path);
    },
  );
  const created = vi.fn();
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <NewAttack
        schema={schema}
        initialTemplate={initialTemplate}
        onClose={vi.fn()}
        onCreated={created}
      />
    </QueryClientProvider>,
  );
  return created;
}
function fillIdentity() {
  fireEvent.change(screen.getByLabelText("Attack name"), {
    target: { value: "Configured at creation" },
  });
  fireEvent.change(screen.getByLabelText("Target / start URL"), {
    target: { value: "https://app.example" },
  });
}
function postedConfig(): Config | undefined {
  return apiMock.mock.calls.find(
    ([path, method]) => path === "/engagements" && method === "POST",
  )?.[2]?.config;
}

describe("new attack run configuration", () => {
  it("defaults a blank assessment to Daybreak when the live Codex catalog offers it", async () => {
    const created = setup(undefined, {
      ...catalog,
      source: "codex_app_server",
      models: [{ id: "gpt-6-sol", name: "GPT-6-Sol", description: "", daybreak_blue: true }],
    });
    await waitFor(() =>
      expect(screen.getByLabelText("Model")).toHaveValue("__zero_daybreak_blue__"),
    );
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      model: "gpt-6-sol", native_daybreak_blue: true,
    });
  });

  it("uses Daybreak when creation is submitted before discovery finishes", async () => {
    let resolveCatalog!: (value: typeof catalog) => void;
    const pendingCatalog = new Promise<typeof catalog>((resolve) => {
      resolveCatalog = resolve;
    });
    const created = setup(undefined, pendingCatalog);
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    expect(created).not.toHaveBeenCalled();
    resolveCatalog({
      ...catalog,
      source: "codex_app_server",
      models: [{ id: "gpt-6-sol", name: "GPT-6-Sol", description: "", daybreak_blue: true }],
    });
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      model: "gpt-6-sol", native_daybreak_blue: true,
    });
  });

  it("keeps an explicit account-default choice when Daybreak is available", async () => {
    const created = setup(undefined, {
      ...catalog,
      source: "codex_app_server",
      models: [{ id: "gpt-6-sol", name: "GPT-6-Sol", description: "", daybreak_blue: true }],
    });
    await waitFor(() =>
      expect(screen.getByLabelText("Model")).toHaveValue("__zero_daybreak_blue__"),
    );
    fireEvent.change(screen.getByLabelText("Model"), { target: { value: "" } });
    expect(screen.getByLabelText("Model")).toHaveValue("");
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      model: "", native_daybreak_blue: false,
    });
  });

  it("uses the account default when the live catalog lacks Daybreak", async () => {
    const created = setup(undefined, {
      ...catalog,
      source: "codex_app_server",
    });
    await screen.findByRole("option", { name: /^Fixture model ·/ });
    expect(screen.getByLabelText("Model")).toHaveValue("");
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      model: "", native_daybreak_blue: false,
    });
  });

  it("offers native single-agent, orchestrated, and opt-in Swarm modes", async () => {
    const created = setup();
    fillIdentity();
    expect(screen.getAllByRole("button", { name: /^(Single agent|Orchestrated) / })).toHaveLength(2);
    expect(screen.getByRole("button", { name: /^Swarm / })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Single agent / }));
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({ execution_mode: "a" });
  });

  it("shows and saves the Swarm actor limits when selected", async () => {
    const created = setup();
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: /^Swarm / }));
    const agents = screen.getByRole("group", { name: "Swarm agents" });
    expect(agents).toHaveTextContent("Up to 20 worker orchestrators at once");
    expect(agents).toHaveTextContent("No per-task Pentester limit");
    const childLimit = screen.getByRole("spinbutton", { name: /Pentester children per task/ });
    expect(childLimit).not.toHaveAttribute("max");
    expect(childLimit).not.toBeRequired();
    expect(childLimit).toHaveAttribute("placeholder", "No limit");
    expect(screen.getByRole("spinbutton", { name: /Swarm task attempts/ })).toHaveValue(5);
    expect(agents).toHaveTextContent("run one at a time");
    fireEvent.change(screen.getByRole("spinbutton", { name: /Swarm concurrent workers/ }), {
      target: { value: "4" },
    });
    fireEvent.change(screen.getByRole("spinbutton", { name: /Pentester children per task/ }), {
      target: { value: "25" },
    });
    fireEvent.change(screen.getByRole("spinbutton", { name: /^Max concurrent actors/ }), {
      target: { value: "3" },
    });
    expect(agents).toHaveTextContent("Up to 2 worker orchestrators at once");
    expect(agents).toHaveTextContent("reduces the configured worker count from 4 to 2");
    expect(screen.getByLabelText("Lead timeout (seconds)")).toBeInTheDocument();
    expect(screen.getByLabelText("Swarm worker timeout (seconds)")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({ execution_mode: "swarm",
      native_swarm_max_workers: 4, native_swarm_children_per_task: 25,
      max_subagents: 3 });
  });

  it("clears a saved Swarm child limit to unlimited", async () => {
    const created = setup({ ...template, config: {
      ...template.config, execution_mode: "swarm", native_swarm_children_per_task: 10,
    } });
    const limit = screen.getByRole("spinbutton", { name: /Pentester children per task/ });
    expect(limit).toHaveValue(10);
    fireEvent.change(limit, { target: { value: "" } });
    expect(screen.getByRole("group", { name: "Swarm agents" }))
      .toHaveTextContent("No per-task Pentester limit");
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({ native_swarm_children_per_task: null });
  });

  it("edits native model and actor budgets without legacy approvals", async () => {
    const created = setup();
    fillIdentity();
    await screen.findByRole("option", { name: /^Fixture model ·/ });
    fireEvent.change(screen.getByLabelText("Model"), {
      target: { value: "fixture-model" },
    });
    fireEvent.change(screen.getByLabelText("Lead timeout (seconds)"), {
      target: { value: "3" },
    });
    expect(screen.queryByLabelText("Allow host exec")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      model: "fixture-model", native_lead_timeout: 3,
    });
  });

  it("projects a saved template onto native settings and resets to defaults", async () => {
    const created = setup(template);
    expect(screen.getByLabelText("Model")).toHaveValue("saved-model");
    fireEvent.change(screen.getByLabelText("Start from"), {
      target: { value: "" },
    });
    expect(screen.getByLabelText("Model")).toHaveValue("");
    await screen.findByRole("option", { name: "Saved setup" });
    fireEvent.change(screen.getByLabelText("Start from"), {
      target: { value: template.id },
    });
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()).toMatchObject({
      goal: "Template goal", model: "saved-model", max_subagents: 12,
    });
    expect(Object.keys(postedConfig() || {}).sort()).toEqual(
      Object.keys(schema.defaults).sort(),
    );
  });

  it("does not replace a saved template model with the Daybreak default", async () => {
    setup(template, {
      ...catalog,
      source: "codex_app_server",
      models: [{ id: "gpt-6-sol", name: "GPT-6-Sol", description: "", daybreak_blue: true }],
    });
    await screen.findByRole("option", { name: /^GPT-6-Sol/ });
    expect(screen.getByLabelText("Model")).toHaveValue("saved-model");
  });
});

describe("new attack engagement context", () => {
  it("starts blank and keeps blank context when creating without the generator", async () => {
    const created = setup();
    expect(screen.getByLabelText(/Engagement context/)).toHaveValue("");
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(
      apiMock.mock.calls.find(
        ([path, method]) => path === "/engagements" && method === "POST",
      )?.[2].context,
    ).toBe("");
  });

  it("generates editable context using the target, scope, credentials and current goal", async () => {
    const created = setup();
    fillIdentity();
    fireEvent.change(screen.getByLabelText("First goal"), {
      target: { value: "Review account boundaries" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    fireEvent.change(screen.getByLabelText("Additional in-scope URLs"), {
      target: { value: "https://api.example/v1/" },
    });
    fireEvent.change(screen.getByLabelText("Out-of-scope URLs"), {
      target: { value: "https://app.example/billing/" },
    });
    fireEvent.change(screen.getByLabelText("Test credentials"), {
      target: { value: "Reader: user=fixture; password=not-a-real-secret" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Generate pentest.md" }),
    );
    expect(created).not.toHaveBeenCalled();
    expect(
      apiMock.mock.calls.some(
        ([path, method]) => path === "/engagements" && method === "POST",
      ),
    ).toBe(false);
    const editor = screen.getByLabelText(
      /Engagement context/,
    ) as HTMLTextAreaElement;
    expect(editor.value).toContain("Start URL: https://app.example/");
    expect(editor.value).toContain("- https://api.example/v1/");
    expect(editor.value).toContain("- https://app.example/billing/");
    expect(editor.value).toContain(
      "    Reader: user=fixture; password=not-a-real-secret",
    );
    expect(editor.value).toContain("Review account boundaries");
    expect(
      screen.queryByRole("group", { name: "Build pentest.md" }),
    ).not.toBeInTheDocument();
    const edited = editor.value + "\nOperator note: use synthetic records.\n";
    fireEvent.change(editor, { target: { value: edited } });
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(
      apiMock.mock.calls.find(
        ([path, method]) => path === "/engagements" && method === "POST",
      )?.[2],
    ).toMatchObject({
      target: "https://app.example",
      context: edited,
    });
  });

  it("preserves existing text on cancel and only replaces it on explicit generation", () => {
    setup();
    fillIdentity();
    const editor = screen.getByLabelText(/Engagement context/);
    fireEvent.change(editor, { target: { value: "# My manual scope" } });
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    fireEvent.change(screen.getByLabelText("Test credentials"), {
      target: { value: "Role: reader" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Cancel template fill" }),
    );
    expect(editor).toHaveValue("# My manual scope");
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    expect(screen.getByLabelText("Test credentials")).toHaveValue(
      "Role: reader",
    );
    fireEvent.click(screen.getByRole("button", { name: "Replace pentest.md" }));
    expect((editor as HTMLTextAreaElement).value).toContain("    Role: reader");
  });

  it("shows validation errors without overwriting context or creating an attack", () => {
    const created = setup();
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Generate pentest.md" }),
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Target / start URL");
    expect(screen.getByLabelText(/Engagement context/)).toHaveValue("");
    fillIdentity();
    fireEvent.change(screen.getByLabelText("Additional in-scope URLs"), {
      target: { value: "not-a-url" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Generate pentest.md" }),
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Additional in-scope URLs, line 1",
    );
    expect(created).not.toHaveBeenCalled();
  });

  it("keeps saved context, resets blank context, and does not carry generator credentials into another setup", async () => {
    setup(template);
    expect(screen.getByLabelText(/Engagement context/)).toHaveValue(
      template.context,
    );
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    fireEvent.change(screen.getByLabelText("Test credentials"), {
      target: { value: "Do not carry to another setup" },
    });
    fireEvent.change(screen.getByLabelText("Start from"), {
      target: { value: "" },
    });
    expect(screen.getByLabelText(/Engagement context/)).toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
    expect(screen.getByLabelText("Test credentials")).toHaveValue("");
    await screen.findByRole("option", { name: "Saved setup" });
    fireEvent.change(screen.getByLabelText("Start from"), {
      target: { value: template.id },
    });
    expect(screen.getByLabelText(/Engagement context/)).toHaveValue(
      template.context,
    );
    expect(
      screen.queryByRole("group", { name: "Build pentest.md" }),
    ).not.toBeInTheDocument();
  });
});

it("preserves unfinished generator fields across template management and requires applying them before creation", async () => {
  const created = setup();
  fillIdentity();
  fireEvent.click(screen.getByRole("button", { name: "Fill from template" }));
  fireEvent.change(screen.getByLabelText("Additional in-scope URLs"), {
    target: { value: "https://api.example/" },
  });
  fireEvent.change(screen.getByLabelText("Test credentials"), {
    target: { value: "Keep this unsent account" },
  });
  expect(
    screen.getByRole("button", { name: "Only create attack" }),
  ).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
  expect(created).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Manage templates" }));
  fireEvent.click(screen.getByRole("button", { name: "Back to assessment" }));
  expect(screen.getByLabelText("Additional in-scope URLs")).toHaveValue(
    "https://api.example/",
  );
  expect(screen.getByLabelText("Test credentials")).toHaveValue(
    "Keep this unsent account",
  );
  fireEvent.click(screen.getByRole("button", { name: "Generate pentest.md" }));
  expect(
    screen.getByRole("button", { name: "Only create attack" }),
  ).toBeEnabled();
});

describe("default first goal and creation actions", () => {
  it("prefills a useful goal, follows the URL, and preserves a manually edited goal", () => {
    setup();
    expect(screen.getByLabelText("First goal")).toHaveValue(defaultFirstGoal());
    fillIdentity();
    expect(screen.getByLabelText("First goal")).toHaveValue(
      defaultFirstGoal("https://app.example"),
    );
    fireEvent.change(screen.getByLabelText("First goal"), {
      target: { value: "Focus on account boundaries" },
    });
    fireEvent.change(screen.getByLabelText("Target / start URL"), {
      target: { value: "https://other.example" },
    });
    expect(screen.getByLabelText("First goal")).toHaveValue(
      "Focus on account boundaries",
    );
  });

  it("keeps a saved template goal and restores automatic goals for blank assessments", () => {
    setup(template);
    expect(screen.getByLabelText("First goal")).toHaveValue(
      String(template.config.goal),
    );
    fireEvent.change(screen.getByLabelText("Target / start URL"), {
      target: { value: "https://another.example" },
    });
    expect(screen.getByLabelText("First goal")).toHaveValue(
      String(template.config.goal),
    );
    fireEvent.change(screen.getByLabelText("Start from"), {
      target: { value: "" },
    });
    expect(screen.getByLabelText("First goal")).toHaveValue(defaultFirstGoal());
  });

  it("only creates a draft when Only create attack is selected", async () => {
    const created = setup();
    fillIdentity();
    fireEvent.click(screen.getByRole("button", { name: "Only create attack" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(postedConfig()?.goal).toBe(defaultFirstGoal("https://app.example"));
    expect(
      apiMock.mock.calls.some(([path]) => path.endsWith("/sessions")),
    ).toBe(false);
  });

  it("uploads context before starting with the saved configuration and clears the sent draft", async () => {
    const created = setup();
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(
      async (path: string, method?: string, body?: unknown) => {
        if (path === "/engagements/new-attack/sessions") {
          expect(uploadFile).toHaveBeenCalledOnce();
          return { session_id: "first-session" };
        }
        return original(path, method, body);
      },
    );
    vi.mocked(uploadFile).mockResolvedValue({});
    fillIdentity();
    await screen.findByRole("option", { name: /^Fixture model ·/ });
    fireEvent.change(screen.getByLabelText("Model"), {
      target: { value: "fixture-model" },
    });
    fireEvent.change(screen.getByLabelText("Lead timeout (seconds)"), {
      target: { value: "37" },
    });
    fireEvent.change(screen.getByLabelText(/Pinned target routes/), {
      target: { value: "https://app.example:443=127.0.0.1:443" },
    });
    fireEvent.change(
      screen.getByLabelText(/Add context files or drop them here/),
      {
        target: {
          files: [new File(["Synthetic request context"], "request.txt")],
        },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Create attack and run" }),
    );
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    const start = apiMock.mock.calls.find(
      ([path]) => path === "/engagements/new-attack/sessions",
    );
    expect(start?.[2]).toEqual({
      config: postedConfig(),
      target_routes: ["https://app.example:443=127.0.0.1:443"],
      idempotency_key: "creation-run-key",
    });
    expect(start?.[2].config).toMatchObject({
      model: "fixture-model",
      native_lead_timeout: 37,
    });
    expect(created).toHaveBeenCalledWith(
      expect.objectContaining({ session_id: "first-session", draft: "" }),
      undefined,
    );
  });

  it("opens the saved draft with a startup error rather than creating another attack", async () => {
    const created = setup();
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(
      async (path: string, method?: string, body?: unknown) => {
        if (path === "/engagements/new-attack/sessions")
          throw new Error("Sandbox unavailable");
        return original(path, method, body);
      },
    );
    fillIdentity();
    fireEvent.change(screen.getByLabelText(/Pinned target routes/), {
      target: { value: "https://app.example:443=127.0.0.1:443" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create attack and run" }),
    );
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(created).toHaveBeenCalledWith(
      expect.objectContaining({
        id: "new-attack",
        draft: defaultFirstGoal("https://app.example"),
      }),
      "Attack created, but starting the assessment failed: Sandbox unavailable",
    );
    expect(
      apiMock.mock.calls.filter(
        ([path, method]) => path === "/engagements" && method === "POST",
      ),
    ).toHaveLength(1);
  });

  it("allows an empty goal for a draft and requires a goal for running", () => {
    setup();
    fillIdentity();
    fireEvent.change(screen.getByLabelText("First goal"), {
      target: { value: "" },
    });
    expect(
      screen.getByRole("button", { name: "Only create attack" }),
    ).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Create attack and run" }),
    ).toBeDisabled();
  });

  it("starts a single-agent run with an explicit local target route", async () => {
    const created = setup();
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(async (path: string, method?: string, body?: unknown) => {
      if (path === "/engagements/new-attack/sessions")
        return { session_id: "native-session" };
      return original(path, method, body);
    });
    fillIdentity();
    fireEvent.change(screen.getByLabelText("Engagement context pentest.md"), {
      target: { value: '# Scope\n```zero-scope\n{"version":1,"allow":["https://app.example:443"],"exclude":[]}\n```' },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Single agent / }));
    expect(screen.getByRole("button", { name: /^Single agent / })).toHaveAttribute(
      "aria-pressed", "true",
    );
    expect(screen.getByRole("button", { name: "Create attack and run" })).toBeEnabled();
    fireEvent.change(screen.getByLabelText(/Pinned target routes/), {
      target: { value: "https://app.example:443=127.0.0.1:443" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create attack and run" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    const start = apiMock.mock.calls.find(
      ([path]) => path === "/engagements/new-attack/sessions",
    );
    expect(start?.[2]).toMatchObject({
      target_routes: ["https://app.example:443=127.0.0.1:443"],
      config: { execution_mode: "a" },
    });
  });

  it("starts a public target without asking for a manual route", async () => {
    const created = setup();
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(async (path: string, method?: string, body?: unknown) => {
      if (path === "/engagements/new-attack/sessions")
        return { session_id: "public-session" };
      return original(path, method, body);
    });
    fillIdentity();
    fireEvent.change(screen.getByLabelText("Engagement context pentest.md"), {
      target: { value: '# Scope\n```zero-scope\n{"version":1,"allow":["https://app.example:443"],"exclude":[]}\n```' },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create attack and run" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    expect(apiMock.mock.calls.find(
      ([path]) => path === "/engagements/new-attack/sessions",
    )?.[2]).toMatchObject({ target_routes: [] });
  });

  it.each(["gpt-6-sol", "gpt-6.1-sol"])("selects Daybreak Blue and pins %s for a native run", async (model) => {
    const created = setup(undefined, { ...catalog, models: [{
      id: model, name: model, description: "", daybreak_blue: true,
    }] });
    await screen.findByRole("option", { name: `Daybreak Blue · ${model}` });
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(async (path: string, method?: string, body?: unknown) => {
      if (path === "/engagements/new-attack/sessions")
        return { session_id: "daybreak-session" };
      return original(path, method, body);
    });
    fillIdentity();
    fireEvent.change(screen.getByLabelText("Model"), {
      target: { value: daybreakModelOption(model) },
    });
    expect(screen.getByLabelText("Model")).toHaveValue(daybreakModelOption(model));
    fireEvent.change(screen.getByLabelText(/Pinned target routes/), {
      target: { value: "http://app.example:8080=127.0.0.1:8080" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create attack and run" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    const start = apiMock.mock.calls.find(
      ([path]) => path === "/engagements/new-attack/sessions",
    );
    expect(start?.[2]).toMatchObject({
      config: { model, native_daybreak_blue: true },
    });
  });

  it("accepts native orchestrated mode with bounded Docker actors", async () => {
    const created = setup();
    const original = apiMock.getMockImplementation()!;
    apiMock.mockImplementation(async (path: string, method?: string, body?: unknown) => {
      if (path === "/engagements/new-attack/sessions")
        return { session_id: "native-orchestrated-session" };
      return original(path, method, body);
    });
    fillIdentity();
    fireEvent.change(screen.getByLabelText(/Pinned target routes/), {
      target: { value: "http://app.example:8080=127.0.0.1:8080" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Orchestrated / }));
    expect(screen.getByText(/specialist budget limits pentesters and Finding Validators/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Create attack and run" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Create attack and run" }));
    await waitFor(() => expect(created).toHaveBeenCalledOnce());
    const start = apiMock.mock.calls.find(
      ([path]) => path === "/engagements/new-attack/sessions",
    );
    expect(start?.[2]).toMatchObject({
      config: { execution_mode: "c" },
    });
  });
});

it("updates a saved automatic goal for a new target instead of assessing the old URL", () => {
  setup({
    ...template,
    config: { ...template.config, goal: defaultFirstGoal(template.target) },
  });
  fireEvent.change(screen.getByLabelText("Target / start URL"), {
    target: { value: "https://new-target.example/" },
  });
  expect(screen.getByLabelText("First goal")).toHaveValue(
    defaultFirstGoal("https://new-target.example/"),
  );
});
