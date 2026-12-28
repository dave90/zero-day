import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ModelSelect, daybreakModelOption } from "../src/components/ModelSelect";

vi.mock("../src/api/client", () => ({ api: vi.fn() }));
afterEach(cleanup);

function picker(value = "", daybreakBlue = false) {
  const client = new QueryClient();
  client.setQueryData(["models", "codex"], {
    source: "codex_app_server", configured_default: null,
    models: [
      { id: "gpt-6.1-sol", name: "GPT-6.1-Sol", description: "", daybreak_blue: true },
      { id: "gpt-6-astra", name: "GPT-6-Astra", description: "", daybreak_blue: true },
      { id: "gpt-6.3-astra", name: "GPT-6.3-Astra", description: "" },
    ],
  });
  const change = vi.fn();
  render(<QueryClientProvider client={client}>
    <ModelSelect value={value} daybreakBlue={daybreakBlue} onChange={change} />
  </QueryClientProvider>);
  return change;
}

it("offers each catalog-supported Daybreak model and retains standard selections", () => {
  const change = picker();
  expect(screen.getByRole("option", { name: "Daybreak Blue · GPT-6.1-Sol" })).toBeInTheDocument();
  expect(screen.getByRole("option", { name: "Daybreak Blue · GPT-6-Astra" })).toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "Daybreak Blue · GPT-6.3-Astra" })).toBeNull();
  expect(screen.queryByRole("option", { name: "Daybreak Blue · gpt-6-sol" })).toBeNull();
  const select = screen.getByRole("combobox");
  fireEvent.change(select, { target: { value: daybreakModelOption("gpt-6.1-sol") } });
  expect(change).toHaveBeenLastCalledWith(daybreakModelOption("gpt-6.1-sol"));
  fireEvent.change(select, { target: { value: "gpt-6.1-sol" } });
  expect(change).toHaveBeenLastCalledWith("gpt-6.1-sol");
});

it("retains the selected Daybreak model when filtering the list", () => {
  picker("gpt-6.1-sol", true);
  expect(screen.getByRole("combobox")).toHaveValue(daybreakModelOption("gpt-6.1-sol"));
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "astra" } });
  expect(screen.getByRole("combobox")).toHaveValue(daybreakModelOption("gpt-6.1-sol"));
  expect(screen.getByRole("option", { name: /Daybreak Blue · GPT-6.1-Sol/ })).toBeInTheDocument();
});
