import { it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { PlanOutline } from "../src/components/PlanOutline";

it("shows changes to existing app areas and surface coverage", () => {
  const previous = {
    goal: "Assess orders",
    epics: [{ id: "orders", title: "Orders", description: "Read routes",
      priority: 2, acceptance_criteria: ["Reads assessed"] }],
    inventory: [{ id: "read", description: "GET /orders", epic_id: "orders" }],
    gaps: [],
    tasks: [],
  };
  const plan = {
    ...previous,
    epics: [{ ...previous.epics[0], description: "Read and write routes",
      priority: 1, acceptance_criteria: ["Reads and writes assessed"] }],
    inventory: [{ ...previous.inventory[0], description: "GET /orders/:id" }],
  };
  render(<PlanOutline plan={plan} previous={previous} />);
  expect(screen.getByText("Changed area: Orders")).toBeInTheDocument();
  expect(screen.getByText("Changed inventory item: GET /orders/:id"))
    .toBeInTheDocument();
  expect(screen.queryByText("No plan changes")).toBeNull();
});
