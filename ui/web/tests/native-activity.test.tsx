import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { NativeActivityGroup } from "../src/components/NativeActivity";
import type { NativeActivity } from "../src/api/types";

afterEach(cleanup);

const activity: NativeActivity[] = [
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
    arguments: { command: "printf safe" },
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
    reason: "excluded target",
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

it("shows native denial, attribution, and untrusted provider metadata without approval controls", () => {
  render(<NativeActivityGroup activity={activity} />);
  const region = screen.getByRole("region", { name: "Native review activity" });
  expect(region).toHaveTextContent("Hook proposal observed");
  expect(region).toHaveTextContent("Untrusted proposal");
  expect(region).toHaveTextContent("Scope guard: denied action");
  expect(region).toHaveTextContent("Host decision");
  expect(region).toHaveTextContent("excluded target");
  expect(region).toHaveTextContent("lead");
  expect(region).toHaveTextContent("turn-1");
  expect(region).toHaveTextContent("call-1");
  expect(region).toHaveTextContent("hook-1");
  expect(region).toHaveTextContent("Provider reported tool_completed");
  expect(region).toHaveTextContent("Untrusted telemetry");
  expect(region).toHaveTextContent("No verified link to a hook call.");
  expect(region).not.toHaveTextContent("Call null");
  expect(screen.queryByRole("button", { name: /allow|deny/i })).toBeNull();
});

it("renders exact arguments as text, without HTML execution", () => {
  const hostile = [
    { ...activity[0], arguments: { command: "<script>alert(1)</script>" } },
  ];
  const { container } = render(<NativeActivityGroup activity={hostile} />);
  expect(container.querySelector("script")).toBeNull();
  expect(screen.getByText("Exact proposed arguments")).toBeVisible();
});

it("shows reviewer escalation and final operator decision as recorded activity", () => {
  render(
    <NativeActivityGroup
      activity={[
        {
          ...activity[1],
          id: "scope-allow",
          decision: "ambiguous",
          final: false,
        },
        {
          ...activity[1],
          id: "reviewer",
          stage: "reviewer",
          decision: "ask_user",
          final: false,
          reason: "unclear target",
        },
        {
          ...activity[1],
          id: "operator",
          stage: "operator",
          decision: "approve",
          final: true,
          reason: "operator confirmed scope",
        },
      ]}
    />,
  );
  const region = screen.getByRole("region", { name: "Native review activity" });
  expect(region).toHaveTextContent("Scope guard: needs operator review");
  expect(region).toHaveTextContent(
    "Command Validator: requested operator review",
  );
  expect(region).toHaveTextContent("Operator: approved action");
  expect(region).toHaveTextContent("Final review decision");
  expect(screen.queryByRole("button", { name: /allow once|deny/i })).toBeNull();
});
