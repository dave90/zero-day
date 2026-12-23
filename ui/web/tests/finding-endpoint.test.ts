import { expect, it } from "vitest";
import { findingEndpointLabel } from "../src/api/finding-endpoint";

it("shows the method once for current and legacy finding endpoints", () => {
  expect(findingEndpointLabel({ method: "GET", endpoint: "GET /example" }))
    .toBe("GET /example");
  expect(findingEndpointLabel({ method: "POST", endpoint: "/example" }))
    .toBe("POST /example");
  expect(findingEndpointLabel({ method: "GET", endpoint: "GET /login and GET /signup" }))
    .toBe("GET /login and GET /signup");
});
