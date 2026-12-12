import assert from "node:assert/strict";
import { test } from "node:test";
import { requireUnauthenticatedHttpStatus } from "./agentgateway-e2e.mjs";

test("Agentgateway E2E requires a well-formed HTTP authentication denial", () => {
  assert.equal(requireUnauthenticatedHttpStatus(401), "401");
  assert.equal(requireUnauthenticatedHttpStatus(403), "403");
  for (const status of [undefined, "transport-rejected", 0, 200, 500]) {
    assert.throws(() => requireUnauthenticatedHttpStatus(status), /valid HTTP 401\/403/);
  }
});
