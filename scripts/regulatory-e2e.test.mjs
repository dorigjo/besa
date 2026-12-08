import { test } from "node:test";
import assert from "node:assert/strict";
import { runRegulatoryDemo } from "../examples/regulatory-v2/run.mjs";

test("regulatory demo enforces approval, exact request, replay and offline evidence", async () => {
  const result = await runRegulatoryDemo();
  assert.equal(result.synthetic, true);
  assert.equal(result.regulatoryClassification, "REQUIRE_APPROVAL");
  assert.equal(result.approvalRequiredAndVerified, true);
  assert.equal(result.deniedCasesRejected, true);
  assert.equal(result.replayRejected, true);
  assert.equal(result.protectedHandlerCalls, 1);
  assert.equal(result.executedResult.environment, "staging");
});
