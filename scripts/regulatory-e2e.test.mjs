import { test } from "node:test";
import assert from "node:assert/strict";
import { runRegulatoryDemo } from "../examples/regulatory-v2/run.mjs";
import { runRegulatoryReferencePacks } from "../examples/regulatory-v2/run-packs.mjs";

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

test("five framework reference profiles classify deterministically and retain explicit legal limits", async () => {
  const result = await runRegulatoryReferencePacks();
  assert.equal(result.synthetic, true);
  assert.equal(result.legalApplicabilityVerified, false);
  assert.deepEqual(result.classifications.map((item) => item.framework),
    ["DORA", "PSD2", "EU_AI_ACT", "NIS2", "GDPR"]);
  assert.ok(result.classifications.every((item) => item.outcome === "REQUIRE_APPROVAL"));
  assert.ok(result.classifications.some((item) => item.profiles.includes("bsig-reference")));
  assert.equal(result.admissionAndOfflineVerification.protectedHandlerCalls, 1);
  assert.ok(result.limitations.length >= 4);
});
