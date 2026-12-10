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

test("all fifteen framework reference profiles classify deterministically and retain explicit legal limits", async () => {
  const result = await runRegulatoryReferencePacks();
  assert.equal(result.synthetic, true);
  assert.equal(result.legalApplicabilityVerified, false);
  assert.equal(result.externalEffectVerified, false);
  assert.deepEqual(result.classifications.map((item) => item.framework),
    ["DORA", "PSD2", "EU_AI_ACT", "NIS2_BSIG", "GDPR", "CRA", "CARF_DAC8", "EU_EMIR",
      "ICS2_AIR", "EUDR", "CPSC", "DAC7", "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS"]);
  assert.ok(result.classifications.every((item) => item.outcome === "REQUIRE_APPROVAL"));
  assert.ok(result.executions.every((item) => item.missingApprovalRejected && item.modifiedParametersRejected &&
    item.replayRejected && item.protectedHandlerCalls === 1 && item.offlineEvidenceValid &&
    Object.keys(item.frameworkMutationsRejected).length > 0 &&
    Object.values(item.frameworkMutationsRejected).every(Boolean) &&
    item.legalApplicabilityVerified === false && item.externalEffectVerified === false));
  assert.deepEqual(Object.keys(result.executions.find((item) => item.framework === "PSD2").frameworkMutationsRejected),
    ["amountMinor", "payeeIdentityDigest"]);
  assert.equal(result.executions.find((item) => item.framework === "PSD2")?.missingPaymentEvidenceRejected, true);
  assert.ok(result.classifications.some((item) => item.controlIds.includes("BSIG-2025-38")));
  assert.ok(result.limitations.length >= 4);
});
