import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

test("one-command commercial evaluation is local, bounded, and reports only verified semantics", () => {
  const raw = execFileSync(process.execPath, [join(root, "examples/commercial-verifier/src/evaluate.mjs")], {
    cwd: root,
    encoding: "utf8",
    timeout: 45_000,
    maxBuffer: 1_048_576,
  });
  const report = JSON.parse(raw);
  assert.equal(report.mode, "local-fixture-backed");
  assert.match(report.sdk, /^@dorigjo\/besa@\d+\.\d+\.\d+$/);
  assert.equal(report.evidenceFormat, "legacy-v1-admission-and-execution-plus-regulatory-v2-evidence");
  assert.equal(report.externalServicesUsed, false);
  assert.equal(report.validEvidence.valid, true);
  assert.equal(report.validEvidence.executionEvidence, "verified");
  assert.equal(report.validEvidence.delegation, "bound");
  assert.equal(report.validEvidence.delegationHops, 2);
  assert.equal(report.validEvidence.authorizedNow, false);
  assert.equal(report.validEvidence.externalEffectVerified, false);
  assert.equal(report.modifiedRequest.reasonCode, "ADMISSION_REQUEST_MISMATCH");
  assert.equal(report.tenantIsolation.reasonCode, "TRUST_ADMISSION_ISSUER_UNTRUSTED");
  assert.equal(report.idempotency.duplicate, true);
  assert.equal(report.regulatoryEvidenceV2.valid, true);
  assert.equal(report.regulatoryEvidenceV2.verified, "verified");
  assert.equal(report.regulatoryEvidenceV2.outcome, "REQUIRE_APPROVAL");
  assert.equal(report.regulatoryEvidenceV2.controlId, "DORA-2022-2554-ART9-2");
  assert.equal(report.regulatoryEvidenceV2.authorizedNow, false);
  assert.equal(report.regulatoryEvidenceV2.requiredApprovals, 2);
  assert.equal(report.regulatoryEvidenceV2.distinctApprovalsVerified, true);
  assert.deepEqual(report.regulatoryEvidenceV2.insufficientQuorum, {
    valid: false, reasonCode: "REGULATORY_APPROVAL_QUORUM_UNSATISFIED",
  });
  assert.deepEqual(report.regulatoryEvidenceV2.crossTenant, {
    valid: false, reasonCode: "REGULATORY_EVIDENCE_BINDING_MISMATCH",
  });
  assert.deepEqual(report.regulatoryEvidenceV2.forgedSignature, {
    valid: false, reasonCode: "SIGNATURE_REGULATORY_EVIDENCE_INVALID",
  });
  assert.equal(/PRIVATE KEY|BEGIN .*KEY|sk_live_|whsec_/.test(raw), false);
});
