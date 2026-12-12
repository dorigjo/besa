import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const coverage = JSON.parse(await readFile(new URL("../docs/OPERATION_INDEX_COVERAGE_V2.json", import.meta.url), "utf8"));

test("the 250-operation inventory maps every unique source operation to generic admission without claiming domain validation", () => {
  assert.equal(coverage.format, "besa-operation-index-custom-profile-coverage-v2");
  assert.equal(coverage.source.records, 250);
  assert.equal(coverage.source.uniqueOperationIds, 250);
  assert.match(coverage.source.sha256, /^[a-f0-9]{64}$/);
  assert.equal(coverage.operations.length, 250);

  const ids = new Set();
  for (const operation of coverage.operations) {
    assert.match(operation.operationId, /^OP-\d{3}$/);
    assert.ok(!ids.has(operation.operationId), `duplicate operation ${operation.operationId}`);
    ids.add(operation.operationId);
    assert.equal(typeof operation.technicalPrimitive, "string");
    assert.ok(operation.technicalPrimitive.length > 0);
    assert.equal(operation.coverageDisposition, "CUSTOM_PROFILE_SYNTHETICALLY_ENFORCED_DOMAIN_VALIDATION_UNVERIFIED");
    assert.equal(operation.genericCapabilityId, coverage.implementation.capabilityId);
    assert.equal(operation.domainSpecificSchemaValidation, "SYNTHETIC_TEST_SCHEMA_ONLY");
    assert.equal(operation.legalApplicability, "NOT_ESTABLISHED");
    assert.equal(operation.officialReceiverInteroperability, "NOT_ESTABLISHED");
    assert.equal(operation.externalExecutionOrAcceptance, "NOT_ESTABLISHED");
    assert.equal(operation.syntheticProfile.actionType, `besa.operation.${operation.operationId}`);
    assert.equal(operation.syntheticProfile.profileId, `urn:example.org:besa:operation/${operation.operationId.toLowerCase()}`);
    assert.equal(operation.syntheticProfile.payloadSchema.schemaId, "besa.synthetic.operation-fixture");
    assert.equal(operation.syntheticProfile.evidenceVerification, "SYNTHETIC_CALLBACK_ONLY");
  }
});
