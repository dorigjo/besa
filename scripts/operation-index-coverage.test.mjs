import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { REGULATORY_SUBMISSION_PROFILES_V2, STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2 } from "../dist/sdk.js";

const coverage = JSON.parse(await readFile(new URL("../docs/OPERATION_INDEX_COVERAGE_V2.json", import.meta.url), "utf8"));
const namedProfileActions = {
  EU_EMIR: new Set(["emir.report.submit", "emir.aar.submit"]),
  EUDR: new Set(["eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw"]),
  POSTAL_CUSTOMS: new Set(["postal.itmatt.exchange"]),
  CARF_DAC8: new Set(["carf.report.submit"]),
  ICS2_AIR: new Set(["ics2.ens.submit"]),
  CRA: new Set(["cra.report.submit"]),
  DAC7: new Set(["dac7.submit"]),
  FDA_PRIOR_NOTICE: new Set(["fda.prior-notice.submit"]),
  DORA_ROI: new Set(["dora.roi.submit"]),
  INTRASTAT_DE: new Set(["intrastat.report.submit"]),
};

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
    assert.equal(operation.genericCapabilityId, coverage.implementation.capabilityId);
    assert.ok(operation.legalApplicability === "NOT_ESTABLISHED" ||
      (operation.operationId === "OP-153" &&
       operation.legalApplicability === "NOT_ESTABLISHED_FOR_A_SPECIFIC_OPERATOR_OR_FLIGHT; applicability assessment required"));
    assert.equal(operation.officialReceiverInteroperability, "NOT_ESTABLISHED");
    assert.equal(operation.externalExecutionOrAcceptance, "NOT_ESTABLISHED");
    assert.equal(operation.syntheticProfile.actionType, `besa.operation.${operation.operationId}`);
    assert.equal(operation.syntheticProfile.profileId, `urn:example.org:besa:operation/${operation.operationId.toLowerCase()}`);
    assert.equal(operation.syntheticProfile.payloadSchema.schemaId, "besa.synthetic.operation-fixture");
    assert.equal(operation.syntheticProfile.evidenceVerification, "SYNTHETIC_CALLBACK_ONLY");
    if (operation.existingStrictMapping) {
      assert.equal(operation.coverageDisposition.startsWith("PARTIALLY_MAPPED") ||
        operation.coverageDisposition.startsWith("DUPLICATE_OPERATION_MAPPED"), true);
      assert.ok(Object.hasOwn(REGULATORY_SUBMISSION_PROFILES_V2, operation.existingStrictMapping.profileId));
      for (const actionType of operation.existingStrictMapping.actionTypes) {
        assert.ok(STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2.includes(actionType),
          `${operation.operationId} action must remain protected by a named strict profile`);
        assert.ok(namedProfileActions[operation.existingStrictMapping.profileId]?.has(actionType),
          `${operation.operationId} action must belong to its mapped strict profile`);
      }
      assert.equal(typeof operation.existingStrictMapping.scopeLimit, "string");
      assert.ok(operation.existingStrictMapping.scopeLimit.length > 40);
    } else if (operation.customOperationProfile) {
      assert.equal(operation.operationId, "OP-181");
      assert.equal(operation.customOperationProfile.actionType, "ics2.maritime.ens.submit");
      assert.deepEqual(operation.customOperationProfile.requiredEvidenceKinds,
        ["filing-authority", "multiple-filing-arrangement"]);
      assert.equal(operation.customOperationProfile.officialSchemaValidation, "NOT_IMPLEMENTED");
    } else if (operation.operationId === "OP-153") {
      assert.equal(operation.coverageDisposition,
        "PARTIAL_CUSTOM_PROFILE_OFFICIAL_FIXM_FFP_XSD_VALIDATION_LOCALLY_VERIFIED");
      assert.match(operation.domainSpecificSchemaValidation, /FIXM Core 4\.3\.0/u);
      assert.equal(operation.implementationEvidence.officialSchemaAcceptance, "LOCAL_STRUCTURAL_VALIDATION_ONLY");
      assert.equal(operation.implementationEvidence.authoritySandbox, "NOT_TESTED");
    } else if (operation.operationId === "OP-003") {
      assert.equal(operation.coverageDisposition,
        "PARTIAL_CUSTOM_PROFILE_ICH_E2BR3_1.11_SCHEMA_AND_RECEIVER_INTENT_LOCALLY_VERIFIED");
      assert.match(operation.domainSpecificSchemaValidation, /ICH E2B\(R3\) 1\.11 official package XSD pinned/u);
      assert.equal(operation.implementationEvidence.authoritySandbox, "NOT_TESTED");
      assert.equal(operation.implementationEvidence.productionInteroperability, "NOT_TESTED");
    } else if (operation.operationId === "OP-262") {
      assert.match(operation.coverageDisposition, /RECEIVER_PINNED_COMMISSION_DOCUMENTED_API_CONTRACT_PROFILE_WITH_PRE_HANDLER_ENFORCEMENT/u);
      assert.equal(operation.operationSpecificImplementation.validator, "validateDsaTransparencyStatementV2");
      assert.equal(operation.operationSpecificImplementation.receiverPreHandlerDomainValidator,
        "validateDsaTransparencyDatabaseSubmissionV2");
      assert.ok(operation.notVerified.includes("official executable individual-statement JSON Schema (none identified in reviewed docs)"));
    } else if (operation.operationId === "OP-270") {
      assert.match(operation.coverageDisposition, /^PARTIAL_OPERATION_SPECIFIC_EPREL_OPERATION_FIELD_BINDING_LOCALLY_VERIFIED/u);
      assert.equal(operation.operationSpecificImplementation.profileFactory, "createEprelPublicationProfileDefinitionV2");
      assert.equal(operation.operationSpecificImplementation.domainValidator, "validateEprelModelPublicationV2");
      assert.equal(operation.operationSpecificImplementation.profileVersion, "2.0.0");
      assert.match(operation.operationSpecificImplementation.officialSchema, /^NOT_VALIDATED/u);
    } else if (operation.operationId === "OP-139") {
      assert.match(operation.coverageDisposition, /^PARTIALLY_IMPLEMENTED_TOP10_CHED_PART_I/u);
      assert.equal(operation.operationSpecificImplementation.profileFactory, "createChedPreNotificationProfileDefinitionV2");
      assert.equal(operation.operationSpecificImplementation.domainValidator, "validateChedPreNotificationV2");
      assert.equal(operation.operationSpecificImplementation.profileVersion, "2.0.0");
      assert.match(operation.operationSpecificImplementation.officialSchema, /^NOT_VALIDATED/u);
    } else if (operation.operationId === "OP-322") {
      assert.match(operation.coverageDisposition, /^PARTIAL_OPERATION_SPECIFIC_RECEIPT_ATTESTATION_CONTRACT_LOCALLY_VERIFIED/u);
      assert.equal(operation.operationSpecificImplementation.profileFactory, "createDiwassReceiptProfileDefinitionV2");
      assert.equal(operation.operationSpecificImplementation.domainValidator, "validateDiwassReceiptConfirmationV2");
      assert.equal(operation.operationSpecificImplementation.profileVersion, "2.0.0");
      assert.equal(operation.operationSpecificImplementation.officialSchema, "NOT_VALIDATED; Commission API interconnection material and operator-specific API details were not available to this implementation.");
    } else {
      assert.equal(operation.coverageDisposition, "CUSTOM_PROFILE_SYNTHETICALLY_ENFORCED_DOMAIN_VALIDATION_UNVERIFIED");
      assert.equal(operation.domainSpecificSchemaValidation, "SYNTHETIC_TEST_SCHEMA_ONLY");
    }
  }
  assert.deepEqual(coverage.operations.filter((operation) => operation.existingStrictMapping)
    .map((operation) => operation.operationId), ["OP-022", "OP-060", "OP-102", "OP-148", "OP-149", "OP-162", "OP-167", "OP-176", "OP-182", "OP-197", "OP-253", "OP-280", "OP-282"]);
  assert.deepEqual(coverage.operations.filter((operation) => operation.customOperationProfile)
    .map((operation) => operation.operationId), ["OP-181"]);
});
