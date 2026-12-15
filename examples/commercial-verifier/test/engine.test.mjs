import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  addTrustAnchor, admitPreExecution, createExternalAuthority, emptyTrustStore,
  generateKeyPair, hashActionClassificationPolicy, hashActionPolicy,
  createRegulatoryEvidenceV2, evaluateRegulatoryPolicyV2, hashPreExecutionRequest,
  publicKeyId, verifyRegulatoryEvidenceV2,
  hashAuthorityAssertion, hashRequest, validateReceiverSubmissionProfilesV2,
} from "@dorigjo/besa";
import { createVerificationEngine, tenantApiKeyHash,
  verifyTenantRegulatorySubmissionBinding } from "../src/engine.mjs";
import { CPSC_EFILING_API_V4_CONTRACT } from "../src/official-schema.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const apiKey = "test_api_key_for_commercial_engine_0001";

function proofFixture() {
  const generated = JSON.parse(execFileSync(process.execPath,
    [join(root, "examples/cross-operator-proof.mjs"), "--keep"],
    { cwd: root, encoding: "utf8", timeout: 30_000 }));
  const bundle = JSON.parse(readFileSync(generated.proofBundle, "utf8"));
  const trust = JSON.parse(readFileSync(generated.verifierTrust, "utf8"));
  const input = bundle.admission.input;
  const receipt = bundle.admission.receipt;
  return {
    body: { input, receipt },
    execution: bundle.execution,
    verification: {
      policy: trust.policy,
      audience: trust.audience,
      trustStore: trust.trustStore,
      authorityTrustStore: trust.authorityTrustStore,
      delegationTrustStore: trust.delegationTrustStore,
      executorId: trust.executorId,
      recorderPublicKeyId: trust.recorderPublicKeyId,
      executionTrustStore: trust.executionTrustStore,
    },
    directory: dirname(generated.proofBundle),
  };
}

class MemoryUsageStore {
  counts = new Map();
  idempotency = new Map();
  reservations = [];
  async reserve(input) {
    this.reservations.push(input);
    const key = `${input.tenantId}:${input.idempotencyKey}`;
    const previous = this.idempotency.get(key);
    if (previous) {
      if (previous.requestDigest !== input.requestDigest) return "conflict";
      if (previous.result) return "duplicate";
      if (previous.leaseUntil > input.at.getTime()) return "in-progress";
      previous.leaseToken = input.verificationLeaseToken;
      previous.leaseUntil = input.at.getTime() + 300_000;
      return "retry";
    }
    const count = this.counts.get(input.tenantId) ?? 0;
    if (count >= input.monthlyLimit) return "limit";
    this.idempotency.set(key, { requestDigest: input.requestDigest, leaseToken: input.verificationLeaseToken,
      leaseUntil: input.at.getTime() + 300_000, result: undefined });
    this.counts.set(input.tenantId, count + 1);
    return "recorded";
  }
  async getVerificationResult({ tenantId, idempotencyKey, requestDigest }) {
    const stored = this.idempotency.get(`${tenantId}:${idempotencyKey}`);
    return stored?.requestDigest === requestDigest ? stored.result : undefined;
  }
  async completeVerification({ tenantId, idempotencyKey, requestDigest, verificationLeaseToken, result }) {
    const stored = this.idempotency.get(`${tenantId}:${idempotencyKey}`);
    if (!stored || stored.requestDigest !== requestDigest || stored.leaseToken !== verificationLeaseToken || stored.result) return false;
    stored.result = structuredClone(result);
    stored.leaseToken = undefined;
    stored.leaseUntil = 0;
    return true;
  }
}

test("commercial verifier binds submission envelopes to tenant-owned receiver policy", async () => {
  const audience = "https://receiver.example.test/tools";
  const policy = { version: 2, policyId: "regulatory:tenant-cra", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "cra-de", framework: "CRA", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["CRA-2024-2847-ART14"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { CRA: { entityReference: "manufacturer:tenant-a",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU",
    schemaVersions: ["v1"], actionTypes: ["cra.report.submit"] } } };
  const payload = { syntheticReportReference: "report:fixture" };
  const parameters = { submissionPayload: payload, besaRegulatorySubmissionV2: {
    version: 2, profileId: "CRA", schemaVersion: "v1", actionType: "cra.report.submit",
    entityReference: "manufacturer:tenant-a", destination: audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:fixture",
    evidenceReferences: ["evidence:fixture"], attributes: {
      manufacturerReference: "manufacturer:tenant-a", productReference: "product:fixture",
      incidentOrChangeReference: "change:fixture", reportingStage: "initial",
    },
  } };
  const input = { request: { action: { principalId: "principal:filing-agent", agentId: "agent:reporter",
    tool: "cra.report", operation: "submit" }, audience, parameters } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const altered = structuredClone(input);
  altered.request.parameters.submissionPayload.syntheticReportReference = "report:changed";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(altered, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH");
  const substituted = structuredClone(input);
  substituted.request.parameters.besaRegulatorySubmissionV2.entityReference = "manufacturer:tenant-b";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(substituted, regulatory, audience)).valid, false);
  const wrongAudience = await verifyTenantRegulatorySubmissionBinding(input, regulatory, "https://other.example.test");
  assert.equal(wrongAudience.reasonCode, "REGULATORY_SUBMISSION_PROFILE_BINDING_MISMATCH");
  assert.equal((await verifyTenantRegulatorySubmissionBinding(input, { policy }, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
});

test("commercial verifier pins the FDA filing method to receiver-owned configuration", async () => {
  const audience = "https://receiver.example.test/fda";
  const policy = { version: 2, policyId: "regulatory:fda-us", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "fda-us", framework: "FDA_PRIOR_NOTICE", jurisdiction: "US",
      entityCategory: "operator-configured", controlIds: ["FDA-21CFR-1-279"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { FDA_PRIOR_NOTICE: { entityReference: "submitter:synthetic",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "US", schemaVersions: ["v1"],
    actionTypes: ["fda.prior-notice.submit"], submissionMethod: "ACE" } } };
  const payload = { syntheticFixture: "FDA_PRIOR_NOTICE" };
  const submission = { version: 2, profileId: "FDA_PRIOR_NOTICE", schemaVersion: "v1",
    actionType: "fda.prior-notice.submit", entityReference: "submitter:synthetic", destination: audience,
    reportingPeriod: null, payloadDigest: hashRequest(payload), authorizationReference: "authorization:fda",
    evidenceReferences: ["evidence:fda"], attributes: { submitterReference: "submitter:synthetic",
      shipmentReference: "shipment:synthetic", submissionMethod: "ACE", arrivalMode: "AIR",
      arrivalAt: "2027-01-15T12:00:00.000Z" } };
  const input = { request: { action: { principalId: "principal:fda", tool: "fda.prior-notice", operation: "submit" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const substituted = structuredClone(input);
  substituted.request.parameters.besaRegulatorySubmissionV2.attributes.submissionMethod = "PNSI";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(substituted, regulatory, audience)).reasonCode,
    "FDA_PRIOR_NOTICE_METHOD_NOT_ACCEPTED");
});

test("commercial verifier requires tenant-pinned ICS2 sender and authenticated principal binding", async () => {
  const audience = "https://receiver.example.test/tools";
  const principalId = "principal:ics2-sender";
  const senderReference = "sender:ics2-itsp";
  const policy = { version: 2, policyId: "regulatory:tenant-ics2", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "ics2-eu", framework: "ICS2_AIR", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["ICS2-UCC-952-2013-ART127"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { ICS2_AIR: { entityReference: "declarant:tenant-a",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["ics2.ens.amend"], payloadValidationMode: "ENVELOPE_ONLY",
    technicalSenderBinding: { senderReference, principalId } } } };
  const payload = { syntheticShipment: "shipment:fixture" };
  const input = { request: { action: { principalId, agentId: "agent:ics2", tool: "ics2.ens", operation: "amend" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2, profileId: "ICS2_AIR", schemaVersion: "v1", actionType: "ics2.ens.amend",
      entityReference: "declarant:tenant-a", destination: audience, reportingPeriod: null,
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:ics2",
      evidenceReferences: ["evidence:ics2"], attributes: {
        filingPartyReference: "declarant:tenant-a", technicalSenderReference: senderReference,
        shipmentReference: "shipment:fixture", airWaybillReference: "awb:fixture", filingStage: "PRE_LOADING",
      },
    } } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const implicitMode = structuredClone(regulatory);
  delete implicitMode.submissionProfiles.ICS2_AIR.payloadValidationMode;
  assert.equal(validateReceiverSubmissionProfilesV2(implicitMode.submissionProfiles, policy), false);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(input, implicitMode, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
  const submitEnvelopeOnly = structuredClone(regulatory);
  submitEnvelopeOnly.submissionProfiles.ICS2_AIR.actionTypes = ["ics2.ens.submit"];
  delete submitEnvelopeOnly.submissionProfiles.ICS2_AIR.payloadValidationMode;
  submitEnvelopeOnly.submissionProfiles.ICS2_AIR.payloadValidationMode = "ENVELOPE_ONLY";
  assert.equal(validateReceiverSubmissionProfilesV2(submitEnvelopeOnly.submissionProfiles, policy), false);
  const submitInput = structuredClone(input);
  submitInput.request.action.operation = "submit";
  submitInput.request.parameters.besaRegulatorySubmissionV2.actionType = "ics2.ens.submit";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(submitInput, submitEnvelopeOnly, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
  const unsupportedActionInput = structuredClone(input);
  unsupportedActionInput.request.action.operation = "cancel";
  unsupportedActionInput.request.parameters.besaRegulatorySubmissionV2.actionType = "ics2.ens.cancel";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(unsupportedActionInput, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
  const amendmentOnly = structuredClone(regulatory.submissionProfiles);
  amendmentOnly.ICS2_AIR.actionTypes = ["ics2.ens.amend"];
  delete amendmentOnly.ICS2_AIR.payloadValidationMode;
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentOnly, policy), false);
  amendmentOnly.ICS2_AIR.payloadValidationMode = "ENVELOPE_ONLY";
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentOnly, policy), true);
  const otherSender = structuredClone(input);
  otherSender.request.parameters.besaRegulatorySubmissionV2.attributes.technicalSenderReference = "sender:other";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(otherSender, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
  const otherPrincipal = structuredClone(input);
  otherPrincipal.request.action.principalId = "principal:other";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(otherPrincipal, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
  const unpinned = structuredClone(regulatory);
  delete unpinned.submissionProfiles.ICS2_AIR.technicalSenderBinding;
  assert.equal(validateReceiverSubmissionProfilesV2(unpinned.submissionProfiles, policy), false);
  const amendmentWithoutMode = structuredClone(regulatory);
  amendmentWithoutMode.submissionProfiles.ICS2_AIR.actionTypes = ["ics2.ens.amend"];
  delete amendmentWithoutMode.submissionProfiles.ICS2_AIR.payloadValidationMode;
  const amendmentInput = structuredClone(input);
  amendmentInput.request.action.operation = "amend";
  amendmentInput.request.parameters.besaRegulatorySubmissionV2.actionType = "ics2.ens.amend";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(amendmentInput, amendmentWithoutMode, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
  const amendmentOfficialPin = structuredClone(amendmentWithoutMode);
  amendmentOfficialPin.submissionProfiles.ICS2_AIR.payloadValidationMode = "OFFICIAL_SCHEMA";
  amendmentOfficialPin.submissionProfiles.ICS2_AIR.officialPayloadSchema = {
    schemaId: "ICS2_AIR_IE3F20_XSD", version: "V2",
    sha256: "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e",
  };
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentOfficialPin.submissionProfiles, policy), false);
});

test("commercial verifier fails closed when the receiver-pinned maritime IE3F10 V3 schema is unavailable", async () => {
  const audience = "https://receiver.example.test/ics2-maritime";
  const principalId = "principal:maritime-itsp";
  const senderReference = "party:maritime-itsp";
  const schema = { schemaId: "ICS2_MARITIME_IE3F10_V3_XSD", version: "V3",
    sha256: "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef" };
  const policy = { version: 2, policyId: "regulatory:ics2-maritime", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "ics2-maritime-eu", framework: "ICS2_MARITIME", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["ICS2-MARITIME-UCC-952-2013-ART127"] }], rules: [] };
  const profile = { entityReference: "eori:DE_SYNTHETIC", destination: audience,
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["ics2.ens.submit"], officialPayloadSchema: schema,
    technicalSenderBinding: { principalId, senderReference } };
  const regulatory = { policy, submissionProfiles: { ICS2_MARITIME: profile } };
  const payload = "<IE3F10 synthetic=\"fixture-only\"/>";
  const envelope = { version: 2, profileId: "ICS2_MARITIME", schemaVersion: "v1", actionType: "ics2.ens.submit",
    entityReference: profile.entityReference, destination: audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:synthetic",
    evidenceReferences: ["evidence:synthetic"], payloadValidation: { kind: "schema", pin: schema },
    attributes: { filingPartyReference: profile.entityReference, technicalSenderReference: senderReference,
      shipmentReference: "shipment:synthetic", transportDocumentReference: "bill:synthetic", filingStage: "PRE_ARRIVAL" } };
  const input = { request: { action: { principalId, agentId: "agent:maritime", tool: "ics2.ens", operation: "submit" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: envelope } } };
  const previousSchemaRoot = process.env.BESA_ICS2_SCHEMA_ROOT;
  delete process.env.BESA_ICS2_SCHEMA_ROOT;
  try {
    assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience),
      { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" });
  } finally {
    if (previousSchemaRoot === undefined) delete process.env.BESA_ICS2_SCHEMA_ROOT;
    else process.env.BESA_ICS2_SCHEMA_ROOT = previousSchemaRoot;
  }
  const changedPayload = structuredClone(input);
  changedPayload.request.parameters.submissionPayload += " ";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedPayload, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH");
  const changedSender = structuredClone(input);
  changedSender.request.parameters.besaRegulatorySubmissionV2.attributes.technicalSenderReference = "party:attacker";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedSender, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
  const wrongMode = structuredClone(regulatory);
  wrongMode.submissionProfiles.ICS2_MARITIME.officialPayloadSchema.sha256 = "0".repeat(64);
  assert.equal(validateReceiverSubmissionProfilesV2(wrongMode.submissionProfiles, policy), false);
  const airSchemaSubstitution = structuredClone(regulatory);
  airSchemaSubstitution.submissionProfiles.ICS2_MARITIME.officialPayloadSchema = {
    schemaId: "ICS2_AIR_IE3F20_XSD", version: "V2",
    sha256: "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e",
  };
  assert.equal(validateReceiverSubmissionProfilesV2(airSchemaSubstitution.submissionProfiles, policy), false);
});

test("commercial verifier validates NCTS-P6 DDNTA before returning a structural verification result", {
  skip: process.env.BESA_NCTS_P6_SCHEMA_ROOT && process.env.BESA_NCTS_P6_PYTHON
    ? false : "Provision NCTS-P6 DDNTA schemas and the pinned xmlschema Python runtime to run this XSD-backed test.",
}, async () => {
  const audience = "receiver:ncts:ie";
  const pins = {
    "ncts.transit.submit": { schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C", version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
      sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083" },
    "ncts.transit.amend": { schemaId: "NCTS_P6_DDNTA_6_4_1_CC013C", version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
      sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" },
    "ncts.transit.invalidate": { schemaId: "NCTS_P6_DDNTA_6_4_1_CC014C", version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
      sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" },
  };
  const payloads = {
    "ncts.transit.submit": readFileSync(join(root, "conformance/fixtures/ncts-p6-ie015.xml"), "utf8"),
    "ncts.transit.amend": readFileSync(join(root, "conformance/fixtures/ncts-p6-ie013.xml"), "utf8"),
    "ncts.transit.invalidate": readFileSync(join(root, "conformance/fixtures/ncts-p6-ie014.xml"), "utf8"),
  };
  const policy = { version: 2, policyId: "regulatory:ncts-ie", effectiveFrom: "2026-03-24T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "ncts-ie", framework: "NCTS_P6_IE", jurisdiction: "IE",
      entityCategory: "operator-configured", controlIds: ["NCTS-P6-IE015-RECEIVER-BOUND"] }], rules: [] };
  const profile = { entityReference: "SYNHOLDER001", destination: audience,
    payloadParameter: "submissionPayload", jurisdiction: "IE", schemaVersions: ["v1"],
    actionTypes: Object.keys(pins), officialPayloadSchemas: pins };
  const regulatory = { policy, submissionProfiles: { NCTS_P6_IE: profile } };
  const attributes = {
    "ncts.transit.submit": { jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      declarantReference: "SYNHOLDER001", departureOfficeReference: "IE3KMA8M", destinationOfficeReference: "IE3KMB8M",
      guaranteeReference: "SYNTHETIC-GUARANTEE-001" },
    "ncts.transit.amend": { jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      declarantReference: "SYNHOLDER001", departureOfficeReference: "IE3KMA8M", destinationOfficeReference: "IE3KMB8M",
      guaranteeReference: "SYNTHETIC-GUARANTEE-001" },
    "ncts.transit.invalidate": { jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      departureOfficeReference: "IE3KMA8M" },
  };
  const makeInput = (actionType) => {
    const payload = payloads[actionType];
    const operation = actionType.slice("ncts.transit.".length);
    const submission = { version: 2, profileId: "NCTS_P6_IE", schemaVersion: "v1", actionType,
      entityReference: profile.entityReference, destination: audience, reportingPeriod: null,
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:ncts-synthetic",
      evidenceReferences: ["evidence:ncts-synthetic"], payloadValidation: { kind: "schema", pin: pins[actionType] },
      attributes: attributes[actionType] };
    return { request: { action: { principalId: "principal:ncts-holder", agentId: "agent:ncts",
      tool: "ncts.transit", operation }, audience,
      parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  };

  for (const actionType of Object.keys(pins)) {
    assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(makeInput(actionType), regulatory, audience),
      { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" }, actionType);
  }
  const substituted = makeInput("ncts.transit.amend");
  substituted.request.parameters.besaRegulatorySubmissionV2.payloadValidation.pin = pins["ncts.transit.invalidate"];
  assert.equal((await verifyTenantRegulatorySubmissionBinding(substituted, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SCHEMA_INVALID", "IE014 pin cannot authorize an IE013 payload");

  const changedJurisdiction = structuredClone(regulatory);
  changedJurisdiction.submissionProfiles.NCTS_P6_IE.jurisdiction = "EU";
  assert.equal(validateReceiverSubmissionProfilesV2(changedJurisdiction.submissionProfiles, policy), false);

  const changedPin = makeInput("ncts.transit.submit");
  changedPin.request.parameters.besaRegulatorySubmissionV2.payloadValidation.pin.sha256 = "0".repeat(64);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedPin, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SCHEMA_INVALID");
  const mrnPayload = readFileSync(join(root, "conformance/fixtures/ncts-p6-ie014-mrn.xml"), "utf8");
  const invalidationByMrn = makeInput("ncts.transit.invalidate");
  invalidationByMrn.request.parameters.submissionPayload = mrnPayload;
  invalidationByMrn.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(mrnPayload);
  invalidationByMrn.request.parameters.besaRegulatorySubmissionV2.attributes.declarationReference = "26IE000000000000J0";
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(invalidationByMrn, regulatory, audience),
    { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" },
    "an official-schema-valid MRN-keyed IE014 binds the MRN exactly");
});

test("commercial verifier binds EUDR V4 operator context to a tenant-pinned authenticated principal", async () => {
  const audience = "https://receiver.example.test/tools";
  const principalId = "principal:eudr-service";
  const operatorAccessIdentifier = "operator-access:eudr-tenant";
  const schema = { schemaId: "EUDR_DDS_V4_ACCEPTANCE", version: "V4",
    sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888" };
  const policy = { version: 2, policyId: "regulatory:tenant-eudr", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "eudr-eu", framework: "EUDR", jurisdiction: "EU",
      entityCategory: "large-medium-operator", controlIds: ["EUDR-2023-1115-ART4"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { EUDR: { entityReference: "operator:tenant-a",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["eudr.dds.submit"], operatorAccessBinding: { operatorAccessIdentifier, principalId },
    officialPayloadSchema: schema } } };
  const payload = `<dds:SubmitDdsRequest xmlns:dds="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4" xmlns:eudrCommon="http://ec.europa.eu/tracesnt/certificate/eudr/common/v4">
    <dds:operatorRole>OPERATOR</dds:operatorRole><dds:statement><dds:activityType>IMPORT</dds:activityType>
    <dds:countryOfActivity>BE</dds:countryOfActivity><dds:borderCrossCountry>BE</dds:borderCrossCountry>
    <dds:commodities><dds:descriptors><eudrCommon:descriptionOfGoods>Synthetic product</eudrCommon:descriptionOfGoods>
    <eudrCommon:goodsMeasure><eudrCommon:netWeight>12</eudrCommon:netWeight></eudrCommon:goodsMeasure></dds:descriptors>
    <dds:hsHeading>4410</dds:hsHeading><dds:producers><dds:country>FR</dds:country>
    <dds:geometryGeojson>eyJ0eXBlIjoiUG9pbnQiLCJjb29yZGluYXRlcyI6WzAsMF19</dds:geometryGeojson></dds:producers>
    </dds:commodities><dds:geoLocationConfidential>false</dds:geoLocationConfidential></dds:statement>
    </dds:SubmitDdsRequest>`;
  const input = { request: { action: { principalId, agentId: "agent:eudr", tool: "eudr.dds", operation: "submit" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2, profileId: "EUDR", schemaVersion: "v1", actionType: "eudr.dds.submit",
      payloadValidation: { kind: "schema", pin: schema },
      entityReference: "operator:tenant-a", destination: audience, reportingPeriod: null,
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:eudr",
      evidenceReferences: ["evidence:eudr"], attributes: {
        operatorReference: "operator:tenant-a", operatorAccessIdentifier,
        productClassification: "product:synthetic", dueDiligenceStatementReference: "dds:fixture",
        geolocationEvidenceDigest: "a".repeat(64),
      },
    } } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const changedIdentifier = structuredClone(input);
  changedIdentifier.request.parameters.besaRegulatorySubmissionV2.attributes.operatorAccessIdentifier = "operator-access:other";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedIdentifier, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
  const changedPrincipal = structuredClone(input);
  changedPrincipal.request.action.principalId = "principal:other";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedPrincipal, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
  const unpinned = structuredClone(regulatory);
  delete unpinned.submissionProfiles.EUDR.operatorAccessBinding;
  assert.equal(validateReceiverSubmissionProfilesV2(unpinned.submissionProfiles, policy), true);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(input, unpinned, audience)).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
});

test("commercial verifier validates EUDR official DDS body only against the tenant-pinned environment schema", async () => {
  const audience = "https://receiver.example.test/eudr";
  const payload = `<dds:SubmitDdsRequest xmlns:dds="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4" xmlns:eudrCommon="http://ec.europa.eu/tracesnt/certificate/eudr/common/v4">
    <dds:operatorRole>OPERATOR</dds:operatorRole><dds:statement><dds:activityType>IMPORT</dds:activityType>
    <dds:countryOfActivity>BE</dds:countryOfActivity><dds:borderCrossCountry>BE</dds:borderCrossCountry>
    <dds:commodities><dds:descriptors><eudrCommon:descriptionOfGoods>Synthetic product</eudrCommon:descriptionOfGoods>
    <eudrCommon:goodsMeasure><eudrCommon:netWeight>12</eudrCommon:netWeight></eudrCommon:goodsMeasure></dds:descriptors>
    <dds:hsHeading>4410</dds:hsHeading><dds:producers><dds:country>FR</dds:country>
    <dds:geometryGeojson>eyJ0eXBlIjoiUG9pbnQiLCJjb29yZGluYXRlcyI6WzAsMF19</dds:geometryGeojson></dds:producers>
    </dds:commodities><dds:geoLocationConfidential>false</dds:geoLocationConfidential></dds:statement>
    </dds:SubmitDdsRequest>`;
  const schema = { schemaId: "EUDR_DDS_V4_ACCEPTANCE", version: "V4",
    sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888" };
  const policy = { version: 2, policyId: "regulatory:eudr-eu", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "eudr-eu", framework: "EUDR", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["EUDR-2023-1115-ART4"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { EUDR: { entityReference: "operator:synthetic",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["eudr.dds.submit"], officialPayloadSchema: schema } } };
  const submission = { version: 2, profileId: "EUDR", schemaVersion: "v1", actionType: "eudr.dds.submit",
    payloadValidation: { kind: "schema", pin: schema },
    entityReference: "operator:synthetic", destination: audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:eudr", evidenceReferences: ["evidence:eudr"],
    attributes: { operatorReference: "operator:synthetic", productClassification: "product:synthetic",
      dueDiligenceStatementReference: "dds:synthetic", geolocationEvidenceDigest: "a".repeat(64) } };
  const input = { request: { action: { principalId: "principal:eudr", agentId: "agent:eudr",
    tool: "eudr.dds", operation: "submit" }, audience,
    parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const missingSchemaPin = structuredClone(input);
  delete missingSchemaPin.request.parameters.besaRegulatorySubmissionV2.payloadValidation;
  assert.equal((await verifyTenantRegulatorySubmissionBinding(missingSchemaPin, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH");
  const invalid = structuredClone(input);
  invalid.request.parameters.submissionPayload = payload.replace("<dds:countryOfActivity>BE", "<dds:countryOfActivity>XX");
  invalid.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(
    invalid.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(invalid, regulatory, audience)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
});

test("commercial verifier applies receiver-pinned EU CARF XSD validation to the exact submitted payload", async () => {
  const audience = "https://receiver.example.test/carf";
  const payload = `<carf:CARF_OECD xmlns:carf="urn:oecd:ties:carf:v1" version="1.3">
    <carf:MessageSpec><carf:TransmittingCountry>DE</carf:TransmittingCountry>
    <carf:ReceivingCountry>FR</carf:ReceivingCountry><carf:MessageType>CARF</carf:MessageType>
    <carf:MessageRefId>synthetic-receiver-test</carf:MessageRefId><carf:MessageTypeIndic>CARF703</carf:MessageTypeIndic>
    <carf:ReportingPeriod>2025-12-31</carf:ReportingPeriod><carf:Timestamp>2026-01-01T00:00:00Z</carf:Timestamp>
    </carf:MessageSpec></carf:CARF_OECD>`;
  const schema = { schemaId: "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3", version: "1.3",
    sha256: "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c" };
  const policy = { version: 2, policyId: "regulatory:carf-eu", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "carf-eu-exchange", framework: "CARF_DAC8", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["CARF-DAC8-2023-2226-ART8AD"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { CARF_DAC8: { entityReference: "reporter:synthetic",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["carf.report.submit"], officialPayloadSchema: schema,
    officialPayloadBindings: { transmittingCountry: "DE", receivingCountry: "FR", reportingPeriod: "2025-12-31" } } } };
  const submissionPayload = payload;
  const input = { request: { action: { principalId: "principal:reporter", agentId: "agent:reporter",
    tool: "carf.report", operation: "submit" }, audience, parameters: { submissionPayload,
    besaRegulatorySubmissionV2: { version: 2, profileId: "CARF_DAC8", schemaVersion: "v1",
      payloadValidation: { kind: "schema", pin: schema },
      actionType: "carf.report.submit", entityReference: "reporter:synthetic", destination: audience,
      reportingPeriod: "2025", payloadDigest: hashRequest(submissionPayload),
      authorizationReference: "authorization:synthetic", evidenceReferences: ["evidence:synthetic"],
      attributes: { reportingEntityReference: "reporter:synthetic", jurisdiction: "EU",
        reportingPeriod: "2025", reportDigest: hashRequest(submissionPayload) } } } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const missingSchemaPin = structuredClone(input);
  delete missingSchemaPin.request.parameters.besaRegulatorySubmissionV2.payloadValidation;
  assert.equal((await verifyTenantRegulatorySubmissionBinding(missingSchemaPin, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH");
  const invalidXml = structuredClone(input);
  invalidXml.request.parameters.submissionPayload = payload.replace("CARF703", "CARF999");
  invalidXml.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(
    invalidXml.request.parameters.submissionPayload);
  invalidXml.request.parameters.besaRegulatorySubmissionV2.attributes.reportDigest = hashRequest(
    invalidXml.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(invalidXml, regulatory, audience)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  const wrongReceiver = structuredClone(input);
  wrongReceiver.request.parameters.submissionPayload = payload.replace("<carf:ReceivingCountry>FR",
    "<carf:ReceivingCountry>BE");
  wrongReceiver.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(
    wrongReceiver.request.parameters.submissionPayload);
  wrongReceiver.request.parameters.besaRegulatorySubmissionV2.attributes.reportDigest = hashRequest(
    wrongReceiver.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(wrongReceiver, regulatory, audience)).reasonCode,
    "CARF_RECEIVER_BINDING_MISMATCH");
  const noSchemaPin = structuredClone(regulatory);
  delete noSchemaPin.submissionProfiles.CARF_DAC8.officialPayloadSchema;
  assert.equal((await verifyTenantRegulatorySubmissionBinding(input, noSchemaPin, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
  const unsupportedReceiverPin = structuredClone(regulatory);
  unsupportedReceiverPin.submissionProfiles.CARF_DAC8.officialPayloadSchema.sha256 = "f".repeat(64);
  assert.equal(validateReceiverSubmissionProfilesV2(unsupportedReceiverPin.submissionProfiles, policy), false);
});

test("commercial verifier accepts only the receiver-pinned EMIR incoming schema and fails closed without licensed XSD", {
  skip: process.env.BESA_EMIR_SCHEMA_ROOT
    ? "A licensed operator schema is provisioned; use an authorized EMIR sample for the positive instance test."
    : false,
}, async () => {
  const audience = "https://tr.example.test/emir";
  const schema = { schemaId: "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0", version: "1.1.0",
    sha256: "cdff94d4b4de8dc5b6981190c2130622b68a77c26cda0bf813fd4c1f2fd06a7a" };
  const policy = { profiles: [{ framework: "EU_EMIR", jurisdiction: "EU" }] };
  const profile = { entityReference: "counterparty:synthetic", destination: audience,
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["emir.report.submit"], officialPayloadSchema: schema };
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile, jurisdiction: "US" } },
    { profiles: [{ framework: "EU_EMIR", jurisdiction: "US" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile,
    actionTypes: ["emir.report.correct"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile,
    officialPayloadSchema: { ...schema, sha256: "0".repeat(64) } } }, policy), false);

  const payload = "<Document/>";
  const submission = { version: 2, profileId: "EU_EMIR", schemaVersion: "v1",
    actionType: "emir.report.submit", payloadValidation: { kind: "schema", pin: schema },
    entityReference: profile.entityReference, destination: audience, reportingPeriod: "2026-Q4",
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:synthetic-emir",
    evidenceReferences: ["evidence:synthetic-emir"], attributes: {
      reportingCounterpartyReference: profile.entityReference,
      tradeRepositoryReference: "repository:synthetic", transactionReference: "transaction:synthetic",
      lifecycleEvent: "event:synthetic",
    } };
  const input = { request: { action: { principalId: "principal:emir", agentId: "agent:emir",
    tool: "emir.report", operation: "submit" }, audience,
    parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  const result = await verifyTenantRegulatorySubmissionBinding(input,
    { policy, submissionProfiles: { EU_EMIR: profile } }, audience);
  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE");

  const changedAction = structuredClone(input);
  changedAction.request.parameters.besaRegulatorySubmissionV2.actionType = "emir.report.correct";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedAction,
    { policy, submissionProfiles: { EU_EMIR: profile } }, audience)).reasonCode,
  "REGULATORY_SUBMISSION_SCHEMA_INVALID");
});

test("commercial verifier validates the exact CPSC API V4 payload under receiver-owned contract pin", async () => {
  const audience = "https://receiver.example.test/cpsc";
  const contract = { contractId: CPSC_EFILING_API_V4_CONTRACT.contractId,
    version: CPSC_EFILING_API_V4_CONTRACT.version, sha256: CPSC_EFILING_API_V4_CONTRACT.sha256 };
  const policy = { version: 2, policyId: "regulatory:cpsc-us", effectiveFrom: "2026-07-08T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "cpsc-us", framework: "CPSC", jurisdiction: "US",
      entityCategory: "operator-configured", controlIds: ["CPSC-CPSA-14"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { CPSC: { entityReference: "certifier:synthetic",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "US", schemaVersions: ["v1"],
    actionTypes: ["cpsc.certificate.submit"], officialPayloadContract: contract } } };
  const payload = { productList: [{ coreProduct: {
    versionId: "V1", primaryProductId: "SYNTHETIC-PRODUCT-1", primaryProductIdType: "Alternate ID",
    certificateType: "GCC", name: "Synthetic household item", manufacturer: {
      alternateId: "synthetic-maker", name: "Synthetic Maker", addressLine1: "Example Street 1",
    }, manufactureDate: "01/2026", lastTestDate: "01/15/2026", labs: [{
      type: "LAB", alternateId: "synthetic-lab", citationCodes: ["SYNTHETIC-CITATION"], isComponent: false,
    }], poc: { type: "Manufacturer" },
  }, directives: { productUpdate: "N", manufacturer: { isNew: "N" },
    labs: [{ isNew: "N" }], poc: { isNew: "N" } } }] };
  const submission = { version: 2, profileId: "CPSC", schemaVersion: "v1", actionType: "cpsc.certificate.submit",
    payloadValidation: { kind: "contract", pin: contract },
    entityReference: "certifier:synthetic", destination: audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:cpsc",
    evidenceReferences: ["evidence:cpsc"], attributes: {
      responsiblePartyReference: "certifier:synthetic", productReference: "product:synthetic",
      certificateReference: "certificate:synthetic", testingEvidenceReference: "test-report:synthetic",
    } };
  const input = { request: { action: { principalId: "principal:cpsc", agentId: "agent:cpsc",
    tool: "cpsc.certificate", operation: "submit" }, audience,
    parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const missingContractPin = structuredClone(input);
  delete missingContractPin.request.parameters.besaRegulatorySubmissionV2.payloadValidation;
  assert.equal((await verifyTenantRegulatorySubmissionBinding(missingContractPin, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH");
  const changed = structuredClone(input);
  changed.request.parameters.submissionPayload.productList[0].coreProduct.certificateType = "CPC";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changed, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH");
  changed.request.parameters.submissionPayload.productList[0].coreProduct.lastTestDate = "02/30/2026";
  changed.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(
    changed.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changed, regulatory, audience)).reasonCode,
    "OFFICIAL_PAYLOAD_CONTRACT_INVALID");
  const wrongContract = structuredClone(regulatory);
  wrongContract.submissionProfiles.CPSC.officialPayloadContract.sha256 = "f".repeat(64);
  assert.equal(validateReceiverSubmissionProfilesV2(wrongContract.submissionProfiles, policy), false);
});

test("commercial verifier rejects a missing submission envelope after verifying admission", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const audience = fixture.verification.audience;
  const policy = { version: 2, policyId: "regulatory:tenant-cra", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "cra-eu", framework: "CRA", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["CRA-2024-2847-ART14"] }], rules: [] };
  const verification = { ...fixture.verification, regulatory: { policy, issuerId: "regulatory:receiver",
    issuerPublicKeyId: "a".repeat(64), executorId: "executor:receiver", trustedApprovers: [],
    trustStore: emptyTrustStore(), submissionProfiles: { CRA: { entityReference: "manufacturer:tenant-a",
      destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU",
      schemaVersions: ["v1"], actionTypes: [`${fixture.body.input.request.action.tool}.` +
        fixture.body.input.request.action.operation] } } } };
  const engine = createVerificationEngine({ tenants: [{ id: "tenant-a", apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit: 10, verification }], usageStore: new MemoryUsageStore(),
  clock: () => new Date(fixture.execution.evidence.recordedAt) });
  const response = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "regulatory-submission-missing-0001",
    rawBody: Buffer.from(JSON.stringify({ ...fixture.body, regulatory: { evidence: {}, approvals: [] } })) });
  assert.equal(response.body.admissionValid, true);
  assert.equal(response.body.valid, false);
  assert.equal(response.body.regulatoryEvidence.reasonCode, "REGULATORY_SUBMISSION_SCHEMA_INVALID");
});

function classifiedProof(outcome, includeBinding = true, admissionAllows = true) {
  const now = new Date("2026-12-08T12:00:00.000Z");
  const expiresAt = new Date(now.getTime() + 300_000).toISOString();
  const audience = "https://receiver.example.test";
  const admissionKey = generateKeyPair();
  const normalizerKey = generateKeyPair();
  const classificationPolicy = {
    version: 1,
    policyId: "classification:refund-v1",
    defaultOutcome: "DENY",
    rules: [{
      ruleId: "refund-review",
      tools: ["billing.refund"],
      operations: ["refund"],
      resources: ["customer:123"],
      allowedScopes: ["refund:write"],
      maxRisk: "high",
      exactConstraints: { currency: "EUR" },
      maximumConstraints: { amountCents: 500 },
      outcome,
    }],
  };
  const context = {
    executorId: "executor:refund-service",
    ...(includeBinding ? { besaClassificationPolicy: {
      version: 1,
      policyId: classificationPolicy.policyId,
      policyHash: hashActionClassificationPolicy(classificationPolicy),
    } } : {}),
  };
  const parameters = { amountCents: 200, currency: "EUR" };
  const action = {
    artifactVersion: 1,
    principalId: "principal:billing",
    agentId: "agent:support",
    authority: "https://identity.example.test/",
    tool: "billing.refund",
    operation: "refund",
    resource: "customer:123",
    requestHash: hashRequest(parameters),
    contextHash: hashRequest(context),
    scopes: ["refund:write"],
    constraints: parameters,
    expiresAt,
    nonce: `classify_${randomUUID().replaceAll("-", "")}`,
    riskClass: "high",
  };
  const request = {
    requestVersion: 1,
    action,
    parameters,
    context,
    audience,
    policy: { id: "policy:refund-v1", version: 1, hash: undefined },
    requestedAt: now.toISOString(),
  };
  const policy = {
    version: 1,
    policyId: "policy:refund-v1",
    delegationRequired: false,
    rules: [{
      ruleId: "refund-limit",
      principals: [action.principalId],
      agents: [action.agentId],
      tools: [action.tool],
      operations: [action.operation],
      resources: [action.resource],
      allowedScopes: action.scopes,
      maxRisk: "high",
      constraints: { exact: { currency: "EUR" }, maximums: { amountCents: admissionAllows ? 500 : 100 } },
    }],
  };
  request.policy.hash = hashActionPolicy(policy);
  const authority = createExternalAuthority({
    artifactVersion: 1,
    mechanism: "oauth-access-token",
    principalId: action.principalId,
    agentId: action.agentId,
    issuer: action.authority,
    audience,
    tools: [action.tool],
    operations: [action.operation],
    resources: [action.resource],
    scopes: action.scopes,
    constraints: { exact: { currency: "EUR" }, maximums: { amountCents: 500 } },
    notBefore: now.toISOString(),
    expiresAt: new Date(now.getTime() + 600_000).toISOString(),
    assertionDigest: hashAuthorityAssertion("synthetic-classification-test-assertion"),
    delegationChainHash: null,
  }, { id: "normalizer:test", keyPair: normalizerKey, issuedAt: now.toISOString() });
  const verification = {
    policy,
    audience,
    trustStore: addTrustAnchor(emptyTrustStore(), admissionKey.publicKeyDer, now.toISOString()),
    authorityTrustStore: addTrustAnchor(emptyTrustStore(), normalizerKey.publicKeyDer, now.toISOString()),
    delegationTrustStore: emptyTrustStore(),
    classificationPolicy,
  };
  const receipt = admitPreExecution({ request, authority }, {
    ...verification, issuerId: "admission:test", keyPair: admissionKey,
  }, now);
  return { body: { input: { request, authority }, receipt }, verification, now };
}

test("tenant API verifies real multi-hop evidence and meters idempotently", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const usageStore = new MemoryUsageStore();
  const tenants = [{
    id: "tenant-a",
    apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit: 3,
    verification: fixture.verification,
  }];
  const fixtureTime = new Date(fixture.execution.evidence.recordedAt);
  let admissionChecks = 0;
  const engine = createVerificationEngine({ tenants, usageStore,
    clock: () => new Date(fixtureTime),
    benchmarkMetrics: { observe: (name) => { if (name === "crypto.admission_verification") admissionChecks++; } } });
  const completeBody = { ...fixture.body, execution: fixture.execution };
  const rawBody = Buffer.from(JSON.stringify(completeBody));

  const allowed = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000001", rawBody });
  assert.equal(allowed.status, 200);
  assert.equal(allowed.body.valid, true);
  assert.equal(allowed.body.decision, "allow");
  assert.equal(allowed.body.authorizedNow, false);
  assert.equal(allowed.body.checks.policyAndDelegation, "verified");
  assert.equal(allowed.body.checks.executionEvidence, "verified");
  assert.equal(Object.hasOwn(allowed.body.checks, "classification"), false,
    "unconfigured tenants preserve the existing verification response shape");
  assert.equal(allowed.body.externalEffectVerified, false);
  assert.match(usageStore.reservations[0].meterIdentifier, /^[a-f0-9]{64}$/);

  const duplicate = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000001", rawBody });
  assert.equal(duplicate.body.usage.idempotent, true);
  assert.deepEqual({ ...duplicate.body, usage: { idempotent: false } }, allowed.body,
    "a completed retry returns the cached historical result without changing its verification time");
  assert.equal(admissionChecks, 1, "idempotent retries must not repeat signature or policy verification");
  assert.equal(usageStore.reservations[0].meterIdentifier, usageStore.reservations[1].meterIdentifier);
  assert.equal(usageStore.counts.get("tenant-a"), 1);

  const changed = structuredClone(completeBody);
  changed.input.request.parameters.content = "cross-tenant or modified action";
  const invalid = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000002", rawBody: Buffer.from(JSON.stringify(changed)) });
  assert.equal(invalid.body.valid, false);
  assert.equal(invalid.body.reasonCode, "ADMISSION_REQUEST_MISMATCH");

  const changedResult = structuredClone(completeBody);
  changedResult.execution.result = { altered: true };
  const invalidEvidence = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000005", rawBody: Buffer.from(JSON.stringify(changedResult)) });
  assert.equal(invalidEvidence.body.admissionValid, true);
  assert.equal(invalidEvidence.body.valid, false);
  assert.equal(invalidEvidence.body.reasonCode, "EVIDENCE_LINK_MISMATCH");

  const overLimit = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000003", rawBody });
  assert.equal(overLimit.status, 429);
  assert.equal(overLimit.body.reasonCode, "MONTHLY_LIMIT_REACHED");

  const unauthorized = await engine.verify({ authorization: "Bearer wrong", rawBody,
    idempotencyKey: "verify-request-000004" });
  assert.equal(unauthorized.status, 401);
  assert.equal(usageStore.counts.get("tenant-a"), 3);

  const conflict = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-request-000001", rawBody: Buffer.from(JSON.stringify(changed)) });
  assert.equal(conflict.status, 409);
  assert.equal(conflict.body.reasonCode, "IDEMPOTENCY_CONFLICT");
});

test("concurrent idempotent requests do not repeat verification and recover after an expired lease", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const usageStore = new MemoryUsageStore();
  const tenant = { id: "tenant-idempotency-race", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 5,
    verification: fixture.verification };
  let now = new Date(fixture.execution.evidence.recordedAt);
  let admissionChecks = 0;
  const engine = createVerificationEngine({ tenants: [tenant], usageStore, clock: () => new Date(now),
    benchmarkMetrics: { observe: (name) => { if (name === "crypto.admission_verification") admissionChecks++; } } });
  const rawBody = Buffer.from(JSON.stringify({ ...fixture.body, execution: fixture.execution }));
  const request = { authorization: `Bearer ${apiKey}`, idempotencyKey: "idempotency-race-request-01", rawBody };
  const parallel = await Promise.all([engine.verify(request), engine.verify(request)]);
  assert.deepEqual(parallel.map((result) => result.status).sort(), [200, 409]);
  assert.equal(parallel.find((result) => result.status === 409)?.body.reasonCode, "IDEMPOTENCY_IN_PROGRESS");
  assert.equal(admissionChecks, 1);
  assert.equal(usageStore.counts.get(tenant.id), 1);

  const stored = await engine.verify(request);
  assert.equal(stored.status, 200);
  assert.equal(stored.body.usage.idempotent, true);
  assert.equal(admissionChecks, 1, "the completed result is served from the tenant-scoped cache");

  const abandonedStore = new MemoryUsageStore();
  const complete = abandonedStore.completeVerification.bind(abandonedStore);
  let failOnce = true;
  abandonedStore.completeVerification = async (...args) => {
    if (failOnce) { failOnce = false; throw new Error("synthetic result-store outage"); }
    return complete(...args);
  };
  const abandonedEngine = createVerificationEngine({ tenants: [tenant], usageStore: abandonedStore,
    clock: () => new Date(now), benchmarkMetrics: { observe: (name) => {
      if (name === "crypto.admission_verification") admissionChecks++;
    } } });
  const unavailable = await abandonedEngine.verify(request);
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.reasonCode, "IDEMPOTENCY_RESULT_STORE_UNAVAILABLE");
  assert.equal((await abandonedEngine.verify(request)).body.reasonCode, "IDEMPOTENCY_IN_PROGRESS");
  now = new Date(now.getTime() + 301_000);
  const recovered = await abandonedEngine.verify(request);
  assert.equal(recovered.status, 200);
  assert.equal(recovered.body.usage.idempotent, true);
  assert.equal(abandonedStore.counts.get(tenant.id), 1, "reclaiming an abandoned result does not meter twice");
  assert.equal((await abandonedEngine.verify(request)).body.usage.idempotent, true,
    "recovered results remain cacheable by subsequent duplicates");
  assert.equal(admissionChecks, 3, "lease recovery verifies once and subsequent duplicates reuse its result");
});

test("commercial verifier checks regulatory evidence against tenant-owned trust and policy", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const now = new Date(fixture.execution.evidence.recordedAt);
  const issuer = generateKeyPair();
  const issuerId = "regulatory:tenant-a";
  const issuerKeyId = publicKeyId(issuer.publicKeyDer);
  const policy = { version: 2, policyId: "regulatory:tenant-a", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "dora", framework: "DORA", jurisdiction: "EU",
      entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2"] }],
    rules: [{ ruleId: "release", controlId: "DORA-2022-2554-ART9-2",
      tools: [fixture.body.input.request.action.tool], operations: [fixture.body.input.request.action.operation],
      resources: [fixture.body.input.request.action.resource], outcome: "ALLOW", required: true,
      approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const evaluation = evaluateRegulatoryPolicyV2(fixture.body.input.request.action, policy, now);
  const regulatoryEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(fixture.body.input.request), evaluation, tenantId: "tenant-a",
    audience: fixture.verification.audience, executorId: fixture.verification.executorId,
    issuedAt: now.toISOString(), validUntil: fixture.body.input.request.action.expiresAt, issuerId,
  }, issuer);
  const regulatory = { evidence: regulatoryEvidence, approvals: [] };
  const verification = { ...fixture.verification, regulatory: { policy, issuerId,
    issuerPublicKeyId: issuerKeyId, executorId: fixture.verification.executorId, trustedApprovers: [],
    trustStore: addTrustAnchor(emptyTrustStore(), issuer.publicKeyDer,
      new Date(now.getTime() - 60_000).toISOString()) } };
  const engine = createVerificationEngine({ tenants: [{ id: "tenant-a", apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit: 10, verification }], usageStore: new MemoryUsageStore(), clock: () => now });
  const verify = (idempotencyKey, body) => engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey, rawBody: Buffer.from(JSON.stringify(body)) });

  const allowed = await verify("regulatory-evidence-0001", { ...fixture.body, regulatory });
  assert.equal(allowed.body.valid, true);
  assert.equal(allowed.body.authorizedNow, false);
  assert.equal(allowed.body.checks.regulatoryEvidence, "verified");
  assert.equal(allowed.body.regulatoryEvidence.outcome, "ALLOW");
  assert.equal(allowed.body.regulatoryEvidence.controls[0].controlId, "DORA-2022-2554-ART9-2");

  const retiredAt = new Date(now.getTime() + 1_000);
  const replacementIssuer = generateKeyPair();
  const replacementKeyId = publicKeyId(replacementIssuer.publicKeyDer);
  const rotatedTrustStore = {
    version: 1,
    keys: [
      ...verification.regulatory.trustStore.keys.map((key) => key.publicKeyId === issuerKeyId
        ? { ...key, status: "retired", retiredAt: retiredAt.toISOString() }
        : key),
      ...addTrustAnchor(emptyTrustStore(), replacementIssuer.publicKeyDer, now.toISOString()).keys,
    ],
  };
  const rotatedVerification = { ...verification, regulatory: { ...verification.regulatory,
    issuerPublicKeyId: replacementKeyId, trustStore: rotatedTrustStore } };
  const afterRotation = new Date(retiredAt.getTime() + 2_000);
  const rotatedEngine = createVerificationEngine({ tenants: [{ id: "tenant-a",
    apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10, verification: rotatedVerification }],
    usageStore: new MemoryUsageStore(), clock: () => afterRotation });
  const historical = await rotatedEngine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "regulatory-history-rotation-01",
    rawBody: Buffer.from(JSON.stringify({ ...fixture.body, regulatory })) });
  assert.equal(historical.body.valid, true,
    "receiver configuration accepts pre-retirement evidence from a previously active issuer");
  assert.equal(historical.body.authorizedNow, false,
    "historical evidence verification never grants current execution authority");

  const postRetirementEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(fixture.body.input.request), evaluation, tenantId: "tenant-a",
    audience: fixture.verification.audience, executorId: fixture.verification.executorId,
    issuedAt: new Date(retiredAt.getTime() + 1_000).toISOString(),
    validUntil: fixture.body.input.request.action.expiresAt, issuerId,
  }, issuer);
  const postRetirement = await rotatedEngine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "regulatory-history-rotation-02",
    rawBody: Buffer.from(JSON.stringify({ ...fixture.body,
      regulatory: { evidence: postRetirementEvidence, approvals: [] } })) });
  assert.equal(postRetirement.body.valid, false,
    "a retired issuer cannot create evidence after its retirement timestamp");
  assert.equal(postRetirement.body.regulatoryEvidence.reasonCode, "REGULATORY_EVIDENCE_ISSUER_UNTRUSTED");

  const changedAction = structuredClone(fixture.body);
  changedAction.input.request.parameters.content = "changed after signing";
  const changed = await verify("regulatory-evidence-0004", { ...changedAction, regulatory });
  assert.equal(changed.body.valid, false);
  assert.equal(changed.body.regulatoryEvidence.valid, false);
  assert.equal(changed.body.regulatoryEvidence.reasonCode, "REGULATORY_EVIDENCE_BINDING_MISMATCH");

  const otherTenantEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(fixture.body.input.request), evaluation, tenantId: "tenant-b",
    audience: fixture.verification.audience, executorId: fixture.verification.executorId,
    issuedAt: now.toISOString(), validUntil: fixture.body.input.request.action.expiresAt, issuerId,
  }, issuer);
  const substituted = await verify("regulatory-evidence-0002", { ...fixture.body,
    regulatory: { evidence: otherTenantEvidence, approvals: [] } });
  assert.equal(substituted.body.valid, false);
  assert.equal(substituted.body.regulatoryEvidence.reasonCode, "REGULATORY_EVIDENCE_BINDING_MISMATCH");

  const unconfigured = createVerificationEngine({ tenants: [{ id: "tenant-a",
    apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10, verification: fixture.verification }],
    usageStore: new MemoryUsageStore(), clock: () => now });
  const noTenantTrust = await unconfigured.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "regulatory-evidence-0003",
    rawBody: Buffer.from(JSON.stringify({ ...fixture.body, regulatory })) });
  assert.equal(noTenantTrust.body.valid, false);
  assert.equal(noTenantTrust.body.regulatoryEvidence.reasonCode, "REGULATORY_VERIFIER_NOT_CONFIGURED");
  const callerSuppliedPolicy = await verify("regulatory-evidence-0005", { ...fixture.body,
    regulatory: { ...regulatory, policy } });
  assert.equal(callerSuppliedPolicy.status, 400);
  assert.equal(callerSuppliedPolicy.body.reasonCode, "SCHEMA_REQUEST_INVALID");
  assert.equal(verifyRegulatoryEvidenceV2(regulatoryEvidence, { action: fixture.body.input.request.action,
    requestDigest: hashPreExecutionRequest(fixture.body.input.request), tenantId: "tenant-a",
    audience: fixture.verification.audience, executorId: fixture.verification.executorId,
    issuerId, issuerPublicKeyId: issuerKeyId, policy, approvals: [], trustedApprovers: [] },
    verification.regulatory.trustStore, now).valid, true);
});

test("commercial verifier re-evaluates tenant-bound classification and never validates a contradictory ALLOW", async (t) => {
  const fixture = classifiedProof("ALLOW");
  const store = new MemoryUsageStore();
  const engine = createVerificationEngine({ tenants: [{
    id: "classified-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
    verification: fixture.verification,
  }], usageStore: store, clock: () => fixture.now });
  const verify = (idempotencyKey, body) => engine.verify({
    authorization: `Bearer ${apiKey}`,
    idempotencyKey,
    rawBody: Buffer.from(JSON.stringify(body)),
  });

  const allowed = await verify("classification-allow-0001", fixture.body);
  assert.equal(allowed.body.valid, true);
  assert.equal(allowed.body.checks.classification, "allow");

  const missingBinding = classifiedProof("ALLOW", false);
  const missingBindingEngine = createVerificationEngine({ tenants: [{
    id: "classified-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
    verification: missingBinding.verification,
  }], usageStore: new MemoryUsageStore(), clock: () => missingBinding.now });
  const omitted = await missingBindingEngine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "classification-missing-0001",
    rawBody: Buffer.from(JSON.stringify(missingBinding.body)) });
  assert.equal(omitted.body.valid, false);
  assert.equal(omitted.body.reasonCode, "CLASSIFICATION_POLICY_BINDING_MISMATCH");
  assert.equal(omitted.body.checks.classification, "failed");

  const approval = classifiedProof("REQUIRE_APPROVAL");
  const reviewEngine = createVerificationEngine({ tenants: [{
    id: "classified-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
    verification: approval.verification,
  }], usageStore: new MemoryUsageStore(), clock: () => approval.now });
  const contradictingAllow = await reviewEngine.verify({
    authorization: `Bearer ${apiKey}`,
    idempotencyKey: "classification-approval-0001",
    rawBody: Buffer.from(JSON.stringify(approval.body)),
  });
  assert.equal(contradictingAllow.body.admissionValid, true);
  assert.equal(contradictingAllow.body.valid, false);
  assert.equal(contradictingAllow.body.reasonCode, "CLASSIFICATION_ACTION_NOT_ALLOWED");
  assert.equal(contradictingAllow.body.checks.classification, "failed");

  const approvalDenied = classifiedProof("REQUIRE_APPROVAL", true, false);
  const deniedReviewEngine = createVerificationEngine({ tenants: [{
    id: "classified-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
    verification: approvalDenied.verification,
  }], usageStore: new MemoryUsageStore(), clock: () => approvalDenied.now });
  const validDenial = await deniedReviewEngine.verify({
    authorization: `Bearer ${apiKey}`,
    idempotencyKey: "classification-approval-deny-01",
    rawBody: Buffer.from(JSON.stringify(approvalDenied.body)),
  });
  assert.equal(validDenial.body.valid, true);
  assert.equal(validDenial.body.decision, "deny");
  assert.equal(validDenial.body.checks.classification, "require_approval");

  const withoutTenantPolicy = createVerificationEngine({ tenants: [{
    id: "unconfigured-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
    verification: { ...fixture.verification, classificationPolicy: undefined },
  }], usageStore: new MemoryUsageStore(), clock: () => fixture.now });
  const untrustedPolicyReference = await withoutTenantPolicy.verify({
    authorization: `Bearer ${apiKey}`,
    idempotencyKey: "classification-untrusted-0001",
    rawBody: Buffer.from(JSON.stringify(fixture.body)),
  });
  assert.equal(untrustedPolicyReference.body.valid, false);
  assert.equal(untrustedPolicyReference.body.reasonCode, "CLASSIFICATION_POLICY_BINDING_MISMATCH");
});

test("tenant trust configuration is selected only by the authenticated API key", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const usageStore = new MemoryUsageStore();
  const engine = createVerificationEngine({ tenants: [
    { id: "tenant-a", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
      verification: fixture.verification },
    { id: "tenant-b", apiKeySha256: tenantApiKeyHash("test_api_key_for_other_tenant_0002"), monthlyLimit: 10,
      verification: { ...fixture.verification, trustStore: { version: 1, keys: [] } } },
  ], usageStore });
  const result = await engine.verify({ authorization: "Bearer test_api_key_for_other_tenant_0002",
    idempotencyKey: "verify-other-tenant-01", rawBody: Buffer.from(JSON.stringify(fixture.body)) });
  assert.equal(result.body.tenantId, "tenant-b");
  assert.equal(result.body.valid, false);
  assert.equal(result.body.reasonCode, "TRUST_ADMISSION_ISSUER_UNTRUSTED");
  assert.equal(usageStore.counts.has("tenant-a"), false);
});

test("database-backed tenant resolution selects only the authenticated tenant and fails closed on store errors", async (t) => {
  const fixture = proofFixture();
  t.after(() => rmSync(fixture.directory, { recursive: true, force: true }));
  const store = new MemoryUsageStore();
  const tenant = { id: "tenant-db", monthlyLimit: 2, verification: fixture.verification };
  const engine = createVerificationEngine({ tenants: [], usageStore: store,
    resolveTenant: async (authorization) => authorization === `Bearer ${apiKey}` ? tenant : undefined });
  const accepted = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "db-resolve-request-01", rawBody: Buffer.from(JSON.stringify(fixture.body)) });
  assert.equal(accepted.body.valid, true);
  assert.equal(accepted.body.tenantId, tenant.id);
  const denied = await engine.verify({ authorization: "Bearer wrong",
    idempotencyKey: "db-resolve-request-02", rawBody: Buffer.from(JSON.stringify(fixture.body)) });
  assert.equal(denied.status, 401);
  assert.equal(store.counts.has(tenant.id), true);
  const unavailable = createVerificationEngine({ tenants: [], usageStore: store,
    resolveTenant: async () => { throw new Error("database detail must not escape"); } });
  const outage = await unavailable.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "db-resolve-request-03", rawBody: Buffer.from(JSON.stringify(fixture.body)) });
  assert.equal(outage.status, 503);
  assert.equal(outage.body.reasonCode, "API_KEY_STORE_UNAVAILABLE");
  assert.equal(store.reservations.length, 1, "unavailable account store fails before usage reservation");
});

test("bad token, invalid idempotency key and ambiguous JSON fail before metering", async () => {
  const store = new MemoryUsageStore();
  const engine = createVerificationEngine({ tenants: [{ id: "t", apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit: 1, verification: {} }], usageStore: store });
  const unauthorized = await engine.verify({ authorization: "Bearer not-a-token",
    idempotencyKey: "verify-invalid-0001", rawBody: Buffer.from("{}") });
  assert.equal(unauthorized.status, 401);
  const badKey = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "bad", rawBody: Buffer.from("{}") });
  assert.equal(badKey.status, 400);
  const duplicateJson = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "verify-invalid-0002", rawBody: Buffer.from('{"input":{},"input":{},"receipt":{}}') });
  assert.equal(duplicateJson.body.reasonCode, "JSON_INVALID");
  assert.equal(store.counts.size, 0);
});

test("tenant rate limiting is authenticated, fail-closed, and precedes parsing and metering", async () => {
  const store = new MemoryUsageStore();
  const tenants = [{ id: "tenant-rate", apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit: 10, verification: {} }];
  const claims = [];
  const engine = createVerificationEngine({ tenants, usageStore: store,
    tenantRateLimiter: async ({ tenantId }) => { claims.push(tenantId); return false; } });
  const limited = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "rate-limit-request-01", rawBody: Buffer.from("not json") });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.reasonCode, "TENANT_RATE_LIMITED");
  assert.deepEqual(claims, ["tenant-rate"]);
  assert.equal(store.reservations.length, 0, "limited requests must stop before JSON parsing and billing reservation");

  const unauthorized = await engine.verify({ authorization: "Bearer wrong",
    idempotencyKey: "rate-limit-request-02", rawBody: Buffer.from("not json") });
  assert.equal(unauthorized.status, 401);
  assert.deepEqual(claims, ["tenant-rate"], "invalid credentials do not claim a tenant bucket");

  for (const [limiter, code] of [
    [async () => { throw new Error("database details must not escape"); }, "TENANT_RATE_LIMIT_STORE_UNAVAILABLE"],
    [async () => undefined, "TENANT_RATE_LIMIT_STATE_INVALID"],
  ]) {
    const failing = createVerificationEngine({ tenants, usageStore: store, tenantRateLimiter: limiter });
    const result = await failing.verify({ authorization: `Bearer ${apiKey}`,
      idempotencyKey: "rate-limit-request-03", rawBody: Buffer.from("not json") });
    assert.equal(result.status, 503);
    assert.equal(result.body.reasonCode, code);
  }
  assert.equal(store.reservations.length, 0, "limiter failures fail closed before usage reservation");
});
