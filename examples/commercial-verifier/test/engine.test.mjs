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
    if (previous) return previous === input.requestDigest ? "duplicate" : "conflict";
    const count = this.counts.get(input.tenantId) ?? 0;
    if (count >= input.monthlyLimit) return "limit";
    this.idempotency.set(key, input.requestDigest);
    this.counts.set(input.tenantId, count + 1);
    return "recorded";
  }
}

test("commercial verifier binds submission envelopes to tenant-owned receiver policy", () => {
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
  assert.deepEqual(verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const altered = structuredClone(input);
  altered.request.parameters.submissionPayload.syntheticReportReference = "report:changed";
  assert.equal(verifyTenantRegulatorySubmissionBinding(altered, regulatory, audience).reasonCode,
    "REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH");
  const substituted = structuredClone(input);
  substituted.request.parameters.besaRegulatorySubmissionV2.entityReference = "manufacturer:tenant-b";
  assert.equal(verifyTenantRegulatorySubmissionBinding(substituted, regulatory, audience).valid, false);
  const wrongAudience = verifyTenantRegulatorySubmissionBinding(input, regulatory, "https://other.example.test");
  assert.equal(wrongAudience.reasonCode, "REGULATORY_SUBMISSION_PROFILE_BINDING_MISMATCH");
  assert.equal(verifyTenantRegulatorySubmissionBinding(input, { policy }, audience).reasonCode,
    "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED");
});

test("commercial verifier requires tenant-pinned ICS2 sender and authenticated principal binding", () => {
  const audience = "https://receiver.example.test/tools";
  const principalId = "principal:ics2-sender";
  const senderReference = "sender:ics2-itsp";
  const policy = { version: 2, policyId: "regulatory:tenant-ics2", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "ics2-eu", framework: "ICS2_AIR", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["ICS2-UCC-952-2013-ART127"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { ICS2_AIR: { entityReference: "declarant:tenant-a",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["ics2.ens.submit"], technicalSenderBinding: { senderReference, principalId } } } };
  const payload = { syntheticShipment: "shipment:fixture" };
  const input = { request: { action: { principalId, agentId: "agent:ics2", tool: "ics2.ens", operation: "submit" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2, profileId: "ICS2_AIR", schemaVersion: "v1", actionType: "ics2.ens.submit",
      entityReference: "declarant:tenant-a", destination: audience, reportingPeriod: null,
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:ics2",
      evidenceReferences: ["evidence:ics2"], attributes: {
        filingPartyReference: "declarant:tenant-a", technicalSenderReference: senderReference,
        shipmentReference: "shipment:fixture", airWaybillReference: "awb:fixture", filingStage: "PRE_LOADING",
      },
    } } } };
  assert.deepEqual(verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const otherSender = structuredClone(input);
  otherSender.request.parameters.besaRegulatorySubmissionV2.attributes.technicalSenderReference = "sender:other";
  assert.equal(verifyTenantRegulatorySubmissionBinding(otherSender, regulatory, audience).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
  const otherPrincipal = structuredClone(input);
  otherPrincipal.request.action.principalId = "principal:other";
  assert.equal(verifyTenantRegulatorySubmissionBinding(otherPrincipal, regulatory, audience).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
  const unpinned = structuredClone(regulatory);
  delete unpinned.submissionProfiles.ICS2_AIR.technicalSenderBinding;
  assert.equal(validateReceiverSubmissionProfilesV2(unpinned.submissionProfiles, policy), false);
});

test("commercial verifier binds EUDR V4 operator context to a tenant-pinned authenticated principal", () => {
  const audience = "https://receiver.example.test/tools";
  const principalId = "principal:eudr-service";
  const operatorAccessIdentifier = "operator-access:eudr-tenant";
  const policy = { version: 2, policyId: "regulatory:tenant-eudr", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "eudr-eu", framework: "EUDR", jurisdiction: "EU",
      entityCategory: "large-medium-operator", controlIds: ["EUDR-2023-1115-ART4"] }], rules: [] };
  const regulatory = { policy, submissionProfiles: { EUDR: { entityReference: "operator:tenant-a",
    destination: audience, payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["eudr.dds.submit"], operatorAccessBinding: { operatorAccessIdentifier, principalId } } } };
  const payload = { syntheticStatement: "dds:fixture" };
  const input = { request: { action: { principalId, agentId: "agent:eudr", tool: "eudr.dds", operation: "submit" },
    audience, parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2, profileId: "EUDR", schemaVersion: "v1", actionType: "eudr.dds.submit",
      entityReference: "operator:tenant-a", destination: audience, reportingPeriod: null,
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:eudr",
      evidenceReferences: ["evidence:eudr"], attributes: {
        operatorReference: "operator:tenant-a", operatorAccessIdentifier,
        productClassification: "product:synthetic", dueDiligenceStatementReference: "dds:fixture",
        geolocationEvidenceDigest: "a".repeat(64),
      },
    } } } };
  assert.deepEqual(verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });
  const changedIdentifier = structuredClone(input);
  changedIdentifier.request.parameters.besaRegulatorySubmissionV2.attributes.operatorAccessIdentifier = "operator-access:other";
  assert.equal(verifyTenantRegulatorySubmissionBinding(changedIdentifier, regulatory, audience).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
  const changedPrincipal = structuredClone(input);
  changedPrincipal.request.action.principalId = "principal:other";
  assert.equal(verifyTenantRegulatorySubmissionBinding(changedPrincipal, regulatory, audience).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
  const unpinned = structuredClone(regulatory);
  delete unpinned.submissionProfiles.EUDR.operatorAccessBinding;
  assert.equal(validateReceiverSubmissionProfilesV2(unpinned.submissionProfiles, policy), true);
  assert.equal(verifyTenantRegulatorySubmissionBinding(input, unpinned, audience).reasonCode,
    "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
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
  const engine = createVerificationEngine({ tenants, usageStore,
    clock: () => new Date(fixtureTime) });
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
