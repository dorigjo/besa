import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  addTrustAnchor, admitAction, admitPreExecution, applyKeyRotation, BesaAdmissionError, canonicalize,
  createDelegation, createExternalAuthority, createKeyRotation, emptyTrustStore, generateKeyPair,
  createHumanApprovalV2, createRegulatoryEvidenceV2, evaluateRegulatoryPolicyV2,
  createPaymentProviderEvidenceV2, hashPaymentActionBindingV2, hashPaymentIntentV2,
  hashPaymentProviderEvidenceV2, verifyPaymentAuthorizationV2,
  hashPrivacyResourceReferenceV2, hashPrivacyReferencePolicyV2, matchesPrivacyReferencePolicyV2,
  validatePrivacyActionContextV2, validatePrivacyReferencePolicyV2,
  type PrivacyReferencePolicyV2,
  REGULATORY_CONTROL_CATALOG_V2,
  regulatoryControlCatalogDigestV2,
  hashActionClassificationPolicy, hashActionPolicy, hashAuthorityAssertion, hashDelegation,
  hashHumanApprovalV2, hashRegulatoryEvidenceV2,
  hashPreExecutionReceipt, hashPreExecutionRequest, hashRequest,
  InMemoryReplayStore, normalizeAccessTokenAuthority, normalizeDelegationAuthority,
  normalizeWorkloadAuthority, publicKeyId, revokeTrustAnchor, signatureMessage,
  signWithKeyPair, validateExternalAuthority, validatePreExecutionReceipt,
  validateRegulatoryPolicyBundleV2,
  verifyActionDelegation, verifyActionEvidence, verifyExternalAuthority, verifyPreExecutionAdmission,
  withBesaMcp, withPreExecutionAdmission,
  withRegulatoryPreExecutionAdmission, bindRegulatoryPolicyToRequest,
  withRegulatorySubmissionAdmission,
  createOperationProfileV2, createOperationProfileIntentV2, withOperationProfileAdmissionV2,
  type JsonObject,
  createNctsTransitProfileDefinitionV2, validateNctsTransitSubmissionV2,
  createNctsTransitLifecycleProfileDefinitionV2, withNctsTransitLifecycleAdmissionV2,
  createDsaStatementReasonsProfileDefinitionV2, hashDsaReasonTextV2, validateDsaStatementReasonsV2,
  createDsaTransparencyDatabaseProfileDefinitionV2, validateDsaTransparencyDatabaseSubmissionV2,
  createIcs2MaritimeProfileDefinitionV2, validateIcs2MaritimeEnsV2,
  createFficeFiledFlightPlanProfileDefinitionV2, hashFficeXmlPayloadV2, validateFficeFiledFlightPlanV2,
  createFficeFlightPlanUpdateProfileDefinitionV2, createFficeFlightPlanCancellationProfileDefinitionV2,
  validateFficeFlightPlanUpdateV2, validateFficeFlightPlanCancellationV2,
  createEudravigilanceIcsrProfileDefinitionV2, hashEudravigilanceXmlV2,
  validateEudravigilanceIcsrSubmissionV2,
  createChedPreNotificationProfileDefinitionV2, validateChedPreNotificationV2,
  createEprelPublicationProfileDefinitionV2, validateEprelModelPublicationV2,
  createDiwassReceiptProfileDefinitionV2, validateDiwassReceiptConfirmationV2,
  withChedPreNotificationAdmissionV2, withEprelModelPublicationAdmissionV2,
  withDiwassReceiptConfirmationAdmissionV2,
  STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2,
  validateReceiverSubmissionProfilesV2,
  bindPaymentAuthorizationToRequest,
  withEudrV4SoapSubmissionAdmissionV2,
  verifyRegulatoryEvidenceV2,
  type ActionClassificationPolicyV1, type ActionPolicyV1,
  type ExternalAuthorityClaimsV1, type ExternalAuthorityV1,
  type PreExecutionAdmissionConfig, type PreExecutionAdmissionInput,
  type PreExecutionAdmissionReceiptV1, type PreExecutionRuntimeConfig,
  type RegulatoryPolicyBundleV2,
  type OperationProfileDefinitionBodyV2,
  type OperationProfileReceiverConfigV2,
  type ReplayStore, type RuntimeEvidenceRecordV1, type VerifiedAccessTokenClaims,
} from "../sdk.js";
import { VerificationOnlyReplayStore } from "../replay.js";
import { approvalNonceKeyV2 } from "../regulatory-approval-nonce.js";

const privacyReferenceVector = JSON.parse(readFileSync("conformance/privacy-reference-v2.json", "utf8")) as {
  tenantId: string;
  controlIds: string[];
  action: import("../action.js").ActionEnvelopeV1;
  policy: PrivacyReferencePolicyV2;
  policyDigest: string;
  cases: Array<{ caseId: string; expected: boolean; context: unknown;
    action?: import("../action.js").ActionEnvelopeV1; policy?: unknown }>;
};

const NOW = new Date("2026-10-03T12:00:00.000Z");
const BEFORE = "2026-10-03T11:00:00.000Z";
const EXPIRY = "2026-10-03T12:05:00.000Z";
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

function fixture(now = NOW) {
  const before = new Date(now.getTime() - 60 * 60 * 1000).toISOString();
  const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
  const authorityExpiresAt = new Date(now.getTime() + 60 * 60 * 1000).toISOString();
  const issuer = generateKeyPair();
  const normalizer = generateKeyPair();
  const recorder = generateKeyPair();
  const trust = addTrustAnchor(addTrustAnchor(emptyTrustStore(), issuer.publicKeyDer, before),
    recorder.publicKeyDer, before);
  const authorityTrust = addTrustAnchor(emptyTrustStore(), normalizer.publicKeyDer, before);
  const policy: ActionPolicyV1 = {
    version: 1, policyId: "release-v1", delegationRequired: false,
    rules: [{ ruleId: "release", principals: ["principal:platform"], agents: ["agent:release"],
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      allowedScopes: ["deployment:write"], maxRisk: "high",
      constraints: { exact: { environment: "staging" }, maximums: {} } }],
  };
  const claims: ExternalAuthorityClaimsV1 = {
    artifactVersion: 1, mechanism: "mcp-ema-access-token", issuer: "https://idp.example",
    audience: "https://mcp.example", principalId: "principal:platform", agentId: "agent:release",
    tools: ["deployment.release"], operations: ["delete", "deploy"],
    resources: ["database:production", "environment:staging"], scopes: ["deployment:write"],
    constraints: { exact: {}, maximums: {} }, notBefore: before,
    expiresAt: authorityExpiresAt, assertionDigest: hashAuthorityAssertion("sensitive-bearer-credential"),
    delegationChainHash: null,
  };
  const signAuthority = (changes: Partial<ExternalAuthorityClaimsV1> = {}): ExternalAuthorityV1 =>
    createExternalAuthority({ ...claims, ...changes },
      { id: "normalizer:enterprise", keyPair: normalizer, issuedAt: before });
  const parameters = { commit: "abc123", environment: "staging" };
  const context = { channel: "ci", workflow: "release" };
  const input: PreExecutionAdmissionInput = {
    request: { requestVersion: 1, parameters, context, audience: claims.audience,
      requestedAt: now.toISOString(), policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
      action: { artifactVersion: 1, principalId: claims.principalId, agentId: claims.agentId,
        authority: claims.issuer, tool: "deployment.release", operation: "deploy", resource: "environment:staging",
        requestHash: hashRequest(parameters), scopes: ["deployment:write"], constraints: copy(parameters),
        expiresAt, nonce: "admission_0123456789abcdef", riskClass: "high", contextHash: hashRequest(context) } },
    authority: signAuthority(),
  };
  const admissionConfig: PreExecutionAdmissionConfig = {
    policy, audience: claims.audience, trustStore: trust, authorityTrustStore: authorityTrust,
    issuerId: "besa:admission", keyPair: issuer,
  };
  const receipts: PreExecutionAdmissionReceiptV1[] = [];
  const records: RuntimeEvidenceRecordV1[] = [];
  const runtime: PreExecutionRuntimeConfig = {
    ...admissionConfig, replayStore: new InMemoryReplayStore(), evidenceKeyPair: recorder,
    evidenceSink: { async append(record) { records.push(record); } },
    recorderId: "besa:recorder", executorId: "tool:deploy", clock: () => new Date(now),
    resolveAdmission: (request) => admitPreExecution(request, admissionConfig, now),
    admissionSink: { async append(receipt) { receipts.push(receipt); } },
  };
  return { input, claims, issuer, normalizer, recorder, policy, admissionConfig, runtime, now, before, expiresAt,
    signAuthority, receipts, records };
}

test("the generic receiver boundary enforces exact action binding for every indexed operation", async () => {
  const operations = JSON.parse(readFileSync("docs/OPERATION_INDEX_COVERAGE_V2.json", "utf8")) as {
    operations: Array<{ operationId: string; syntheticProfile: {
      profileId: string; profileVersion: string; actionType: string; requiredAttributes: string[];
      requiredEvidenceKinds: Array<{ kind: string; trustedIssuerIds: string[] }>;
      payloadSchema: { schemaId: string; version: string; sha256: string };
    } }>;
  };
  assert.equal(operations.operations.length, 250);

  for (const indexed of operations.operations) {
    const f = fixture();
    const tool = "besa.operation";
    const operation = indexed.operationId;
    const resource = `operation:${operation}`;
    const tenantId = "tenant:synthetic";
    const destination = "receiver:synthetic";
    const jurisdiction = "ZZ-TEST";
    f.input.request.audience = destination;
    f.admissionConfig.audience = destination;
    f.runtime.audience = destination;
    f.input.request.context = { ...f.input.request.context, tenantId };
    f.input.request.action.contextHash = hashRequest(f.input.request.context);
    const payload = { fixture: `synthetic:${operation}` };
    const profile = createOperationProfileV2({
      artifactVersion: 2,
      profileId: indexed.syntheticProfile.profileId,
      profileVersion: indexed.syntheticProfile.profileVersion,
      actionType: indexed.syntheticProfile.actionType,
      payloadParameter: "submissionPayload",
      requiredAttributes: indexed.syntheticProfile.requiredAttributes,
      requiredEvidenceKinds: indexed.syntheticProfile.requiredEvidenceKinds,
      payloadSchema: indexed.syntheticProfile.payloadSchema,
    }, "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
    const pin = { profile, tenantId, entityReference: "entity:synthetic", destination, jurisdiction };
    const evidence = [{ kind: "authorization-reference", issuerId: "issuer:synthetic",
      reference: `authorization:${operation}`, digest: "a".repeat(64) }];
    const intent = createOperationProfileIntentV2(pin, payload, evidence, { operationId: operation });
    const parameters = JSON.parse(JSON.stringify({ operationId: operation, destination, submissionPayload: payload,
      besaOperationProfileV2: intent })) as typeof f.input.request.parameters;
    f.policy.rules[0].tools = [tool];
    f.policy.rules[0].operations = [operation];
    f.policy.rules[0].resources = [resource];
    f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
    f.input.request.parameters = parameters;
    f.input.request.action = { ...f.input.request.action, tool, operation, resource,
      requestHash: hashRequest(parameters), constraints: copy(parameters) };
    f.input.request.policy.hash = hashActionPolicy(f.policy);
    f.input.authority = f.signAuthority({ audience: destination, tools: [tool], operations: [operation], resources: [resource] });

    let handlerCalls = 0;
    const execute = withOperationProfileAdmissionV2(f.runtime, {
      profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
      validatePayload: (_schema, value) => (value as { fixture?: unknown }).fixture === `synthetic:${operation}`,
      verifyEvidence: (items, requirements) => items.length === 1 && requirements.length === 1 &&
        items[0].reference === `authorization:${operation}`,
    }, () => { handlerCalls++; return operation; });
    assert.throws(() => withOperationProfileAdmissionV2(f.runtime, {
      profiles: [pin], strictActionTypes: [indexed.syntheticProfile.actionType],
      profileTrustStore: f.admissionConfig.authorityTrustStore,
    }, () => { handlerCalls++; return operation; }), /conflicts with a strict profile/,
    `${operation}: custom profile must not shadow a receiver-declared strict action`);
    assert.equal(await execute(f.input).then((result) => result.result), operation, operation);
    assert.equal(handlerCalls, 1, `${operation}: authorized call`);

    const changedPayload = copy(f.input);
    changedPayload.request.parameters.submissionPayload = { fixture: "substituted" };
    await assert.rejects(execute(changedPayload), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID");
    const changedDigest = copy(f.input);
    (changedDigest.request.parameters.besaOperationProfileV2 as unknown as { profileDigest: string }).profileDigest = "f".repeat(64);
    await assert.rejects(execute(changedDigest), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID");
    const changedVersion = copy(f.input);
    (changedVersion.request.parameters.besaOperationProfileV2 as unknown as { profileVersion: string }).profileVersion = "0.9.0";
    await assert.rejects(execute(changedVersion), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID");
    const changedReceiverPin = copy(f.input);
    (changedReceiverPin.request.parameters.besaOperationProfileV2 as unknown as { receiverConfigDigest: string })
      .receiverConfigDigest = "e".repeat(64);
    await assert.rejects(execute(changedReceiverPin), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID");
    for (const [field, replacement] of [["entityReference", "entity:substituted"],
      ["destination", "receiver:substituted"], ["jurisdiction", "US"]] as const) {
      const changed = copy(f.input);
      (changed.request.parameters.besaOperationProfileV2 as unknown as Record<string, unknown>)[field] = replacement;
      await assert.rejects(execute(changed), (error: unknown) =>
        error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID",
      `${operation}: ${field} substitution`);
    }
    const substitutedProfile = copy(f.input);
    (substitutedProfile.request.parameters.besaOperationProfileV2 as unknown as { profileId: string }).profileId =
      "urn:example.org:besa:operation/untrusted-profile";
    await assert.rejects(execute(substitutedProfile), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_UNKNOWN");
    const substitutedEvidence = copy(f.input);
    (substitutedEvidence.request.parameters.besaOperationProfileV2 as unknown as {
      evidence: Array<{ issuerId: string }>;
    }).evidence[0].issuerId = "issuer:untrusted";
    await assert.rejects(execute(substitutedEvidence), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_EVIDENCE_REQUIRED");
    assert.equal(handlerCalls, 1, `${operation}: mutation must not invoke handler`);

    const freshReplayRuntime = { ...f.runtime, replayStore: new InMemoryReplayStore() };
    const rejectEvidenceWithFreshReplay = withOperationProfileAdmissionV2(freshReplayRuntime, {
      profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
      validatePayload: () => true, verifyEvidence: () => false,
    }, () => { handlerCalls++; return operation; });
    await assert.rejects(rejectEvidenceWithFreshReplay(f.input), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_EVIDENCE_UNVERIFIED");
    assert.equal(handlerCalls, 1, `${operation}: unverified evidence must not invoke handler`);

    const missingPayloadValidator = withOperationProfileAdmissionV2({ ...f.runtime, replayStore: new InMemoryReplayStore() }, {
      profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
      verifyEvidence: () => true,
    }, () => { handlerCalls++; return operation; });
    await assert.rejects(missingPayloadValidator(f.input), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_PAYLOAD_SCHEMA_REJECTED");
    assert.equal(handlerCalls, 1, `${operation}: unavailable schema validation must not invoke handler`);
  }
});

test("custom operation profiles cannot shadow any built-in strict regulatory submission action", () => {
  const f = fixture();
  assert.ok(STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2.length >= 15);
  for (const [index, actionType] of STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2.entries()) {
    const profile = createOperationProfileV2({
      artifactVersion: 2,
      profileId: `urn:thirdparty.example:profiles/strict-fallback-${index}`,
      profileVersion: "1.0.0",
      actionType,
      payloadParameter: "payload",
      requiredAttributes: [],
      requiredEvidenceKinds: [],
    }, "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
    assert.throws(() => withOperationProfileAdmissionV2(f.runtime, {
      profiles: [{ profile, tenantId: "tenant:synthetic", entityReference: "entity:synthetic",
        destination: "receiver:synthetic", jurisdiction: "EU" }],
      strictActionTypes: [],
      profileTrustStore: f.admissionConfig.authorityTrustStore,
    }, () => "must not run"), /conflicts with a strict profile/, actionType);
  }
});

test("operation profile identifiers reject trailing line terminators exactly", () => {
  const f = fixture();
  const base = {
    artifactVersion: 2 as const,
    profileId: "urn:thirdparty.example:profiles/test",
    profileVersion: "1.0.0",
    actionType: "test.submit",
    payloadParameter: "payload",
    requiredAttributes: ["entity"],
    requiredEvidenceKinds: [],
  };
  assert.throws(() => createOperationProfileV2({ ...base, profileId: base.profileId + "\n" },
    "profile-publisher:test", f.normalizer, BEFORE, EXPIRY), /definition is invalid/);
  assert.throws(() => createOperationProfileV2({ ...base, actionType: base.actionType + "\n" },
    "profile-publisher:test", f.normalizer, BEFORE, EXPIRY), /definition is invalid/);
  assert.throws(() => createOperationProfileV2({ ...base, payloadParameter: base.payloadParameter + "\n" },
    "profile-publisher:test", f.normalizer, BEFORE, EXPIRY), /definition is invalid/);
  assert.throws(() => createOperationProfileV2({ ...base, requiredAttributes: ["entity\n"] },
    "profile-publisher:test", f.normalizer, BEFORE, EXPIRY), /definition is invalid/);
});

test("ICS2 maritime multiple-filing profile binds receiver-trusted authority and arrangement evidence", async () => {
  const f = fixture();
  const tool = "ics2.maritime.ens";
  const operation = "submit";
  const destination = "receiver:ics2-maritime-test";
  const tenantId = "tenant:carrier-test";
  f.input.request.audience = destination;
  f.admissionConfig.audience = destination;
  f.runtime.audience = destination;
  f.input.request.context = { ...f.input.request.context, tenantId };
  f.input.request.action.contextHash = hashRequest(f.input.request.context);
  const payload = { version: 1 as const, transportMode: "maritime" as const, filingMode: "partial" as const,
    filingLevel: "house" as const, ensReference: "ens:synthetic-01",
    transportContractReference: "transport-contract:synthetic-01", consignmentReference: "consignment:synthetic-01",
    carrierEori: "DE123456789012345", filerEori: "DE987654321098765", nextFilerEori: "FR123456789012345",
    declarationPayload: { synthetic: true }, declarationPayloadDigest: hashRequest({ synthetic: true }) };
  const profile = createOperationProfileV2(createIcs2MaritimeProfileDefinitionV2(
    "urn:besa.example:custom:ics2-maritime-multiple-filing", "issuer:operator-authorization-test",
    "issuer:contract-registry-test"), "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
  const pin = { profile, tenantId, entityReference: payload.filerEori, destination, jurisdiction: "EU" };
  const evidence = [
    { kind: "ens-filing-authority", issuerId: "issuer:operator-authorization-test", reference: payload.filerEori, digest: "a".repeat(64) },
    { kind: "multiple-filing-arrangement", issuerId: "issuer:contract-registry-test", reference: payload.transportContractReference, digest: "b".repeat(64) },
  ];
  const attributes = { ensReference: payload.ensReference, transportContractReference: payload.transportContractReference,
    consignmentReference: payload.consignmentReference, carrierEori: payload.carrierEori, filerEori: payload.filerEori,
    filingMode: payload.filingMode, filingLevel: payload.filingLevel, nextFilerEori: payload.nextFilerEori };
  const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
  const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
    typeof f.input.request.parameters;
  const resource = `ens:${payload.ensReference}`;
  f.policy.rules[0].tools = [tool];
  f.policy.rules[0].operations = [operation];
  f.policy.rules[0].resources = [resource];
  f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
  f.input.request.parameters = parameters;
  f.input.request.action = { ...f.input.request.action, tool, operation, resource,
    requestHash: hashRequest(parameters), constraints: copy(parameters) };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  f.input.authority = f.signAuthority({ audience: destination, tools: [tool], operations: [operation], resources: [resource] });

  let handlerCalls = 0;
  const receiver = withOperationProfileAdmissionV2(f.runtime, {
    profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: (items, requirements, input) => items.length === 2 && requirements.length === 2 &&
      items.every((item) => requirements.some((requirement) => requirement.kind === item.kind &&
        requirement.trustedIssuerIds.includes(item.issuerId)) ||
        (item.kind === "multiple-filing-arrangement" && item.issuerId === "issuer:contract-registry-test")) &&
      input.request.action.principalId === f.claims.principalId && input.request.action.agentId === f.claims.agentId,
    validateOperation: validateIcs2MaritimeEnsV2,
  }, () => { handlerCalls++; return "submitted"; });
  assert.equal((await receiver(f.input)).result, "submitted");
  assert.equal(handlerCalls, 1);
  const substitutedEvidence = copy(f.input);
  const substitutedIntent = substitutedEvidence.request.parameters.besaOperationProfileV2 as
    { evidence: Array<{ kind: string; reference: string }> };
  substitutedIntent.evidence[0]!.reference = "DE000000000000000";
  assert.equal(validateIcs2MaritimeEnsV2(profile, payload,
    substitutedIntent as unknown as Parameters<typeof validateIcs2MaritimeEnsV2>[2], f.input), false,
  "filing authority evidence must bind the filer EORI");
  substitutedIntent.evidence[1]!.reference = "transport-contract:other";
  assert.equal(validateIcs2MaritimeEnsV2(profile, payload,
    substitutedIntent as unknown as Parameters<typeof validateIcs2MaritimeEnsV2>[2], f.input), false,
  "multiple-filing evidence must bind the transport contract");

  const changedConsignment = copy(f.input);
  (changedConsignment.request.parameters.submissionPayload as Record<string, unknown>).consignmentReference = "consignment:other";
  await assert.rejects(receiver(changedConsignment), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_BINDING_INVALID");
  const substitutedArrangement = copy(f.input);
  ((substitutedArrangement.request.parameters.besaOperationProfileV2 as unknown as { evidence: Array<{ reference: string }> })
    .evidence[1]).reference = "arrangement:untrusted";
  await assert.rejects(receiver(substitutedArrangement));
  const omittedArrangement = copy(f.input);
  ((omittedArrangement.request.parameters.besaOperationProfileV2 as unknown as { evidence: Array<{ kind: string }> })
    .evidence[1]).kind = "other-evidence";
  await assert.rejects(receiver(omittedArrangement));
  assert.equal(handlerCalls, 1, "mutated or substituted submissions must not reach the protected handler");
});

test("NCTS transit profile validates intent and cannot shadow the strict submission action", async () => {
  const f = fixture();
  const tool = "ncts.transit";
  const operation = "submit";
  const destination = "receiver:ncts-test";
  const tenantId = "tenant:transit-test";
  const entity = "EORI:TEST-HOLDER";
  f.input.request.audience = destination;
  f.admissionConfig.audience = destination;
  f.runtime.audience = destination;
  f.input.request.context = { ...f.input.request.context, tenantId };
  f.input.request.action.contextHash = hashRequest(f.input.request.context);
  const payload = {
    messageType: "IE015", phase: "NCTS-P5", procedureCode: "T1",
    declarationReference: "DECLARATION:TEST-001", holderReference: entity,
    declarantReference: "EORI:TEST-AGENT", departureOfficeReference: "DE123456",
    destinationOfficeReference: "FR123456", guaranteeReference: "GRN:TEST-001",
    declarationPayload: { synthetic: true, goodsItemCount: 1 },
    declarationPayloadDigest: hashRequest({ synthetic: true, goodsItemCount: 1 }),
  };
  const profile = createOperationProfileV2(createNctsTransitProfileDefinitionV2(
    "urn:transit.example:profiles/ncts-submit",
    "issuer:guarantee-test", "issuer:filing-authority-test"), "profile-publisher:synthetic", f.normalizer,
  BEFORE, EXPIRY);
  const pin = { profile, tenantId, entityReference: entity, destination, jurisdiction: "EU" };
  const evidence = [
    { kind: "transit-guarantee-coverage", issuerId: "issuer:guarantee-test",
      reference: payload.guaranteeReference, digest: "a".repeat(64) },
    { kind: "transit-filing-authority", issuerId: "issuer:filing-authority-test",
      reference: payload.declarantReference, digest: "b".repeat(64) },
  ];
  const attributes = {
    declarationReference: payload.declarationReference, procedureCode: payload.procedureCode,
    holderReference: payload.holderReference, declarantReference: payload.declarantReference,
    departureOfficeReference: payload.departureOfficeReference,
    destinationOfficeReference: payload.destinationOfficeReference,
    guaranteeReference: payload.guaranteeReference,
  };
  const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
  const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
    typeof f.input.request.parameters;
  const resource = `transit-declaration:${payload.declarationReference}`;
  f.policy.rules[0].tools = [tool];
  f.policy.rules[0].operations = [operation];
  f.policy.rules[0].resources = [resource];
  f.policy.delegationRequired = true;
  f.policy.rules[0].allowedScopes = ["transit:submit"];
  f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
  f.input.request.parameters = parameters;
  f.input.request.action = { ...f.input.request.action, tool, operation, resource,
    requestHash: hashRequest(parameters), scopes: ["transit:submit"], constraints: copy(parameters) };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  const principalKey = generateKeyPair();
  const agentKey = generateKeyPair();
  const delegationTrust = addTrustAnchor(emptyTrustStore(), principalKey.publicKeyDer, BEFORE);
  const delegation = createDelegation({
    issuerId: f.claims.principalId, subjectId: f.claims.agentId, subjectPublicKey: agentKey.publicKeyDer,
    allowedOperations: [operation], allowedResources: [resource], scopes: ["transit:submit"],
    constraints: { exact: {}, maximums: {} }, issuedAt: BEFORE, notBefore: BEFORE,
    expiresAt: EXPIRY, parentDelegationHash: null,
  }, principalKey);
  f.input.delegationChain = [delegation];
  f.input.authority = normalizeDelegationAuthority([delegation], f.input.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  f.runtime.delegationTrustStore = delegationTrust;
  f.admissionConfig.delegationTrustStore = delegationTrust;
  assert.equal(validateNctsTransitSubmissionV2(profile, payload, intent, f.input), true);
  assert.equal(validateNctsTransitSubmissionV2(profile, payload, { ...intent, evidence: [
    { ...evidence[0]!, reference: "GRN:OTHER" }, evidence[1]!,
  ] }, f.input), false, "guarantee coverage evidence must bind the declared guarantee");
  assert.equal(validateNctsTransitSubmissionV2(profile, payload, { ...intent, evidence: [
    evidence[0]!, { ...evidence[1]!, reference: "EORI:OTHER-AGENT" },
  ] }, f.input), false, "filing authority evidence must bind the declared declarant");
  assert.equal(validateNctsTransitSubmissionV2(profile, payload, { ...intent, entityReference: "EORI:OTHER" }, f.input), false,
    "the pinned receiver entity must be the NCTS holder");

  let handlerCalls = 0;
  const malformedPayload = { ...payload, departureOfficeReference: "invalid" };
  const malformedIntent = createOperationProfileIntentV2(pin, malformedPayload, evidence, attributes);
  assert.equal(validateNctsTransitSubmissionV2(profile, malformedPayload, malformedIntent, f.input), false);
  assert.throws(() => withOperationProfileAdmissionV2(f.runtime, {
    profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: () => true,
    validateOperation: validateNctsTransitSubmissionV2,
  }, () => { handlerCalls++; return "must-not-run"; }), /conflicts with a strict profile/);
  assert.equal(handlerCalls, 0, "the generic custom-profile path must not shadow the strict NCTS action");
});

test("NCTS P6 amendment and invalidation require fresh receiver-trusted pre-release state", async () => {
  for (const action of ["amend", "invalidate"] as const) {
    const f = fixture();
    const messageType = action === "amend" ? "IE013" : "IE014";
    const actionType = action === "amend" ? "ncts.transit.amend" : "ncts.transit.invalidate";
    const operation = action;
    const tool = "ncts.transit";
    const mrn = `MRN:${action}:SYNTHETIC`;
    const holderReference = "EORI:TEST-HOLDER";
    const departureOfficeReference = "IE123456";
    const declarationDigest = "d".repeat(64);
    const mutationPayload: JsonObject = action === "amend"
      ? { changedData: { grossMass: 120 } }
      : { reasonCode: "TEST_CANCEL" };
    const mutationPayloadDigest = hashRequest(mutationPayload);
    const stateAttestation = { version: 1 as const, mrn, holderReference, departureOfficeReference,
      status: "ACCEPTED_NOT_RELEASED" as const, controlNotified: false as const,
      observedAt: new Date(NOW.getTime() - 1_000).toISOString(), declarationDigest };
    const stateAttestationDigest = hashRequest(stateAttestation);
    const payload = { version: 1 as const, messageType, phase: "NCTS-P6" as const, mrn, holderReference,
      departureOfficeReference, declarationDigest, mutationPayload, mutationPayloadDigest, stateAttestation };
    const destination = `receiver:ncts-lifecycle-${action}`;
    const tenantId = `tenant:ncts-lifecycle-${action}`;
    f.input.request.audience = destination;
    f.admissionConfig.audience = destination;
    f.runtime.audience = destination;
    f.input.request.context = { ...f.input.request.context, tenantId };
    f.input.request.action.contextHash = hashRequest(f.input.request.context);
    const profile = createOperationProfileV2(createNctsTransitLifecycleProfileDefinitionV2(
      `urn:transit.example:profiles/ncts-${action}`, action, "issuer:state-test", "issuer:filing-authority-test"),
    "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
    const pin = { profile, tenantId, entityReference: holderReference, destination, jurisdiction: "IE" };
    const authorizationDigest = hashRequest({ actionType, mrn, holderReference, declarationDigest, mutationPayloadDigest });
    const evidence = [
      { kind: "transit-active-declaration-state", issuerId: "issuer:state-test", reference: mrn,
        digest: stateAttestationDigest },
      { kind: "transit-lifecycle-authority", issuerId: "issuer:filing-authority-test", reference: mrn,
        digest: authorizationDigest },
    ];
    const attributes = { messageType, mrn, holderReference, departureOfficeReference, declarationDigest,
      mutationPayloadDigest, observedAt: stateAttestation.observedAt, stateAttestationDigest };
    const parameters = { submissionPayload: payload,
      besaOperationProfileV2: { ...createOperationProfileIntentV2(pin, payload, evidence, attributes) } } as unknown as JsonObject;
    const resource = `transit-declaration:${mrn}`;
    f.policy.rules[0].tools = [tool];
    f.policy.rules[0].operations = [operation];
    f.policy.rules[0].resources = [resource];
    f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
    f.input.request.parameters = parameters;
    f.input.request.action = { ...f.input.request.action, tool, operation, resource,
      requestHash: hashRequest(parameters), constraints: copy(parameters) };
    f.input.request.policy.hash = hashActionPolicy(f.policy);
    f.input.authority = f.signAuthority({ audience: destination, tools: [tool], operations: [operation], resources: [resource] });
    let handlerCalls = 0;
    const receiver: OperationProfileReceiverConfigV2 = { profiles: [pin], strictActionTypes: [],
      profileTrustStore: f.admissionConfig.authorityTrustStore,
      verifyEvidence: (items, requirements) => items.length === requirements.length && requirements.every((requirement) =>
        items.some((item) => item.kind === requirement.kind && requirement.trustedIssuerIds.includes(item.issuerId))),
    };
    const execute = withNctsTransitLifecycleAdmissionV2(f.runtime, receiver, action, () => {
      handlerCalls++;
      return messageType;
    });
    assert.equal((await execute(f.input)).result, messageType);
    assert.equal(handlerCalls, 1, `${messageType}: exact lifecycle request invokes once`);

    const blockedState = { ...stateAttestation, controlNotified: true as const };
    const blockedPayload = { ...payload, stateAttestation: blockedState };
    const blockedStateDigest = hashRequest(blockedState);
    const blockedEvidence = [
      { ...evidence[0]!, digest: blockedStateDigest },
      evidence[1]!,
    ];
    const blockedAttributes = { ...attributes, stateAttestationDigest: blockedStateDigest };
    const blockedParameters = { submissionPayload: blockedPayload,
      besaOperationProfileV2: { ...createOperationProfileIntentV2(pin, blockedPayload, blockedEvidence, blockedAttributes) } } as unknown as JsonObject;
    f.input.request.parameters = blockedParameters;
    f.input.request.action = { ...f.input.request.action, requestHash: hashRequest(blockedParameters),
      constraints: copy(blockedParameters) };
    f.policy.rules[0].constraints = { exact: blockedParameters, maximums: {} };
    f.input.request.policy.hash = hashActionPolicy(f.policy);
    const rejected = withNctsTransitLifecycleAdmissionV2(f.runtime, receiver, action, () => {
      handlerCalls++;
      return "must-not-run";
    });
    await assert.rejects(rejected(f.input), "a control-notified transit declaration cannot pass the local lifecycle gate");
    assert.equal(handlerCalls, 1, `${messageType}: rejected lifecycle request invokes no additional handler`);
  }
});

test("FF-ICE filed plan requires receiver-pinned FIXM schema validation before handler execution", async () => {
  const f = fixture();
  const tool = "ffice.flightplan";
  const operation = "submit";
  const destination = "receiver:ffice-test";
  const tenantId = "tenant:aviation-test";
  const operator = "operator:synthetic";
  f.input.request.audience = destination;
  f.admissionConfig.audience = destination;
  f.runtime.audience = destination;
  f.input.request.context = { ...f.input.request.context, tenantId };
  f.input.request.action.contextHash = hashRequest(f.input.request.context);
  const xmlPayload = "<synthetic-fixm/>";
  const payload = { version: 1 as const, messageType: "FILED_FLIGHT_PLAN" as const,
    flightId: "123e4567-e89b-42d3-a456-426614174000", operatorReference: operator,
    messageIdentifier: "message:synthetic-01", xmlPayload, xmlPayloadSha256: hashFficeXmlPayloadV2(xmlPayload) };
  const profile = createOperationProfileV2(createFficeFiledFlightPlanProfileDefinitionV2(
    "urn:operator.test:profiles/ffice-filed-plan", "issuer:ffice-authority-test"),
  "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
  const pin = { profile, tenantId, entityReference: operator, destination, jurisdiction: "GLOBAL" };
  const evidence = [{ kind: "ffice-filing-authority", issuerId: "issuer:ffice-authority-test",
    reference: operator, digest: "a".repeat(64) }];
  const attributes = { flightId: payload.flightId, operatorReference: operator,
    messageIdentifier: payload.messageIdentifier, messageType: payload.messageType };
  const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
  const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
    typeof f.input.request.parameters;
  const resource = `flight-plan:${payload.flightId}`;
  f.policy.rules[0].tools = [tool];
  f.policy.rules[0].operations = [operation];
  f.policy.rules[0].resources = [resource];
  f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
  f.input.request.parameters = parameters;
  f.input.request.action = { ...f.input.request.action, tool, operation, resource,
    requestHash: hashRequest(parameters), constraints: copy(parameters) };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  f.input.authority = f.signAuthority({ audience: destination, tools: [tool], operations: [operation], resources: [resource] });

  let handlerCalls = 0;
  const receiver = (schemaValid: boolean) => withOperationProfileAdmissionV2(
    { ...f.runtime, replayStore: new InMemoryReplayStore() }, {
      profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
      verifyEvidence: (items, requirements, input) => items.length === 1 && requirements.length === 1 &&
        items[0].issuerId === requirements[0].trustedIssuerIds[0] &&
        input.request.action.principalId === f.claims.principalId && input.request.action.agentId === f.claims.agentId,
      validatePayload: (schema, inputPayload) => schema.schemaId === "FIXM-FFICE-FiledFlightPlan" &&
        schema.version === "4.3.0" && schema.sha256 === profile.payloadSchema?.sha256 &&
        schemaValid && hashRequest(inputPayload) === hashRequest(payload),
      validateOperation: validateFficeFiledFlightPlanV2,
    }, () => { handlerCalls++; return "admitted"; });

  assert.equal(validateFficeFiledFlightPlanV2(profile, payload, intent, f.input), true);
  assert.equal(validateFficeFiledFlightPlanV2(profile, payload, { ...intent, evidence: [
    { ...evidence[0]!, reference: "operator:other" },
  ] }, f.input), false, "filing authority evidence must bind the operator");
  assert.equal((await receiver(true)(f.input)).result, "admitted");
  assert.equal(handlerCalls, 1);
  await assert.rejects(receiver(false)(f.input), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_PAYLOAD_SCHEMA_REJECTED");
  assert.equal(handlerCalls, 1, "a failed official-schema callback must not invoke the protected handler");
  const mutated = copy(f.input);
  (mutated.request.parameters.submissionPayload as Record<string, unknown>).flightId =
    "123e4567-e89b-42d3-a456-426614174001";
  await assert.rejects(receiver(true)(mutated));
  assert.equal(handlerCalls, 1, "a substituted flight identifier must not invoke the protected handler");
});

test("FF-ICE update and cancellation actions bind trusted active-plan state and fail closed", async () => {
  for (const messageType of ["FLIGHT_PLAN_UPDATE", "FLIGHT_CANCELLATION"] as const) {
    const f = fixture();
    const update = messageType === "FLIGHT_PLAN_UPDATE";
    const operation = update ? "update" : "cancel";
    const schemaId = update ? "FIXM-FFICE-FlightPlanUpdate" : "FIXM-FFICE-FlightCancellation";
    const destination = "receiver:ffice-lifecycle-test";
    const tenantId = "tenant:aviation-test";
    const operator = "operator:synthetic";
    const flightId = "123e4567-e89b-42d3-a456-426614174000";
    f.input.request.audience = destination;
    f.admissionConfig.audience = destination;
    f.runtime.audience = destination;
    f.input.request.context = { ...f.input.request.context, tenantId };
    f.input.request.action.contextHash = hashRequest(f.input.request.context);
    const xmlPayload = `<synthetic>${messageType}</synthetic>`;
    const payload = {
      version: 1 as const, messageType, flightId, operatorReference: operator, messageIdentifier: "message:new",
      activePlanMessageIdentifier: "message:current", activePlanVersion: 4,
      ...(update ? { operatorFlightPlanVersion: 5 } : {}), xmlPayload,
      xmlPayloadSha256: hashFficeXmlPayloadV2(xmlPayload),
    };
    const definition = update
      ? createFficeFlightPlanUpdateProfileDefinitionV2("urn:operator.test:profiles/ffice-update",
        "issuer:ffice-authority-test", "issuer:active-plan-test")
      : createFficeFlightPlanCancellationProfileDefinitionV2("urn:operator.test:profiles/ffice-cancel",
        "issuer:ffice-authority-test", "issuer:active-plan-test");
    const profile = createOperationProfileV2(definition, "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
    const pin = { profile, tenantId, entityReference: operator, destination, jurisdiction: "GLOBAL" };
    const evidence = [
      { kind: "ffice-filing-authority", issuerId: "issuer:ffice-authority-test", reference: operator, digest: "a".repeat(64) },
      { kind: "ffice-active-plan", issuerId: "issuer:active-plan-test", reference: payload.activePlanMessageIdentifier, digest: "b".repeat(64) },
    ];
    const attributes = {
      flightId, operatorReference: operator, messageIdentifier: payload.messageIdentifier,
      activePlanMessageIdentifier: payload.activePlanMessageIdentifier, activePlanVersion: "4", messageType,
      ...(update ? { operatorFlightPlanVersion: "5" } : {}),
    };
    const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
    const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
      typeof f.input.request.parameters;
    const resource = `flight-plan:${flightId}`;
    f.policy.rules[0].tools = ["ffice.flightplan"];
    f.policy.rules[0].operations = [operation];
    f.policy.rules[0].resources = [resource];
    f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
    f.input.request.parameters = parameters;
    f.input.request.action = { ...f.input.request.action, tool: "ffice.flightplan", operation, resource,
      requestHash: hashRequest(parameters), constraints: copy(parameters) };
    f.input.request.policy.hash = hashActionPolicy(f.policy);
    f.input.authority = f.signAuthority({ audience: destination, tools: ["ffice.flightplan"], operations: [operation], resources: [resource] });
    let handlerCalls = 0;
    const validateOperation = update ? validateFficeFlightPlanUpdateV2 : validateFficeFlightPlanCancellationV2;
    const receiver = (schemaValid: boolean) => withOperationProfileAdmissionV2(
      { ...f.runtime, replayStore: new InMemoryReplayStore() }, {
        profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
        verifyEvidence: (items, requirements, input) => items.length === 2 && requirements.length === 2 &&
          requirements.every((requirement) => items.some((item) => item.kind === requirement.kind &&
            item.issuerId === requirement.trustedIssuerIds[0])) &&
          input.request.action.principalId === f.claims.principalId && input.request.action.agentId === f.claims.agentId,
        validatePayload: (schema) => schema.schemaId === schemaId && schema.version === "4.3.0" &&
          schema.sha256 === profile.payloadSchema?.sha256 && schemaValid,
        validateOperation,
      }, () => { handlerCalls++; return "admitted"; });

    assert.equal(validateOperation(profile, payload, intent, f.input), true);
    assert.equal(validateOperation(profile, payload, { ...intent, evidence: [
      { ...evidence[0]!, reference: "operator:other" }, evidence[1]!,
    ] }, f.input), false, `${messageType}: filing authority evidence must bind the operator`);
    assert.equal((await receiver(true)(f.input)).result, "admitted", messageType);
    assert.equal(handlerCalls, 1);
    await assert.rejects(receiver(false)(f.input));
    assert.equal(handlerCalls, 1, `${messageType}: missing official-schema validation must not call the protected handler`);
    const mutated = copy(f.input);
    if (update) (mutated.request.parameters.submissionPayload as Record<string, unknown>).operatorFlightPlanVersion = 7;
    else (mutated.request.parameters.submissionPayload as Record<string, unknown>).messageType = "FLIGHT_PLAN_UPDATE";
    await assert.rejects(receiver(true)(mutated));
    assert.equal(handlerCalls, 1, `${messageType}: mutated lifecycle payload must not call the protected handler`);
  }
});

test("EudraVigilance ICSR admission pins the sender, report and official schema callback", async () => {
  const f = fixture();
  const destination = "receiver:eudravigilance-test";
  const tenantId = "tenant:pharmacovigilance-test";
  const sender = "sender:synthetic";
  f.input.request.audience = destination;
  f.admissionConfig.audience = destination;
  f.runtime.audience = destination;
  f.input.request.context = { ...f.input.request.context, tenantId };
  f.input.request.action.contextHash = hashRequest(f.input.request.context);
  const xmlPayload = "<synthetic-e2b/>";
  const payload = { version: 1 as const, messageIdentifier: "message:synthetic-01", caseReference: "EU-test-0001",
    xmlPayload, xmlPayloadSha256: hashEudravigilanceXmlV2(xmlPayload) };
  const profile = createOperationProfileV2(createEudravigilanceIcsrProfileDefinitionV2(
    "urn:operator.test:profiles/eudravigilance-icsr", "issuer:ev-sender-test"),
  "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
  const pin = { profile, tenantId, entityReference: sender, destination, jurisdiction: "EEA" };
  const evidence = [{ kind: "eudravigilance-sender-authority", issuerId: "issuer:ev-sender-test",
    reference: sender, digest: "d".repeat(64) }];
  const attributes = { messageIdentifier: payload.messageIdentifier, caseReference: payload.caseReference,
    senderOrganization: sender };
  const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
  const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
    typeof f.input.request.parameters;
  const resource = `icsr:${payload.caseReference}`;
  f.policy.rules[0].tools = ["eudravigilance.icsr"];
  f.policy.rules[0].operations = ["submit"];
  f.policy.rules[0].resources = [resource];
  f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
  f.input.request.parameters = parameters;
  f.input.request.action = { ...f.input.request.action, tool: "eudravigilance.icsr", operation: "submit", resource,
    requestHash: hashRequest(parameters), constraints: copy(parameters) };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  f.input.authority = f.signAuthority({ audience: destination, tools: ["eudravigilance.icsr"],
    operations: ["submit"], resources: [resource] });
  let handlerCalls = 0;
  const receiver = (schemaValid: boolean) => withOperationProfileAdmissionV2(
    { ...f.runtime, replayStore: new InMemoryReplayStore() }, {
      profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
      verifyEvidence: (items, requirements, input) => items.length === 1 && requirements.length === 1 &&
        items[0].issuerId === requirements[0].trustedIssuerIds[0] &&
        input.request.action.principalId === f.claims.principalId && input.request.action.agentId === f.claims.agentId,
      validatePayload: (schema, inputPayload) => schema.schemaId === "ICH-E2B-R3-ICSR" &&
        schema.version === "1.11" && schema.sha256 === profile.payloadSchema?.sha256 && schemaValid &&
        hashRequest(inputPayload) === hashRequest(payload),
      validateOperation: validateEudravigilanceIcsrSubmissionV2,
    }, () => { handlerCalls++; return "submitted"; });
  assert.equal(validateEudravigilanceIcsrSubmissionV2(profile, payload, intent, f.input), true);
  const substitutedSenderEvidence = createOperationProfileIntentV2(pin, payload, [{ ...evidence[0]!,
    reference: "sender:other" }], attributes);
  assert.equal(validateEudravigilanceIcsrSubmissionV2(profile, payload, substitutedSenderEvidence, f.input), false,
    "sender authority evidence must be bound to the reporting organization");
  assert.equal((await receiver(true)(f.input)).result, "submitted");
  assert.equal(handlerCalls, 1);
  await assert.rejects(receiver(false)(f.input), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_PAYLOAD_SCHEMA_REJECTED");
  assert.equal(handlerCalls, 1, "schema rejection must not invoke the protected handler");
  const mutated = copy(f.input);
  (mutated.request.parameters.submissionPayload as Record<string, unknown>).caseReference = "EU-test-other";
  await assert.rejects(receiver(true)(mutated));
  assert.equal(handlerCalls, 1, "case-reference substitution must not invoke the protected handler");
});

test("DSA statement-of-reasons submission is bound to the exact delegated platform decision", async () => {
  const f = fixture();
  const tool = "dsa.statement-reasons";
  const operation = "submit";
  const destination = "receiver:dsa-submission-test";
  const tenantId = "tenant:platform-test";
  const entity = "platform:synthetic";
  f.input.request.audience = destination;
  f.admissionConfig.audience = destination;
  f.runtime.audience = destination;
  f.input.request.context = { ...f.input.request.context, tenantId };
  f.input.request.action.contextHash = hashRequest(f.input.request.context);
  const payload = {
    version: 1, platformReference: entity, decisionReference: "decision:synthetic-01",
    affectedContentReference: "content:pseudonymous-01", restriction: "content-removal",
    contentStatus: "terms-of-service", factsAndCircumstances: "Synthetic explanation for testing.",
    basisReference: "terms:section-4", automatedMeansUsed: false, territorialScope: ["DE"],
    duration: null, redressChannels: ["internal-complaint", "judicial-redress"],
  };
  const profile = createOperationProfileV2(createDsaStatementReasonsProfileDefinitionV2(
    "urn:platform.example:profiles/dsa-statement-reasons", "issuer:platform-authority-test",
    "issuer:decision-record-test"), "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
  const pin = { profile, tenantId, entityReference: entity, destination, jurisdiction: "EU" };
  const evidence = [
    { kind: "platform-submission-authority", issuerId: "issuer:platform-authority-test",
      reference: entity, digest: "a".repeat(64) },
    { kind: "moderation-decision-reference", issuerId: "issuer:decision-record-test",
      reference: payload.decisionReference, digest: "b".repeat(64) },
  ];
  const attributes = { platformReference: entity, decisionReference: payload.decisionReference,
    affectedContentReference: payload.affectedContentReference,
    reasonDigest: hashDsaReasonTextV2(payload.factsAndCircumstances) };
  const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
  const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
    typeof f.input.request.parameters;
  const resource = `moderation-decision:${payload.decisionReference}`;
  f.policy.delegationRequired = true;
  f.policy.rules[0].tools = [tool];
  f.policy.rules[0].operations = [operation];
  f.policy.rules[0].resources = [resource];
  f.policy.rules[0].allowedScopes = ["moderation:statement:submit"];
  f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
  f.input.request.parameters = parameters;
  f.input.request.action = { ...f.input.request.action, tool, operation, resource,
    requestHash: hashRequest(parameters), scopes: ["moderation:statement:submit"], constraints: copy(parameters) };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  const principalKey = generateKeyPair();
  const agentKey = generateKeyPair();
  const delegationTrust = addTrustAnchor(emptyTrustStore(), principalKey.publicKeyDer, BEFORE);
  const delegation = createDelegation({
    issuerId: f.claims.principalId, subjectId: f.claims.agentId, subjectPublicKey: agentKey.publicKeyDer,
    allowedOperations: [operation], allowedResources: [resource], scopes: ["moderation:statement:submit"],
    constraints: { exact: {}, maximums: {} }, issuedAt: BEFORE, notBefore: BEFORE,
    expiresAt: EXPIRY, parentDelegationHash: null,
  }, principalKey);
  f.input.delegationChain = [delegation];
  f.input.authority = normalizeDelegationAuthority([delegation], f.input.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  f.runtime.delegationTrustStore = delegationTrust;
  f.admissionConfig.delegationTrustStore = delegationTrust;
  assert.equal(validateDsaStatementReasonsV2(profile, payload, intent, f.input), true);
  assert.equal(validateDsaStatementReasonsV2(profile, payload, { ...intent, evidence: evidence.map((item) =>
    item.kind === "platform-submission-authority" ? { ...item, reference: "platform:other" } : item) }, f.input), false,
  "platform submission authority evidence must bind the named platform");
  assert.equal(validateDsaStatementReasonsV2(profile, payload, { ...intent, entityReference: "platform:other" }, f.input), false,
    "the pinned receiver entity must be the platform named by the statement");

  let handlerCalls = 0;
  const receiver = withOperationProfileAdmissionV2(f.runtime, {
    profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: (items, requirements, input) => items.length === 2 && requirements.length === 2 &&
      items.every((item) => requirements.some((requirement) => requirement.kind === item.kind &&
        requirement.trustedIssuerIds.includes(item.issuerId))) &&
      input.delegationChain?.length === 1 && input.request.action.principalId === f.claims.principalId &&
      input.request.action.agentId === f.claims.agentId,
    validateOperation: validateDsaStatementReasonsV2,
  }, () => { handlerCalls++; return "recorded"; });
  assert.equal((await receiver(f.input)).result, "recorded");
  assert.equal(handlerCalls, 1);

  const invalidPayload = { ...payload, automatedMeansUsed: "false" };
  const invalidIntent = createOperationProfileIntentV2(pin, invalidPayload, evidence, attributes);
  const invalidInput = copy(f.input);
  invalidInput.request.parameters.submissionPayload = invalidPayload;
  invalidInput.request.parameters.besaOperationProfileV2 = invalidIntent as unknown as
    typeof invalidInput.request.parameters.besaOperationProfileV2;
  const reject = withOperationProfileAdmissionV2({ ...f.runtime, replayStore: new InMemoryReplayStore() }, {
    profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: () => true, validateOperation: validateDsaStatementReasonsV2,
  }, () => { handlerCalls++; return "must-not-run"; });
  await assert.rejects(reject(invalidInput), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
  assert.equal(handlerCalls, 1, "invalid statement must not reach the protected handler");

  const substitutedEvidence = evidence.map((item) => item.kind === "moderation-decision-reference"
    ? { ...item, reference: "decision:other" } : item);
  const substitutedIntent = createOperationProfileIntentV2(pin, payload, substitutedEvidence, attributes);
  assert.equal(validateDsaStatementReasonsV2(profile, payload, substitutedIntent, f.input), false,
    "decision evidence must identify the exact platform decision");
  const substitutedInput = copy(f.input);
  substitutedInput.request.parameters.besaOperationProfileV2 = substitutedIntent as unknown as
    typeof substitutedInput.request.parameters.besaOperationProfileV2;
  substitutedInput.request.action.requestHash = hashRequest(substitutedInput.request.parameters);
  substitutedInput.request.action.constraints = copy(substitutedInput.request.parameters);
  f.policy.rules[0].constraints = { exact: substitutedInput.request.parameters, maximums: {} };
  substitutedInput.request.policy.hash = hashActionPolicy(f.policy);
  substitutedInput.authority = normalizeDelegationAuthority(substitutedInput.delegationChain!, substitutedInput.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  await assert.rejects(reject(substitutedInput), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
  assert.equal(handlerCalls, 1, "transplanted decision evidence must not reach the protected handler");

  const apiPayload = {
    decision_visibility: ["DECISION_VISIBILITY_CONTENT_REMOVED"],
    decision_ground: "DECISION_GROUND_INCOMPATIBLE_CONTENT",
    content_type: ["CONTENT_TYPE_TEXT"], category: "STATEMENT_CATEGORY_OTHER_VIOLATION_TC",
    incompatible_content_ground: "terms:section-4",
    incompatible_content_explanation: "Synthetic explanation for testing.",
    territorial_scope: ["DE"], content_date: "2025-01-02", application_date: "2025-01-03",
    decision_facts: "Synthetic facts for testing.", source_type: "SOURCE_VOLUNTARY",
    automated_detection: "No", automated_decision: "AUTOMATED_DECISION_NOT_AUTOMATED",
    puid: "synthetic_0001",
  };
  const apiProfile = createOperationProfileV2(createDsaTransparencyDatabaseProfileDefinitionV2(
    "urn:commission.europa.eu:profiles/dsa-transparency-db", "issuer:platform-authority-test",
    "issuer:decision-record-test", "issuer:privacy-review-test"), "profile-publisher:synthetic", f.normalizer,
    BEFORE, EXPIRY);
  const apiPin = { profile: apiProfile, tenantId, entityReference: entity, destination, jurisdiction: "EU" };
  const apiEvidence = [
    ...evidence,
    { kind: "statement-privacy-review", issuerId: "issuer:privacy-review-test",
      reference: "privacy-review:synthetic-01", digest: "c".repeat(64) },
  ];
  const apiAttributes = { platformReference: entity, decisionReference: payload.decisionReference, puid: apiPayload.puid };
  const apiIntent = createOperationProfileIntentV2(apiPin, apiPayload, apiEvidence, apiAttributes);
  const apiParameters = JSON.parse(JSON.stringify({ submissionPayload: apiPayload, besaOperationProfileV2: apiIntent })) as
    typeof f.input.request.parameters;
  f.input.request.parameters = apiParameters;
  f.input.request.action = { ...f.input.request.action, requestHash: hashRequest(apiParameters), constraints: copy(apiParameters) };
  f.policy.rules[0].constraints = { exact: apiParameters, maximums: {} };
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  f.input.authority = normalizeDelegationAuthority(f.input.delegationChain!, f.input.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  let apiHandlerCalls = 0;
  const apiReceiver = withOperationProfileAdmissionV2(f.runtime, {
    profiles: [apiPin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: (items, requirements, input) => items.length === 3 && requirements.length === 3 &&
      items.every((item) => requirements.some((requirement) => requirement.kind === item.kind &&
        requirement.trustedIssuerIds.includes(item.issuerId))) &&
      input.delegationChain?.length === 1 && input.request.action.principalId === f.claims.principalId &&
      input.request.action.agentId === f.claims.agentId,
    validateOperation: validateDsaTransparencyDatabaseSubmissionV2,
  }, () => { apiHandlerCalls++; return "submitted"; });
  assert.equal((await apiReceiver(f.input)).result, "submitted");
  assert.equal(apiHandlerCalls, 1, "validated, delegated API submission should reach the protected handler once");
  assert.equal(validateDsaTransparencyDatabaseSubmissionV2(apiProfile, apiPayload, { ...apiIntent, evidence: apiEvidence.map((item) =>
    item.kind === "platform-submission-authority" ? { ...item, reference: "platform:other" } : item) }, f.input), false,
  "Commission API platform authority evidence must bind the receiving platform");

  const substitutedApiEvidence = apiEvidence.map((item) => item.kind === "platform-submission-authority"
    ? { ...item, reference: "platform:other" } : item);
  const substitutedApiIntent = createOperationProfileIntentV2(apiPin, apiPayload, substitutedApiEvidence, apiAttributes);
  const substitutedApiInput = copy(f.input);
  substitutedApiInput.request.parameters.besaOperationProfileV2 = substitutedApiIntent as unknown as
    typeof substitutedApiInput.request.parameters.besaOperationProfileV2;
  substitutedApiInput.request.action.requestHash = hashRequest(substitutedApiInput.request.parameters);
  substitutedApiInput.request.action.constraints = copy(substitutedApiInput.request.parameters);
  f.policy.rules[0].constraints = { exact: substitutedApiInput.request.parameters, maximums: {} };
  substitutedApiInput.request.policy.hash = hashActionPolicy(f.policy);
  substitutedApiInput.authority = normalizeDelegationAuthority(f.input.delegationChain!, substitutedApiInput.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  const rejectSubstitutedApi = withOperationProfileAdmissionV2({ ...f.runtime, replayStore: new InMemoryReplayStore() }, {
    profiles: [apiPin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: () => true, validateOperation: validateDsaTransparencyDatabaseSubmissionV2,
  }, () => { apiHandlerCalls++; return "must-not-submit"; });
  await assert.rejects(rejectSubstitutedApi(substitutedApiInput), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
  assert.equal(apiHandlerCalls, 1, "transplanted platform authority evidence must not reach external submission");

  const invalidApiPayload = { ...apiPayload, category: "UNSUPPORTED_CATEGORY" };
  const invalidApiIntent = createOperationProfileIntentV2(apiPin, invalidApiPayload, apiEvidence, apiAttributes);
  const invalidApiInput = copy(f.input);
  invalidApiInput.request.parameters.submissionPayload = invalidApiPayload;
  invalidApiInput.request.parameters.besaOperationProfileV2 = invalidApiIntent as unknown as
    typeof invalidApiInput.request.parameters.besaOperationProfileV2;
  invalidApiInput.request.action.requestHash = hashRequest(invalidApiInput.request.parameters);
  invalidApiInput.request.action.constraints = copy(invalidApiInput.request.parameters);
  f.policy.rules[0].constraints = { exact: invalidApiInput.request.parameters, maximums: {} };
  invalidApiInput.request.policy.hash = hashActionPolicy(f.policy);
  invalidApiInput.authority = normalizeDelegationAuthority(invalidApiInput.delegationChain!, invalidApiInput.request.action, {
    issuer: f.claims.issuer, audience: destination, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: delegationTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  const rejectApi = withOperationProfileAdmissionV2({ ...f.runtime, replayStore: new InMemoryReplayStore() }, {
    profiles: [apiPin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
    verifyEvidence: () => true, validateOperation: validateDsaTransparencyDatabaseSubmissionV2,
  }, () => { apiHandlerCalls++; return "must-not-submit"; });
  await assert.rejects(rejectApi(invalidApiInput), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
  assert.equal(apiHandlerCalls, 1, "invalid Commission API payload must be rejected before external submission");
});

function classificationPolicy(outcome: "ALLOW" | "DENY" | "REQUIRE_APPROVAL"):
  ActionClassificationPolicyV1 {
  return {
    version: 1,
    policyId: "classification:release-v1",
    defaultOutcome: "DENY",
    rules: [{
      ruleId: "release-staging",
      tools: ["deployment.release"],
      operations: ["deploy"],
      resources: ["environment:staging"],
      allowedScopes: ["deployment:write"],
      maxRisk: "high",
      exactConstraints: { environment: "staging" },
      maximumConstraints: {},
      outcome,
    }],
  };
}

function bindClassification(
  input: PreExecutionAdmissionInput,
  policy: ActionClassificationPolicyV1,
): PreExecutionAdmissionInput {
  const bound = copy(input);
  bound.request.context.besaClassificationPolicy = {
    version: 1,
    policyId: policy.policyId,
    policyHash: hashActionClassificationPolicy(policy),
  };
  bound.request.action.contextHash = hashRequest(bound.request.context);
  return bound;
}

test("admission is signed and persisted before execution; independent evidence verifies", async () => {
  const f = fixture();
  let calls = 0;
  const run = withPreExecutionAdmission(f.runtime, (input) => {
    assert.equal(f.receipts.length, 1);
    assert.ok(Object.isFrozen(input.request.parameters));
    assert.ok(Object.isFrozen(input.request.context));
    assert.equal(verifyPreExecutionAdmission(f.receipts[0], input, f.admissionConfig, NOW).authorized, true);
    calls++;
    return { deployment: input.request.parameters.commit };
  });
  const result = await run(f.input);
  assert.equal(calls, 1);
  assert.equal(result.evidence.receiptHash, hashPreExecutionReceipt(result.receipt));
  assert.equal(verifyActionEvidence(result.evidence, {
    action: f.input.request.action, capability: result.capability, result: result.result,
    receiptHash: hashPreExecutionReceipt(result.receipt), trustStore: f.admissionConfig.trustStore,
  }, NOW).valid, true);
  const publicReceipt = canonicalize(result.receipt);
  assert.ok(!publicReceipt.includes("sensitive-bearer-credential"));
  assert.ok(!publicReceipt.includes('"privateKeyDer"'));
  const later = new Date("2026-10-03T14:00:00.000Z");
  assert.equal(verifyPreExecutionAdmission(result.receipt, f.input, f.admissionConfig, later).authorized, false);
  assert.equal(verifyPreExecutionAdmission(result.receipt, f.input, f.admissionConfig, later, "audit").valid, true);
  assert.equal(verifyPreExecutionAdmission(result.receipt, f.input, f.admissionConfig, later, "audit").authorized, false);
});

test("receiver max action lifetime is enforced at issuance and independently during verification", () => {
  const f = fixture();
  const bounded = { ...f.admissionConfig, maxActionLifetimeMs: 120_000 };
  assert.equal(admitPreExecution(f.input, bounded, NOW).reasonCode,
    "ADMISSION_ACTION_LIFETIME_EXCEEDS_POLICY");

  const shortInput = copy(f.input);
  shortInput.request.action.expiresAt = new Date(NOW.getTime() + 120_000).toISOString();
  const receipt = admitPreExecution(shortInput, bounded, NOW);
  assert.equal(receipt.decision, "allow");
  assert.equal(verifyPreExecutionAdmission(receipt, shortInput, bounded, NOW).authorized, true);

  const previouslyIssued = admitPreExecution(f.input, f.admissionConfig, NOW);
  assert.equal(verifyPreExecutionAdmission(previouslyIssued, f.input, bounded, NOW).reasonCode,
    "ADMISSION_ACTION_LIFETIME_EXCEEDS_POLICY");
  assert.equal(admitPreExecution(f.input, { ...f.admissionConfig, maxActionLifetimeMs: 0 }, NOW).reasonCode,
    "ADMISSION_MAX_ACTION_LIFETIME_INVALID");
});

test("receiver classification rejects approval-required actions before admission or execution", async () => {
  const f = fixture();
  const classification = classificationPolicy("REQUIRE_APPROVAL");
  const input = bindClassification(f.input, classification);
  let admissionCalls = 0;
  let handlerCalls = 0;
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: classification,
    resolveAdmission(input) {
      admissionCalls++;
      return admitPreExecution(input, f.admissionConfig, NOW);
    },
  }, () => { handlerCalls++; return {}; });

  await assert.rejects(run(input), (error: unknown) =>
    error instanceof BesaAdmissionError &&
    error.reasonCode === "ACTION_CLASSIFIED_APPROVAL_REQUIRED");
  assert.equal(admissionCalls, 0);
  assert.equal(handlerCalls, 0);
  assert.equal(f.receipts.length, 0);
});

test("receiver classification rejects explicit DENY before admission or execution", async () => {
  const f = fixture();
  const classification = classificationPolicy("DENY");
  const input = bindClassification(f.input, classification);
  let handlerCalls = 0;
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: classification,
  }, () => { handlerCalls++; return {}; });

  await assert.rejects(run(input), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "ACTION_CLASSIFIED_DENY");
  assert.equal(handlerCalls, 0);
  assert.equal(f.receipts.length, 0);
});

test("receiver classification snapshots policy and allows only matching configured actions", async () => {
  const f = fixture();
  const configured = classificationPolicy("ALLOW");
  const input = bindClassification(f.input, configured);
  let releaseAdmission!: () => void;
  let admissionStarted!: () => void;
  const admissionGate = new Promise<void>((resolve) => { releaseAdmission = resolve; });
  const started = new Promise<void>((resolve) => { admissionStarted = resolve; });
  let handlerCalls = 0;
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: configured,
    async resolveAdmission(input) {
      admissionStarted();
      await admissionGate;
      return admitPreExecution(input, f.admissionConfig, NOW);
    },
  }, (input) => { handlerCalls++; return input.request.parameters; });

  const execution = run(input);
  await started;
  configured.rules[0]!.outcome = "DENY";
  releaseAdmission();
  const result = await execution;

  assert.equal(handlerCalls, 1);
  assert.equal(result.receipt.artifactVersion, 1);
  assert.equal(Object.hasOwn(result.receipt, "classificationPolicyHash"), false);
  assert.equal(result.receipt.requestDigest, hashPreExecutionRequest(input.request));
  assert.deepEqual(result.result, input.request.parameters);
});

test("signed admission request binds the receiver classification policy reference", async () => {
  const f = fixture();
  const policy = classificationPolicy("ALLOW");
  const input = bindClassification(f.input, policy);
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: policy,
  }, () => ({ ok: true }));
  const result = await run(input);
  const substituted = copy(input);
  substituted.request.context.besaClassificationPolicy = {
    version: 1,
    policyId: policy.policyId,
    policyHash: "b".repeat(64),
  };
  substituted.request.action.contextHash = hashRequest(substituted.request.context);

  assert.equal(verifyPreExecutionAdmission(result.receipt, input, f.admissionConfig, NOW).authorized, true);
  assert.equal(verifyPreExecutionAdmission(result.receipt, substituted, f.admissionConfig, NOW).valid, false);
});

test("regulatory admission verifies receiver policy, approval authority and exact action before execution", async () => {
  const f = fixture();
  const approver = generateKeyPair();
  const trust = addTrustAnchor(f.admissionConfig.trustStore, approver.publicKeyDer, BEFORE);
  const regulatoryPolicy = {
    version: 2 as const, policyId: "regulated-release", effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "dora-prod", framework: "DORA" as const, jurisdiction: "EU",
      entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2", "DORA-2024-1774-ART17"] }],
    rules: [{ ruleId: "prod-release-approval", controlId: "DORA-2022-2554-ART9-2",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "REQUIRE_APPROVAL" as const, required: true, approvalRoles: ["change-approver"],
      minApprovers: 1, separationFromAgent: true },
    { ruleId: "dora-change-approval", controlId: "DORA-2024-1774-ART17",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "REQUIRE_APPROVAL" as const, required: true, approvalRoles: ["change-approver"],
      minApprovers: 1, separationFromAgent: true }],
  };
  const bound = bindRegulatoryPolicyToRequest(f.input, {
    ...f.runtime, regulatoryPolicy, regulatoryTrustStore: trust, regulatoryTenantId: "tenant:one",
    regulatoryIssuerId: "regulatory:receiver", regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [],
  });
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  const mismatchedSigningKey = { publicKeyDer: approver.publicKeyDer, privateKeyDer: f.issuer.privateKeyDer };
  assert.throws(() => createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_0123456789" }, mismatchedSigningKey),
  /REGULATORY_APPROVAL_KEY_INVALID/);
  assert.throws(() => createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, tenantId: "tenant:one", audience: f.claims.audience, issuedAt: NOW.toISOString(),
    executorId: f.runtime.executorId, validUntil: EXPIRY, issuerId: "regulatory:receiver" }, mismatchedSigningKey),
  /REGULATORY_EVIDENCE_KEY_INVALID/);
  const approval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_0123456789" }, approver);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: [hashHumanApprovalV2(approval)], tenantId: "tenant:one", audience: f.claims.audience, issuedAt: NOW.toISOString(),
    executorId: f.runtime.executorId, validUntil: EXPIRY, issuerId: "regulatory:receiver" }, f.issuer);
  const input = { ...bound, regulatoryEvidence: evidence, approvals: [approval] };
  const config = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: trust,
    regulatoryTenantId: "tenant:one", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer),
    trustedApprovers: [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId: "person:alice",
      authorityReference: "org:change-manager", roles: ["change-approver"] }],
    approvalNonceStore: new InMemoryReplayStore() };
  let handlerCalls = 0;
  const run = withRegulatoryPreExecutionAdmission(config, (admitted) => {
    handlerCalls++;
    return admitted.request.parameters;
  });
  const result = await run(input);
  assert.equal(handlerCalls, 1);
  assert.deepEqual(result.result, bound.request.parameters);
  assert.equal(hashRegulatoryEvidenceV2(evidence).length, 64);
  assert.equal(verifyRegulatoryEvidenceV2(evidence, { action: bound.request.action,
    requestDigest: hashPreExecutionRequest(bound.request), tenantId: "tenant:one", audience: f.claims.audience,
    executorId: f.runtime.executorId, issuerId: "regulatory:receiver", issuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), policy: regulatoryPolicy,
    approvals: [approval], trustedApprovers: config.trustedApprovers }, trust, NOW).valid, true);
  const retirementAt = new Date(NOW.getTime() + 30_000);
  const rotatedTrust = copy(trust);
  const retiredIssuer = rotatedTrust.keys.find((key) => key.publicKeyId === publicKeyId(f.issuer.publicKeyDer))!;
  retiredIssuer.status = "retired";
  retiredIssuer.retiredAt = retirementAt.toISOString();
  const afterRetirement = new Date(NOW.getTime() + 60_000);
  const rotatedExpected = { action: bound.request.action,
    requestDigest: hashPreExecutionRequest(bound.request), tenantId: "tenant:one", audience: f.claims.audience,
    executorId: f.runtime.executorId, issuerId: "regulatory:receiver", issuerPublicKeyId: "f".repeat(64),
    historicalIssuerPublicKeyIds: [publicKeyId(f.issuer.publicKeyDer)], policy: regulatoryPolicy,
    approvals: [approval], trustedApprovers: config.trustedApprovers };
  assert.equal(verifyRegulatoryEvidenceV2(evidence, rotatedExpected, rotatedTrust, afterRetirement, "verify").valid,
    true, "retired issuer evidence remains verifiable when signed before retirement");
  assert.equal(verifyRegulatoryEvidenceV2(evidence, rotatedExpected, rotatedTrust, afterRetirement, "admit").valid,
    false, "a retired issuer cannot authorize new admission");
  const lateEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: [hashHumanApprovalV2(approval)], tenantId: "tenant:one",
    audience: f.claims.audience, issuedAt: new Date(retirementAt.getTime() + 1_000).toISOString(),
    executorId: f.runtime.executorId, validUntil: EXPIRY, issuerId: "regulatory:receiver" }, f.issuer);
  assert.equal(verifyRegulatoryEvidenceV2(lateEvidence, rotatedExpected, rotatedTrust, afterRetirement, "verify").valid,
    false, "a retired key cannot produce evidence after its retirement timestamp");
  assert.equal(verifyRegulatoryEvidenceV2(evidence, { action: bound.request.action,
    requestDigest: hashPreExecutionRequest(bound.request), tenantId: "tenant:one", audience: f.claims.audience,
    executorId: "tool:substituted", issuerId: "regulatory:receiver", issuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer),
    policy: regulatoryPolicy, approvals: [approval], trustedApprovers: config.trustedApprovers }, trust, NOW).reasonCode,
  "REGULATORY_EVIDENCE_BINDING_MISMATCH");
  assert.equal(verifyRegulatoryEvidenceV2(evidence, { action: bound.request.action,
    requestDigest: hashPreExecutionRequest(bound.request), tenantId: "tenant:one", audience: f.claims.audience,
    executorId: f.runtime.executorId, issuerId: "regulatory:receiver", issuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), policy: regulatoryPolicy }, trust, NOW).reasonCode,
  "REGULATORY_APPROVAL_EVIDENCE_REQUIRED");
  const staleCatalogEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation: { ...evaluation, catalogDigest: "f".repeat(64) },
    approvalDigests: [hashHumanApprovalV2(approval)], tenantId: "tenant:one", audience: f.claims.audience,
    issuedAt: NOW.toISOString(), executorId: f.runtime.executorId, validUntil: EXPIRY,
    issuerId: "regulatory:receiver" }, f.issuer);
  assert.equal(verifyRegulatoryEvidenceV2(staleCatalogEvidence, { action: bound.request.action,
    requestDigest: hashPreExecutionRequest(bound.request), tenantId: "tenant:one", audience: f.claims.audience,
    executorId: f.runtime.executorId, issuerId: "regulatory:receiver", issuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer),
    policy: regulatoryPolicy, approvals: [approval], trustedApprovers: config.trustedApprovers }, trust, NOW).reasonCode,
  "REGULATORY_EVIDENCE_SEMANTICS_MISMATCH");
  await assert.rejects(run({ ...input, approvals: [] }), (error: unknown) => error instanceof BesaAdmissionError);
  assert.equal(handlerCalls, 1);
  await assert.rejects(run(input));
  assert.equal(handlerCalls, 1);

  const forgedIdentity = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:attacker", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_1123456789" }, approver);
  const attacker = { ...input, approvals: [forgedIdentity] };
  let deniedCalls = 0;
  const deniedRun = withRegulatoryPreExecutionAdmission(config, () => { deniedCalls++; });
  await assert.rejects(deniedRun(attacker), (error: unknown) => error instanceof BesaAdmissionError &&
    error.reasonCode === "REGULATORY_APPROVER_IDENTITY_OR_AUTHORITY_UNBOUND");
  assert.equal(deniedCalls, 0);
});

test("regulatory admission fails closed on tampered evidence and cross-tenant substitution", async () => {
  const f = fixture();
  const regulatoryPolicy = { version: 2 as const, policyId: "privacy-policy", effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "privacy", framework: "GDPR" as const, jurisdiction: "EU", entityCategory: "controller",
      controlIds: ["GDPR-2016-679-ART25"] }], rules: [] };
  const config = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: f.admissionConfig.trustStore,
    regulatoryTenantId: "tenant:one", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [] };
  const bound = bindRegulatoryPolicyToRequest(f.input, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request), evaluation,
    tenantId: "tenant:one", audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY,
    issuerId: "regulatory:receiver" }, f.issuer);
  const run = withRegulatoryPreExecutionAdmission(config, () => assert.fail("must not execute"));
  await assert.rejects(run({ ...bound, regulatoryEvidence: { ...evidence, tenantId: "tenant:two" }, approvals: [] }),
    (error: unknown) => error instanceof BesaAdmissionError);
});

test("regulatory control catalog is immutable and malformed action evaluation is indeterminate", () => {
  assert.equal(Object.isFrozen(REGULATORY_CONTROL_CATALOG_V2), true);
  assert.equal(Object.isFrozen(REGULATORY_CONTROL_CATALOG_V2[0]), true);
  assert.equal(Object.isFrozen(REGULATORY_CONTROL_CATALOG_V2[0]?.limitations), true);
  assert.deepEqual(new Set(REGULATORY_CONTROL_CATALOG_V2.map((item) => item.framework)),
    new Set(["DORA", "PSD2", "EU_AI_ACT", "NIS2", "BSIG", "GDPR", "CRA", "CARF_DAC8",
      "EU_EMIR", "ICS2_AIR", "ICS2_MARITIME", "EUDR", "CPSC", "DAC7", "INTRASTAT_DE", "FDA_PRIOR_NOTICE",
      "POSTAL_CUSTOMS", "NCTS_P6_IE"]));
  const nctsControl = REGULATORY_CONTROL_CATALOG_V2.find((item) => item.controlId === "EU-UCC-952-2013-ART89-233");
  assert.equal(nctsControl?.framework, "NCTS_P6_IE");
  assert.equal(nctsControl?.article, "89; 233(1)(a)-(c)");
  const nis2ImplementingControl = REGULATORY_CONTROL_CATALOG_V2.find((item) =>
    item.regulationId === "EU 2024/2690");
  assert.equal(nis2ImplementingControl?.controlId, "NIS2-2024-2690-ANNEX-11-12");
  assert.equal(nis2ImplementingControl?.article, "Annex 11.1-11.2 and 12.1");
  assert.equal(nis2ImplementingControl?.appliesFrom, "2024-11-07T00:00:00.000Z");
  assert.deepEqual(nis2ImplementingControl?.entityCategories, ["2024-2690-relevant-entity"]);
  assert.match(regulatoryControlCatalogDigestV2(), /^[a-f0-9]{64}$/);
  const result = evaluateRegulatoryPolicyV2({ artifactVersion: 999 }, {}, NOW);
  assert.equal(result.outcome, "INDETERMINATE");
  assert.equal(result.reasonCode, "REGULATORY_INPUT_INVALID");
});

test("EUDR control lifecycle separates operator transitions and delegated product scope", () => {
  const action = fixture().input.request.action;
  const base = { version: 2 as const, policyId: "eudr-lifecycle", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, rules: [] };
  const cases = [
    { controlId: "EUDR-2023-1115-ART4", entityCategory: "large-medium-operator",
      before: "2026-12-29T23:59:59.999Z", after: "2026-12-30T00:00:00.000Z" },
    { controlId: "EUDR-2023-1115-ART38-3", entityCategory: "other-micro-small-operator",
      before: "2027-06-29T23:59:59.999Z", after: "2027-06-30T00:00:00.000Z" },
    { controlId: "EUDR-2026-2102-ANNEX-I", entityCategory: "operator-added-annex-i-products",
      before: "2027-12-29T23:59:59.999Z", after: "2027-12-30T00:00:00.000Z" },
  ];
  for (const item of cases) {
    const policy = { ...base, profiles: [{ profileId: "eudr", framework: "EUDR" as const, jurisdiction: "EU",
      entityCategory: item.entityCategory, controlIds: [item.controlId] }], rules: [{ ruleId: "eudr-exact-allow",
      controlId: item.controlId, tools: [action.tool], operations: [action.operation], resources: [action.resource],
      outcome: "ALLOW" as const, required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
    assert.equal(validateRegulatoryPolicyBundleV2(policy), true);
    assert.equal(evaluateRegulatoryPolicyV2(action, policy, new Date(item.before)).controls[0]?.reasonCode,
      "REGULATORY_CONTROL_LIFECYCLE_UNKNOWN");
    assert.equal(evaluateRegulatoryPolicyV2(action, policy, new Date(item.after)).controls[0]?.reasonCode,
      "REGULATORY_ALLOW");
    const mismatched = { ...policy, profiles: [{ ...policy.profiles[0]!, entityCategory: "unclassified-operator" }] };
    assert.equal(validateRegulatoryPolicyBundleV2(mismatched), false);
  }
});

test("regulatory evaluation composes restrictively and fails closed across policy lifecycles", () => {
  const action = fixture().input.request.action;
  const profiles = [
    { profileId: "dora", framework: "DORA" as const, jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["DORA-2022-2554-ART9-2"] },
    { profileId: "gdpr", framework: "GDPR" as const, jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["GDPR-2016-679-ART25"] },
  ];
  const allow = { ruleId: "allow-deploy", controlId: "DORA-2022-2554-ART9-2", tools: [action.tool],
    operations: [action.operation], resources: [action.resource], outcome: "ALLOW" as const, required: true,
    approvalRoles: [], minApprovers: 0, separationFromAgent: false };
  const approval = { ruleId: "privacy-approval", controlId: "GDPR-2016-679-ART25", tools: [action.tool],
    operations: [action.operation], resources: [action.resource], outcome: "REQUIRE_APPROVAL" as const,
    required: true, approvalRoles: ["privacy-approver"], minApprovers: 1, separationFromAgent: true };
  const policy = { version: 2 as const, policyId: "composition-test", effectiveFrom: BEFORE,
    expiresAt: null, profiles, rules: [allow, approval] };
  const first = evaluateRegulatoryPolicyV2(action, policy, NOW);
  const reversed = evaluateRegulatoryPolicyV2(action, { ...policy, rules: [approval, allow] }, NOW);
  assert.equal(first.outcome, "REQUIRE_APPROVAL");
  assert.equal(reversed.outcome, first.outcome);

  assert.equal(evaluateRegulatoryPolicyV2(action, { ...policy, effectiveFrom: EXPIRY }, NOW).outcome,
    "INDETERMINATE");
  assert.equal(evaluateRegulatoryPolicyV2(action, { ...policy, expiresAt: BEFORE }, NOW).outcome,
    "INDETERMINATE");
  assert.equal(evaluateRegulatoryPolicyV2(action, { ...policy, profiles: [{ ...profiles[0],
    framework: "EU_AI_ACT", controlIds: ["AI-ACT-2024-1689-ART14-4-E-ANNEX-III"] }], rules: [] }, NOW).outcome,
  "INDETERMINATE");
  assert.equal(evaluateRegulatoryPolicyV2(action, { ...policy, rules: [] }, NOW).outcome,
    "INDETERMINATE");
  const explicitNotApplicable = { ...policy, rules: [
    { ...allow, outcome: "NOT_APPLICABLE" as const },
    { ...approval, outcome: "NOT_APPLICABLE" as const, approvalRoles: [], minApprovers: 0 },
  ] };
  assert.equal(evaluateRegulatoryPolicyV2(action, explicitNotApplicable, NOW).outcome,
    "NOT_APPLICABLE");
  assert.equal(validateRegulatoryPolicyBundleV2({ ...policy, profiles: [{ ...profiles[0],
    controlIds: ["GDPR-2016-679-ART25"] }] }), false);
});

test("receiver-owned regulatory applicability is time-bounded and never authorizes on its own", () => {
  const action = fixture().input.request.action;
  const controlId = "AI-ACT-2024-1689-ART14-4-E-ANNEX-III";
  const profile = {
    profileId: "ai-annex-iii",
    framework: "EU_AI_ACT" as const,
    jurisdiction: "EU",
    entityCategory: "high-risk-ai-annex-iii",
    controlIds: [controlId],
    applicability: {
      determination: "APPLICABLE" as const,
      assessedAt: NOW.toISOString(),
      validFrom: "2027-12-02T00:00:00.000Z",
      validUntil: "2028-12-02T00:00:00.000Z",
      assessmentReference: "legal-review:ai-annex-iii",
      evidenceReferences: ["classification:synthetic-annex-iii"],
    },
  };
  const rule = { ruleId: "ai-approval", controlId, tools: [action.tool],
    operations: [action.operation], resources: [action.resource], outcome: "ALLOW" as const,
    required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false };
  const policy = { version: 2 as const, policyId: "ai-applicability-test", effectiveFrom: BEFORE,
    expiresAt: null, profiles: [profile], rules: [rule] };

  const before = evaluateRegulatoryPolicyV2(action, policy, new Date("2027-12-01T23:59:59.999Z"));
  assert.equal(before.outcome, "INDETERMINATE");
  assert.equal(before.controls[0]?.reasonCode, "REGULATORY_APPLICABILITY_OUTSIDE_VALIDITY");
  assert.equal(evaluateRegulatoryPolicyV2(action, policy, new Date(profile.applicability.validFrom)).outcome, "ALLOW");
  assert.equal(evaluateRegulatoryPolicyV2(action, policy, new Date(profile.applicability.validUntil)).outcome,
    "INDETERMINATE");

  const notApplicable = { ...policy, profiles: [{ ...profile,
    applicability: { ...profile.applicability, determination: "NOT_APPLICABLE" as const,
      validFrom: BEFORE, validUntil: EXPIRY } }] };
  const notApplicableResult = evaluateRegulatoryPolicyV2(action, notApplicable, NOW);
  assert.equal(notApplicableResult.outcome, "NOT_APPLICABLE");
  assert.equal(notApplicableResult.controls[0]?.required, false);

  const undetermined = { ...policy, profiles: [{ ...profile,
    applicability: { ...profile.applicability, determination: "INDETERMINATE" as const,
      validFrom: BEFORE, validUntil: EXPIRY } }] };
  assert.equal(evaluateRegulatoryPolicyV2(action, undetermined, NOW).outcome, "INDETERMINATE");

  const conflicting = { ...policy, profiles: [profile, { ...profile, profileId: "ai-annex-iii-conflict",
    applicability: { ...profile.applicability, determination: "NOT_APPLICABLE" as const,
      validFrom: BEFORE, validUntil: EXPIRY } }] };
  assert.equal(evaluateRegulatoryPolicyV2(action, conflicting, NOW).outcome, "INDETERMINATE");

  const malformed = { ...policy, profiles: [{ ...profile,
    applicability: { ...profile.applicability, evidenceReferences: [] } }] };
  assert.equal(validateRegulatoryPolicyBundleV2(malformed), false);
});

test("EU AI Act Annex I control lifecycle does not activate before its later application date", () => {
  const action = fixture().input.request.action;
  const controlId = "AI-ACT-2024-1689-ART14-4-E-ANNEX-I";
  const policy = { version: 2 as const, policyId: "ai-annex-i-lifecycle", effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "ai-annex-i", framework: "EU_AI_ACT" as const, jurisdiction: "EU",
      entityCategory: "high-risk-ai-annex-i", controlIds: [controlId] }],
    rules: [{ ruleId: "ai-stop", controlId, tools: [action.tool], operations: [action.operation],
      resources: [action.resource], outcome: "ALLOW" as const, required: true,
      approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const before = evaluateRegulatoryPolicyV2(action, policy, new Date("2028-08-01T23:59:59.999Z"));
  assert.equal(before.outcome, "INDETERMINATE");
  assert.equal(before.controls[0]?.reasonCode, "REGULATORY_CONTROL_LIFECYCLE_UNKNOWN");
  assert.equal(evaluateRegulatoryPolicyV2(action, policy,
    new Date("2028-08-02T00:00:00.000Z")).outcome, "ALLOW");
});

test("regulatory runtime rechecks applicability at the protected execution boundary", async () => {
  const f = fixture();
  const regulatoryPolicy = {
    version: 2 as const, policyId: "time-bounded-applicability", effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "dora-scope", framework: "DORA" as const, jurisdiction: "EU",
      entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2"],
      applicability: { determination: "APPLICABLE" as const, assessedAt: BEFORE,
        validFrom: BEFORE, validUntil: "2026-10-03T12:00:01.000Z",
        assessmentReference: "scope-review:synthetic", evidenceReferences: ["scope-evidence:synthetic"] } }],
    rules: [{ ruleId: "dora-allow", controlId: "DORA-2022-2554-ART9-2",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "ALLOW" as const, required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false }],
  };
  let now = new Date(NOW);
  const config = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: f.admissionConfig.trustStore,
    regulatoryTenantId: "tenant:one", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [],
    clock: () => new Date(now),
    resolveAdmission: (input: PreExecutionAdmissionInput) => {
      now = new Date("2026-10-03T12:00:02.000Z");
      return admitPreExecution(input, f.admissionConfig, NOW);
    } };
  const bound = bindRegulatoryPolicyToRequest(f.input, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  assert.equal(evaluation.outcome, "ALLOW");
  const regulatoryEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(bound.request), evaluation, tenantId: "tenant:one",
    audience: f.claims.audience, executorId: f.runtime.executorId, issuedAt: NOW.toISOString(),
    validUntil: EXPIRY, issuerId: "regulatory:receiver",
  }, f.issuer);
  let handlerCalls = 0;
  const run = withRegulatoryPreExecutionAdmission(config, () => { handlerCalls++; });
  await assert.rejects(run({ ...bound, regulatoryEvidence, approvals: [] }),
    (error: unknown) => error instanceof BesaAdmissionError &&
      error.reasonCode === "REGULATORY_CURRENT_POLICY_STATE_MISMATCH");
  assert.equal(handlerCalls, 0);
});

test("PSD2 provider evidence binds exact payment parameters, receiver, tenant and trusted provider", () => {
  const f = fixture();
  const provider = generateKeyPair();
  const trustStore = addTrustAnchor(emptyTrustStore(), provider.publicKeyDer, BEFORE);
  const parameters = { paymentIntentId: "payment:synthetic-01", payerReferenceDigest: "a".repeat(64),
    payeeIdentityDigest: "b".repeat(64), amountMinor: 12345, currency: "EUR", providerId: "psp:synthetic",
    authorizationReference: "auth:synthetic-01" };
  const action = { ...f.input.request.action, tool: "payment.transfer", operation: "transfer",
    resource: "payment:synthetic-01", requestHash: hashRequest(parameters), constraints: parameters,
    contextHash: hashRequest({ channel: "synthetic-payment" }) };
  const intent = { artifactVersion: 2 as const, paymentIntentId: parameters.paymentIntentId,
    payerReferenceDigest: parameters.payerReferenceDigest, payeeIdentityDigest: parameters.payeeIdentityDigest,
    amountMinor: parameters.amountMinor, currency: parameters.currency, providerId: parameters.providerId,
    receiverAudience: f.claims.audience, tenantId: "tenant:payments", authorizationReference: parameters.authorizationReference,
    actionDigest: hashPaymentActionBindingV2(action), parametersDigest: hashRequest(parameters),
    expiresAt: EXPIRY, nonce: "payment_nonce_synthetic_123456" };
  const evidence = createPaymentProviderEvidenceV2({ intent, disposition: "AUTHENTICATED",
    issuedAt: NOW.toISOString(), validUntil: EXPIRY }, provider);
  const authorization = { intent, evidence };
  const trustedProviders = [{ providerId: "psp:synthetic", publicKeyIds: [publicKeyId(provider.publicKeyDer)] }];
  const expected = { action, parameters, tenantId: "tenant:payments", audience: f.claims.audience, trustedProviders };
  assert.equal(verifyPaymentAuthorizationV2(authorization, expected, trustStore, NOW, "admit").valid, true);
  assert.equal(hashPaymentIntentV2(intent).length, 64);
  assert.equal(hashPaymentProviderEvidenceV2(evidence).length, 64);
  assert.equal(verifyPaymentAuthorizationV2(authorization, { ...expected, tenantId: "tenant:other" }, trustStore, NOW).reasonCode,
    "PAYMENT_INTENT_BINDING_OR_EXPIRY_MISMATCH");
  assert.equal(verifyPaymentAuthorizationV2(authorization, { ...expected,
    trustedProviders: [{ providerId: "psp:other", publicKeyIds: [publicKeyId(provider.publicKeyDer)] }] }, trustStore, NOW).reasonCode,
  "PAYMENT_PROVIDER_OR_INTENT_UNTRUSTED");
  assert.equal(verifyPaymentAuthorizationV2(authorization, { ...expected,
    parameters: { ...parameters, amountMinor: 99999 } }, trustStore, NOW).reasonCode,
  "PAYMENT_INTENT_BINDING_OR_EXPIRY_MISMATCH");
  assert.equal(verifyPaymentAuthorizationV2({ ...authorization, evidence: { ...evidence, signature: "A".repeat(88) } },
    expected, trustStore, NOW).valid, false);
  const alteredAction = { ...action, requestHash: hashRequest({ ...parameters, amountMinor: 99999 }) };
  assert.equal(verifyPaymentAuthorizationV2(authorization, { ...expected, action: alteredAction,
    parameters: { ...parameters, amountMinor: 99999 } }, trustStore, NOW).reasonCode,
  "PAYMENT_INTENT_BINDING_OR_EXPIRY_MISMATCH");
});

test("PSD2 profile requires trusted provider evidence before the protected admission handler", async () => {
  const f = fixture();
  const provider = generateKeyPair();
  const paymentProviderTrustStore = addTrustAnchor(emptyTrustStore(), provider.publicKeyDer, BEFORE);
  const trustStore = addTrustAnchor(f.admissionConfig.trustStore, provider.publicKeyDer, BEFORE);
  const regulatoryPolicy = { version: 2 as const, policyId: "psd2-payment-reference", effectiveFrom: BEFORE,
    expiresAt: null, profiles: [{ profileId: "psd2-psp", framework: "PSD2" as const, jurisdiction: "EU",
      entityCategory: "payment-service-provider", controlIds: ["PSD2-2015-2366-ART97-2"] }],
    rules: [{ ruleId: "payment-operation", controlId: "PSD2-2015-2366-ART97-2", tools: ["deployment.release"],
      operations: ["deploy"], resources: ["environment:staging"], outcome: "ALLOW" as const, required: true,
      approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const config = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: trustStore,
    regulatoryTenantId: "tenant:payments", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [],
    paymentProviderTrustStore,
    trustedPaymentProviders: [{ providerId: "psp:synthetic", publicKeyIds: [publicKeyId(provider.publicKeyDer)] }] };
  const parameters = { ...f.input.request.parameters, paymentIntentId: "payment:synthetic-01",
    payerReferenceDigest: "a".repeat(64), payeeIdentityDigest: "b".repeat(64), amountMinor: 12345,
    currency: "EUR", providerId: "psp:synthetic", authorizationReference: "auth:synthetic-01" };
  const action = { ...f.input.request.action, requestHash: hashRequest(parameters), constraints: parameters };
  const request = { ...f.input.request, parameters, action };
  const baseInput = bindRegulatoryPolicyToRequest({ ...f.input, request }, config);
  const intent = { artifactVersion: 2 as const, paymentIntentId: parameters.paymentIntentId,
    payerReferenceDigest: parameters.payerReferenceDigest, payeeIdentityDigest: parameters.payeeIdentityDigest,
    amountMinor: parameters.amountMinor, currency: parameters.currency, providerId: parameters.providerId,
    receiverAudience: f.claims.audience, tenantId: "tenant:payments", authorizationReference: parameters.authorizationReference,
    actionDigest: hashPaymentActionBindingV2(baseInput.request.action), parametersDigest: hashRequest(parameters),
    expiresAt: EXPIRY, nonce: "payment_nonce_runtime_1234567890" };
  const evidence = createPaymentProviderEvidenceV2({ intent, disposition: "AUTHENTICATED",
    issuedAt: NOW.toISOString(), validUntil: EXPIRY }, provider);
  const paymentAuthorization = { intent, evidence };
  const paymentBound = bindPaymentAuthorizationToRequest(baseInput, paymentAuthorization);
  const evaluation = evaluateRegulatoryPolicyV2(paymentBound.request.action, regulatoryPolicy, NOW);
  const regulatoryEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(paymentBound.request),
    evaluation, tenantId: "tenant:payments", audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY, issuerId: "regulatory:receiver" }, f.issuer);
  const input = { ...paymentBound, regulatoryEvidence, approvals: [], paymentAuthorization };
  let handlerCalls = 0;
  const run = withRegulatoryPreExecutionAdmission(config, () => { handlerCalls++; return "executed"; });
  assert.equal((await run(input)).result, "executed");
  const { paymentAuthorization: _missingPaymentAuthorization, ...withoutPaymentAuthorization } = input;
  await assert.rejects(run(withoutPaymentAuthorization));
  const modified = { ...input, paymentAuthorization: { ...paymentAuthorization,
    intent: { ...intent, payeeIdentityDigest: "c".repeat(64) } } };
  await assert.rejects(run(modified));
  await assert.rejects(run(input));
  assert.equal(handlerCalls, 1);
});

test("explicit PSD2 NOT_APPLICABLE skips payment evidence but still requires BESA admission", async () => {
  const f = fixture();
  const regulatoryPolicy = { version: 2 as const, policyId: "psd2-not-applicable-reference", effectiveFrom: BEFORE,
    expiresAt: null, profiles: [{ profileId: "psd2-psp", framework: "PSD2" as const, jurisdiction: "EU",
      entityCategory: "payment-service-provider", controlIds: ["PSD2-2015-2366-ART97-2"],
      applicability: { determination: "NOT_APPLICABLE" as const, assessedAt: NOW.toISOString(),
        validFrom: BEFORE, validUntil: EXPIRY, assessmentReference: "scope-review:synthetic",
        evidenceReferences: ["scope-evidence:synthetic"] } }],
    rules: [{ ruleId: "non-payment-action", controlId: "PSD2-2015-2366-ART97-2", tools: ["deployment.release"],
      operations: ["deploy"], resources: ["environment:staging"], outcome: "NOT_APPLICABLE" as const,
      required: false, approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const config = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: f.admissionConfig.trustStore,
    regulatoryTenantId: "tenant:payments", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [] };
  const bound = bindRegulatoryPolicyToRequest(f.input, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  assert.equal(evaluation.outcome, "NOT_APPLICABLE");
  const regulatoryEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, tenantId: "tenant:payments", audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY, issuerId: "regulatory:receiver" }, f.issuer);
  let handlerCalls = 0;
  const run = withRegulatoryPreExecutionAdmission(config, () => { handlerCalls++; return "authorized"; });
  const result = await run({ ...bound, regulatoryEvidence, approvals: [] });
  assert.equal(result.result, "authorized");
  assert.equal(handlerCalls, 1);
  await assert.rejects(run({ ...bound, authority: null,
    regulatoryEvidence, approvals: [] }));
  assert.equal(handlerCalls, 1);
});

test("GDPR action context is reference-only, exact-resource-bound and enforced before protected execution", async () => {
  const f = fixture();
  const tenantId = "tenant:privacy";
  const resource = "dataset:synthetic";
  const privacyContext = { artifactVersion: 2 as const, tenantId, purposeReference: "purpose:support-case",
    lawfulBasisReference: "basis:controller-review", resourceDigest: hashPrivacyResourceReferenceV2(resource),
    dataCategories: ["personal" as const], retentionPolicyReference: "retention:30-days", operation: "export" as const,
    recipientReference: "recipient:internal-audit", automatedDecisionReference: null, oversightPolicyReference: null };
  const action = { ...f.input.request.action, tool: "privacy.export", operation: "export", resource,
    scopes: ["personal-data:export"], constraints: { dataset: resource, besaGdprContextV2: privacyContext },
    requestHash: hashRequest({ dataset: resource, besaGdprContextV2: privacyContext }) };
  assert.equal(validatePrivacyActionContextV2(privacyContext, { action, tenantId, controlIds: ["GDPR-2016-679-ART25"] }), true);
  assert.equal(validatePrivacyActionContextV2({ ...privacyContext, rawEmail: "person@example.test" },
    { action, tenantId, controlIds: ["GDPR-2016-679-ART25"] }), false);
  assert.equal(validatePrivacyActionContextV2({ ...privacyContext, resourceDigest: "0".repeat(64) },
    { action, tenantId, controlIds: ["GDPR-2016-679-ART25"] }), false);
  assert.equal(validatePrivacyActionContextV2({ ...privacyContext, operation: "export" },
    { action: { ...action, operation: "delete" }, tenantId, controlIds: ["GDPR-2016-679-ART17"] }), false);
  assert.equal(validatePrivacyActionContextV2(privacyContext,
    { action, tenantId, controlIds: ["GDPR-2016-679-ART9"] }), false);
  assert.equal(validatePrivacyActionContextV2({ ...privacyContext, dataCategories: ["health"] },
    { action, tenantId, controlIds: ["GDPR-2016-679-ART9"] }), true);
  const privacyReferencePolicy = { version: 2 as const, policyId: "privacy-refs-v2", rules: [{
    ruleId: "support-export", tools: [action.tool], operations: ["export" as const], resources: [resource],
    purposeReferences: ["purpose:support-case"], lawfulBasisReferences: ["basis:controller-review"],
    retentionPolicyReferences: ["retention:30-days"], dataCategories: ["personal" as const],
    recipientReferences: ["recipient:internal-audit"], automatedDecisionReferences: [], oversightPolicyReferences: [],
  }] };
  assert.equal(validatePrivacyReferencePolicyV2(privacyReferencePolicy), true);
  assert.match(hashPrivacyReferencePolicyV2(privacyReferencePolicy), /^[a-f0-9]{64}$/);
  assert.equal(matchesPrivacyReferencePolicyV2(privacyContext, action, privacyReferencePolicy, {
    tenantId, controlIds: ["GDPR-2016-679-ART25"],
  }), true);
  assert.equal(matchesPrivacyReferencePolicyV2({ ...privacyContext, purposeReference: "purpose:unapproved" },
    action, privacyReferencePolicy, { tenantId, controlIds: ["GDPR-2016-679-ART25"] }), false);
  assert.equal(validatePrivacyReferencePolicyV2({ ...privacyReferencePolicy, unexpected: true }), false);
  assert.equal(validatePrivacyActionContextV2({ ...privacyContext, operation: "automated-decision",
    automatedDecisionReference: "decision:synthetic" },
    { action: { ...action, operation: "automated-decision" }, tenantId, controlIds: ["GDPR-2016-679-ART22"] }), true);

  const policy: ActionPolicyV1 = { ...f.policy, policyId: "privacy-export-v1", rules: [{ ...f.policy.rules[0]!,
    ruleId: "privacy-export", tools: [action.tool], operations: [action.operation], resources: [resource],
    allowedScopes: ["personal-data:export"], constraints: { exact: { dataset: resource }, maximums: {} } }] };
  const params = { dataset: resource, besaGdprContextV2: privacyContext };
  const context = { channel: "synthetic-privacy-test" };
  const request = { ...f.input.request, parameters: params, context,
    policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
    action: { ...action, requestHash: hashRequest(params), contextHash: hashRequest(context) } };
  const authority = createExternalAuthority({ ...f.claims, tools: [action.tool], operations: [action.operation],
    resources: [resource], scopes: action.scopes, constraints: { exact: {}, maximums: {} } },
  { id: "normalizer:enterprise", keyPair: f.normalizer, issuedAt: BEFORE });
  const admissionConfig = { ...f.admissionConfig, policy };
  const runtime = { ...f.runtime, ...admissionConfig,
    resolveAdmission: (input: PreExecutionAdmissionInput) => admitPreExecution(input, admissionConfig, NOW) };
  const regulatoryPolicy = { version: 2 as const, policyId: "privacy-reference", effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "gdpr-controller", framework: "GDPR" as const, jurisdiction: "EU", entityCategory: "controller",
      controlIds: ["GDPR-2016-679-ART25"] }],
    rules: [{ ruleId: "privacy-export", controlId: "GDPR-2016-679-ART25", tools: [action.tool],
      operations: [action.operation], resources: [resource], outcome: "ALLOW" as const, required: true,
      approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const config = { ...runtime, regulatoryPolicy, regulatoryTrustStore: f.admissionConfig.trustStore,
    regulatoryTenantId: tenantId, regulatoryIssuerId: "regulatory:privacy-receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [], privacyReferencePolicy };
  const bound = bindRegulatoryPolicyToRequest({ request, authority }, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  const regulatoryEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, tenantId, audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY, issuerId: config.regulatoryIssuerId }, f.issuer);
  const input = { ...bound, regulatoryEvidence, approvals: [] };
  let handlerCalls = 0;
  const run = withRegulatoryPreExecutionAdmission(config, () => { handlerCalls++; return "executed"; });
  const { besaGdprContextV2: _context, ...missingContextParameters } = params;
  await assert.rejects(run({ ...input, request: { ...input.request, parameters: missingContextParameters } }));
  const mutatedContext = { ...privacyContext, resourceDigest: "f".repeat(64) };
  await assert.rejects(run({ ...input, request: { ...input.request,
    parameters: { ...params, besaGdprContextV2: mutatedContext } } }));
  const unapprovedContext = { ...privacyContext, purposeReference: "purpose:unapproved" };
  const unapprovedParameters = { ...params, besaGdprContextV2: unapprovedContext };
  const unapprovedRequest = { ...bound.request, parameters: unapprovedParameters,
    action: { ...bound.request.action, requestHash: hashRequest(unapprovedParameters),
      constraints: { ...bound.request.action.constraints, besaGdprContextV2: unapprovedContext } } };
  const unapprovedBound = bindRegulatoryPolicyToRequest({ request: unapprovedRequest, authority }, config);
  const unapprovedEvaluation = evaluateRegulatoryPolicyV2(unapprovedBound.request.action, regulatoryPolicy, NOW);
  const unapprovedEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(unapprovedBound.request),
    evaluation: unapprovedEvaluation, tenantId, audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY, issuerId: config.regulatoryIssuerId }, f.issuer);
  await assert.rejects(run({ ...unapprovedBound, regulatoryEvidence: unapprovedEvidence, approvals: [] }),
    (error: unknown) => error instanceof BesaAdmissionError && error.reasonCode === "PRIVACY_REFERENCE_POLICY_REJECTED");
  const noPrivacyPolicyConfig = { ...config, privacyReferencePolicy: undefined };
  const noPrivacyPolicyBound = bindRegulatoryPolicyToRequest({ request, authority }, noPrivacyPolicyConfig);
  const noPrivacyPolicyEvaluation = evaluateRegulatoryPolicyV2(noPrivacyPolicyBound.request.action, regulatoryPolicy, NOW);
  const noPrivacyPolicyEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(noPrivacyPolicyBound.request), evaluation: noPrivacyPolicyEvaluation,
    tenantId, audience: f.claims.audience, executorId: f.runtime.executorId,
    issuedAt: NOW.toISOString(), validUntil: EXPIRY, issuerId: config.regulatoryIssuerId,
  }, f.issuer);
  await assert.rejects(withRegulatoryPreExecutionAdmission(noPrivacyPolicyConfig, () => { handlerCalls++; })(
    { ...noPrivacyPolicyBound, regulatoryEvidence: noPrivacyPolicyEvidence, approvals: [] }),
  (error: unknown) => error instanceof BesaAdmissionError && error.reasonCode === "PRIVACY_REFERENCE_POLICY_REQUIRED");
  assert.equal((await run(input)).result, "executed");
  assert.equal(handlerCalls, 1);
});

test("GDPR privacy reference conformance decisions match the frozen vector", () => {
  assert.equal(validatePrivacyReferencePolicyV2(privacyReferenceVector.policy), true);
  assert.equal(hashPrivacyReferencePolicyV2(privacyReferenceVector.policy), privacyReferenceVector.policyDigest);
  for (const testCase of privacyReferenceVector.cases) {
    assert.equal(matchesPrivacyReferencePolicyV2(testCase.context,
      testCase.action ?? privacyReferenceVector.action,
      (testCase.policy ?? privacyReferenceVector.policy) as PrivacyReferencePolicyV2,
      { tenantId: privacyReferenceVector.tenantId, controlIds: privacyReferenceVector.controlIds }),
    testCase.expected, testCase.caseId);
  }
});

test("receiver classification rejects non-matching actions before requesting an admission", async () => {
  const f = fixture();
  const policy = classificationPolicy("ALLOW");
  const input = bindClassification(f.input, policy);
  let admissionCalls = 0;
  let handlerCalls = 0;
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: policy,
    resolveAdmission(input) {
      admissionCalls++;
      return admitPreExecution(input, f.admissionConfig, NOW);
    },
  }, () => { handlerCalls++; return {}; });

  const modified = copy(input);
  modified.request.action.resource = "environment:production";
  modified.request.action.requestHash = hashRequest(modified.request.parameters);
  await assert.rejects(run(modified), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "ACTION_CLASSIFIED_DENY");
  assert.equal(admissionCalls, 0);
  assert.equal(handlerCalls, 0);
});

test("receiver classification rejects missing or substituted policy bindings before admission", async () => {
  const f = fixture();
  const policy = classificationPolicy("ALLOW");
  let admissionCalls = 0;
  let handlerCalls = 0;
  const run = withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: policy,
    resolveAdmission(input) {
      admissionCalls++;
      return admitPreExecution(input, f.admissionConfig, NOW);
    },
  }, () => { handlerCalls++; return {}; });

  for (const input of [f.input, bindClassification(f.input, {
    ...policy,
    policyId: "classification:attacker-policy",
  })]) {
    await assert.rejects(run(input), (error: unknown) =>
      error instanceof BesaAdmissionError &&
      error.reasonCode === "CLASSIFICATION_POLICY_BINDING_MISMATCH");
  }
  assert.equal(admissionCalls, 0);
  assert.equal(handlerCalls, 0);
});

test("receiver classification configuration must be valid at wrapper construction", () => {
  const f = fixture();
  assert.throws(() => withPreExecutionAdmission({
    ...f.runtime,
    classificationPolicy: { version: 1, policyId: "allow-all", defaultOutcome: "ALLOW", rules: [] },
  } as unknown as PreExecutionRuntimeConfig, () => undefined), /classification policy is invalid/);
});

const attacks: Array<[string, string, (f: ReturnType<typeof fixture>) => void]> = [
  ["unauthorized agent", "AUTHORITY_IDENTITY_MISMATCH", (f) => { f.input.request.action.agentId = "agent:attacker"; }],
  ["substituted principal", "AUTHORITY_IDENTITY_MISMATCH", (f) => { f.input.request.action.principalId = "principal:attacker"; }],
  ["prompt-injected delete production-db", "ACTION_NOT_GRANTED", (f) => {
    f.input.request.action.operation = "delete"; f.input.request.action.resource = "database:production";
  }],
  ["wrong audience / server A assertion reused for B", "AUTHORITY_AUDIENCE_MISMATCH", (f) => {
    f.input.authority = f.signAuthority({ audience: "https://server-a.example" });
  }],
  ["wrong resource", "AUTHORITY_ACTION_NOT_GRANTED", (f) => { f.input.request.action.resource = "database:other"; }],
  ["expired authority", "EXPIRY_AUTHORITY_NOT_ACTIVE", (f) => {
    f.input.authority = f.signAuthority({ expiresAt: NOW.toISOString() });
  }],
  ["insufficient scopes", "AUTHORITY_ACTION_NOT_GRANTED", (f) => {
    f.input.authority = f.signAuthority({ scopes: ["deployment:read"] });
  }],
  ["altered scopes without resigning", "SIGNATURE_AUTHORITY_INVALID", (f) => {
    (f.input.authority as ExternalAuthorityV1).scopes = ["other:scope"];
  }],
  ["forged issuer", "SIGNATURE_AUTHORITY_INVALID", (f) => {
    (f.input.authority as ExternalAuthorityV1).issuer = "https://forged.example";
  }],
  ["untrusted normalizer", "TRUST_AUTHORITY_NORMALIZER_UNTRUSTED", (f) => {
    f.admissionConfig.authorityTrustStore = emptyTrustStore();
  }],
  ["revoked normalizer", "TRUST_AUTHORITY_NORMALIZER_UNTRUSTED", (f) => {
    f.admissionConfig.authorityTrustStore = revokeTrustAnchor(f.admissionConfig.authorityTrustStore,
      publicKeyId(f.normalizer.publicKeyDer), NOW.toISOString());
  }],
  ["parameters inconsistent with constraints", "ACTION_REQUEST_MISMATCH", (f) => {
    f.input.request.parameters.environment = "production";
    f.input.request.action.requestHash = hashRequest(f.input.request.parameters);
  }],
  ["altered context", "ACTION_REQUEST_MISMATCH", (f) => { f.input.request.context.channel = "other"; }],
  ["unknown policy version", "POLICY_VERSION_UNKNOWN", (f) => { f.input.request.policy.version = 2; }],
  ["modified policy digest", "POLICY_DIGEST_MISMATCH", (f) => { f.input.request.policy.hash = "a".repeat(64); }],
  ["expired action produces denial evidence", "EXPIRY_ACTION_EXPIRED", (f) => {
    f.input.request.action.expiresAt = NOW.toISOString();
  }],
  ["future request time", "ADMISSION_REQUEST_TIME_INVALID", (f) => {
    f.input.request.requestedAt = "2026-10-03T12:00:01.000Z";
  }],
  ["unknown authority mechanism / downgrade", "AUTHORITY_MECHANISM_UNSUPPORTED", (f) => {
    (f.input.authority as ExternalAuthorityV1).mechanism = "identity-only" as never;
  }],
  ["malformed external authority", "SCHEMA_AUTHORITY_INVALID", (f) => { f.input.authority = { validated: true }; }],
  ["token/receipt confusion", "SCHEMA_AUTHORITY_INVALID", (f) => {
    f.input.authority = admitPreExecution(f.input, f.admissionConfig, NOW);
  }],
];
for (const [name, reason, mutate] of attacks) {
  test(`pre-execution fail closed: ${name}`, async () => {
    const f = fixture();
    mutate(f);
    let calls = 0;
    const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
    assert.equal(receipt.decision, "deny");
    assert.equal(receipt.reasonCode, reason);
    // Runtime verifier uses the same operator trust configuration.
    f.runtime.authorityTrustStore = f.admissionConfig.authorityTrustStore;
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input),
      (error: unknown) => error instanceof BesaAdmissionError && error.reasonCode === reason);
    assert.equal(calls, 0);
    assert.equal(f.receipts.length, 1);
    assert.equal(verifyPreExecutionAdmission(f.receipts[0], f.input, f.admissionConfig, NOW).valid, true);
  });
}

for (const field of ["agentId", "principalId", "operation", "resource", "tool", "nonce"] as const) {
  test(`ALLOW cannot be substituted onto another ${field}`, () => {
    const f = fixture();
    const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
    const other = copy(f.input);
    other.request.action[field] += "_other";
    assert.equal(verifyPreExecutionAdmission(receipt, other, f.admissionConfig, NOW).reasonCode,
      "ADMISSION_REQUEST_MISMATCH");
  });
}

test("altered parameters after ALLOW fail independent verification", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  f.input.request.parameters.commit = "malicious";
  assert.equal(verifyPreExecutionAdmission(receipt, f.input, f.admissionConfig, NOW).valid, false);
});

test("forged receipt, unsupported version and receipt/capability downgrade fail closed", async () => {
  const f = fixture();
  const original = admitPreExecution(f.input, f.admissionConfig, NOW);
  for (const altered of [
    { ...original, requestDigest: "a".repeat(64) },
    { ...original, artifactVersion: 2 },
    original.capability,
    { ...original, access_token: "secret" },
  ]) {
    let calls = 0;
    f.runtime.resolveAdmission = () => altered as PreExecutionAdmissionReceiptV1;
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input));
    assert.equal(calls, 0);
  }
  assert.equal(f.receipts.length, 0);
});

test("replay and concurrent duplicate execution have exactly one winner", async () => {
  const f = fixture();
  let calls = 0;
  const run = withPreExecutionAdmission(f.runtime, () => { calls++; return {}; });
  const results = await Promise.allSettled([run(f.input), run(f.input), run(f.input)]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(calls, 1);
  await assert.rejects(run(f.input), /replay key has already been consumed/);
  assert.equal(calls, 1);
});

test("failed execution is never automatically retried and consumes its nonce", async () => {
  const f = fixture();
  let calls = 0;
  const run = withPreExecutionAdmission(f.runtime, () => { calls++; throw new Error("tool failed"); });
  await assert.rejects(run(f.input));
  await assert.rejects(run(f.input), /replay key has already been consumed/);
  assert.equal(calls, 1);
  assert.equal(f.records[0]?.evidence.outcome, "failed");
});

test("verifier unavailable and admission sink failure block execution", async () => {
  for (const phase of ["verifier", "sink"] as const) {
    const f = fixture();
    let calls = 0;
    if (phase === "verifier") f.runtime.resolveAdmission = async () => { throw new Error("network down"); };
    else f.runtime.admissionSink = { async append() { throw new Error("disk down"); } };
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input),
      (error: unknown) => error instanceof BesaAdmissionError &&
        error.reasonCode === (phase === "verifier" ? "ADMISSION_VERIFIER_UNAVAILABLE" : "ADMISSION_RECORD_FAILED"));
    assert.equal(calls, 0);
  }
});

test("policy mutation or revocation during an await blocks execution", async () => {
  for (const threat of ["policy", "revocation", "expiry"] as const) {
    const f = fixture();
    let calls = 0;
    f.runtime.admissionSink = { async append(receipt) {
      f.receipts.push(receipt);
      if (threat === "policy") f.policy.rules[0]!.resources = ["environment:other"];
      else if (threat === "revocation") {
        f.runtime.authorityTrustStore = revokeTrustAnchor(f.runtime.authorityTrustStore,
          publicKeyId(f.normalizer.publicKeyDer), NOW.toISOString());
      } else f.runtime.clock = () => new Date(EXPIRY);
    } };
    // Use the same clock closure to make changes visible across all runtime checks.
    let current = new Date(NOW);
    if (threat === "expiry") {
      f.runtime.clock = () => new Date(current);
      f.runtime.admissionSink = { async append(receipt) { f.receipts.push(receipt); current = new Date(EXPIRY); } };
    }
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input));
    assert.equal(calls, 0);
  }
});

test("an admission expiring during replay consumption is rejected before the handler", async () => {
  const f = fixture();
  let now = new Date(NOW);
  const backingStore = new InMemoryReplayStore();
  let claimStatus: string | undefined;
  const delayedStore: ReplayStore = {
    mode: "enforced",
    async consume(key, expiresAt, consumedAt) {
      const result = await backingStore.consume(key, expiresAt, consumedAt);
      claimStatus = result.status;
      now = new Date(f.expiresAt);
      return result;
    },
  };
  let calls = 0;
  const run = withPreExecutionAdmission({ ...f.runtime, clock: () => new Date(now), replayStore: delayedStore },
    () => { calls++; return "unexpected"; });

  await assert.rejects(run(f.input), (error: unknown) =>
    typeof error === "object" && error !== null && "reasonCode" in error &&
    error.reasonCode === "EXPIRY_CAPABILITY_NOT_ACTIVE");
  assert.equal(claimStatus, "consumed", "a claim made before expiry stays consumed after the wait");
  assert.equal(calls, 0, "an admission expiring during replay I/O never reaches the protected handler");
});

test("async resolver and caller cannot mutate the admitted MCP invocation", async () => {
  const f = fixture();
  const call = { name: f.input.request.action.tool, arguments: copy(f.input.request.parameters) };
  const guarded = withBesaMcp({
    ...f.runtime, replayRequirement: "enforce",
    actionForCall: () => copy(f.input.request.action),
    capability: async (action) => {
      assert.ok(Object.isFrozen(action.constraints));
      assert.throws(() => { action.constraints.environment = "production"; });
      call.arguments.environment = "production";
      const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
      return receipt.capability!;
    },
  }, (actual) => {
    assert.ok(Object.isFrozen(actual.arguments));
    assert.equal((actual.arguments as { environment: string }).environment, "staging");
    return {};
  });
  await guarded(call);
});

test("canonical request / receipt fuzz parsing rejects ambiguity without executing getters", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  const reordered = Object.fromEntries(Object.entries(receipt).reverse());
  assert.equal(hashPreExecutionReceipt(reordered as PreExecutionAdmissionReceiptV1), hashPreExecutionReceipt(receipt));
  for (let i = 0; i < 100; i++) {
    const changed = { ...receipt, [`unknown_${i}`]: i % 2 === 0 ? null : ["extra"] };
    assert.equal(validatePreExecutionReceipt(changed).ok, false);
    assert.equal(verifyPreExecutionAdmission(changed, f.input, f.admissionConfig, NOW).valid, false);
  }
  for (const malformed of [null, [], 1, "token", {}, { artifactVersion: 2 }, { ...receipt, signature: "?" }]) {
    assert.equal(validatePreExecutionReceipt(malformed).ok, false);
  }
  let getterCalls = 0;
  const accessor = { ...receipt };
  Object.defineProperty(accessor, "signature", { enumerable: true, get() { getterCalls++; return receipt.signature; } });
  assert.equal(validatePreExecutionReceipt(accessor).ok, false);
  assert.equal(getterCalls, 0);
  const canonical = { ...receipt, reasonCode: Number.NaN };
  assert.equal(validatePreExecutionReceipt(canonical).ok, false);
});

test("enforced replay store unavailable or malformed fails closed", async () => {
  for (const response of [null, {}, { status: "consumed", enforced: false }]) {
    const f = fixture();
    let calls = 0;
    f.runtime.replayStore = { mode: "enforced", async consume() { return response as never; } } satisfies ReplayStore;
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input));
    assert.equal(calls, 0);
  }
});

test("delegation-backed authority rejects expired, forged and revoked chains", async () => {
  const f = fixture();
  const principal = generateKeyPair();
  const agent = generateKeyPair();
  const rootTrust = addTrustAnchor(emptyTrustStore(), principal.publicKeyDer, BEFORE);
  const delegation = createDelegation({
    issuerId: f.input.request.action.principalId, subjectId: f.input.request.action.agentId,
    subjectPublicKey: agent.publicKeyDer, allowedOperations: ["deploy"],
    allowedResources: ["environment:staging"], scopes: ["deployment:write"],
    constraints: { exact: {}, maximums: {} }, issuedAt: BEFORE, notBefore: BEFORE,
    expiresAt: EXPIRY, parentDelegationHash: null,
  }, principal);
  f.input.delegationChain = [delegation];
  f.input.authority = normalizeDelegationAuthority([delegation], f.input.request.action, {
    issuer: f.claims.issuer, audience: f.claims.audience, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: rootTrust,
    authenticatedAgentId: f.claims.agentId,
  });
  assert.throws(() => normalizeDelegationAuthority([delegation], f.input.request.action, {
    issuer: f.claims.issuer, audience: f.claims.audience, normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW), trustStore: rootTrust,
    authenticatedAgentId: "agent:other",
  }), /AUTHORITY_IDENTITY_MISMATCH/);
  f.admissionConfig.delegationTrustStore = rootTrust;
  assert.equal(admitPreExecution(f.input, f.admissionConfig, NOW).decision, "allow");
  const original = copy(f.input);
  for (const threat of ["expired", "future", "forged", "revoked", "revocation-field", "missing"] as const) {
    f.input = copy(original);
    f.admissionConfig.delegationTrustStore = rootTrust;
    if (threat === "expired") {
      f.input.delegationChain = [createDelegation({ ...delegation, expiresAt: NOW.toISOString() }, principal)];
    } else if (threat === "future") {
      f.input.delegationChain = [createDelegation({ ...delegation,
        issuedAt: "2026-10-03T12:00:30.000Z" }, principal)];
    } else if (threat === "forged") f.input.delegationChain![0]!.subjectId = "attacker";
    else if (threat === "revocation-field") Object.assign(f.input.delegationChain![0]!, { revoked: true });
    else if (threat === "missing") delete f.input.delegationChain;
    else f.admissionConfig.delegationTrustStore = revokeTrustAnchor(rootTrust,
      publicKeyId(principal.publicKeyDer), NOW.toISOString());
    assert.equal(admitPreExecution(f.input, f.admissionConfig, NOW).decision, "deny");
    f.runtime.delegationTrustStore = f.admissionConfig.delegationTrustStore;
    let calls = 0;
    await assert.rejects(withPreExecutionAdmission(f.runtime, () => { calls++; return {}; })(f.input));
    assert.equal(calls, 0);
  }
});

test("EMA adapter accepts verified access-token claims, never an ID-JAG or ID token", async () => {
  const f = fixture();
  const verified: VerifiedAccessTokenClaims = { tokenUse: "access-token", issuer: f.claims.issuer,
    principalId: f.claims.principalId, agentId: f.claims.agentId, audience: [f.claims.audience],
    scopes: f.claims.scopes, notBefore: BEFORE, expiresAt: f.claims.expiresAt };
  const options = {
    issuer: f.claims.issuer, audience: f.claims.audience, normalizerId: "normalizer:enterprise",
    grant: { tools: f.claims.tools, operations: f.claims.operations, resources: f.claims.resources,
      scopes: f.claims.scopes, constraints: f.claims.constraints }, keyPair: f.normalizer,
    clock: () => new Date(NOW), profile: "mcp-ema" as const,
    verify: async (): Promise<VerifiedAccessTokenClaims> => verified,
  };
  const authority = await normalizeAccessTokenAuthority("raw-bearer-secret", options);
  assert.equal(authority.mechanism, "mcp-ema-access-token");
  assert.ok(!canonicalize(authority).includes("raw-bearer-secret"));
  for (const bad of [
    { ...verified, tokenUse: "id-jag" }, { ...verified, tokenUse: "id-token" },
    { ...verified, issuer: "https://forged.example" }, { ...verified, audience: ["other"] },
    { ...verified, scopes: [] }, { ...verified, expiresAt: NOW.toISOString() },
  ]) await assert.rejects(normalizeAccessTokenAuthority("raw", {
    ...options, verify: async () => bad as VerifiedAccessTokenClaims,
  }));
  await assert.rejects(normalizeAccessTokenAuthority("raw", {
    ...options, verify: async () => { throw new Error("signature invalid"); },
  }), /AUTHORITY_ASSERTION_VERIFICATION_FAILED/);
});

test("workload identity must pass both operator authorization and exact-action policy", async () => {
  const f = fixture();
  const spiffeId = "spiffe://example.org/agent/release";
  const authority = await normalizeWorkloadAuthority("jwt-svid", {
    issuer: f.claims.issuer, audience: f.claims.audience, principalId: f.claims.principalId, spiffeId,
    normalizerId: "normalizer:enterprise", keyPair: f.normalizer, clock: () => new Date(NOW),
    grant: { tools: f.claims.tools, operations: ["deploy"], resources: ["environment:staging"],
      scopes: f.claims.scopes, constraints: f.claims.constraints },
    verify: async () => ({ tokenUse: "workload-identity", issuer: f.claims.issuer, spiffeId,
      audience: [f.claims.audience], notBefore: BEFORE, expiresAt: f.claims.expiresAt }),
  });
  f.input.authority = authority;
  f.input.request.action.agentId = spiffeId;
  f.policy.rules[0]!.agents = [spiffeId];
  f.input.request.policy.hash = hashActionPolicy(f.policy);
  assert.equal(admitPreExecution(f.input, f.admissionConfig, NOW).decision, "allow");
  f.input.request.action.operation = "delete";
  assert.equal(admitPreExecution(f.input, f.admissionConfig, NOW).reasonCode, "AUTHORITY_ACTION_NOT_GRANTED");
  assert.equal(validateExternalAuthority({ ...authority, token: "raw" }).ok, false);
  await assert.rejects(normalizeWorkloadAuthority("jwt-svid", {
    issuer: f.claims.issuer, audience: f.claims.audience, principalId: f.claims.principalId,
    spiffeId: "spiffe://example.org/agent/other", normalizerId: "normalizer:enterprise",
    keyPair: f.normalizer, clock: () => new Date(NOW),
    grant: { tools: f.claims.tools, operations: ["deploy"], resources: ["environment:staging"],
      scopes: f.claims.scopes, constraints: f.claims.constraints },
    verify: async () => ({ tokenUse: "workload-identity", issuer: f.claims.issuer, spiffeId,
      audience: [f.claims.audience], notBefore: BEFORE, expiresAt: f.claims.expiresAt }),
  }), /AUTHORITY_IDENTITY_MISMATCH/);
});

test("receipt must prove authority was valid at admission time, not only execution time", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  const { signature: _signature, ...body } = receipt;
  const earlier = { ...body, issuedAt: "2026-10-03T10:00:00.000Z" };
  const forged = { ...earlier, signature: signWithKeyPair(
    signatureMessage("pre-execution-admission", earlier), f.issuer).toString("base64") };
  assert.equal(verifyPreExecutionAdmission(forged, f.input, f.admissionConfig, NOW).valid, false);
});

test("independent crypto verifier checks the admission signature and request digest", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  const { signature, ...body } = receipt;
  const pinnedKey = createPublicKey({ key: Buffer.from(f.issuer.publicKeyDer, "base64"),
    format: "der", type: "spki" });
  const bytes = Buffer.from(`besa:pre-execution-admission:v1\0${canonicalize(body)}`, "utf8");
  assert.equal(verifySignature(null, bytes, pinnedKey, Buffer.from(signature, "base64")), true);
  const digest = createHash("sha256").update(
    `besa:pre-execution-request:v1\0${canonicalize(f.input.request)}`, "utf8").digest("hex");
  assert.equal(receipt.requestDigest, digest);
  assert.equal(verifySignature(null, Buffer.from(canonicalize(body)), pinnedKey,
    Buffer.from(signature, "base64")), false);
});

test("rotated keys preserve audit verification and reject retired keys for execution", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  const successor = generateKeyPair();
  const later = new Date("2026-10-03T12:01:00.000Z");
  f.admissionConfig.trustStore = applyKeyRotation(f.admissionConfig.trustStore,
    createKeyRotation(f.issuer, successor, later.toISOString()));
  assert.equal(verifyPreExecutionAdmission(receipt, f.input, f.admissionConfig, later, "audit").valid, true);
  assert.equal(verifyPreExecutionAdmission(receipt, f.input, f.admissionConfig, later, "audit").authorized, false);
  assert.equal(verifyPreExecutionAdmission(receipt, f.input, f.admissionConfig, later).authorized, false);
  f.admissionConfig.keyPair = successor;
  const fresh = admitPreExecution(f.input, f.admissionConfig, later);
  assert.equal(verifyPreExecutionAdmission(fresh, f.input, f.admissionConfig, later).authorized, true);
});

test("policy and delegation constraints cannot be satisfied by inherited properties", () => {
  const f = fixture();
  const exact = JSON.parse('{"__proto__":{}}') as Record<string, never>;
  f.policy.rules[0]!.constraints.exact = exact;
  assert.equal(admitAction(f.input.request.action, f.policy, NOW).reasonCode, "CONSTRAINT_VIOLATION");
  const principal = generateKeyPair();
  const agent = generateKeyPair();
  const delegation = createDelegation({
    issuerId: f.claims.principalId, subjectId: f.claims.agentId, subjectPublicKey: agent.publicKeyDer,
    allowedOperations: ["deploy"], allowedResources: ["environment:staging"], scopes: f.claims.scopes,
    constraints: { exact, maximums: {} }, issuedAt: BEFORE, notBefore: BEFORE, expiresAt: EXPIRY,
    parentDelegationHash: null,
  }, principal);
  const trust = addTrustAnchor(emptyTrustStore(), principal.publicKeyDer, BEFORE);
  assert.equal(verifyActionDelegation([delegation], f.input.request.action, trust, NOW).reasonCode,
    "DELEGATION_ACTION_NOT_GRANTED");
});

test("malformed canonical intent fails before resolution or execution", async () => {
  const f = fixture();
  let resolverCalls = 0;
  f.runtime.resolveAdmission = () => { resolverCalls++; throw new Error("must not resolve"); };
  let toolCalls = 0;
  const run = withPreExecutionAdmission(f.runtime, () => { toolCalls++; return {}; });
  const malformed = { ...f.input, request: { ...f.input.request, parameters: { bad: Number.NaN } } };
  await assert.rejects(run(malformed), /SCHEMA_PRE_EXECUTION_REQUEST_INVALID/);
  const invalidVersion = { ...f.input, request: { ...f.input.request, requestVersion: 2 } };
  await assert.rejects(run(invalidVersion as PreExecutionAdmissionInput));
  assert.equal(resolverCalls, 0);
  assert.equal(toolCalls, 0);
  assert.equal(verifyExternalAuthority(f.input.authority, null as never,
    f.claims.audience, f.admissionConfig.authorityTrustStore, NOW).valid, false);
});

test("seeded receipt parsing and canonical-order properties remain deterministic", () => {
  const f = fixture();
  const receipt = admitPreExecution(f.input, f.admissionConfig, NOW);
  let seed = 0x5be5a;
  const next = (): number => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed; };
  const values: unknown[] = [null, false, "token", 3, [], {}, { artifactVersion: 999 }];
  for (let sample = 0; sample < 128; sample++) {
    const fields = Object.entries(receipt);
    for (let i = fields.length - 1; i > 0; i--) {
      const index = next() % (i + 1);
      [fields[i], fields[index]] = [fields[index]!, fields[i]!];
    }
    const permuted = Object.fromEntries(fields) as PreExecutionAdmissionReceiptV1;
    assert.equal(hashPreExecutionReceipt(permuted), hashPreExecutionReceipt(receipt));
    const malformed = Object.fromEntries(fields.slice(0, next() % fields.length).map(
      ([key]) => [key, values[next() % values.length]],
    ));
    const first = validatePreExecutionReceipt(malformed);
    const second = validatePreExecutionReceipt(malformed);
    assert.deepEqual(first, second);
    assert.equal(first.ok, false);
  }
  // These v1 JavaScript JSON equivalences are deliberately frozen, not JCS.
  assert.equal(canonicalize({ "10": "ten", "2": "two" }), '{"2":"two","10":"ten"}');
  assert.equal(canonicalize(-0), canonicalize(0));
});

test("known revoked intermediate and leaf keys cannot retain delegated authority", () => {
  const f = fixture();
  const principal = generateKeyPair();
  const broker = generateKeyPair();
  const leaf = generateKeyPair();
  const root = createDelegation({
    issuerId: f.claims.principalId, subjectId: "agent:broker", subjectPublicKey: broker.publicKeyDer,
    allowedOperations: ["deploy"], allowedResources: ["environment:staging"], scopes: f.claims.scopes,
    constraints: { exact: {}, maximums: {} }, issuedAt: BEFORE, notBefore: BEFORE,
    expiresAt: EXPIRY, parentDelegationHash: null,
  }, principal);
  const child = createDelegation({ ...root, delegationId: undefined, issuerId: "agent:broker",
    subjectId: f.claims.agentId, subjectPublicKey: leaf.publicKeyDer,
    parentDelegationHash: hashDelegation(root) }, broker);
  const trusted = addTrustAnchor(addTrustAnchor(addTrustAnchor(emptyTrustStore(),
    principal.publicKeyDer, BEFORE), broker.publicKeyDer, BEFORE), leaf.publicKeyDer, BEFORE);
  assert.equal(verifyActionDelegation([root, child], f.input.request.action, trusted, NOW).valid, true);
  for (const compromised of [broker, leaf]) {
    const revoked = revokeTrustAnchor(trusted, publicKeyId(compromised.publicKeyDer), NOW.toISOString());
    assert.equal(verifyActionDelegation([root, child], f.input.request.action, revoked, NOW).reasonCode,
      "TRUST_DELEGATION_KEY_REVOKED");
  }
});

// Approval-nonce acceptance on the real regulatory admission path. Each run gets a fresh action replay
// store so that only the approval-nonce namespace can block a second execution.
function approvalAdmissionFixture(now = NOW) {
  const before = new Date(now.getTime() - 60 * 60 * 1000).toISOString();
  const expiry = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
  const f = fixture(now);
  const approver = generateKeyPair();
  const trust = addTrustAnchor(f.admissionConfig.trustStore, approver.publicKeyDer, before);
  const regulatoryPolicy = {
    version: 2 as const, policyId: "regulated-release", effectiveFrom: before, expiresAt: null,
    profiles: [{ profileId: "dora-prod", framework: "DORA" as const, jurisdiction: "EU",
      entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2", "DORA-2024-1774-ART17"] }],
    rules: [{ ruleId: "prod-release-approval", controlId: "DORA-2022-2554-ART9-2",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "REQUIRE_APPROVAL" as const, required: true, approvalRoles: ["change-approver"],
      minApprovers: 1, separationFromAgent: true },
    { ruleId: "dora-change-approval", controlId: "DORA-2024-1774-ART17",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "REQUIRE_APPROVAL" as const, required: true, approvalRoles: ["change-approver"],
      minApprovers: 1, separationFromAgent: true }],
  };
  const bound = bindRegulatoryPolicyToRequest(f.input, {
    ...f.runtime, regulatoryPolicy, regulatoryTrustStore: trust, regulatoryTenantId: "tenant:one",
    regulatoryIssuerId: "regulatory:receiver", regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [],
  });
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, NOW);
  const approval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: now.toISOString(), expiresAt: expiry, nonce: "approval_nonce_0123456789" }, approver);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: [hashHumanApprovalV2(approval)], tenantId: "tenant:one", audience: f.claims.audience,
    issuedAt: now.toISOString(), executorId: f.runtime.executorId, validUntil: expiry, issuerId: "regulatory:receiver" }, f.issuer);
  const trustedApprovers = [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId: "person:alice",
    authorityReference: "org:change-manager", roles: ["change-approver"] }];
  const baseConfig = { ...f.runtime, regulatoryPolicy, regulatoryTrustStore: trust,
    regulatoryTenantId: "tenant:one", regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers };
  return { f, bound, approver, approval, evidence, baseConfig,
    input: { ...bound, regulatoryEvidence: evidence, approvals: [approval] } };
}

test("approval replay is rejected across executions sharing an approval-nonce store, handler runs once", async () => {
  const a = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const handler = () => { calls++; return "ok"; };
  const first = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, handler);
  await first(a.input);
  const second = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, handler);
  await assert.rejects(second(a.input), /REGULATORY_APPROVAL_NONCE_REPLAY/);
  assert.equal(calls, 1);
});

test("actual regulatory admission requires two distinct trusted approvals and consumes both once", async () => {
  const a = approvalAdmissionFixture();
  const secondApprover = generateKeyPair();
  const secondId = publicKeyId(secondApprover.publicKeyDer);
  const trustedApprovers = [...a.baseConfig.trustedApprovers, { publicKeyId: secondId,
    approverId: "person:bob", authorityReference: "org:change-manager", roles: ["change-approver"] }];
  const policy = { ...a.baseConfig.regulatoryPolicy, rules: a.baseConfig.regulatoryPolicy.rules.map((rule) =>
    ({ ...rule, minApprovers: 2 })) };
  const bound = bindRegulatoryPolicyToRequest(a.bound, { ...a.baseConfig, regulatoryPolicy: policy });
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, policy, NOW);
  const secondApproval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:bob", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: a.f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_bob_0123456789" }, secondApprover);
  const firstApproval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: a.f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_alice_0123456789" }, a.approver);
  const approvals = [firstApproval, secondApproval];
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: approvals.map(hashHumanApprovalV2), tenantId: "tenant:one",
    audience: a.f.claims.audience, issuedAt: NOW.toISOString(), validUntil: EXPIRY,
    executorId: a.baseConfig.executorId, issuerId: "regulatory:receiver" }, a.f.issuer);
  const config = { ...a.baseConfig, regulatoryPolicy: policy,
    regulatoryTrustStore: addTrustAnchor(a.baseConfig.regulatoryTrustStore, secondApprover.publicKeyDer, BEFORE),
    trustedApprovers };
  const input = { ...bound, regulatoryEvidence: evidence, approvals };

  const inputForApprovals = (approvalSet: typeof approvals) => ({
    ...bound,
    regulatoryEvidence: createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
      evaluation, approvalDigests: approvalSet.map(hashHumanApprovalV2), tenantId: "tenant:one",
      audience: a.f.claims.audience, issuedAt: NOW.toISOString(), validUntil: EXPIRY,
      executorId: a.baseConfig.executorId, issuerId: "regulatory:receiver" }, a.f.issuer),
    approvals: approvalSet,
  });
  let deniedCalls = 0;
  const underQuorum = withRegulatoryPreExecutionAdmission({ ...config, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: new InMemoryReplayStore() }, () => { deniedCalls++; return "unexpected"; });
  await assert.rejects(underQuorum(inputForApprovals([firstApproval])), /REGULATORY_APPROVAL_QUORUM_UNSATISFIED/);
  assert.equal(deniedCalls, 0, "one approval cannot satisfy a two-approver execution boundary");

  const samePersonSecondKey = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: a.f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_alice_second_key_01" }, secondApprover);
  const duplicateIdentityConfig = { ...config, trustedApprovers: trustedApprovers.map((approver) =>
    approver.publicKeyId === secondId ? { ...approver, approverId: "person:alice" } : approver) };
  const duplicateIdentity = withRegulatoryPreExecutionAdmission({ ...duplicateIdentityConfig,
    replayStore: new InMemoryReplayStore(), approvalNonceStore: new InMemoryReplayStore() },
  () => { deniedCalls++; return "unexpected"; });
  await assert.rejects(duplicateIdentity(inputForApprovals([firstApproval, samePersonSecondKey])),
    /REGULATORY_APPROVAL_QUORUM_UNSATISFIED/);
  assert.equal(deniedCalls, 0, "two signing keys bound to one approver identity cannot satisfy a two-person quorum");

  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const execute = withRegulatoryPreExecutionAdmission({ ...config, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await execute(input);
  assert.equal(calls, 1);
  const replay = withRegulatoryPreExecutionAdmission({ ...config, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "unexpected"; });
  await assert.rejects(replay(input), /REGULATORY_APPROVAL_NONCE_REPLAY/);
  assert.equal(calls, 1);
});

test("partial approval nonce consumption fails closed at the two-approver admission boundary", async () => {
  const a = approvalAdmissionFixture();
  const secondApprover = generateKeyPair();
  const secondId = publicKeyId(secondApprover.publicKeyDer);
  const trustedApprovers = [...a.baseConfig.trustedApprovers, { publicKeyId: secondId,
    approverId: "person:bob", authorityReference: "org:change-manager", roles: ["change-approver"] }];
  const policy = { ...a.baseConfig.regulatoryPolicy, rules: a.baseConfig.regulatoryPolicy.rules.map((rule) =>
    ({ ...rule, minApprovers: 2 })) };
  const bound = bindRegulatoryPolicyToRequest(a.bound, { ...a.baseConfig, regulatoryPolicy: policy });
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, policy, NOW);
  const approvals = [createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:alice", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: a.f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY, nonce: "approval_nonce_alice_partial_012345" }, a.approver),
  createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:bob", authorityReference: "org:change-manager", role: "change-approver",
    tenantId: "tenant:one", audience: a.f.claims.audience, policyDigest: evaluation.policyDigest,
    approvedAt: NOW.toISOString(), expiresAt: EXPIRY,
    nonce: "approval_nonce_bob_partial_012345" }, secondApprover)];
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: approvals.map(hashHumanApprovalV2), tenantId: "tenant:one",
    audience: a.f.claims.audience, issuedAt: NOW.toISOString(), validUntil: EXPIRY,
    executorId: a.baseConfig.executorId, issuerId: "regulatory:receiver" }, a.f.issuer);
  const config = { ...a.baseConfig, regulatoryPolicy: policy,
    regulatoryTrustStore: addTrustAnchor(a.baseConfig.regulatoryTrustStore, secondApprover.publicKeyDer, BEFORE),
    trustedApprovers };
  const input = { ...bound, regulatoryEvidence: evidence, approvals };
  const approvalStore = new InMemoryReplayStore();
  const secondKey = approvalNonceKeyV2(approvals[1]!.approvalId, approvals[1]!.nonce);
  const seeded = await approvalStore.consume(secondKey, approvals[1]!.expiresAt, NOW);
  assert.equal(seeded.status, "consumed");

  let handlerCalls = 0;
  const attempt = () => withRegulatoryPreExecutionAdmission({ ...config,
    replayStore: new InMemoryReplayStore(), approvalNonceStore: approvalStore }, () => {
    handlerCalls++;
    return "unexpected";
  })(input);
  await assert.rejects(attempt(), /REGULATORY_APPROVAL_NONCE_REPLAY/);
  await assert.rejects(attempt(), /REGULATORY_APPROVAL_NONCE_REPLAY/);
  assert.equal(handlerCalls, 0, "partial nonce consumption and retry must never reach the protected handler");
  assert.equal((await approvalStore.consume(approvalNonceKeyV2(approvals[0]!.approvalId, approvals[0]!.nonce),
    approvals[0]!.expiresAt, NOW)).status, "replay", "the earlier approval remains consumed after later-claim failure");
});

test("regulatory submission gate rejects caller-selected profiles and malformed payloads before protected execution", async () => {
  const a = approvalAdmissionFixture();
  let calls = 0;
  const allowed = withRegulatorySubmissionAdmission(a.baseConfig, {
    CRA: { entityReference: "entity:receiver", destination: "authority:receiver", jurisdiction: "EU",
      payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: ["report.submit"] },
    DORA_INCIDENT: { entityReference: "entity:receiver", destination: "authority:receiver", jurisdiction: "DE",
      payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: ["dora.incident.report.submit"] },
  }, () => { calls++; throw new Error("must not execute"); });
  const call = (submission: unknown) => allowed({ request: { parameters: {
    besaRegulatorySubmissionV2: submission,
  } } } as never);
  await assert.rejects(call({ version: 2, profileId: "DAC7" }), /REGULATORY_SUBMISSION_SCHEMA_INVALID/);
  await assert.rejects(call({ version: 2, profileId: "CRA", schemaVersion: "v1", actionType: "report.submit",
    entityReference: "entity:attacker", destination: "authority:receiver", reportingPeriod: null,
    payloadDigest: "a".repeat(64), authorizationReference: "authorization:synthetic",
    evidenceReferences: ["evidence:synthetic"], attributes: { manufacturerReference: "entity:attacker",
      productReference: "product:synthetic",
      incidentOrChangeReference: "incident:synthetic", reportingStage: "initial" } }),
  /REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED/);
  await assert.rejects(call({ version: 2, profileId: "DORA_INCIDENT", schemaVersion: "v1",
    actionType: "dora.incident.report.submit", entityReference: "entity:receiver", destination: "authority:receiver",
    reportingPeriod: null, payloadDigest: "a".repeat(64), authorizationReference: "authorization:synthetic",
    evidenceReferences: ["evidence:synthetic"], attributes: { reportingEntityReference: "entity:receiver",
      jurisdiction: "DE", incidentReference: "incident:synthetic", submissionType: "unknown-stage",
      reportDigest: "b".repeat(64) } }), /REGULATORY_SUBMISSION_SCHEMA_INVALID/);
  assert.equal(calls, 0);
});

test("ICS2 admission binds the technical sender reference to a receiver-pinned authenticated principal", async () => {
  const ics2Now = new Date("2026-12-11T12:00:00.000Z");
  const ics2Before = "2026-12-11T11:00:00.000Z";
  const ics2Expiry = "2026-12-11T12:05:00.000Z";
  const a = approvalAdmissionFixture(ics2Now);
  const f = a.f;
  const payload = { synthetic: true, shipment: "shipment:ics2-fixture" };
  const principalId = f.claims.principalId;
  const senderBinding = { senderReference: "sender:receiver-approved", principalId };
  const envelope = {
    version: 2,
    profileId: "ICS2_AIR",
    schemaVersion: "v1",
    actionType: "ics2.ens.amend",
    entityReference: "entity:filing-party",
    destination: f.claims.audience,
    reportingPeriod: null,
    payloadDigest: hashRequest(payload),
    authorizationReference: "authorization:ics2-fixture",
    evidenceReferences: ["evidence:ics2-fixture"],
    attributes: {
      filingPartyReference: "entity:filing-party",
      technicalSenderReference: senderBinding.senderReference,
      shipmentReference: "shipment:ics2-fixture",
      airWaybillReference: "awb:synthetic-01",
      filingStage: "PRE_LOADING",
    },
  };
  const parameters = { ...f.input.request.parameters, submissionPayload: payload,
    besaRegulatorySubmissionV2: envelope };
  const action = { ...f.input.request.action, tool: "ics2.ens", operation: "amend",
    resource: "shipment:ics2-fixture", scopes: ["customs:amend"],
    requestHash: hashRequest(parameters), constraints: structuredClone(parameters) };
  const policy: ActionPolicyV1 = { version: 1, policyId: "ics2-test", delegationRequired: false,
    rules: [{ ruleId: "ics2-amend", principals: [principalId], agents: [f.claims.agentId],
      tools: ["ics2.ens"], operations: ["amend"], resources: ["shipment:ics2-fixture"],
      allowedScopes: ["customs:amend"], maxRisk: "high", constraints: { exact: parameters, maximums: {} } }] };
  const regulatoryPolicy: RegulatoryPolicyBundleV2 = { version: 2, policyId: "ics2-test-policy",
    effectiveFrom: BEFORE, expiresAt: null,
    profiles: [{ profileId: "ics2-test", framework: "ICS2_AIR", jurisdiction: "EU",
      entityCategory: "economic-operator-with-ENS-duty-or-authority", controlIds: ["ICS2-UCC-952-2013-ART127"] }],
    rules: [{ ruleId: "ics2-admit", controlId: "ICS2-UCC-952-2013-ART127", tools: ["ics2.ens"],
      operations: ["amend"], resources: ["shipment:ics2-fixture"], outcome: "ALLOW", required: true,
      approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
  const regulatoryTrustStore = addTrustAnchor(f.admissionConfig.trustStore, f.issuer.publicKeyDer, ics2Before);
  const config = { ...a.baseConfig, policy, regulatoryPolicy, regulatoryTrustStore,
    regulatoryTenantId: "tenant:ics2", regulatoryIssuerId: "regulatory:ics2",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [] };
  const authority = f.signAuthority({ tools: ["ics2.ens"], operations: ["amend"],
    resources: ["shipment:ics2-fixture"], scopes: ["customs:amend"], constraints: { exact: {}, maximums: {} } });
  const rawInput = { ...f.input, authority,
    request: { ...f.input.request, action, parameters,
      policy: { id: policy.policyId, version: 1 as const, hash: hashActionPolicy(policy) } } };
  const bound = bindRegulatoryPolicyToRequest(rawInput, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, ics2Now);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request),
    evaluation, approvalDigests: [], tenantId: "tenant:ics2", audience: f.claims.audience,
    issuedAt: ics2Now.toISOString(), executorId: f.runtime.executorId, validUntil: ics2Expiry,
    issuerId: "regulatory:ics2" }, f.issuer);
  const input = { ...bound, regulatoryEvidence: evidence, approvals: [] };
  const admissionConfig = { ...f.admissionConfig, policy };
  const runtime = { ...config,
    resolveAdmission: (request: PreExecutionAdmissionInput) => admitPreExecution(request, admissionConfig, ics2Now) };
  const receiverProfile = {
    ICS2_AIR: { entityReference: "entity:filing-party", destination: f.claims.audience,
      jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: [envelope.actionType], payloadValidationMode: "ENVELOPE_ONLY" as const, technicalSenderBinding: senderBinding },
  };
  let calls = 0;
  const run = withRegulatorySubmissionAdmission(runtime, receiverProfile, () => { calls++; return "executed"; });
  const implicitMode = structuredClone(receiverProfile);
  delete (implicitMode.ICS2_AIR as { payloadValidationMode?: string }).payloadValidationMode;
  assert.equal(validateReceiverSubmissionProfilesV2(implicitMode), false);
  const amendmentOnly = structuredClone(receiverProfile);
  amendmentOnly.ICS2_AIR.actionTypes = ["ics2.ens.amend"];
  delete (amendmentOnly.ICS2_AIR as { payloadValidationMode?: string }).payloadValidationMode;
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentOnly), false);
  const amendmentEnvelopeOnly = structuredClone(amendmentOnly);
  amendmentEnvelopeOnly.ICS2_AIR.payloadValidationMode = "ENVELOPE_ONLY";
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentEnvelopeOnly), true);
  const submissionEnvelopeOnly = structuredClone(receiverProfile);
  submissionEnvelopeOnly.ICS2_AIR.actionTypes = ["ics2.ens.submit"];
  assert.equal(validateReceiverSubmissionProfilesV2(submissionEnvelopeOnly), false);
  const unsupportedAction = structuredClone(receiverProfile);
  unsupportedAction.ICS2_AIR.actionTypes = ["ics2.ens.cancel"];
  assert.equal(validateReceiverSubmissionProfilesV2(unsupportedAction), false);
  const mixedActions = structuredClone(amendmentEnvelopeOnly);
  mixedActions.ICS2_AIR.actionTypes = ["ics2.ens.amend", "admin.delete"];
  assert.equal(validateReceiverSubmissionProfilesV2(mixedActions), false);
  const amendmentSchemaMode = { ICS2_AIR: { ...amendmentEnvelopeOnly.ICS2_AIR,
    payloadValidationMode: "OFFICIAL_SCHEMA" as const,
    officialPayloadSchema: { schemaId: "ICS2_AIR_IE3F20_XSD", version: "V2",
      sha256: "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e" } } };
  assert.equal(validateReceiverSubmissionProfilesV2(amendmentSchemaMode), false);
  const wrongSender = structuredClone(input);
  wrongSender.request.parameters.besaRegulatorySubmissionV2 = { ...envelope,
    attributes: { ...envelope.attributes, technicalSenderReference: "sender:attacker" } };
  await assert.rejects(run(wrongSender as never), /REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED/);
  const wrongPrincipal = structuredClone(input);
  wrongPrincipal.request.action.principalId = "principal:attacker";
  await assert.rejects(run(wrongPrincipal as never), /REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED/);
  assert.equal(calls, 0);
  const admitted = await run(input as never);
  assert.equal(admitted.result, "executed");
  assert.equal(admitted.receipt.decision, "allow");
  assert.equal(calls, 1);
  assert.throws(() => withRegulatorySubmissionAdmission(runtime, {
    ICS2_AIR: { entityReference: "entity:filing-party", destination: f.claims.audience,
      jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: ["ics2.ens.submit"], payloadValidationMode: "ENVELOPE_ONLY" as const,
      technicalSenderBinding: senderBinding },
  }, () => "unreachable"), /receiver submission profile configuration is invalid/);
});

test("EUDR admission binds the V4 operator access identifier to a receiver-pinned authenticated principal", async () => {
  const a = approvalAdmissionFixture();
  const payload = { synthetic: true, statement: "dds:fixture" };
  const principalId = a.input.request.action.principalId;
  const operatorAccessIdentifier = "operator-access:receiver-approved";
  const controlId = "EUDR-2023-1115-ART4";
  const regulatoryPolicy = { ...a.baseConfig.regulatoryPolicy, profiles: [{ profileId: "eudr-receiver",
    framework: "EUDR" as const, jurisdiction: "EU", entityCategory: "large-medium-operator", controlIds: [controlId] }],
    rules: a.baseConfig.regulatoryPolicy.rules.map((rule) => ({ ...rule, controlId })) };
  const actionType = "eudr.dds.submit";
  const eudrPin = { schemaId: "EUDR_DDS_V4_ACCEPTANCE", version: "V4",
    sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888" } as const;
  const receiverProfiles = { EUDR: { entityReference: "operator:legal-entity", destination: a.input.request.audience,
    jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"], actionTypes: [actionType],
    operatorAccessBinding: { operatorAccessIdentifier, principalId }, officialPayloadSchema: eudrPin } };
  const envelope = { version: 2, profileId: "EUDR", schemaVersion: "v1", actionType,
    payloadValidation: { kind: "schema" as const, pin: eudrPin },
    entityReference: "operator:legal-entity", destination: a.input.request.audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:eudr-fixture",
    evidenceReferences: ["evidence:eudr-fixture"], attributes: {
      operatorReference: "operator:legal-entity", operatorAccessIdentifier,
      productClassification: "product:synthetic", dueDiligenceStatementReference: "dds:fixture",
      geolocationEvidenceDigest: "a".repeat(64),
    } };
  let calls = 0;
  const run = withRegulatorySubmissionAdmission({ ...a.baseConfig, regulatoryPolicy }, receiverProfiles,
    () => { calls++; return "executed"; });
  const input = { ...a.input, request: { ...a.input.request,
    action: { ...a.input.request.action, tool: "eudr.dds", operation: "submit" }, parameters: {
    ...a.input.request.parameters, submissionPayload: payload, besaRegulatorySubmissionV2: envelope,
  } } };
  const changedIdentifier = structuredClone(input);
  changedIdentifier.request.parameters.besaRegulatorySubmissionV2.attributes.operatorAccessIdentifier = "operator-access:other";
  await assert.rejects(run(changedIdentifier as never), /REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED/);
  const changedPrincipal = structuredClone(input);
  changedPrincipal.request.action.principalId = "principal:other";
  await assert.rejects(run(changedPrincipal as never), /REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED/);
  assert.equal(calls, 0);
  const noIdentityContext = withRegulatorySubmissionAdmission({ ...a.baseConfig, regulatoryPolicy }, {
    EUDR: { entityReference: "operator:legal-entity", destination: a.input.request.audience,
      jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"], actionTypes: [actionType],
      officialPayloadSchema: eudrPin },
  }, () => "unreachable");
  await assert.rejects(noIdentityContext(input as never), /REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED/);
});

test("EUDR receiver-pinned validation gates SOAP submission and derives BodyIdentity from receiver trust", async () => {
  const build = () => {
    const admissionTime = new Date("2026-12-31T12:00:00.000Z");
    const f = fixture(admissionTime);
    const payload = "synthetic:eudr-payload";
    const actionType = "eudr.dds.submit";
    const controlId = "EUDR-2023-1115-ART4";
    const regulatoryPolicy = { version: 2 as const, policyId: "eudr-schema-admission", effectiveFrom: f.before,
      expiresAt: null, profiles: [{ profileId: "eudr-receiver", framework: "EUDR" as const,
        jurisdiction: "EU", entityCategory: "large-medium-operator", controlIds: [controlId] }],
      rules: [{ ruleId: "eudr-submit", controlId, tools: ["eudr.dds"], operations: ["submit"],
        resources: ["dds:synthetic"], outcome: "ALLOW" as const, required: true,
        approvalRoles: [], minApprovers: 0, separationFromAgent: false }] };
    const pin = { schemaId: "EUDR_DDS_V4_ACCEPTANCE" as const, version: "V4",
      sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888" };
    const receiverProfiles = { EUDR: { entityReference: "operator:synthetic", destination: f.claims.audience,
      jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: [actionType], operatorAccessBinding: {
        operatorAccessIdentifier: "operator-access:synthetic", principalId: f.input.request.action.principalId,
      }, officialPayloadSchema: pin } };
    const parameters = { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2 as const, profileId: "EUDR" as const, schemaVersion: "v1", actionType,
      payloadValidation: { kind: "schema" as const, pin }, entityReference: "operator:synthetic",
      destination: f.claims.audience, reportingPeriod: null, payloadDigest: hashRequest(payload),
      authorizationReference: "authorization:eudr-synthetic", evidenceReferences: ["evidence:eudr-synthetic"],
      attributes: { operatorReference: "operator:synthetic", operatorAccessIdentifier: "operator-access:synthetic",
        productClassification: "product:synthetic",
        dueDiligenceStatementReference: "dds:synthetic", geolocationEvidenceDigest: "a".repeat(64) },
    } };
    f.policy.rules[0] = { ...f.policy.rules[0]!, tools: ["eudr.dds"], operations: ["submit"],
      resources: ["dds:synthetic"], constraints: { exact: parameters, maximums: {} } };
    f.input.authority = f.signAuthority({ tools: ["eudr.dds"], operations: ["submit"], resources: ["dds:synthetic"] });
    const action = { ...f.input.request.action, tool: "eudr.dds", operation: "submit", resource: "dds:synthetic",
      requestHash: hashRequest(parameters), constraints: structuredClone(parameters) };
    const rawInput = { ...f.input, request: { ...f.input.request, parameters, action,
      policy: { ...f.input.request.policy, hash: hashActionPolicy(f.policy) } } };
    const config = { ...f.runtime, policy: f.policy, regulatoryPolicy, regulatoryTrustStore: f.admissionConfig.trustStore,
      regulatoryTenantId: "tenant:eudr-synthetic", regulatoryIssuerId: "regulatory:eudr-synthetic",
      regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer), trustedApprovers: [] };
    const bound = bindRegulatoryPolicyToRequest(rawInput, config);
    const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, admissionTime);
    const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request), evaluation,
      approvalDigests: [], tenantId: config.regulatoryTenantId, audience: f.claims.audience,
      issuedAt: admissionTime.toISOString(), executorId: f.runtime.executorId, validUntil: f.expiresAt,
      issuerId: config.regulatoryIssuerId }, f.issuer);
    const input = { ...bound, regulatoryEvidence: evidence, approvals: [] };
    let protectedCalls = 0;
    const invocations: Array<Parameters<typeof withEudrV4SoapSubmissionAdmissionV2>[2] extends
      (invocation: infer T) => unknown ? T : never> = [];
    const run = (validatePayload?: NonNullable<Parameters<typeof withRegulatorySubmissionAdmission>[3]>["validatePayload"]) =>
      withEudrV4SoapSubmissionAdmissionV2(config, receiverProfiles, (invocation) => {
        protectedCalls++;
        invocations.push(invocation);
        return "executed";
      }, validatePayload ? { validatePayload } : undefined);
    return { input, payload, pin, protectedCalls: () => protectedCalls, invocations, run };
  };

  const accepted = build();
  await accepted.run(async (validation, payload, actionType, _at, receiver) => {
    assert.equal(validation.kind, "schema");
    assert.equal(validation.pin.schemaId, "EUDR_DDS_V4_ACCEPTANCE");
    assert.equal(payload, accepted.payload);
    assert.equal(actionType, "eudr.dds.submit");
    assert.equal(receiver?.entityReference, "operator:synthetic");
    return { valid: true };
  })(accepted.input as never);
  assert.equal(accepted.protectedCalls(), 1);
  assert.equal(accepted.invocations[0]?.endpoint,
    "https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRDueDiligenceStatementServiceV4");
  assert.equal(accepted.invocations[0]?.soapAction,
    "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4/submitDds");
  assert.equal(accepted.invocations[0]?.operationBodyXml, accepted.payload);
  assert.deepEqual(accepted.invocations[0]?.bodyIdentity, {
    namespace: "http://ec.europa.eu/tracesnt/body/v4", element: "BodyIdentity",
    childElement: "OperatorAccessIdentifier", childNamespace: null,
    value: "operator-access:synthetic",
  });
  assert.equal(Object.isFrozen(accepted.invocations[0]), true);
  assert.equal(Object.isFrozen(accepted.invocations[0]?.bodyIdentity), true);

  const invalid = build();
  await assert.rejects(invalid.run(async () => ({ valid: false }))(invalid.input as never),
    /REGULATORY_OFFICIAL_PAYLOAD_INVALID/);
  assert.equal(invalid.protectedCalls(), 0);

  const unavailable = build();
  await assert.rejects(unavailable.run()(unavailable.input as never),
    /REGULATORY_OFFICIAL_PAYLOAD_VALIDATOR_UNAVAILABLE/);
  assert.equal(unavailable.protectedCalls(), 0);
});

test("regulatory submission gate binds the declared digest to the actual handler payload", async () => {
  const a = approvalAdmissionFixture();
  const craControlId = "CRA-2024-2847-ART14";
  const regulatoryPolicy = {
    ...a.baseConfig.regulatoryPolicy,
    profiles: [{ profileId: "cra-receiver", framework: "CRA" as const, jurisdiction: "EU",
      entityCategory: "manufacturer", controlIds: [craControlId] }],
    rules: a.baseConfig.regulatoryPolicy.rules.map((rule) => ({ ...rule, controlId: craControlId })),
  };
  let calls = 0;
  const run = withRegulatorySubmissionAdmission({ ...a.baseConfig, regulatoryPolicy }, {
    CRA: { entityReference: "entity:receiver", destination: a.input.request.audience, jurisdiction: "EU",
      payloadParameter: "submissionPayload", schemaVersions: ["v1"], actionTypes: ["deployment.release.deploy"] },
  }, () => { calls++; return "unexpected"; });
  const payload = { synthetic: true, report: "fixture-01" };
  const parameters = {
    submissionPayload: payload,
    besaRegulatorySubmissionV2: {
      version: 2,
      profileId: "CRA",
      schemaVersion: "v1",
      actionType: "deployment.release.deploy",
      entityReference: "entity:receiver",
      destination: a.input.request.audience,
      reportingPeriod: null,
      payloadDigest: hashRequest(payload),
      authorizationReference: "authorization:fixture",
      evidenceReferences: ["evidence:fixture"],
      attributes: {
        manufacturerReference: "entity:receiver",
        productReference: "product:fixture",
        incidentOrChangeReference: "incident:fixture",
        reportingStage: "initial",
      },
    },
  };
  await assert.rejects(run({ ...a.input, request: { ...a.input.request, parameters: { ...a.input.request.parameters, ...parameters,
    submissionPayload: { synthetic: true, report: "mutated" } } } } as never),
  /REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH/);
  await assert.rejects(run({ ...a.input, request: { ...a.input.request, parameters: {
    besaRegulatorySubmissionV2: parameters.besaRegulatorySubmissionV2,
  } } } as never),
    /REGULATORY_SUBMISSION_PAYLOAD_INVALID/);
  assert.equal(calls, 0);
});

test("FDA prior-notice timing denial prevents the protected handler from running", async () => {
  const a = approvalAdmissionFixture();
  const controlId = "FDA-21CFR-1-279";
  const regulatoryPolicy = { ...a.baseConfig.regulatoryPolicy,
    profiles: [{ profileId: "fda-receiver", framework: "FDA_PRIOR_NOTICE" as const,
      jurisdiction: "US", entityCategory: "prior-notice-submitter", controlIds: [controlId] }],
    rules: a.baseConfig.regulatoryPolicy.rules.map((rule) => ({ ...rule, controlId })) };
  const actionType = `${a.input.request.action.tool}.${a.input.request.action.operation}`;
  const payload = { synthetic: true };
  const receiverProfiles = { FDA_PRIOR_NOTICE: { entityReference: "submitter:receiver",
    destination: a.input.request.audience, jurisdiction: "US", payloadParameter: "submissionPayload",
    schemaVersions: ["v1"], actionTypes: [actionType], submissionMethod: "ACE" as const } };
  const envelope = { version: 2, profileId: "FDA_PRIOR_NOTICE", schemaVersion: "v1", actionType,
    entityReference: "submitter:receiver", destination: a.input.request.audience, reportingPeriod: null,
    payloadDigest: hashRequest(payload), authorizationReference: "authorization:fda-fixture",
    evidenceReferences: ["evidence:fda-fixture"], attributes: {
      submitterReference: "submitter:receiver", shipmentReference: "shipment:synthetic",
      submissionMethod: "ACE", arrivalMode: "AIR",
      arrivalAt: new Date(NOW.getTime() + 60 * 60 * 1000).toISOString(),
    } };
  let protectedCalls = 0;
  const run = withRegulatorySubmissionAdmission({ ...a.baseConfig, regulatoryPolicy }, receiverProfiles,
    () => { protectedCalls++; return "executed"; });
  const input = { ...a.input, request: { ...a.input.request, parameters: {
    ...a.input.request.parameters, submissionPayload: payload, besaRegulatorySubmissionV2: envelope,
  } } };
  await assert.rejects(run(input as never), /FDA_PRIOR_NOTICE_MINIMUM_NOTICE_NOT_MET/);
  const substitutedMethod = structuredClone(input);
  substitutedMethod.request.parameters.besaRegulatorySubmissionV2.attributes.submissionMethod = "PNSI";
  await assert.rejects(run(substitutedMethod as never), /FDA_PRIOR_NOTICE_METHOD_NOT_ACCEPTED/);
  assert.equal(protectedCalls, 0);
});

test("FDA prior-notice timing is rechecked at the protected handler after admission delay", async () => {
  const fdaNow = new Date("2026-12-11T12:00:00.000Z");
  const f = fixture(fdaNow);
  const controlId = "FDA-21CFR-1-279";
  const actionType = `${f.input.request.action.tool}.${f.input.request.action.operation}`;
  const audience = f.input.request.audience;
  const payload = { synthetic: true, shipment: "shipment:timing-boundary" };
  const submission = {
    version: 2,
    profileId: "FDA_PRIOR_NOTICE",
    schemaVersion: "v1",
    actionType,
    entityReference: "submitter:receiver",
    destination: audience,
    reportingPeriod: null,
    payloadDigest: hashRequest(payload),
    authorizationReference: "authorization:fda-timing-fixture",
    evidenceReferences: ["evidence:fda-timing-fixture"],
    attributes: {
      submitterReference: "submitter:receiver",
      shipmentReference: "shipment:timing-boundary",
      submissionMethod: "ACE",
      arrivalMode: "AIR",
      arrivalAt: new Date(f.now.getTime() + 4 * 60 * 60 * 1000 + 30_000).toISOString(),
    },
  };
  const parameters = { ...f.input.request.parameters, submissionPayload: payload,
    besaRegulatorySubmissionV2: submission };
  const request = { ...f.input.request, parameters, action: { ...f.input.request.action,
    requestHash: hashRequest(parameters) } };
  const regulatoryPolicy: RegulatoryPolicyBundleV2 = {
    version: 2,
    policyId: "fda-prior-notice-policy",
    effectiveFrom: f.before,
    expiresAt: null,
    profiles: [{ profileId: "fda-receiver", framework: "FDA_PRIOR_NOTICE", jurisdiction: "US",
      entityCategory: "prior-notice-submitter", controlIds: [controlId] }],
    rules: [{ ruleId: "fda-submit", controlId, tools: [request.action.tool],
      operations: [request.action.operation], resources: [request.action.resource], outcome: "ALLOW",
      required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false }],
  };
  const config = {
    ...f.runtime,
    regulatoryPolicy,
    regulatoryTrustStore: f.admissionConfig.trustStore,
    regulatoryTenantId: "tenant:fda",
    regulatoryIssuerId: "regulatory:receiver",
    regulatoryIssuerPublicKeyId: publicKeyId(f.issuer.publicKeyDer),
    trustedApprovers: [],
  };
  const bound = bindRegulatoryPolicyToRequest({ ...f.input, request }, config);
  const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, f.now);
  const regulatoryEvidence = createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(bound.request),
    evaluation,
    approvalDigests: [],
    tenantId: config.regulatoryTenantId,
    audience,
    issuedAt: f.now.toISOString(),
    executorId: f.runtime.executorId,
    validUntil: f.expiresAt,
    issuerId: config.regulatoryIssuerId,
  }, f.issuer);
  const input = { ...bound, regulatoryEvidence, approvals: [] };
  const receiverProfiles = { FDA_PRIOR_NOTICE: { entityReference: "submitter:receiver", destination: audience,
    jurisdiction: "US", payloadParameter: "submissionPayload", schemaVersions: ["v1"], actionTypes: [actionType],
    submissionMethod: "ACE" as const } };
  let now = new Date(f.now);
  let protectedCalls = 0;
  const run = withRegulatorySubmissionAdmission({ ...config, clock: () => new Date(now),
    async resolveAdmission(admissionInput) {
      const receipt = admitPreExecution(admissionInput, f.admissionConfig, f.now);
      now = new Date(f.now.getTime() + 60_000);
      return receipt;
    },
  }, receiverProfiles, () => { protectedCalls++; return "executed"; });

  await assert.rejects(run(input), (error: unknown) =>
    error instanceof BesaAdmissionError && error.reasonCode === "FDA_PRIOR_NOTICE_MINIMUM_NOTICE_NOT_MET");
  assert.equal(protectedCalls, 0);
});

test("receiver-pinned official payload validation runs after admission and before protected execution", async () => {
  const build = (requireApproval = false) => {
    const a = fixture();
    const approverKey = requireApproval ? generateKeyPair() : undefined;
    const approvalStore = requireApproval ? new InMemoryReplayStore() : undefined;
    const trustStore = approverKey
      ? addTrustAnchor(a.admissionConfig.trustStore, approverKey.publicKeyDer, BEFORE)
      : a.admissionConfig.trustStore;
    const payload = { synthetic: true, report: "schema-bound-fixture" };
    const actionType = "carf.report.submit";
    const policy = { version: 2 as const, policyId: "carf-schema-admission", effectiveFrom: BEFORE,
      expiresAt: null, profiles: [{ profileId: "carf-receiver",
      framework: "CARF_DAC8" as const, jurisdiction: "EU", entityCategory: "reporting-entity",
      controlIds: ["CARF-DAC8-2023-2226-ART8AD"] }], rules: [{ ruleId: "carf-report-submit",
        controlId: "CARF-DAC8-2023-2226-ART8AD", tools: ["carf.report"], operations: ["submit"],
        resources: ["report:2026"], outcome: (requireApproval ? "REQUIRE_APPROVAL" : "ALLOW") as "ALLOW" | "REQUIRE_APPROVAL",
        required: true, approvalRoles: requireApproval ? ["report-approver"] : [],
        minApprovers: requireApproval ? 1 : 0, separationFromAgent: requireApproval }] };
    const baseConfig = { ...a.runtime, regulatoryPolicy: policy,
      regulatoryTrustStore: trustStore, regulatoryTenantId: "tenant:reporter",
      regulatoryIssuerId: "regulatory:receiver", regulatoryIssuerPublicKeyId: publicKeyId(a.issuer.publicKeyDer),
      trustedApprovers: approverKey ? [{ publicKeyId: publicKeyId(approverKey.publicKeyDer),
        approverId: "person:report-approver", authorityReference: "org:reporting-control",
        roles: ["report-approver"] }] : [],
      ...(approvalStore ? { approvalNonceStore: approvalStore } : {}) };
    const receiverProfiles = { CARF_DAC8: { entityReference: "entity:reporter", destination: a.input.request.audience,
      jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: [actionType],
      officialPayloadSchema: { schemaId: "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3" as const, version: "1.3",
        sha256: "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c" },
      officialPayloadBindings: { transmittingCountry: "DE", receivingCountry: "FR", reportingPeriod: "2026-12-31" },
    } };
    const submission = { version: 2, profileId: "CARF_DAC8", schemaVersion: "v1", actionType,
      entityReference: "entity:reporter", destination: a.input.request.audience, reportingPeriod: "2026",
      payloadDigest: hashRequest(payload), authorizationReference: "authorization:synthetic-carf",
      evidenceReferences: ["evidence:synthetic-carf"], payloadValidation: { kind: "schema" as const,
        pin: structuredClone(receiverProfiles.CARF_DAC8.officialPayloadSchema) }, attributes: { reportingEntityReference: "entity:reporter",
        jurisdiction: "EU", reportingPeriod: "2026", reportDigest: "a".repeat(64) } };
    const parameters = { submissionPayload: payload, besaRegulatorySubmissionV2: submission };
    a.policy.rules[0] = { ...a.policy.rules[0]!, tools: ["carf.report"], operations: ["submit"],
      resources: ["report:2026"], constraints: { exact: parameters, maximums: {} } };
    a.input.authority = a.signAuthority({ tools: ["carf.report"], operations: ["submit"], resources: ["report:2026"] });
    const action = { ...a.input.request.action, tool: "carf.report", operation: "submit", resource: "report:2026",
      requestHash: hashRequest(parameters), constraints: structuredClone(parameters) };
    a.input.request = { ...a.input.request, parameters, action, policy: { ...a.input.request.policy,
      hash: hashActionPolicy(a.policy) } };
    const bound = bindRegulatoryPolicyToRequest(a.input, baseConfig);
    const evaluation = evaluateRegulatoryPolicyV2(bound.request.action, policy, NOW);
    const approvals = approverKey ? [createHumanApprovalV2({ actionDigest: evaluation.actionDigest,
      decision: "APPROVE", approverId: "person:report-approver", authorityReference: "org:reporting-control",
      role: "report-approver", tenantId: baseConfig.regulatoryTenantId, audience: a.claims.audience,
      policyDigest: evaluation.policyDigest, approvedAt: NOW.toISOString(), expiresAt: EXPIRY,
      nonce: "approval_nonce_schema_0123456789" }, approverKey)] : [];
    const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(bound.request), evaluation,
      approvalDigests: approvals.map(hashHumanApprovalV2), tenantId: baseConfig.regulatoryTenantId, audience: a.claims.audience,
      issuedAt: NOW.toISOString(), executorId: a.runtime.executorId, validUntil: a.expiresAt,
      issuerId: baseConfig.regulatoryIssuerId }, a.issuer);
    const input = { ...bound, request: { ...bound.request, parameters }, regulatoryEvidence: evidence, approvals };
    let protectedCalls = 0;
    const run = (validatePayload?: NonNullable<Parameters<typeof withRegulatorySubmissionAdmission>[3]>["validatePayload"]) =>
      withRegulatorySubmissionAdmission(baseConfig, receiverProfiles,
        () => { protectedCalls++; return "executed"; }, validatePayload ? { validatePayload } : undefined);
    return { a, payload, actionType, input, approvals, approvalStore, run, protectedCalls: () => protectedCalls };
  };

  const unauthorized = build();
  let validatorCalls = 0;
  const forged = structuredClone(unauthorized.input);
  (forged.authority as { signature: string }).signature = Buffer.alloc(64).toString("base64");
  await assert.rejects(unauthorized.run(async () => { validatorCalls++; return { valid: true }; })(forged as never),
    /SIGNATURE_AUTHORITY_INVALID/);
  assert.equal(validatorCalls, 0, "unauthorized requests must not invoke an expensive official validator");
  assert.equal(unauthorized.protectedCalls(), 0);

  const rejected = build();
  await assert.rejects(rejected.run(async (validation, actual, actualAction, at, receiver, submitted) => {
    assert.equal(validation.kind, "schema");
    assert.equal(validation.pin.schemaId, "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3");
    assert.deepEqual(actual, rejected.payload);
    assert.equal(actualAction, rejected.actionType);
    assert.ok(at instanceof Date);
    assert.equal(receiver?.entityReference, "entity:reporter");
    assert.equal(submitted?.profileId, "CARF_DAC8");
    return { valid: false };
  })(rejected.input as never), /REGULATORY_OFFICIAL_PAYLOAD_INVALID/);
  assert.equal(rejected.protectedCalls(), 0, "schema rejection must remain before the protected side effect");
  await assert.rejects(rejected.run(async () => ({ valid: true }))(rejected.input as never), /replay key has already been consumed/);
  assert.equal(rejected.protectedCalls(), 0, "a failed schema gate cannot make the authorization reusable");

  const rejectedApproval = build(true);
  await assert.rejects(rejectedApproval.run(async () => ({ valid: false }))(rejectedApproval.input as never),
    /REGULATORY_OFFICIAL_PAYLOAD_INVALID/);
  assert.ok(rejectedApproval.approvalStore);
  assert.equal((await rejectedApproval.approvalStore.consume(
    approvalNonceKeyV2(rejectedApproval.approvals[0]!.approvalId, rejectedApproval.approvals[0]!.nonce),
    rejectedApproval.approvals[0]!.expiresAt, NOW)).status, "replay",
  "required approval nonce must already be consumed when official schema validation rejects");
  assert.equal(rejectedApproval.protectedCalls(), 0);

  const allowed = build();
  await allowed.run(async () => ({ valid: true }))(allowed.input as never);
  assert.equal(allowed.protectedCalls(), 1, "a valid pinned schema gate admits exactly one protected call");

  const unavailable = build();
  await assert.rejects(unavailable.run()(unavailable.input as never), /REGULATORY_OFFICIAL_PAYLOAD_VALIDATOR_UNAVAILABLE/);
  assert.equal(unavailable.protectedCalls(), 0);
  const unavailableValidator = build();
  await assert.rejects(unavailableValidator.run(async () => { throw new Error("validator unavailable"); })(
    unavailableValidator.input as never), /REGULATORY_OFFICIAL_PAYLOAD_VALIDATION_UNAVAILABLE/);
  assert.equal(unavailableValidator.protectedCalls(), 0);

  const missingPin = build();
  delete (missingPin.input.request.parameters.besaRegulatorySubmissionV2 as Record<string, unknown>).payloadValidation;
  await assert.rejects(missingPin.run(async () => ({ valid: true }))(missingPin.input as never),
    /REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH/);
  const changedPin = build();
  const changedSubmission = changedPin.input.request.parameters.besaRegulatorySubmissionV2 as {
    payloadValidation: { pin: { sha256: string } };
  };
  changedSubmission.payloadValidation.pin.sha256 = "f".repeat(64);
  await assert.rejects(changedPin.run(async () => ({ valid: true }))(changedPin.input as never),
    /REGULATORY_SUBMISSION_SCHEMA_INVALID/);
});

test("regulatory submission gate separates filing entity from principal and binds receiver action and policy", async () => {
  const a = approvalAdmissionFixture();
  const craControlId = "CRA-2024-2847-ART14";
  const payload = { synthetic: true, report: "fixture-02" };
  const parameters = {
    submissionPayload: payload,
    besaRegulatorySubmissionV2: {
      version: 2,
      profileId: "CRA",
      schemaVersion: "v1",
      actionType: "report.submit",
      entityReference: "entity:receiver",
      destination: "authority:receiver",
      reportingPeriod: null,
      payloadDigest: hashRequest(payload),
      authorizationReference: "authorization:fixture",
      evidenceReferences: ["evidence:fixture"],
      attributes: {
        manufacturerReference: "entity:receiver",
        productReference: "product:fixture",
        incidentOrChangeReference: "incident:fixture",
        reportingStage: "initial",
      },
    },
  };
  const input = { request: { audience: "authority:receiver", action: {
    principalId: "principal:authorized-filer", tool: "report", operation: "submit",
  }, parameters } };
  const makeRun = (regulatoryPolicy: RegulatoryPolicyBundleV2 = { ...a.baseConfig.regulatoryPolicy, profiles: [{
    profileId: "cra-receiver", framework: "CRA" as const, jurisdiction: "EU",
    entityCategory: "manufacturer", controlIds: [craControlId],
  }], rules: a.baseConfig.regulatoryPolicy.rules.map((rule) => ({ ...rule, controlId: craControlId,
    tools: ["report"], operations: ["submit"], resources: ["report:synthetic-cra"] })) }) =>
    withRegulatorySubmissionAdmission({ ...a.baseConfig, regulatoryPolicy }, {
    CRA: { entityReference: "entity:receiver", destination: "authority:receiver", jurisdiction: "EU",
      payloadParameter: "submissionPayload", schemaVersions: ["v1"],
      actionTypes: ["report.submit", "other.submit"] },
  }, () => assert.fail("unauthorized submission reached the handler"));

  const run = makeRun();
  await assert.rejects(run(input as never), (error) => {
    assert.doesNotMatch(String(error), /REGULATORY_SUBMISSION_BINDING_INVALID/);
    return true;
  });
  await assert.rejects(run({ request: { ...input.request, action: { ...input.request.action,
    principalId: "principal:attacker" } } } as never));
  await assert.rejects(run({ request: { ...input.request, audience: "authority:other" } } as never),
    /REGULATORY_SUBMISSION_BINDING_INVALID/);
  await assert.rejects(run({ request: { ...input.request, action: { ...input.request.action,
    tool: "other" } } } as never), /REGULATORY_SUBMISSION_BINDING_INVALID/);
  const substitutedEntity = structuredClone(input);
  substitutedEntity.request.parameters.besaRegulatorySubmissionV2.entityReference = "entity:other";
  substitutedEntity.request.parameters.besaRegulatorySubmissionV2.attributes.manufacturerReference = "entity:other";
  await assert.rejects(run(substitutedEntity as never), /REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED/);
  const policyWithJurisdiction = (jurisdiction: string): RegulatoryPolicyBundleV2 => ({ ...a.baseConfig.regulatoryPolicy,
    profiles: [{
    profileId: "cra-wrong-jurisdiction", framework: "CRA" as const, jurisdiction: "DE",
      entityCategory: "manufacturer", controlIds: [craControlId],
    }].map((profile) => ({ ...profile, jurisdiction })),
    rules: a.baseConfig.regulatoryPolicy.rules.map((rule) => ({ ...rule, controlId: craControlId })) });
  await assert.rejects(makeRun(policyWithJurisdiction("DE"))(input as never),
    /REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED/);
  await assert.rejects(makeRun({ ...a.baseConfig.regulatoryPolicy, profiles: [{
    profileId: "dora-only", framework: "DORA" as const, jurisdiction: "EU",
    entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2"],
  }] })(input as never),
    /REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED/);
});

test("concurrent executions with one approval across two executors admit exactly one call", async () => {
  const a = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const handler = () => { calls++; return "ok"; };
  const executorA = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, handler);
  const executorB = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, handler);
  const results = await Promise.allSettled([executorA(a.input), executorB(a.input)]);
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  assert.equal(calls, 1);
});

test("approval-bearing admission without an approvalNonceStore fails closed before any handler call", async () => {
  const a = approvalAdmissionFixture();
  let calls = 0;
  const run = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore() },
    () => { calls++; return "ok"; });
  await assert.rejects(run(a.input), /REGULATORY_APPROVAL_NONCE_STORE_REQUIRED/);
  assert.equal(calls, 0);
});

test("a verification-only approval store fails closed and never executes", async () => {
  const a = approvalAdmissionFixture();
  let calls = 0;
  const run = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: new VerificationOnlyReplayStore() }, () => { calls++; return "ok"; });
  await assert.rejects(run(a.input), /REGULATORY_APPROVAL_NONCE_NOT_ENFORCED/);
  assert.equal(calls, 0);
});

test("an approval store failure fails closed and never executes", async () => {
  const a = approvalAdmissionFixture();
  const broken: ReplayStore = { mode: "enforced", consume: async () => { throw new Error("store down"); } };
  let calls = 0;
  const run = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: broken }, () => { calls++; return "ok"; });
  await assert.rejects(run(a.input), /REGULATORY_APPROVAL_NONCE_STORE_UNAVAILABLE/);
  assert.equal(calls, 0);
});

test("an approval that expires during nonce consumption is rechecked before execution", async () => {
  const a = approvalAdmissionFixture();
  let now = NOW;
  const backingStore = new InMemoryReplayStore();
  const delayedStore: ReplayStore = {
    mode: "enforced",
    async consume(key, expiresAt, consumedAt) {
      const result = await backingStore.consume(key, expiresAt, consumedAt);
      now = new Date(a.approval.expiresAt);
      return result;
    },
  };
  let calls = 0;
  const run = withRegulatoryPreExecutionAdmission({
    ...a.baseConfig,
    clock: () => now,
    replayStore: new InMemoryReplayStore(),
    approvalNonceStore: delayedStore,
  }, () => { calls++; return "ok"; });

  await assert.rejects(run(a.input));
  assert.equal(now.toISOString(), a.approval.expiresAt);
  assert.equal(calls, 0);
});

test("missing approval for a required control is denied and does not consume the approval nonce", async () => {
  const a = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const denied = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await assert.rejects(denied({ ...a.input, approvals: [] }));
  assert.equal(calls, 0);
  const later = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await later(a.input);
  assert.equal(calls, 1);
});

test("an approval with a foreign signature is rejected before any nonce is consumed", async () => {
  const a = approvalAdmissionFixture();
  const other = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const forged = { ...a.input, approvals: [{ ...a.approval, signature: other.approval.signature }] };
  const run = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await assert.rejects(run(forged));
  assert.equal(calls, 0);
  const valid = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await valid(a.input);
  assert.equal(calls, 1);
});

test("an expired approval is rejected before any nonce is consumed", async () => {
  const a = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const afterExpiry = new Date("2026-10-03T12:10:00.000Z");
  const expired = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, clock: () => afterExpiry,
    replayStore: new InMemoryReplayStore(), approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await assert.rejects(expired(a.input));
  assert.equal(calls, 0);
  const valid = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await valid(a.input);
  assert.equal(calls, 1);
});

test("a mutated action is rejected before any approval nonce is consumed", async () => {
  const a = approvalAdmissionFixture();
  const approvalStore = new InMemoryReplayStore();
  let calls = 0;
  const parameters = copy(a.input.request.parameters) as Record<string, unknown>;
  const key = Object.keys(parameters)[0];
  assert.ok(key !== undefined, "fixture action must carry at least one parameter");
  parameters[key] = "mutated-by-test";
  const mutated = { ...a.input, request: { ...a.input.request, parameters } };
  const run = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await assert.rejects(run(mutated as typeof a.input));
  assert.equal(calls, 0);
  const valid = withRegulatoryPreExecutionAdmission({ ...a.baseConfig, replayStore: new InMemoryReplayStore(),
    approvalNonceStore: approvalStore }, () => { calls++; return "ok"; });
  await valid(a.input);
  assert.equal(calls, 1);
});

test("CHED, EPREL and DIWASS domain checks run at the protected handler boundary", async () => {
  const cases: Array<{
    id: string; tool: string; operation: string; resource: string; entity: string;
    definition: (id: string) => OperationProfileDefinitionBodyV2;
    payload: Record<string, unknown>; invalidPayload: Record<string, unknown>;
    evidence: Array<{ kind: string; issuerId: string; reference: string; digest: string }>;
    attributes: Record<string, string>;
    validate: NonNullable<OperationProfileReceiverConfigV2["validateOperation"]>;
  }> = [];

  const chedPlannedArrivalAt = "2026-10-06T10:00:00.000Z";
  const chedNotification = { part: "I", chedType: "CHED-P", operatorReference: "operator:test",
    consignmentReference: "CN-1", bcpReference: "bcp:DE123", synthetic: true,
    commodities: [{ code: "010121", quantity: 1 }], plannedArrivalAt: chedPlannedArrivalAt };
  const chedDigest = hashRequest(chedNotification);
  const chedDocumentDigest = "c".repeat(64);
  cases.push({ id: "ched", tool: "ched.notification", operation: "submit", resource: "consignment:CN-1",
    entity: "operator:test", definition: (id) => createChedPreNotificationProfileDefinitionV2(id, "issuer:operator", "issuer:documents"),
    payload: { version: 3, part: "I", chedType: "CHED-P", operatorReference: "operator:test",
      notificationReference: "notice:1", consignmentReference: "CN-1", bcpReference: "bcp:DE123",
      consignmentDocumentDigest: chedDocumentDigest, plannedArrivalAt: chedPlannedArrivalAt,
      notificationPayload: chedNotification, notificationDigest: chedDigest },
    invalidPayload: { version: 3, part: "II", chedType: "CHED-P", operatorReference: "operator:test",
      notificationReference: "notice:1", consignmentReference: "CN-1", bcpReference: "bcp:DE123",
      consignmentDocumentDigest: chedDocumentDigest, plannedArrivalAt: chedPlannedArrivalAt,
      notificationPayload: chedNotification, notificationDigest: chedDigest },
    evidence: [
      { kind: "ched-submission-authority", issuerId: "issuer:operator", reference: "operator:test", digest: "e".repeat(64) },
      { kind: "ched-consignment-document", issuerId: "issuer:documents", reference: "CN-1", digest: chedDocumentDigest },
    ],
    attributes: { operatorReference: "operator:test", notificationReference: "notice:1", consignmentReference: "CN-1",
      consignmentDocumentDigest: chedDocumentDigest,
      bcpReference: "bcp:DE123", chedType: "CHED-P", plannedArrivalAt: chedPlannedArrivalAt },
    validate: validateChedPreNotificationV2 });

  const modelPayload = { OPERATION_TYPE: "REGISTER_PRODUCT_MODEL", MODEL_VERSION: { MODEL_IDENTIFIER: "MODEL-1" } };
  const modelDigest = hashRequest(modelPayload);
  cases.push({ id: "eprel", tool: "eprel.model", operation: "register", resource: "product-model:MODEL-1",
    entity: "supplier:test", definition: (id) => createEprelPublicationProfileDefinitionV2(id, "issuer:supplier", "issuer:product"),
    payload: { version: 1, operationType: "REGISTER_PRODUCT_MODEL", supplierReference: "supplier:test", modelIdentifier: "MODEL-1",
      modelVersion: "1", technicalDocumentationDigest: "b".repeat(64), modelPayload, modelPayloadDigest: modelDigest },
    invalidPayload: { version: 1, operationType: "REGISTER_PRODUCT_MODEL", supplierReference: "supplier:test", modelIdentifier: "MODEL-1",
      modelVersion: "1", technicalDocumentationDigest: "b".repeat(64), modelPayload, modelPayloadDigest: "c".repeat(64) },
    evidence: [
      { kind: "eprel-supplier-authority", issuerId: "issuer:supplier", reference: "supplier:test", digest: "e".repeat(64) },
      { kind: "eprel-product-evidence", issuerId: "issuer:product", reference: "MODEL-1", digest: "b".repeat(64) },
    ],
    attributes: { supplierReference: "supplier:test", modelIdentifier: "MODEL-1", modelVersion: "1", operationType: "REGISTER_PRODUCT_MODEL",
      technicalDocumentationDigest: "b".repeat(64) }, validate: validateEprelModelPublicationV2 });

  const diwassClaim = { version: 1 as const, facilityReference: "facility:test", movementDocumentReference: "movement:1",
    receiptReference: "receipt:1", receivedAt: "2026-10-03T10:30:00.000Z", receiptStatus: "received" as const,
    documentDigest: "d".repeat(64) };
  const diwassPayload = { ...diwassClaim, receiptAttestationDigest: hashRequest(diwassClaim) };
  cases.push({ id: "diwass", tool: "diwass.receipt", operation: "confirm", resource: "waste-movement:movement:1",
    entity: "facility:test", definition: (id) => createDiwassReceiptProfileDefinitionV2(id, "issuer:facility", "issuer:movement"),
    payload: diwassPayload, invalidPayload: { ...diwassPayload, receivedAt: "2026-10-03" },
    evidence: [
      { kind: "diwass-facility-authority", issuerId: "issuer:facility", reference: "facility:test", digest: "e".repeat(64) },
      { kind: "diwass-movement-document", issuerId: "issuer:movement", reference: "movement:1", digest: "d".repeat(64) },
      { kind: "diwass-receipt-attestation", issuerId: "issuer:facility", reference: "receipt:1",
        digest: diwassPayload.receiptAttestationDigest },
    ],
    attributes: { facilityReference: "facility:test", movementDocumentReference: "movement:1", receiptReference: "receipt:1",
      receivedAt: diwassPayload.receivedAt, receiptStatus: "received" }, validate: validateDiwassReceiptConfirmationV2 });

  for (const candidate of cases) {
    const make = (payload: Record<string, unknown>, evidence = candidate.evidence,
      attributes = candidate.attributes, noticePolicy?: {
        policyVersion: string; rule: "EU_2019_1013_ART1_1"; calendarId: string; timeZone: string;
        submissionCutoffLocalTime: string; workingWeekdays: number[]; holidays: string[]; minimumWorkingDaysBefore: number;
      }) => {
      const f = fixture();
      const destination = `receiver:${candidate.id}`;
      const tenantId = `tenant:${candidate.id}`;
      f.input.request.audience = destination;
      f.admissionConfig.audience = destination;
      f.runtime.audience = destination;
      f.input.request.context = { ...f.input.request.context, tenantId };
      f.input.request.action.contextHash = hashRequest(f.input.request.context);
      const profile = createOperationProfileV2(candidate.definition(`urn:example.test:${candidate.id}`),
        "profile-publisher:synthetic", f.normalizer, BEFORE, EXPIRY);
      const pin = { profile, tenantId, entityReference: candidate.entity, destination, jurisdiction: "EU" };
      const intent = createOperationProfileIntentV2(pin, payload, evidence, attributes);
      const parameters = JSON.parse(JSON.stringify({ submissionPayload: payload, besaOperationProfileV2: intent })) as
        typeof f.input.request.parameters;
      f.policy.rules[0].tools = [candidate.tool];
      f.policy.rules[0].operations = [candidate.operation];
      f.policy.rules[0].resources = [candidate.resource];
      f.policy.rules[0].constraints = { exact: parameters, maximums: {} };
      f.input.request.parameters = parameters;
      f.input.request.action = { ...f.input.request.action, tool: candidate.tool, operation: candidate.operation,
        resource: candidate.resource, requestHash: hashRequest(parameters), constraints: copy(parameters) };
      f.input.request.policy.hash = hashActionPolicy(f.policy);
      f.input.authority = f.signAuthority({ audience: destination, tools: [candidate.tool],
        operations: [candidate.operation], resources: [candidate.resource] });
      let handlerCalls = 0;
      const receiver: OperationProfileReceiverConfigV2 = {
        profiles: [pin], strictActionTypes: [], profileTrustStore: f.admissionConfig.authorityTrustStore,
        verifyEvidence: (items, requirements) => items.length === requirements.length && requirements.every((requirement) =>
          items.some((item) => item.kind === requirement.kind && requirement.trustedIssuerIds.includes(item.issuerId))),
      };
      const handler = () => { handlerCalls++; return candidate.id; };
      const chedCalendarPolicy = noticePolicy ?? { policyVersion: "test-calendar-2026",
        rule: "EU_2019_1013_ART1_1" as const, calendarId: "bcp:test:calendar-2026", timeZone: "UTC",
        submissionCutoffLocalTime: "23:59", workingWeekdays: [1, 2, 3, 4, 5], holidays: [], minimumWorkingDaysBefore: 1 };
      const execute = candidate.id === "ched" ? withChedPreNotificationAdmissionV2(f.runtime, receiver, handler, chedCalendarPolicy)
        : candidate.id === "eprel" ? withEprelModelPublicationAdmissionV2(f.runtime, receiver, handler)
          : withDiwassReceiptConfirmationAdmissionV2(f.runtime, receiver, handler);
      return { execute, input: f.input, calls: () => handlerCalls,
        setClock: (date: Date) => { f.runtime.clock = () => date; } };
    };
    const valid = make(candidate.payload);
    assert.equal((await valid.execute(valid.input)).result, candidate.id, `${candidate.id}: valid submission`);
    assert.equal(valid.calls(), 1, `${candidate.id}: accepted handler count`);
    const invalid = make(candidate.invalidPayload);
    await assert.rejects(invalid.execute(invalid.input), (error: unknown) =>
      error instanceof BesaAdmissionError && error.reasonCode === "OP_PROFILE_DOMAIN_VALIDATION_REJECTED",
    `${candidate.id}: invalid domain payload must be rejected`);
    assert.equal(invalid.calls(), 0, `${candidate.id}: rejected submission must not invoke handler`);
    if (candidate.id === "ched") {
      const mutableNoticePolicy = { policyVersion: "authority-notice-2026-01", rule: "EU_2019_1013_ART1_1" as const,
        calendarId: "bcp:test:calendar-2026", timeZone: "UTC", submissionCutoffLocalTime: "23:59",
        workingWeekdays: [1, 2, 3, 4, 5], holidays: [],
        minimumWorkingDaysBefore: 2 };
      const pinnedNotice = make(candidate.payload, candidate.evidence, candidate.attributes, mutableNoticePolicy);
      mutableNoticePolicy.minimumWorkingDaysBefore = 0;
      pinnedNotice.setClock(new Date("2026-10-05T07:00:00.000Z"));
      await assert.rejects(pinnedNotice.execute(pinnedNotice.input),
        "mutating a receiver notice policy after wrapper creation must not weaken admission");
      assert.equal(pinnedNotice.calls(), 0, "mutated CHED policy must not invoke the protected handler");
      const originalNotification = candidate.payload.notificationPayload as Record<string, unknown>;
      const mismatchedNotification = { ...originalNotification, operatorReference: "operator:substituted" };
      const mismatchedBody = { ...candidate.payload, notificationPayload: mismatchedNotification,
        notificationDigest: hashRequest(mismatchedNotification) };
      const innerMismatch = make(mismatchedBody);
      await assert.rejects(innerMismatch.execute(innerMismatch.input), "CHED inner operator must match authorized operator");
      assert.equal(innerMismatch.calls(), 0, "mutated CHED inner operator must not invoke protected handler");

      const late = make(candidate.payload);
      late.setClock(new Date(chedPlannedArrivalAt));
      await assert.rejects(late.execute(late.input), "CHED submission at the planned-arrival boundary must be rejected");
      assert.equal(late.calls(), 0, "late CHED submission must not invoke protected handler");

      const insufficientNotice = make(candidate.payload, candidate.evidence, candidate.attributes,
        { policyVersion: "authority-notice-2026-01", rule: "EU_2019_1013_ART1_1", calendarId: "bcp:test:calendar-2026",
          timeZone: "UTC", submissionCutoffLocalTime: "23:59", workingWeekdays: [1, 2, 3, 4, 5],
          holidays: [], minimumWorkingDaysBefore: 2 });
      await assert.rejects(insufficientNotice.execute(insufficientNotice.input),
        "receiver-configured minimum notice must be enforced before execution");
      assert.equal(insufficientNotice.calls(), 0,
        "insufficient CHED notice must not invoke protected handler");
    }
    if (candidate.id === "diwass") {
      const substitutedAuthority = make(candidate.payload, candidate.evidence.map((entry) =>
        entry.kind === "diwass-facility-authority" ? { ...entry, reference: "facility:other" } : entry));
      await assert.rejects(substitutedAuthority.execute(substitutedAuthority.input),
        "DIWASS authority evidence for another facility must be rejected");
      assert.equal(substitutedAuthority.calls(), 0,
        "DIWASS facility authority substitution must not invoke the protected handler");
      const future = make(candidate.payload);
      future.setClock(new Date(Date.parse(candidate.payload.receivedAt as string) - 1));
      await assert.rejects(future.execute(future.input), "future DIWASS receipt time must be rejected");
      assert.equal(future.calls(), 0, "future DIWASS receipt must not invoke protected handler");
      const noAttestation = make(candidate.payload, candidate.evidence.filter((entry) =>
        entry.kind !== "diwass-receipt-attestation"));
      await assert.rejects(noAttestation.execute(noAttestation.input), "missing DIWASS event attestation must be rejected");
      assert.equal(noAttestation.calls(), 0, "missing DIWASS event attestation must not invoke protected handler");
      const mutatedClaim = make({ ...candidate.payload, receiptStatus: "partially-received" });
      await assert.rejects(mutatedClaim.execute(mutatedClaim.input), "mutated DIWASS receipt status must be rejected");
      assert.equal(mutatedClaim.calls(), 0, "mutated DIWASS receipt status must not invoke protected handler");
    }
    if (candidate.id === "ched") {
      const substitutedAuthority = make(candidate.payload, candidate.evidence.map((entry) =>
        entry.kind === "ched-submission-authority" ? { ...entry, reference: "operator:other" } : entry));
      await assert.rejects(substitutedAuthority.execute(substitutedAuthority.input),
        "CHED authority evidence for another operator must be rejected");
      assert.equal(substitutedAuthority.calls(), 0,
        "CHED authority evidence substitution must not invoke the protected handler");
    }
    if (candidate.id === "eprel") {
      const substitutedAuthority = make(candidate.payload, candidate.evidence.map((entry) =>
        entry.kind === "eprel-supplier-authority" ? { ...entry, reference: "supplier:other" } : entry));
      await assert.rejects(substitutedAuthority.execute(substitutedAuthority.input),
        "EPREL authority evidence for another supplier must be rejected");
      assert.equal(substitutedAuthority.calls(), 0,
        "EPREL supplier authority substitution must not invoke the protected handler");
      const originalModel = candidate.payload.modelPayload as Record<string, unknown>;
      const mismatchBody: Record<string, unknown> = { ...candidate.payload, modelPayload: { ...originalModel, OPERATION_TYPE: "UPDATE_PRODUCT_MODEL" } };
      mismatchBody.modelPayloadDigest = hashRequest(mismatchBody.modelPayload);
      const operationMismatch = make(mismatchBody);
      await assert.rejects(operationMismatch.execute(operationMismatch.input), "EPREL inner operation mismatch must be rejected");
      assert.equal(operationMismatch.calls(), 0, "EPREL operation mismatch must not invoke protected handler");

      const createWithNumberBody: Record<string, unknown> = { ...candidate.payload, modelPayload: { ...originalModel,
        MODEL_VERSION: { ...(originalModel.MODEL_VERSION as Record<string, unknown>), EPREL_MODEL_REGISTRATION_NUMBER: "123456789" } } };
      createWithNumberBody.modelPayloadDigest = hashRequest(createWithNumberBody.modelPayload);
      const createWithNumber = make(createWithNumberBody);
      await assert.rejects(createWithNumber.execute(createWithNumber.input), "EPREL registration must not carry a pre-existing registration number");
      assert.equal(createWithNumber.calls(), 0, "EPREL registration-number misuse must not invoke protected handler");

      const updateModel = { OPERATION_TYPE: "UPDATE_PRODUCT_MODEL", MODEL_VERSION: { MODEL_IDENTIFIER: "MODEL-1" } };
      const updateBody = { ...candidate.payload, operationType: "UPDATE_PRODUCT_MODEL", modelPayload: updateModel,
        modelPayloadDigest: hashRequest(updateModel) };
      const updateAttributes = { ...candidate.attributes, operationType: "UPDATE_PRODUCT_MODEL" };
      const updateWithoutNumber = make(updateBody, candidate.evidence, updateAttributes);
      await assert.rejects(updateWithoutNumber.execute(updateWithoutNumber.input), "EPREL update must identify the existing registration");
      assert.equal(updateWithoutNumber.calls(), 0, "invalid EPREL update must not invoke protected handler");
    }
  }
});
