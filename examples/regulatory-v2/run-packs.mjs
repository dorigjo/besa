import {
  addTrustAnchor,
  admitPreExecution,
  bindPaymentAuthorizationToRequest,
  bindRegulatoryPolicyToRequest,
  createExternalAuthority,
  createHumanApprovalV2,
  createPaymentProviderEvidenceV2,
  createRegulatoryEvidenceV2,
  emptyTrustStore,
  evaluateRegulatoryPolicyV2,
  generateKeyPair,
  hashActionPolicy,
  hashHumanApprovalV2,
  hashPaymentActionBindingV2,
  hashPreExecutionRequest,
  hashPrivacyResourceReferenceV2,
  hashRequest,
  InMemoryReplayStore,
  publicKeyId,
  verifyRegulatoryEvidenceV2,
  REGULATORY_SUBMISSION_PROFILES_V2,
  withRegulatorySubmissionAdmission,
  withRegulatoryPreExecutionAdmission,
} from "../../dist/sdk.js";

const EVALUATION_TIME = new Date("2028-08-03T00:00:00.000Z");
const NOT_BEFORE = "2028-08-02T00:00:00.000Z";
const EXPIRES_AT = "2028-08-04T00:00:00.000Z";
const APPROVAL_ROLE = "operator-approver";

const packs = [
  {
    framework: "DORA", jurisdiction: "EU", entityCategory: "operator-configured-example",
    profiles: [{ profileId: "dora-reference", framework: "DORA", controlIds: ["DORA-2024-1774-ART17"] }],
    tool: "deployment.release", operation: "deploy", resource: "environment:production",
    parameters: { commit: "synthetic-commit-01", changeRef: "change:synthetic-01" },
    mutations: [{ name: "approvedCommit", key: "commit", value: "synthetic-commit-02" }],
    scope: "deployment:write",
  },
  {
    framework: "PSD2", jurisdiction: "EU", entityCategory: "operator-configured-example",
    profiles: [{ profileId: "psd2-reference", framework: "PSD2",
      controlIds: ["PSD2-2015-2366-ART97-2", "PSD2-2018-389-ART5"] }],
    tool: "payment.transfer", operation: "transfer", resource: "payment:synthetic-01",
    parameters: { paymentIntentId: "payment:synthetic-01", payerReferenceDigest: "a".repeat(64),
      payeeIdentityDigest: "b".repeat(64), amountMinor: 1250, currency: "EUR", providerId: "psp:synthetic",
      authorizationReference: "auth:synthetic-01" },
    mutations: [
      { name: "amountMinor", key: "amountMinor", value: 1251 },
      { name: "payeeIdentityDigest", key: "payeeIdentityDigest", value: "c".repeat(64) },
    ],
    scope: "payment:write",
  },
  {
    framework: "EU_AI_ACT", jurisdiction: "EU", entityCategory: "operator-configured-example",
    profiles: [{ profileId: "ai-act-reference", framework: "EU_AI_ACT",
      controlIds: ["AI-ACT-2024-1689-ART14-4-E-ANNEX-III", "AI-ACT-2024-1689-ART26-ANNEX-III"] }],
    tool: "decision.apply", operation: "automated-decision", resource: "case:synthetic-01",
    parameters: { caseReference: "case:synthetic-01", oversightPolicyReference: "oversight:synthetic" },
    mutations: [{ name: "oversightPolicyReference", key: "oversightPolicyReference", value: "oversight:other" }],
    scope: "decision:write",
  },
  {
    framework: "NIS2_BSIG", jurisdiction: "DE", entityCategory: "operator-configured-example",
    profiles: [
      { profileId: "nis2-reference", framework: "NIS2", controlIds: ["NIS2-2022-2555-ART21-2-I"] },
      { profileId: "bsig-reference", framework: "BSIG", controlIds: ["BSIG-2025-30", "BSIG-2025-38"] },
    ],
    tool: "network.policy", operation: "modify", resource: "network:synthetic-segment",
    parameters: { segment: "network:synthetic-segment", changeRef: "change:synthetic-network" },
    mutations: [{ name: "networkSegment", key: "segment", value: "network:other-segment" }],
    scope: "network:write",
  },
  {
    framework: "GDPR", jurisdiction: "EU", entityCategory: "operator-configured-example",
    profiles: [{ profileId: "gdpr-reference", framework: "GDPR", controlIds: ["GDPR-2016-679-ART25"] }],
    tool: "data.export", operation: "export", resource: "dataset:synthetic-01",
    parameters: { dataset: "dataset:synthetic-01", purposeReference: "purpose:synthetic" },
    mutations: [{ name: "purposeReference", key: "besaGdprContextV2", update: (context) => ({
      ...context, purposeReference: "purpose:other",
    }) }],
    scope: "personal-data:export",
  },
  { framework: "CRA", jurisdiction: "EU", entityCategory: "manufacturer-scope-unverified",
    profiles: [{ profileId: "cra-reporting-reference", framework: "CRA", controlIds: ["CRA-2024-2847-ART14"] }],
    submissionProfile: "CRA", tool: "cra.report", operation: "submit", resource: "report:synthetic-cra",
    parameters: { payloadLabel: "synthetic-security-incident-report" }, scope: "cra:report" },
  { framework: "CARF_DAC8", jurisdiction: "DE", entityCategory: "reporting-scope-unverified",
    profiles: [{ profileId: "carf-dac8-reference", framework: "CARF_DAC8", controlIds: ["CARF-DAC8-2023-2226-ART8AD"] }],
    submissionProfile: "CARF_DAC8", tool: "tax-report.submit", operation: "submit", resource: "report:synthetic-carf",
    parameters: { payloadLabel: "synthetic-carf-report" }, scope: "tax-report:write" },
  { framework: "EU_EMIR", jurisdiction: "EU", entityCategory: "reporting-scope-unverified",
    profiles: [{ profileId: "emir-reference", framework: "EU_EMIR", controlIds: ["EMIR-2012-648-ART9"] }],
    submissionProfile: "EU_EMIR", tool: "emir.report", operation: "submit", resource: "trade:synthetic-01",
    parameters: { payloadLabel: "synthetic-emir-lifecycle-report" }, scope: "emir:report" },
  { framework: "ICS2_AIR", jurisdiction: "EU", entityCategory: "filing-scope-unverified",
    profiles: [{ profileId: "ics2-air-reference", framework: "ICS2_AIR", controlIds: ["ICS2-UCC-952-2013-ART127"] }],
    submissionProfile: "ICS2_AIR", tool: "ics2.ens", operation: "amend", resource: "shipment:synthetic-01",
    parameters: { payloadLabel: "synthetic-air-ens-amendment" }, scope: "customs:ens:amend" },
  { framework: "EUDR", jurisdiction: "EU", entityCategory: "large-medium-operator",
    profiles: [{ profileId: "eudr-reference", framework: "EUDR", controlIds: ["EUDR-2023-1115-ART4"] }],
    submissionProfile: "EUDR", tool: "eudr.statement", operation: "submit", resource: "product:synthetic-01",
    parameters: { payloadLabel: "synthetic-due-diligence-statement" }, scope: "eudr:statement" },
  { framework: "CPSC", jurisdiction: "US", entityCategory: "importer-scope-unverified",
    profiles: [{ profileId: "cpsc-reference", framework: "CPSC", controlIds: ["CPSC-CPSA-14"] }],
    submissionProfile: "CPSC", tool: "cpsc.certificate", operation: "efile", resource: "product:synthetic-cpsc",
    parameters: { payloadLabel: "synthetic-certificate-reference" }, scope: "cpsc:certificate" },
  { framework: "DAC7", jurisdiction: "EU", entityCategory: "platform-scope-unverified",
    profiles: [{ profileId: "dac7-reference", framework: "DAC7", controlIds: ["DAC7-2021-514-ART8AC"] }],
    submissionProfile: "DAC7", tool: "dac7.report", operation: "submit", resource: "report:synthetic-dac7",
    parameters: { payloadLabel: "synthetic-dac7-report" }, scope: "tax-report:write" },
  { framework: "INTRASTAT_DE", jurisdiction: "DE", entityCategory: "reporting-scope-unverified",
    profiles: [{ profileId: "intrastat-de-reference", framework: "INTRASTAT_DE", controlIds: ["INTRASTAT-2019-2152-ART5"] }],
    submissionProfile: "INTRASTAT_DE", tool: "intrastat.report", operation: "submit", resource: "report:synthetic-intrastat",
    parameters: { payloadLabel: "synthetic-intrastat-report" }, scope: "intrastat:report" },
  { framework: "FDA_PRIOR_NOTICE", jurisdiction: "US", entityCategory: "submitter-scope-unverified",
    profiles: [{ profileId: "fda-prior-notice-reference", framework: "FDA_PRIOR_NOTICE", controlIds: ["FDA-21CFR-1-279"] }],
    submissionProfile: "FDA_PRIOR_NOTICE", tool: "fda.prior-notice", operation: "submit", resource: "shipment:synthetic-food",
    parameters: { payloadLabel: "synthetic-food-prior-notice" }, scope: "fda:prior-notice" },
  { framework: "POSTAL_CUSTOMS", jurisdiction: "DE", entityCategory: "postal-operator-scope-unverified",
    profiles: [{ profileId: "postal-customs-reference", framework: "POSTAL_CUSTOMS", controlIds: ["UPU-EAD-ITMATT"] }],
    submissionProfile: "POSTAL_CUSTOMS", tool: "postal.customs-declaration", operation: "transmit", resource: "item:synthetic-01",
    parameters: { payloadLabel: "synthetic-itmatt-declaration" }, scope: "postal:ead" },
];

function makePrivacyContext(pack, tenantId) {
  if (pack.framework !== "GDPR") return undefined;
  return {
    artifactVersion: 2,
    tenantId,
    purposeReference: "purpose:synthetic",
    lawfulBasisReference: "basis:synthetic-reference-only",
    resourceDigest: hashPrivacyResourceReferenceV2(pack.resource),
    dataCategories: ["personal"],
    retentionPolicyReference: "retention:synthetic",
    operation: "export",
    recipientReference: "recipient:synthetic",
    automatedDecisionReference: null,
    oversightPolicyReference: null,
  };
}

function policyFor(pack, action) {
  const profiles = pack.profiles.map((profile) => ({
    ...profile,
    jurisdiction: pack.jurisdiction,
    entityCategory: pack.entityCategory,
  }));
  const rules = profiles.flatMap((profile) => profile.controlIds.map((controlId) => ({
    ruleId: `approval-${controlId.toLowerCase()}`,
    controlId,
    tools: [action.tool],
    operations: [action.operation],
    resources: [action.resource],
    outcome: "REQUIRE_APPROVAL",
    required: true,
    approvalRoles: [APPROVAL_ROLE],
    minApprovers: 1,
    separationFromAgent: true,
  })));
  return {
    version: 2,
    policyId: `synthetic-${pack.framework.toLowerCase()}-policy`,
    effectiveFrom: NOT_BEFORE,
    expiresAt: null,
    profiles,
    rules,
  };
}

async function runPack(pack) {
  const principalId = "principal:synthetic-operator";
  const reportingEntityReference = pack.framework === "INTRASTAT_DE"
    ? "1234567890123456" : `entity:${pack.framework.toLowerCase()}-reporting-unit`;
  const agentId = "agent:synthetic-writer";
  const tenantId = `tenant:${pack.framework.toLowerCase()}`;
  const audience = "https://receiver.example/tools";
  const issuer = generateKeyPair();
  const normalizer = generateKeyPair();
  const approver = generateKeyPair();
  const recorder = generateKeyPair();
  const provider = pack.framework === "PSD2" ? generateKeyPair() : undefined;
  const parameters = { ...pack.parameters };
  if (pack.submissionProfile) {
    parameters.submissionPayload = { syntheticFixture: pack.parameters.payloadLabel };
    const submissionProfile = REGULATORY_SUBMISSION_PROFILES_V2[pack.submissionProfile];
    const reportingPeriod = submissionProfile.requiredAttributes.includes("reportingPeriod") ? "2026" : null;
    const arrivalAt = new Date(EVALUATION_TIME.getTime() + 24 * 60 * 60 * 1000).toISOString();
    const attributes = Object.fromEntries([...submissionProfile.requiredAttributes,
      ...(submissionProfile.optionalAttributes ?? []).filter((name) =>
        !(pack.submissionProfile === "FDA_PRIOR_NOTICE" && name === "shipmentSentAt"))].map((name) => [name,
      name === "technicalSenderReference" ? "sender:synthetic-ics2-itsp" :
        name === "operatorAccessIdentifier" ? "operator-access:synthetic-eudr" :
        name === submissionProfile.entityAttribute ? reportingEntityReference :
        name === submissionProfile.jurisdictionAttribute ? pack.jurisdiction :
          pack.framework === "INTRASTAT_DE" && name === "flow" ? "A" :
          pack.framework === "INTRASTAT_DE" && name === "commodityCode" ? "12345678" :
          name === "reportingPeriod" ? reportingPeriod :
            submissionProfile.attributeFormats?.[name] === "sha256" ? "a".repeat(64) :
              submissionProfile.attributeFormats?.[name] === "iso3166-alpha2" ? "DE" :
                submissionProfile.attributeFormats?.[name] === "utc-iso8601" ? arrivalAt :
                  submissionProfile.attributeFormats?.[name] === "fda-arrival-mode" ? "AIR" :
                    submissionProfile.attributeFormats?.[name] === "fda-submission-method" ? "ACE" :
                  "reference:" + name]));
    parameters.besaRegulatorySubmissionV2 = {
      version: 2,
      profileId: pack.submissionProfile,
      schemaVersion: "v1",
      actionType: pack.tool + "." + pack.operation,
      entityReference: reportingEntityReference,
      destination: audience,
      reportingPeriod,
      payloadDigest: hashRequest(parameters.submissionPayload),
      authorizationReference: "authorization:" + pack.submissionProfile.toLowerCase(),
      evidenceReferences: ["evidence:" + pack.submissionProfile.toLowerCase()],
      attributes,
    };
    pack.mutations = [
      { name: "submissionPayloadDigest", key: "besaRegulatorySubmissionV2",
        update: (value) => ({ ...value, payloadDigest: "d".repeat(64) }) },
      { name: "actualSubmissionPayload", key: "submissionPayload",
        update: (value) => ({ ...value, syntheticFixture: "substituted-after-authorization" }) },
    ];
  }
  const privacyContext = makePrivacyContext(pack, tenantId);
  if (privacyContext) parameters.besaGdprContextV2 = privacyContext;

  const actionPolicy = {
    version: 1,
    policyId: `synthetic-${pack.framework.toLowerCase()}-action-policy`,
    delegationRequired: false,
    rules: [{
      ruleId: "exact-synthetic-action",
      principals: [principalId],
      agents: [agentId],
      tools: [pack.tool],
      operations: [pack.operation],
      resources: [pack.resource],
      allowedScopes: [pack.scope],
      maxRisk: "high",
      constraints: { exact: parameters, maximums: {} },
    }],
  };
  const context = { workflow: `synthetic-${pack.framework.toLowerCase()}-reference` };
  const action = {
    artifactVersion: 1,
    principalId,
    agentId,
    authority: "https://identity.example",
    tool: pack.tool,
    operation: pack.operation,
    resource: pack.resource,
    requestHash: hashRequest(parameters),
    scopes: [pack.scope],
    constraints: parameters,
    expiresAt: EXPIRES_AT,
    nonce: `nonce_${pack.framework.toLowerCase()}_reference_01`,
    riskClass: "high",
    contextHash: hashRequest(context),
  };
  const request = {
    requestVersion: 1,
    parameters,
    context,
    audience,
    requestedAt: EVALUATION_TIME.toISOString(),
    policy: { id: actionPolicy.policyId, version: 1, hash: hashActionPolicy(actionPolicy) },
    action,
  };
  const claims = {
    artifactVersion: 1,
    mechanism: "oauth-access-token",
    issuer: "https://identity.example",
    audience,
    principalId,
    agentId,
    tools: [pack.tool],
    operations: [pack.operation],
    resources: [pack.resource],
    scopes: [pack.scope],
    constraints: { exact: {}, maximums: {} },
    notBefore: NOT_BEFORE,
    expiresAt: EXPIRES_AT,
    assertionDigest: "a".repeat(64),
    delegationChainHash: null,
  };
  const authority = createExternalAuthority(claims,
    { id: "synthetic-identity-verifier", keyPair: normalizer, issuedAt: NOT_BEFORE });
  let trustStore = emptyTrustStore();
  for (const key of [issuer, normalizer, approver, recorder, ...(provider ? [provider] : [])]) {
    trustStore = addTrustAnchor(trustStore, key.publicKeyDer, NOT_BEFORE);
  }
  const authorityTrustStore = addTrustAnchor(emptyTrustStore(), normalizer.publicKeyDer, NOT_BEFORE);
  const admissionConfig = {
    policy: actionPolicy,
    audience,
    trustStore,
    authorityTrustStore,
    issuerId: "receiver:admission",
    keyPair: issuer,
  };
  const regulatoryPolicy = policyFor(pack, action);
  const trustedApprovers = [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId: "person:approver",
    authorityReference: "org:synthetic-operator-authority", roles: [APPROVAL_ROLE] }];
  const config = {
    ...admissionConfig,
    replayStore: new InMemoryReplayStore(),
    approvalNonceStore: new InMemoryReplayStore(),
    evidenceKeyPair: recorder,
    evidenceSink: { async append() {} },
    admissionSink: { async append() {} },
    recorderId: "receiver:evidence-recorder",
    executorId: "executor:synthetic-protected-tool",
    clock: () => new Date(EVALUATION_TIME),
    resolveAdmission: (input) => admitPreExecution(input, admissionConfig, EVALUATION_TIME),
    regulatoryPolicy,
    regulatoryTrustStore: trustStore,
    regulatoryTenantId: tenantId,
    regulatoryIssuerId: "receiver:regulatory",
    regulatoryIssuerPublicKeyId: publicKeyId(issuer.publicKeyDer),
    trustedApprovers,
    ...(privacyContext ? { privacyReferencePolicy: {
      version: 2,
      policyId: "synthetic-gdpr-reference-allowlist",
      rules: [{ ruleId: "synthetic-gdpr-action", tools: [action.tool], operations: [action.operation],
        resources: [action.resource], purposeReferences: [privacyContext.purposeReference],
        lawfulBasisReferences: [privacyContext.lawfulBasisReference],
        retentionPolicyReferences: [privacyContext.retentionPolicyReference],
        dataCategories: [...privacyContext.dataCategories],
        recipientReferences: privacyContext.recipientReference === null ? [] : [privacyContext.recipientReference],
        automatedDecisionReferences: privacyContext.automatedDecisionReference === null ? [] :
          [privacyContext.automatedDecisionReference],
        oversightPolicyReferences: privacyContext.oversightPolicyReference === null ? [] :
          [privacyContext.oversightPolicyReference] }],
    } } : {}),
    ...(provider ? {
      paymentProviderTrustStore: addTrustAnchor(emptyTrustStore(), provider.publicKeyDer, NOT_BEFORE),
      trustedPaymentProviders: [{ providerId: "psp:synthetic", publicKeyIds: [publicKeyId(provider.publicKeyDer)] }],
    } : {}),
  };
  let baseInput = bindRegulatoryPolicyToRequest({ request, authority }, config);
  let paymentAuthorization;
  if (provider) {
    const intent = {
      artifactVersion: 2,
      paymentIntentId: parameters.paymentIntentId,
      payerReferenceDigest: parameters.payerReferenceDigest,
      payeeIdentityDigest: parameters.payeeIdentityDigest,
      amountMinor: parameters.amountMinor,
      currency: parameters.currency,
      providerId: parameters.providerId,
      receiverAudience: audience,
      tenantId,
      authorizationReference: parameters.authorizationReference,
      actionDigest: hashPaymentActionBindingV2(baseInput.request.action),
      parametersDigest: hashRequest(parameters),
      expiresAt: EXPIRES_AT,
      nonce: "payment_nonce_synthetic_123456",
    };
    const evidence = createPaymentProviderEvidenceV2({ intent, disposition: "AUTHENTICATED",
      issuedAt: EVALUATION_TIME.toISOString(), validUntil: EXPIRES_AT }, provider);
    paymentAuthorization = { intent, evidence };
    baseInput = bindPaymentAuthorizationToRequest(baseInput, paymentAuthorization);
  }
  const evaluation = evaluateRegulatoryPolicyV2(baseInput.request.action, regulatoryPolicy, EVALUATION_TIME);
  if (evaluation.outcome !== "REQUIRE_APPROVAL" ||
      evaluation.controls.length !== regulatoryPolicy.rules.length) {
    throw new Error(`REGULATORY_CLASSIFICATION_FAILED:${pack.framework}`);
  }
  const approval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:approver", authorityReference: "org:synthetic-operator-authority", role: APPROVAL_ROLE,
    tenantId, audience, policyDigest: evaluation.policyDigest,
    approvedAt: EVALUATION_TIME.toISOString(), expiresAt: EXPIRES_AT,
    nonce: `approval_${pack.framework.toLowerCase()}_nonce_123456` }, approver);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(baseInput.request),
    evaluation, approvalDigests: [hashHumanApprovalV2(approval)], tenantId, audience,
    executorId: config.executorId, issuedAt: EVALUATION_TIME.toISOString(), validUntil: EXPIRES_AT,
    issuerId: config.regulatoryIssuerId }, issuer);
  const input = { ...baseInput, regulatoryEvidence: evidence, approvals: [approval],
    ...(paymentAuthorization ? { paymentAuthorization } : {}) };
  let protectedHandlerCalls = 0;
  const handler = (admitted) => {
    protectedHandlerCalls++;
    return { tool: admitted.request.action.tool, resource: admitted.request.action.resource,
      parametersDigest: hashRequest(admitted.request.parameters) };
  };
  const execute = pack.submissionProfile
    ? withRegulatorySubmissionAdmission(config, {
        [pack.submissionProfile]: {
          entityReference: reportingEntityReference,
          destination: audience,
          payloadParameter: "submissionPayload",
          jurisdiction: pack.jurisdiction,
          schemaVersions: ["v1"],
          actionTypes: [pack.tool + "." + pack.operation],
          ...(pack.submissionProfile === "ICS2_AIR" ? { payloadValidationMode: "ENVELOPE_ONLY" } : {}),
          ...(pack.submissionProfile === "ICS2_AIR" ? { technicalSenderBinding: {
            senderReference: "sender:synthetic-ics2-itsp", principalId,
          } } : {}),
          ...(pack.submissionProfile === "EUDR" ? { operatorAccessBinding: {
            operatorAccessIdentifier: "operator-access:synthetic-eudr", principalId,
          } } : {}),
          ...(pack.submissionProfile === "FDA_PRIOR_NOTICE" ? { submissionMethod: "ACE" } : {}),
        },
      }, handler)
    : withRegulatoryPreExecutionAdmission(config, handler);
  let missingApprovalRejected = false;
  try { await execute({ ...input, approvals: [] }); } catch { missingApprovalRejected = true; }
  let modifiedParametersRejected = false;
  try {
    await execute({ ...input, request: { ...input.request,
      parameters: { ...input.request.parameters, [Object.keys(input.request.parameters)[0]]: "tampered" } } });
  } catch { modifiedParametersRejected = true; }
  const frameworkMutationsRejected = {};
  for (const mutation of pack.mutations ?? []) {
    const original = input.request.parameters[mutation.key];
    const changed = mutation.update ? mutation.update(structuredClone(original)) : mutation.value;
    try {
      await execute({ ...input, request: { ...input.request,
        parameters: { ...input.request.parameters, [mutation.key]: changed } } });
      frameworkMutationsRejected[mutation.name] = false;
    } catch { frameworkMutationsRejected[mutation.name] = true; }
  }
  let missingPaymentEvidenceRejected = null;
  if (provider) {
    missingPaymentEvidenceRejected = false;
    const { paymentAuthorization: _missing, ...withoutPayment } = input;
    try { await execute(withoutPayment); } catch { missingPaymentEvidenceRejected = true; }
  }
  const result = await execute(input);
  let replayRejected = false;
  try { await execute(input); } catch { replayRejected = true; }
  const offline = verifyRegulatoryEvidenceV2(evidence, {
    action: input.request.action,
    requestDigest: hashPreExecutionRequest(input.request),
    tenantId,
    audience,
    executorId: config.executorId,
    issuerId: config.regulatoryIssuerId,
    issuerPublicKeyId: config.regulatoryIssuerPublicKeyId,
    policy: regulatoryPolicy,
    approvals: [approval],
    trustedApprovers,
  }, trustStore, EVALUATION_TIME);
  const summary = {
    framework: pack.framework,
    synthetic: true,
    outcome: evaluation.outcome,
    controlIds: evaluation.controls.map((control) => control.controlId),
    missingApprovalRejected,
    modifiedParametersRejected,
    frameworkMutationsRejected,
    missingPaymentEvidenceRejected,
    replayRejected,
    protectedHandlerCalls,
    executionResult: result.result,
    offlineEvidenceValid: offline.valid,
    legalApplicabilityVerified: false,
    externalEffectVerified: false,
  };
  if (!missingApprovalRejected || !modifiedParametersRejected || (provider && !missingPaymentEvidenceRejected) ||
      Object.values(frameworkMutationsRejected).some((rejected) => !rejected) ||
      !replayRejected || protectedHandlerCalls !== 1 || !offline.valid) {
    throw new Error(`REGULATORY_ADMISSION_REFERENCE_FAILED:${pack.framework}`);
  }
  return summary;
}

export async function runRegulatoryReferencePacks() {
  const executions = [];
  for (const pack of packs) executions.push(await runPack(pack));
  return {
    synthetic: true,
    evaluationTime: EVALUATION_TIME.toISOString(),
    legalApplicabilityVerified: false,
    externalEffectVerified: false,
    classifications: executions.map(({ framework, outcome, controlIds }) => ({ framework, outcome, controlIds })),
    executions,
    limitations: [
      "These cases enforce receiver-configured technical policies; they do not determine legal scope or compliance.",
      "The human approver and PSD2 provider are synthetic fixture identities, not verified people, organizations or PSP attestations.",
      "The GDPR context carries references only and does not establish a lawful basis, minimisation, retention or completed erasure.",
      "BESA evidence verifies the configured admission and execution statement, not an external real-world effect.",
      "Catalog entries remain marked for legal review; future obligations are exercised only at the fixed 2028-08-03 fixture time.",
    ],
  };
}

if (process.argv[1] && new URL(import.meta.url).pathname.toLowerCase().endsWith(
  process.argv[1].replaceAll("\\", "/").toLowerCase())) {
  try {
    process.stdout.write(`${JSON.stringify(await runRegulatoryReferencePacks(), null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ error: error instanceof Error ? error.message : "REFERENCE_PACK_FAILED" })}\n`);
    process.exitCode = 1;
  }
}
