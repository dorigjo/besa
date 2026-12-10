import {
  addTrustAnchor,
  admitPreExecution,
  createExternalAuthority,
  createHumanApprovalV2,
  createRegulatoryEvidenceV2,
  emptyTrustStore,
  evaluateRegulatoryPolicyV2,
  generateKeyPair,
  hashActionPolicy,
  hashHumanApprovalV2,
  hashPreExecutionRequest,
  hashRequest,
  InMemoryReplayStore,
  publicKeyId,
  verifyRegulatoryEvidenceV2,
  withRegulatoryPreExecutionAdmission,
  bindRegulatoryPolicyToRequest,
} from "../../dist/sdk.js";

export async function runRegulatoryDemo() {
  const now = new Date();
  const before = new Date(now.getTime() - 60_000).toISOString();
  const expiresAt = new Date(now.getTime() + 240_000).toISOString();
  const issuer = generateKeyPair();
  const normalizer = generateKeyPair();
  const approver = generateKeyPair();
  const recorder = generateKeyPair();
  let trustStore = emptyTrustStore();
  for (const key of [issuer, normalizer, approver, recorder]) {
    trustStore = addTrustAnchor(trustStore, key.publicKeyDer, before);
  }
  const authorityTrustStore = addTrustAnchor(emptyTrustStore(), normalizer.publicKeyDer, before);
  const audience = "https://receiver.example/tools";
  const policy = {
    version: 1,
    policyId: "receiver-release-v1",
    delegationRequired: false,
    rules: [{ ruleId: "staging-release", principals: ["principal:operator"], agents: ["agent:release"],
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      allowedScopes: ["deployment:write"], maxRisk: "high",
      constraints: { exact: { environment: "staging" }, maximums: {} } }],
  };
  const regulatoryPolicy = {
    version: 2,
    policyId: "receiver-dora-example-v1",
    effectiveFrom: before,
    expiresAt: null,
    profiles: [{ profileId: "dora-reference", framework: "DORA", jurisdiction: "EU",
      entityCategory: "operator-configured-example", controlIds: ["DORA-2022-2554-ART9-2"] }],
    rules: [{ ruleId: "release-approval", controlId: "DORA-2022-2554-ART9-2",
      tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
      outcome: "REQUIRE_APPROVAL", required: true, approvalRoles: ["change-approver"],
      minApprovers: 1, separationFromAgent: true }],
  };
  const parameters = { commit: "synthetic-commit-7f2a", environment: "staging" };
  const context = { workflow: "synthetic-release-demo" };
  const request = {
    requestVersion: 1,
    parameters,
    context,
    audience,
    requestedAt: now.toISOString(),
    policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
    action: { artifactVersion: 1, principalId: "principal:operator", agentId: "agent:release",
      authority: "https://identity.example", tool: "deployment.release", operation: "deploy",
      resource: "environment:staging", requestHash: hashRequest(parameters), scopes: ["deployment:write"],
      constraints: { ...parameters }, expiresAt, nonce: "regulatory_demo_nonce_1234567890", riskClass: "high",
      contextHash: hashRequest(context) },
  };
  const claims = {
    artifactVersion: 1,
    mechanism: "oauth-access-token",
    issuer: "https://identity.example",
    audience,
    principalId: request.action.principalId,
    agentId: request.action.agentId,
    tools: [request.action.tool],
    operations: [request.action.operation],
    resources: [request.action.resource],
    scopes: request.action.scopes,
    constraints: { exact: {}, maximums: {} },
    notBefore: before,
    expiresAt,
    assertionDigest: "a".repeat(64),
    delegationChainHash: null,
  };
  const authority = createExternalAuthority(claims,
    { id: "synthetic-identity-verifier", keyPair: normalizer, issuedAt: now.toISOString() });
  const admissionConfig = {
    policy, audience, trustStore, authorityTrustStore,
    issuerId: "receiver:admission", keyPair: issuer,
  };
  const runtime = {
    ...admissionConfig,
    replayStore: new InMemoryReplayStore(),
    approvalNonceStore: new InMemoryReplayStore(),
    evidenceKeyPair: recorder,
    evidenceSink: { async append() {} },
    admissionSink: { async append() {} },
    recorderId: "receiver:evidence-recorder",
    executorId: "executor:release-tool",
    clock: () => new Date(now),
    resolveAdmission: (input) => admitPreExecution(input, admissionConfig, now),
  };
  const regulatoryConfig = {
    ...runtime,
    regulatoryPolicy,
    regulatoryTrustStore: trustStore,
    regulatoryTenantId: "tenant:synthetic",
    regulatoryIssuerId: "receiver:regulatory",
    regulatoryIssuerPublicKeyId: publicKeyId(issuer.publicKeyDer),
    trustedApprovers: [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId: "person:approver",
      authorityReference: "org:synthetic-change-authority", roles: ["change-approver"] }],
  };
  const baseInput = bindRegulatoryPolicyToRequest({ request, authority }, regulatoryConfig);
  const evaluation = evaluateRegulatoryPolicyV2(baseInput.request.action, regulatoryPolicy, now);
  const approval = createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:approver", authorityReference: "org:synthetic-change-authority", role: "change-approver",
    tenantId: regulatoryConfig.regulatoryTenantId, audience,
    policyDigest: evaluation.policyDigest, approvedAt: now.toISOString(), expiresAt,
    nonce: "regulatory_approval_nonce_123456" }, approver);
  const evidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(baseInput.request),
    evaluation, approvalDigests: [hashHumanApprovalV2(approval)], tenantId: regulatoryConfig.regulatoryTenantId,
    audience, executorId: runtime.executorId, issuedAt: now.toISOString(), validUntil: expiresAt,
    issuerId: regulatoryConfig.regulatoryIssuerId }, issuer);
  const input = { ...baseInput, regulatoryEvidence: evidence, approvals: [approval] };
  let protectedHandlerCalls = 0;
  const execute = withRegulatoryPreExecutionAdmission(regulatoryConfig, (admitted) => {
    protectedHandlerCalls++;
    return { commit: admitted.request.parameters.commit, environment: admitted.request.parameters.environment };
  });
  const denied = [];
  for (const candidate of [
    { ...input, approvals: [] },
    { ...input, request: { ...input.request, parameters: { ...input.request.parameters, environment: "production" } } },
  ]) {
    try { await execute(candidate); denied.push(false); }
    catch { denied.push(true); }
  }
  const result = await execute(input);
  let replayRejected = false;
  try { await execute(input); } catch { replayRejected = true; }
  const offline = verifyRegulatoryEvidenceV2(evidence, {
    action: input.request.action,
    requestDigest: hashPreExecutionRequest(input.request),
    tenantId: regulatoryConfig.regulatoryTenantId,
    audience,
    executorId: runtime.executorId,
    issuerId: regulatoryConfig.regulatoryIssuerId,
    issuerPublicKeyId: publicKeyId(issuer.publicKeyDer),
    policy: regulatoryPolicy,
    approvals: [approval],
    trustedApprovers: regulatoryConfig.trustedApprovers,
  }, trustStore, now);
  const summary = {
    synthetic: true,
    regulatoryClassification: evaluation.outcome,
    approvalRequiredAndVerified: offline.valid,
    deniedCasesRejected: denied.every(Boolean),
    replayRejected,
    protectedHandlerCalls,
    executedResult: result.result,
    admissionReceiptVersion: result.receipt.artifactVersion,
    offlineEvidenceVerification: offline.reasonCode,
    limitation: "Local synthetic demonstration; not legal compliance, identity-provider proof, production deployment, or external-effect confirmation.",
  };
  if (!summary.approvalRequiredAndVerified || !summary.deniedCasesRejected || !summary.replayRejected ||
      summary.protectedHandlerCalls !== 1 || result.result.environment !== "staging") {
    throw new Error("REGULATORY_END_TO_END_ACCEPTANCE_FAILED");
  }
  return summary;
}

if (process.argv[1] && new URL(import.meta.url).pathname.toLowerCase().endsWith(process.argv[1].replaceAll("\\", "/").toLowerCase())) {
  try { process.stdout.write(`${JSON.stringify(await runRegulatoryDemo(), null, 2)}\n`); }
  catch (error) {
    process.stderr.write(`${JSON.stringify({ error: error instanceof Error ? error.message : "EVALUATION_FAILED" })}\n`);
    process.exitCode = 1;
  }
}
