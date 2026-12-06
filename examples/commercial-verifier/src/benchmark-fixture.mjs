import {
  addTrustAnchor, admitPreExecution, createDelegation, emptyTrustStore, generateKeyPair,
  hashActionPolicy, hashDelegation, hashRequest, InMemoryReplayStore,
  normalizeDelegationAuthority, publicKeyId, withBesaExecutor,
} from "@dorigjo/besa";

const principalId = "principal:benchmark";
const agentId = "agent:benchmark";
const audience = "https://receiver.example.test/tools";
const executorId = "executor:benchmark";
const policy = {
  version: 1,
  policyId: "commercial-http-benchmark-v1",
  delegationRequired: true,
  rules: [{
    ruleId: "benchmark-write",
    principals: [principalId],
    agents: [agentId],
    tools: ["artifact.publish"],
    operations: ["publish"],
    resources: ["artifact:benchmark"],
    allowedScopes: ["artifact:write"],
    maxRisk: "medium",
    constraints: { exact: { environment: "benchmark" }, maximums: {} },
  }],
};

const pin = (key) => addTrustAnchor(emptyTrustStore(), key.publicKeyDer, new Date().toISOString());

export async function createBenchmarkFixture() {
  const now = new Date();
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 300_000).toISOString();
  const issuerKey = generateKeyPair();
  const normalizerKey = generateKeyPair();
  const principalKey = generateKeyPair();
  const brokerKey = generateKeyPair();
  const agentKey = generateKeyPair();
  const recorderKey = generateKeyPair();
  const trust = {
    policy,
    audience,
    trustStore: pin(issuerKey),
    authorityTrustStore: pin(normalizerKey),
    delegationTrustStore: pin(principalKey),
  };
  const parameters = { content: "synthetic benchmark payload", environment: "benchmark" };
  const context = { executorId, route: "synthetic-resource" };
  const request = {
    requestVersion: 1,
    parameters,
    context,
    audience,
    requestedAt: issuedAt,
    policy: { id: policy.policyId, version: policy.version, hash: hashActionPolicy(policy) },
    action: {
      artifactVersion: 1,
      principalId,
      agentId,
      authority: "authority:benchmark",
      tool: "artifact.publish",
      operation: "publish",
      resource: "artifact:benchmark",
      requestHash: hashRequest(parameters),
      contextHash: hashRequest(context),
      scopes: ["artifact:write"],
      constraints: { environment: "benchmark" },
      expiresAt,
      nonce: "benchmark_nonce_0123456789abcdef",
      riskClass: "medium",
    },
  };
  const constraints = { exact: { environment: "benchmark" }, maximums: {} };
  const root = createDelegation({
    issuerId: principalId,
    subjectId: "agent:broker",
    subjectPublicKey: brokerKey.publicKeyDer,
    allowedOperations: ["publish"],
    allowedResources: ["artifact:benchmark"],
    scopes: ["artifact:write"],
    constraints,
    issuedAt,
    notBefore: issuedAt,
    expiresAt,
    parentDelegationHash: null,
  }, principalKey);
  const child = createDelegation({
    issuerId: "agent:broker",
    subjectId: agentId,
    subjectPublicKey: agentKey.publicKeyDer,
    allowedOperations: ["publish"],
    allowedResources: ["artifact:benchmark"],
    scopes: ["artifact:write"],
    constraints,
    issuedAt,
    notBefore: issuedAt,
    expiresAt,
    parentDelegationHash: hashDelegation(root),
  }, brokerKey);
  const delegationChain = [root, child];
  const authority = normalizeDelegationAuthority(delegationChain, request.action, {
    issuer: "authority:benchmark",
    audience,
    normalizerId: "normalizer:benchmark",
    keyPair: normalizerKey,
    clock: () => now,
    trustStore: trust.delegationTrustStore,
    authenticatedAgentId: agentId,
  });
  const input = { request, authority, delegationChain };
  const receipt = admitPreExecution(input, {
    ...trust,
    issuerId: "admission:benchmark",
    keyPair: issuerKey,
  }, now);
  if (receipt.decision !== "allow") throw new Error("synthetic benchmark admission was not allowed");

  let evidence;
  const execute = withBesaExecutor({
    ...trust,
    executorId,
    recorderId: "recorder:benchmark",
    evidenceKeyPair: recorderKey,
    replayStore: new InMemoryReplayStore(),
    admissionSink: { async append() {} },
    evidenceSink: { async append(record) { evidence = record.evidence; } },
  }, (verified) => ({
    accepted: true,
    resource: verified.request.action.resource,
    payloadHash: verified.request.action.requestHash,
  }));
  const outcome = await execute(input, receipt, { principalId, agentId });
  if (!evidence || outcome.result.accepted !== true) throw new Error("synthetic benchmark evidence was not recorded");

  const verifierTrust = {
    ...trust,
    executorId,
    recorderPublicKeyId: publicKeyId(recorderKey.publicKeyDer),
    executionTrustStore: addTrustAnchor(trust.trustStore, recorderKey.publicKeyDer, issuedAt),
  };
  return Object.freeze({ input, receipt, result: outcome.result, evidence, verifierTrust });
}
