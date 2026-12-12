#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const MAX_SAMPLES = 100_000;
const MAX_ADMISSION_SAMPLES = 1_000;
const parseCount = (value) => {
  const parsed = Number(value ?? 1_000);
  if (!Number.isSafeInteger(parsed) || parsed < 100 || parsed > MAX_SAMPLES) {
    throw new Error(`sample count must be between 100 and ${MAX_SAMPLES}`);
  }
  return parsed;
};

const sdk = await import(pathToFileURL(resolve("dist/sdk.js")).href);
const count = parseCount(process.argv[2]);
const admissionCount = Math.min(count, MAX_ADMISSION_SAMPLES);
const now = new Date();
const before = new Date(now.getTime() - 60_000).toISOString();
const expiresAt = new Date(now.getTime() + 300_000).toISOString();
const audience = "https://benchmark.receiver.invalid/tools";
const tenantId = "tenant:synthetic-benchmark";
const issuer = sdk.generateKeyPair();
const normalizer = sdk.generateKeyPair();
const approver = sdk.generateKeyPair();
const recorder = sdk.generateKeyPair();
let trustStore = sdk.emptyTrustStore();
for (const key of [issuer, normalizer, approver, recorder]) {
  trustStore = sdk.addTrustAnchor(trustStore, key.publicKeyDer, before);
}
const authorityTrustStore = sdk.addTrustAnchor(sdk.emptyTrustStore(), normalizer.publicKeyDer, before);
const actionPolicy = {
  version: 1,
  policyId: "benchmark-action-policy",
  delegationRequired: false,
  rules: [{ ruleId: "benchmark-release", principals: ["principal:benchmark"], agents: ["agent:benchmark"],
    tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
    allowedScopes: ["deployment:write"], maxRisk: "high",
    constraints: { exact: { environment: "staging" }, maximums: {} } }],
};
const regulatoryPolicy = {
  version: 2,
  policyId: "benchmark-regulatory-policy",
  effectiveFrom: before,
  expiresAt: null,
  profiles: [{ profileId: "dora-benchmark", framework: "DORA", jurisdiction: "EU",
    entityCategory: "operator-configured-example", controlIds: ["DORA-2022-2554-ART9-2"] }],
  rules: [{ ruleId: "benchmark-approval", controlId: "DORA-2022-2554-ART9-2",
    tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:staging"],
    outcome: "REQUIRE_APPROVAL", required: true, approvalRoles: ["change-approver"],
    minApprovers: 1, separationFromAgent: true }],
};
const parameters = { commit: "synthetic-benchmark-commit", environment: "staging" };
const context = { workflow: "synthetic-regulatory-benchmark" };
const actionBase = {
  artifactVersion: 1,
  principalId: "principal:benchmark",
  agentId: "agent:benchmark",
  authority: "https://identity.invalid",
  tool: "deployment.release",
  operation: "deploy",
  resource: "environment:staging",
  requestHash: sdk.hashRequest(parameters),
  scopes: ["deployment:write"],
  constraints: { ...parameters },
  expiresAt,
  riskClass: "high",
};
const requestBase = {
  requestVersion: 1,
  parameters,
  context,
  audience,
  requestedAt: now.toISOString(),
  policy: { id: actionPolicy.policyId, version: 1, hash: sdk.hashActionPolicy(actionPolicy) },
};
const authority = sdk.createExternalAuthority({
  artifactVersion: 1,
  mechanism: "oauth-access-token",
  issuer: "https://identity.invalid",
  audience,
  principalId: actionBase.principalId,
  agentId: actionBase.agentId,
  tools: [actionBase.tool],
  operations: [actionBase.operation],
  resources: [actionBase.resource],
  scopes: actionBase.scopes,
  constraints: { exact: {}, maximums: {} },
  notBefore: before,
  expiresAt,
  assertionDigest: "a".repeat(64),
  delegationChainHash: null,
}, { id: "normalizer:synthetic-benchmark", keyPair: normalizer, issuedAt: now.toISOString() });
const admissionConfig = {
  policy: actionPolicy,
  audience,
  trustStore,
  authorityTrustStore,
  issuerId: "receiver:admission-benchmark",
  keyPair: issuer,
};
const trustedApprovers = [{ publicKeyId: sdk.publicKeyId(approver.publicKeyDer), approverId: "person:benchmark",
  authorityReference: "org:synthetic-benchmark", roles: ["change-approver"] }];
const runtimeConfig = {
  ...admissionConfig,
  regulatoryPolicy,
  regulatoryTrustStore: trustStore,
  regulatoryTenantId: tenantId,
  regulatoryIssuerId: "receiver:regulatory-benchmark",
  regulatoryIssuerPublicKeyId: sdk.publicKeyId(issuer.publicKeyDer),
  trustedApprovers,
  replayStore: new sdk.InMemoryReplayStore(),
  approvalNonceStore: new sdk.InMemoryReplayStore(),
  evidenceKeyPair: recorder,
  evidenceSink: { async append() {} },
  admissionSink: { async append() {} },
  recorderId: "recorder:synthetic-benchmark",
  executorId: "executor:synthetic-benchmark",
  clock: () => new Date(now),
  resolveAdmission: (input) => sdk.admitPreExecution(input, admissionConfig, now),
};

function makeFixture(index) {
  const request = { ...requestBase,
    action: { ...actionBase, nonce: `benchmark_action_nonce_${String(index).padStart(8, "0")}` } };
  const bound = sdk.bindRegulatoryPolicyToRequest({ request, authority }, runtimeConfig);
  const evaluation = sdk.evaluateRegulatoryPolicyV2(bound.request.action, regulatoryPolicy, now);
  const approval = sdk.createHumanApprovalV2({ actionDigest: evaluation.actionDigest, decision: "APPROVE",
    approverId: "person:benchmark", authorityReference: "org:synthetic-benchmark", role: "change-approver",
    tenantId, audience, policyDigest: evaluation.policyDigest, approvedAt: now.toISOString(), expiresAt,
    nonce: `benchmark_approval_nonce_${String(index).padStart(8, "0")}` }, approver);
  const regulatoryEvidence = sdk.createRegulatoryEvidenceV2({
    requestDigest: sdk.hashPreExecutionRequest(bound.request),
    evaluation,
    approvalDigests: [sdk.hashHumanApprovalV2(approval)],
    tenantId,
    audience,
    executorId: runtimeConfig.executorId,
    issuedAt: now.toISOString(),
    validUntil: expiresAt,
    issuerId: runtimeConfig.regulatoryIssuerId,
  }, issuer);
  const admissionInput = { request: bound.request, authority: bound.authority };
  const input = { ...admissionInput, regulatoryEvidence, approvals: [approval] };
  const admissionReceipt = sdk.admitPreExecution(admissionInput, admissionConfig, now);
  if (admissionReceipt.decision !== "allow") throw new Error(`synthetic admission setup failed: ${admissionReceipt.reasonCode}`);
  return { input, admissionInput, approval, evaluation, regulatoryEvidence, admissionReceipt };
}

function summarize(samples, elapsedMs, sampleCount) {
  samples.sort();
  const percentile = (fraction) => samples[Math.min(sampleCount - 1, Math.ceil(sampleCount * fraction) - 1)];
  return {
    samples: sampleCount,
    throughputPerSecond: Math.round(sampleCount / (elapsedMs / 1_000)),
    latencyMicroseconds: { p50: percentile(0.50), p95: percentile(0.95), p99: percentile(0.99) },
    elapsedMs,
  };
}

function measureSync(sampleCount, operation) {
  const samples = new Float64Array(sampleCount);
  const started = performance.now();
  for (let index = 0; index < sampleCount; index += 1) {
    const sampleStarted = performance.now();
    if (!operation(index)) throw new Error("benchmark verification unexpectedly denied");
    samples[index] = (performance.now() - sampleStarted) * 1_000;
  }
  return summarize(samples, performance.now() - started, sampleCount);
}

async function measureAsync(values, operation) {
  const samples = new Float64Array(values.length);
  const started = performance.now();
  for (let index = 0; index < values.length; index += 1) {
    const sampleStarted = performance.now();
    if (!await operation(values[index], index)) throw new Error("benchmark admission unexpectedly denied");
    samples[index] = (performance.now() - sampleStarted) * 1_000;
  }
  return summarize(samples, performance.now() - started, values.length);
}

const setupStarted = performance.now();
const first = makeFixture(0);
const admissionFixtures = Array.from({ length: admissionCount }, (_, index) => index === 0 ? first : makeFixture(index));
const setupElapsedMs = performance.now() - setupStarted;
const expectedApproval = { action: first.input.request.action,
  policyDigest: first.evaluation.policyDigest, tenantId, audience };
const expectedEvidence = { action: first.input.request.action,
  requestDigest: sdk.hashPreExecutionRequest(first.input.request), tenantId, audience,
  executorId: runtimeConfig.executorId, issuerId: runtimeConfig.regulatoryIssuerId,
  issuerPublicKeyId: runtimeConfig.regulatoryIssuerPublicKeyId, policy: regulatoryPolicy,
  approvals: [first.approval], trustedApprovers };
const preExecutionVerifierConfig = { policy: actionPolicy, audience, trustStore, authorityTrustStore };
const runtime = sdk.withRegulatoryPreExecutionAdmission(runtimeConfig, (input) => input.request.parameters);
const policySample = sdk.evaluateRegulatoryPolicyV2(first.input.request.action, regulatoryPolicy, now);
if (policySample.outcome !== "REQUIRE_APPROVAL" ||
    !sdk.verifyHumanApprovalV2(first.approval, expectedApproval, trustStore, now, "admit").valid ||
    !sdk.verifyRegulatoryEvidenceV2(first.regulatoryEvidence, expectedEvidence, trustStore, now, "admit").valid ||
    !sdk.verifyPreExecutionAdmission(first.admissionReceipt, first.admissionInput, preExecutionVerifierConfig, now).authorized) {
  throw new Error("synthetic benchmark fixture failed preflight verification");
}

for (let index = 0; index < 2_000; index += 1) {
  sdk.evaluateRegulatoryPolicyV2(first.input.request.action, regulatoryPolicy, now);
  sdk.verifyHumanApprovalV2(first.approval, expectedApproval, trustStore, now, "admit");
  sdk.verifyRegulatoryEvidenceV2(first.regulatoryEvidence, expectedEvidence, trustStore, now, "admit");
  sdk.verifyPreExecutionAdmission(first.admissionReceipt, first.admissionInput, preExecutionVerifierConfig, now);
}

const memoryBefore = process.memoryUsage();
const results = {
  deterministicPolicyEvaluation: measureSync(count, () =>
    sdk.evaluateRegulatoryPolicyV2(first.input.request.action, regulatoryPolicy, now).outcome === "REQUIRE_APPROVAL"),
  approvalSignatureAndBindingVerification: measureSync(count, () =>
    sdk.verifyHumanApprovalV2(first.approval, expectedApproval, trustStore, now, "admit").valid),
  offlineRegulatoryEvidenceVerification: measureSync(count, () =>
    sdk.verifyRegulatoryEvidenceV2(first.regulatoryEvidence, expectedEvidence, trustStore, now, "verify").valid),
  offlineAdmissionReceiptVerification: measureSync(count, () =>
    sdk.verifyPreExecutionAdmission(first.admissionReceipt, first.admissionInput, preExecutionVerifierConfig, now).valid),
  fullAdmissionAndMockExecution: await measureAsync(admissionFixtures, async (fixture) => {
    const result = await runtime(fixture.input);
    return result.receipt.decision === "allow" && result.result.environment === "staging";
  }),
};
const after = process.memoryUsage();
console.log(JSON.stringify({
  scope: "synthetic single-process CPU benchmark; no network, external service, persistent database, production policy, or external side effect",
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  policyEvaluationSamples: count,
  approvalAndOfflineVerificationSamples: count,
  fullAdmissionSamples: admissionCount,
  fixtureSetupMs: setupElapsedMs,
  results,
  memoryDeltaBytes: { heapUsed: after.heapUsed - memoryBefore.heapUsed, rss: after.rss - memoryBefore.rss },
  handlerCalls: admissionFixtures.length,
  note: "Local microbenchmark only. Fixture creation, key issuance, database/network latency, multi-process contention, hosted capacity, and unit economics are not represented in per-operation figures.",
}, null, 2));
