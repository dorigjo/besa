import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { closeSync, fstatSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  addTrustAnchor, admitPreExecution, createDelegation, emptyTrustStore, generateKeyPair,
  hashActionClassificationPolicy, hashActionPolicy, hashDelegation, hashPreExecutionReceipt, hashRequest, InMemoryReplayStore,
  normalizeDelegationAuthority, parseArtifactJson, publicKeyId, verifyActionEvidence,
  verifyPreExecutionAdmission, withBesaExecutor,
} from "@dorigjo/besa";

const script = fileURLToPath(import.meta.url);
const format = "besa-cross-operator-proof-bundle-v2";
const asJson = (value) => `${JSON.stringify(value, null, 2)}\n`;
const writeJson = (path, value) => writeFileSync(path, asJson(value), { flag: "wx", mode: 0o600 });
const principalId = "principal:platform";
const agentId = "agent:release-bot";
const audience = "https://tools.example/artifacts";
const executorId = "executor:staging-artifact-store";
const constraints = { exact: { environment: "staging", label: "Prüfung 😀" }, maximums: { ratio: 0.000002 } };
const policy = {
  version: 1,
  policyId: "artifact-publish-staging-v1",
  delegationRequired: true,
  rules: [{
    ruleId: "staging-publish", principals: [principalId], agents: [agentId],
    tools: ["artifact.publish"], operations: ["publish"], resources: ["artifact:staging"],
    allowedScopes: ["artifact:write"], maxRisk: "medium", constraints,
  }],
};
const classificationPolicy = {
  version: 1, policyId: "artifact-classification-v1", defaultOutcome: "DENY",
  rules: [{ ruleId: "staging-publish", tools: ["artifact.publish"], operations: ["publish"],
    resources: ["artifact:staging"], allowedScopes: ["artifact:write"], maxRisk: "medium",
    exactConstraints: constraints.exact, maximumConstraints: constraints.maximums, outcome: "ALLOW" }],
};

function readJson(path) {
  const fd = openSync(path, "r");
  try {
    if (!fstatSync(fd).isFile()) throw new TypeError("expected a regular file");
    const bytes = Buffer.alloc(1_048_577);
    let length = 0;
    while (length < bytes.length) {
      const read = readSync(fd, bytes, length, bytes.length - length, null);
      if (read === 0) break;
      length += read;
    }
    return parseArtifactJson(bytes.subarray(0, length));
  } finally {
    closeSync(fd);
  }
}

function runOperator(args, setup) {
  return execFileSync(process.execPath, [script, ...args], {
    input: setup === undefined ? "" : asJson(setup), encoding: "utf8", timeout: 15_000,
  });
}

function issuer(root, { trust, issuerKey, normalizerKey, principalKey, brokerKey, agentPublicKey }) {
  const now = new Date();
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 300_000).toISOString();
  const parameters = { content: "BESA protected artifact", environment: "staging", label: "Prüfung 😀", ratio: 0.000001,
    metadata: { "10": "ten", "2": "two", title: "Prüfung 日本語", ratio: 0.000001 } };
  const context = { executorId, route: "artifact-store/staging", besaClassificationPolicy: {
    version: 1, policyId: classificationPolicy.policyId,
    policyHash: hashActionClassificationPolicy(classificationPolicy),
  } };
  const request = {
    requestVersion: 1, parameters, context, audience, requestedAt: issuedAt,
    policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
    action: {
      artifactVersion: 1, principalId, agentId, authority: "authority:ci-platform",
      tool: "artifact.publish", operation: "publish", resource: "artifact:staging",
      requestHash: hashRequest(parameters), contextHash: hashRequest(context),
      scopes: ["artifact:write"], constraints: { ...constraints.exact, ratio: 0.000001 },
      expiresAt, nonce: "cross_operator_0123456789abcdef", riskClass: "medium",
    },
  };
  const rootDelegation = createDelegation({
    issuerId: principalId, subjectId: "agent:deployment-broker", subjectPublicKey: brokerKey.publicKeyDer,
    allowedOperations: ["publish"], allowedResources: ["artifact:staging"],
    scopes: ["artifact:write"], constraints, issuedAt, notBefore: issuedAt, expiresAt,
    parentDelegationHash: null,
  }, principalKey);
  const delegationChain = [rootDelegation, createDelegation({
    issuerId: "agent:deployment-broker", subjectId: agentId, subjectPublicKey: agentPublicKey,
    allowedOperations: ["publish"], allowedResources: ["artifact:staging"],
    scopes: ["artifact:write"], constraints, issuedAt, notBefore: issuedAt, expiresAt,
    parentDelegationHash: hashDelegation(rootDelegation),
  }, brokerKey)];
  writeJson(join(root, "widened-child.json"), createDelegation({
    issuerId: "agent:deployment-broker", subjectId: agentId, subjectPublicKey: agentPublicKey,
    allowedOperations: ["publish"], allowedResources: ["artifact:production"],
    scopes: ["artifact:write"], constraints, issuedAt, notBefore: issuedAt, expiresAt,
    parentDelegationHash: hashDelegation(rootDelegation),
  }, brokerKey));
  writeJson(join(root, "wrong-parent-child.json"), createDelegation({
    issuerId: "agent:deployment-broker", subjectId: agentId, subjectPublicKey: agentPublicKey,
    allowedOperations: ["publish"], allowedResources: ["artifact:staging"],
    scopes: ["artifact:write"], constraints, issuedAt, notBefore: issuedAt, expiresAt,
    parentDelegationHash: "0".repeat(64),
  }, brokerKey));
  writeJson(join(root, "predating-child.json"), createDelegation({
    issuerId: "agent:deployment-broker", subjectId: agentId, subjectPublicKey: agentPublicKey,
    allowedOperations: ["publish"], allowedResources: ["artifact:staging"],
    scopes: ["artifact:write"], constraints, issuedAt: new Date(now.getTime() - 1).toISOString(),
    notBefore: issuedAt, expiresAt, parentDelegationHash: hashDelegation(rootDelegation),
  }, brokerKey));
  const authority = normalizeDelegationAuthority(delegationChain, request.action, {
    issuer: "authority:ci-platform", audience, normalizerId: "normalizer:ci-platform",
    keyPair: normalizerKey, clock: () => now, trustStore: trust.delegationTrustStore,
    authenticatedAgentId: agentId,
  });
  const input = { request, authority, delegationChain };
  const issuerId = "admission:ci-platform";
  const receipt = admitPreExecution(input, { ...trust, issuerId, keyPair: issuerKey }, now);
  assert.equal(receipt.decision, "allow");
  writeJson(join(root, "admission.json"), { input, receipt });

  const alternate = generateKeyPair();
  const untrustedReceipt = admitPreExecution(input, {
    ...trust, issuerId, keyPair: alternate,
    trustStore: addTrustAnchor(emptyTrustStore(), alternate.publicKeyDer, issuedAt),
  }, now);
  assert.equal(untrustedReceipt.decision, "allow");
  writeJson(join(root, "untrusted-admission.json"), untrustedReceipt);
}

async function executor(root, { trust, recorderKey }) {
  const { input, receipt } = readJson(join(root, "admission.json"));
  const caller = { principalId, agentId };
  let handlerCalls = 0;
  let evidence;
  const config = {
    ...trust, executorId, recorderId: "recorder:artifact-store", evidenceKeyPair: recorderKey,
    replayStore: new InMemoryReplayStore(),
    admissionSink: { async append() {} },
    evidenceSink: { async append(record) { evidence = record.evidence; } },
  };
  const execute = (verified) => {
    handlerCalls++;
    const content = verified.request.parameters.content;
    writeFileSync(join(root, "artifact.txt"), content, { flag: "wx", mode: 0o600 });
    return { stored: true, resource: verified.request.action.resource, bytes: Buffer.byteLength(content) };
  };
  const guarded = withBesaExecutor(config, execute);

  const changed = structuredClone(input);
  changed.request.parameters.content = "substituted content";
  await assert.rejects(guarded(input, readJson(join(root, "untrusted-admission.json")), caller),
    { reasonCode: "TRUST_ADMISSION_ISSUER_UNTRUSTED" });
  await assert.rejects(guarded(changed, receipt, caller), { reasonCode: "ADMISSION_REQUEST_MISMATCH" });
  await assert.rejects(guarded({ ...input, authority: null }, receipt, caller),
    { reasonCode: "ADMISSION_REQUEST_MISMATCH" });
  await assert.rejects(withBesaExecutor({ ...config, audience: "https://tools.example/other" }, execute)(input, receipt, caller),
    { reasonCode: "ADMISSION_REQUEST_MISMATCH" });
  await assert.rejects(withBesaExecutor({ ...config, executorId: "executor:other" }, execute)(input, receipt, caller),
    { reasonCode: "ADMISSION_EXECUTOR_MISMATCH" });
  await assert.rejects(withBesaExecutor({ ...config, clock: () => new Date(receipt.expiresAt) }, execute)(input, receipt, caller),
    { reasonCode: "EXPIRY_ACTION_EXPIRED" });
  assert.equal(handlerCalls, 0, "denied inputs must not invoke the executor");

  const result = await guarded(input, receipt, caller);
  assert.ok(evidence, "executor must write signed result evidence");
  assert.equal(handlerCalls, 1, "allow must invoke the executor exactly once");
  await assert.rejects(guarded(input, receipt, caller), { reasonCode: "REPLAY_DETECTED" });
  assert.equal(handlerCalls, 1, "replay must not invoke the executor again");
  writeJson(join(root, "execution.json"), { result: result.result, evidence });
  process.stdout.write(asJson({
    handlerCalls, deniedHandlerCalls: handlerCalls - 1, untrustedIssuerRejected: true,
    invalidAuthorityRejected: true, wrongAudienceRejected: true, wrongExecutorRejected: true, expiredRejected: true,
    mutationRejected: true, replayRejected: true,
    effectMatchesAuthorizedInput: readFileSync(join(root, "artifact.txt"), "utf8") === input.request.parameters.content,
  }));
}

function verifyBundle(bundle, trust) {
  if (bundle.format !== format) throw new TypeError("unknown bundle format");
  const { admission: { input, receipt }, execution } = bundle;
  const admission = verifyPreExecutionAdmission(receipt, input, trust, new Date(), "audit");
  const allowed = admission.valid && admission.receipt?.decision === "allow";
  let executionEvidence = { valid: false, reasonCode: "ADMISSION_NOT_VERIFIED_ALLOW" };
  if (allowed) {
    if (execution.evidence?.recorderPublicKeyId !== trust.recorderPublicKeyId) {
      executionEvidence.reasonCode = "RECORDER_PIN_MISMATCH";
    } else if (execution.evidence?.executorId !== trust.executorId ||
        input.request.context.executorId !== trust.executorId) {
      executionEvidence.reasonCode = "EXECUTOR_PIN_MISMATCH";
    } else {
      executionEvidence = verifyActionEvidence(execution.evidence, {
        action: input.request.action, capability: admission.receipt.capability,
        result: execution.result, trustStore: trust.executionTrustStore,
        receiptHash: hashPreExecutionReceipt(admission.receipt),
      });
    }
  }
  return {
    verifier: "operator-c-offline-verifier",
    admissionValid: admission.valid,
    admissionDecision: admission.receipt?.decision ?? null,
    admissionReason: admission.reasonCode,
    delegationBound: allowed && admission.receipt.delegationChainHash !== null,
    executionEvidenceValid: executionEvidence.valid,
    executionEvidenceReason: executionEvidence.reasonCode,
    executionAuthorizedNow: false,
  };
}

function demo(keep) {
  const workspace = mkdtempSync(join(tmpdir(), "besa-cross-operator-"));
  let complete = false;
  try {
    // Fixture provisioning models an out-of-band public-key exchange. Only
    // ephemeral signing keys go over stdin to the role that needs them.
    const issuerKey = generateKeyPair();
    const normalizerKey = generateKeyPair();
    const principalKey = generateKeyPair();
    const brokerKey = generateKeyPair();
    const recorderKey = generateKeyPair();
    const at = new Date().toISOString();
    const pin = (key) => addTrustAnchor(emptyTrustStore(), key.publicKeyDer, at);
    const trust = {
      policy, classificationPolicy, audience, trustStore: pin(issuerKey), authorityTrustStore: pin(normalizerKey),
      delegationTrustStore: pin(principalKey),
    };
    const trustPath = join(workspace, "verifier-trust.json");
    writeJson(trustPath, {
      ...trust, executorId, recorderPublicKeyId: publicKeyId(recorderKey.publicKeyDer),
      executionTrustStore: addTrustAnchor(trust.trustStore, recorderKey.publicKeyDer, at),
    });
    runOperator(["issuer", workspace], {
      trust, issuerKey, normalizerKey, principalKey, agentPublicKey: generateKeyPair().publicKeyDer,
      brokerKey,
    });
    const observations = parseArtifactJson(runOperator(["executor", workspace], { trust, recorderKey }));
    const proofPath = join(workspace, "proof-bundle.json");
    writeJson(proofPath, {
      format, admission: readJson(join(workspace, "admission.json")), execution: readJson(join(workspace, "execution.json")),
    });
    const report = parseArtifactJson(runOperator(["verify", proofPath, trustPath]));
    assert.equal(report.executionEvidenceValid, true);
    assert.equal(report.delegationBound, true);
    assert.equal(observations.effectMatchesAuthorizedInput, true);
    complete = true;
    process.stdout.write(`${JSON.stringify({
      ...report, ...observations, privateKeysProvided: false, networkUsed: false,
      ...(keep ? { proofBundle: proofPath, verifierTrust: trustPath } : {}),
    })}\n`);
  } finally {
    if (!keep || !complete) rmSync(workspace, { recursive: true, force: true });
  }
}

const [role, first, second] = process.argv.slice(2);
if (role === "issuer") issuer(first, parseArtifactJson(readFileSync(0)));
else if (role === "executor") await executor(first, parseArtifactJson(readFileSync(0)));
else if (role === "verify") {
  try {
    const report = verifyBundle(readJson(first), readJson(second));
    process.stdout.write(asJson(report));
    if (!report.executionEvidenceValid) process.exitCode = 1;
  } catch {
    process.stdout.write(asJson({ executionEvidenceValid: false, executionEvidenceReason: "INVALID_PROOF_INPUT" }));
    process.exitCode = 1;
  }
} else if (role === undefined || role === "--keep") demo(role === "--keep");
else throw new TypeError("expected --keep or verify <bundle> <trust>");
