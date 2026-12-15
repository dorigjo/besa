import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  addTrustAnchor,
  createHumanApprovalV2,
  createRegulatoryEvidenceV2,
  emptyTrustStore,
  evaluateRegulatoryPolicyV2,
  generateKeyPair,
  hashActionEnvelope,
  hashHumanApprovalV2,
  hashPreExecutionRequest,
  parseArtifactJson,
  publicKeyId,
} from "@dorigjo/besa";
import { createVerificationEngine, tenantApiKeyHash } from "./engine.mjs";

const exampleRoot = dirname(fileURLToPath(import.meta.url));
const repositoryPackage = JSON.parse(readFileSync(resolve(exampleRoot, "../../../package.json"), "utf8"));
const proofScript = resolve(exampleRoot, "../../cross-operator-proof.mjs");
const apiKey = "local_evaluation_only_besa_verifier_key_0001";
const otherTenantKey = "local_evaluation_only_other_tenant_key_0002";
const temporaryRoot = resolve(tmpdir());

class MemoryUsageStore {
  #requests = new Map();
  #counts = new Map();

  async reserve({ tenantId, idempotencyKey, requestDigest, monthlyLimit, verificationLeaseToken }) {
    const key = `${tenantId}:${idempotencyKey}`;
    const previous = this.#requests.get(key);
    if (previous !== undefined) {
      if (previous.requestDigest !== requestDigest) return "conflict";
      if (previous.result) return "duplicate";
      return "in-progress";
    }
    const count = this.#counts.get(tenantId) ?? 0;
    if (count >= monthlyLimit) return "limit";
    this.#requests.set(key, { requestDigest, leaseToken: verificationLeaseToken, result: undefined });
    this.#counts.set(tenantId, count + 1);
    return "recorded";
  }

  async getVerificationResult({ tenantId, idempotencyKey, requestDigest }) {
    const stored = this.#requests.get(`${tenantId}:${idempotencyKey}`);
    return stored?.requestDigest === requestDigest ? stored.result : undefined;
  }

  async completeVerification({ tenantId, idempotencyKey, requestDigest, verificationLeaseToken, result }) {
    const stored = this.#requests.get(`${tenantId}:${idempotencyKey}`);
    if (!stored || stored.requestDigest !== requestDigest || stored.leaseToken !== verificationLeaseToken || stored.result) return false;
    stored.result = structuredClone(result);
    return true;
  }

  count(tenantId) {
    return this.#counts.get(tenantId) ?? 0;
  }
}

const output = execFileSync(process.execPath, [proofScript, "--keep"], {
  cwd: resolve(dirname(proofScript), ".."),
  encoding: "utf8",
  timeout: 30_000,
  maxBuffer: 1_048_576,
});
const fixture = parseArtifactJson(output);
const evidenceDirectory = resolve(dirname(fixture.proofBundle));
const relativeDirectory = relative(temporaryRoot, evidenceDirectory);
if (!isAbsolute(fixture.proofBundle) || relativeDirectory === "" || relativeDirectory.startsWith(`..${sep}`) ||
    relativeDirectory === ".." || !basename(evidenceDirectory).startsWith("besa-cross-operator-")) {
  throw new Error("proof generator returned an unexpected temporary path");
}

try {
  const bundle = parseArtifactJson(readFileSync(fixture.proofBundle));
  const admissionBundle = bundle.admission;
  const executionBundle = bundle.execution;
  if (!Array.isArray(admissionBundle.input.delegationChain) ||
      admissionBundle.input.delegationChain.length !== 2) {
    throw new Error("commercial evaluation requires the two-hop delegated proof fixture");
  }
  const trust = parseArtifactJson(readFileSync(fixture.verifierTrust));
  const usageStore = new MemoryUsageStore();
  const tenants = [
    { id: "evaluation-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
      verification: trust },
    { id: "isolated-tenant", apiKeySha256: tenantApiKeyHash(otherTenantKey), monthlyLimit: 10,
      verification: { ...trust, trustStore: { version: 1, keys: [] } } },
  ];
  const engine = createVerificationEngine({ tenants, usageStore });
  const rawBody = Buffer.from(JSON.stringify({
    input: admissionBundle.input,
    receipt: admissionBundle.receipt,
    execution: { result: executionBundle.result, evidence: executionBundle.evidence },
  }));
  const valid = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-valid-0001", rawBody });
  const duplicate = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-valid-0001", rawBody });

  const altered = structuredClone(admissionBundle.input);
  altered.request.parameters.content = "changed after admission";
  const modified = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-altered-0002",
    rawBody: Buffer.from(JSON.stringify({ input: altered, receipt: admissionBundle.receipt })) });
  const isolated = await engine.verify({ authorization: `Bearer ${otherTenantKey}`,
    idempotencyKey: "evaluation-request-tenant-0003",
    rawBody: Buffer.from(JSON.stringify({ input: admissionBundle.input, receipt: admissionBundle.receipt })) });

  const regulatoryIssuer = generateKeyPair();
  const regulatoryIssuerId = "regulatory:evaluation-issuer";
  const regulatoryIssuerKeyId = publicKeyId(regulatoryIssuer.publicKeyDer);
  const regulatoryPolicy = {
    version: 2,
    policyId: "regulatory:evaluation-dora-v1",
    effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null,
    profiles: [{ profileId: "dora", framework: "DORA", jurisdiction: "EU",
      entityCategory: "synthetic-evaluation", controlIds: ["DORA-2022-2554-ART9-2"] }],
    rules: [{ ruleId: "evaluate-release-control", controlId: "DORA-2022-2554-ART9-2",
      tools: [admissionBundle.input.request.action.tool],
      operations: [admissionBundle.input.request.action.operation],
      resources: [admissionBundle.input.request.action.resource], outcome: "REQUIRE_APPROVAL", required: true,
      approvalRoles: ["change-approver"], minApprovers: 2, separationFromAgent: true }],
  };
  const regulatoryEvaluation = evaluateRegulatoryPolicyV2(admissionBundle.input.request.action,
    regulatoryPolicy, new Date(executionBundle.evidence.recordedAt));
  const approvalKeys = [generateKeyPair(), generateKeyPair()];
  const trustedApprovers = approvalKeys.map((key, index) => ({
    publicKeyId: publicKeyId(key.publicKeyDer),
    approverId: `evaluation-approver-${index + 1}`,
    authorityReference: `evaluation-authority-${index + 1}`,
    roles: ["change-approver"],
  }));
  const approvals = approvalKeys.map((key, index) => createHumanApprovalV2({
    actionDigest: hashActionEnvelope(admissionBundle.input.request.action),
    decision: "APPROVE",
    approverId: trustedApprovers[index].approverId,
    authorityReference: trustedApprovers[index].authorityReference,
    role: "change-approver",
    tenantId: "evaluation-tenant",
    audience: trust.audience,
    policyDigest: regulatoryEvaluation.policyDigest,
    approvedAt: executionBundle.evidence.recordedAt,
    expiresAt: admissionBundle.input.request.action.expiresAt,
    nonce: `evaluation-approval-nonce-${index + 1}`,
  }, key));
  const createRegulatoryEvidence = (tenantId, approvalDigests = approvals.map(hashHumanApprovalV2)) => createRegulatoryEvidenceV2({
    requestDigest: hashPreExecutionRequest(admissionBundle.input.request),
    evaluation: regulatoryEvaluation,
    approvalDigests,
    tenantId,
    audience: trust.audience,
    executorId: trust.executorId,
    issuedAt: executionBundle.evidence.recordedAt,
    validUntil: admissionBundle.input.request.action.expiresAt,
    issuerId: regulatoryIssuerId,
  }, regulatoryIssuer);
  const regulatoryEvidence = createRegulatoryEvidence("evaluation-tenant");
  const approvalTrustedAt = new Date(Date.parse(executionBundle.evidence.recordedAt) - 60_000).toISOString();
  const regulatoryTrust = approvalKeys.reduce((store, key) => addTrustAnchor(store, key.publicKeyDer, approvalTrustedAt),
    addTrustAnchor(emptyTrustStore(), regulatoryIssuer.publicKeyDer, approvalTrustedAt));
  const regulatoryVerification = { ...trust, regulatory: { policy: regulatoryPolicy,
    issuerId: regulatoryIssuerId, issuerPublicKeyId: regulatoryIssuerKeyId,
    executorId: trust.executorId, trustedApprovers, trustStore: regulatoryTrust } };
  const regulatoryStore = new MemoryUsageStore();
  const regulatoryEngine = createVerificationEngine({ tenants: [{ id: "evaluation-tenant",
    apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10, verification: regulatoryVerification }],
  usageStore: regulatoryStore, clock: () => new Date(executionBundle.evidence.recordedAt) });
  const verifyRegulatory = (idempotencyKey, evidence, submittedApprovals = approvals) => regulatoryEngine.verify({
    authorization: `Bearer ${apiKey}`,
    idempotencyKey,
    rawBody: Buffer.from(JSON.stringify({
      input: admissionBundle.input,
      receipt: admissionBundle.receipt,
      execution: { result: executionBundle.result, evidence: executionBundle.evidence },
      regulatory: { evidence, approvals: submittedApprovals },
    })),
  });
  const regulatoryValid = await verifyRegulatory("evaluation-regulatory-v2-valid-0001", regulatoryEvidence);
  const insufficientApprovals = [approvals[0]];
  const insufficientQuorum = await verifyRegulatory("evaluation-regulatory-v2-quorum-0004",
    createRegulatoryEvidence("evaluation-tenant", insufficientApprovals.map(hashHumanApprovalV2)), insufficientApprovals);
  const crossTenantEvidence = await verifyRegulatory("evaluation-regulatory-v2-tenant-0002",
    createRegulatoryEvidence("different-tenant"));
  const forgedSignature = { ...regulatoryEvidence, signature: Buffer.alloc(64).toString("base64") };
  const forgedRegulatoryEvidence = await verifyRegulatory("evaluation-regulatory-v2-forged-0003", forgedSignature);

  const report = {
    format: "besa-commercial-evaluation-v1",
    sdk: `@dorigjo/besa@${repositoryPackage.version}`,
    evidenceFormat: "legacy-v1-admission-and-execution-plus-regulatory-v2-evidence",
    mode: "local-fixture-backed",
    externalServicesUsed: false,
    validEvidence: {
      valid: valid.body.valid,
      admissionDecision: valid.body.decision,
      delegation: admissionBundle.receipt.delegationChainHash ? "bound" : "not-present",
      delegationHops: admissionBundle.input.delegationChain.length,
      executionEvidence: valid.body.checks.executionEvidence,
      authorizedNow: valid.body.authorizedNow,
      externalEffectVerified: valid.body.externalEffectVerified,
    },
    modifiedRequest: { valid: modified.body.valid, reasonCode: modified.body.reasonCode },
    tenantIsolation: { valid: isolated.body.valid, reasonCode: isolated.body.reasonCode },
    idempotency: { duplicate: duplicate.body.usage?.idempotent, reservations: usageStore.count("evaluation-tenant") },
    regulatoryEvidenceV2: {
      valid: regulatoryValid.body.valid,
      verified: regulatoryValid.body.checks.regulatoryEvidence,
      outcome: regulatoryValid.body.regulatoryEvidence?.outcome,
      controlId: regulatoryValid.body.regulatoryEvidence?.controls?.[0]?.controlId,
      authorizedNow: regulatoryValid.body.authorizedNow,
      requiredApprovals: regulatoryPolicy.rules[0].minApprovers,
      distinctApprovalsVerified: regulatoryValid.body.valid,
      insufficientQuorum: { valid: insufficientQuorum.body.valid,
        reasonCode: insufficientQuorum.body.regulatoryEvidence?.reasonCode },
      crossTenant: { valid: crossTenantEvidence.body.valid,
        reasonCode: crossTenantEvidence.body.regulatoryEvidence?.reasonCode },
      forgedSignature: { valid: forgedRegulatoryEvidence.body.valid,
        reasonCode: forgedRegulatoryEvidence.body.regulatoryEvidence?.reasonCode },
    },
  };
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);

  if (!report.validEvidence.valid || report.validEvidence.admissionDecision !== "allow" ||
      report.validEvidence.executionEvidence !== "verified" || report.validEvidence.authorizedNow !== false ||
      report.validEvidence.externalEffectVerified !== false || report.modifiedRequest.valid !== false ||
      report.modifiedRequest.reasonCode !== "ADMISSION_REQUEST_MISMATCH" ||
      report.tenantIsolation.valid !== false || report.tenantIsolation.reasonCode !== "TRUST_ADMISSION_ISSUER_UNTRUSTED" ||
      report.idempotency.duplicate !== true || report.idempotency.reservations !== 2 ||
      report.regulatoryEvidenceV2.valid !== true || report.regulatoryEvidenceV2.verified !== "verified" ||
      report.regulatoryEvidenceV2.outcome !== "REQUIRE_APPROVAL" ||
      report.regulatoryEvidenceV2.controlId !== "DORA-2022-2554-ART9-2" ||
      report.regulatoryEvidenceV2.authorizedNow !== false ||
      report.regulatoryEvidenceV2.requiredApprovals !== 2 ||
      report.regulatoryEvidenceV2.distinctApprovalsVerified !== true ||
      report.regulatoryEvidenceV2.insufficientQuorum.valid !== false ||
      report.regulatoryEvidenceV2.insufficientQuorum.reasonCode !== "REGULATORY_APPROVAL_QUORUM_UNSATISFIED" ||
      report.regulatoryEvidenceV2.crossTenant.valid !== false ||
      report.regulatoryEvidenceV2.crossTenant.reasonCode !== "REGULATORY_EVIDENCE_BINDING_MISMATCH" ||
      report.regulatoryEvidenceV2.forgedSignature.valid !== false ||
      report.regulatoryEvidenceV2.forgedSignature.reasonCode !== "SIGNATURE_REGULATORY_EVIDENCE_INVALID") {
    process.exitCode = 1;
  }
} finally {
  rmSync(evidenceDirectory, { recursive: true, force: true });
}
