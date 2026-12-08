#!/usr/bin/env node
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  REGULATORY_CONTROL_CATALOG_V2,
  createHumanApprovalV2,
  createRegulatoryEvidenceV2,
  evaluateRegulatoryPolicyV2,
  hashActionPolicy,
  hashHumanApprovalV2,
  hashPreExecutionRequest,
  hashRegulatoryPolicyBundleV2,
  hashRequest,
  publicKeyId,
} from "../dist/sdk.js";
import { canonicalize } from "../dist/crypto.js";

const OUTPUT = new URL("../conformance/regulatory-v2-frameworks.json", import.meta.url);
const EVALUATED = "2028-08-03T12:00:00.000Z";
const EXPIRES = "2028-08-04T12:00:00.000Z";
const ADDED = "2025-01-17T00:00:00.000Z";
const SIGNING_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const EVIDENCE_DOMAIN = "besa:regulatory-evidence-v2\0";

function fixedPair(seedHex) {
  const privateObject = createPrivateKey({
    key: Buffer.concat([SIGNING_PREFIX, Buffer.from(seedHex, "hex")]), type: "pkcs8", format: "der",
  });
  return {
    privateKeyDer: privateObject.export({ type: "pkcs8", format: "der" }).toString("base64"),
    publicKeyDer: createPublicKey(privateObject).export({ type: "spki", format: "der" }).toString("base64"),
  };
}

const issuer = fixedPair("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
const approver = fixedPair("6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80");
const frameworks = [
  { framework: "DORA", jurisdiction: "EU", entityCategory: "synthetic-financial-entity",
    controls: ["DORA-2024-1774-ART17"], tool: "deployment.release", operation: "deploy",
    resource: "environment:production", parameters: { target: "environment:production", commit: "synthetic-a1", changeRef: "change:dora-01" }, scope: "deployment:write" },
  { framework: "PSD2", jurisdiction: "EU", entityCategory: "synthetic-payment-service-provider",
    controls: ["PSD2-2015-2366-ART97-2", "PSD2-2018-389-ART5"], tool: "payment.transfer", operation: "transfer",
    resource: "payment:synthetic-01", parameters: { paymentIntentId: "payment:synthetic-01", amountMinor: 1250,
      currency: "EUR", payeeReference: "payee:synthetic" }, scope: "payment:write" },
  { framework: "EU_AI_ACT", jurisdiction: "EU", entityCategory: "synthetic-high-risk-deployer",
    controls: ["AI-ACT-2024-1689-ART14-4-E-ANNEX-III", "AI-ACT-2024-1689-ART26-ANNEX-III"], tool: "decision.apply",
    operation: "automated-decision", resource: "case:synthetic-01",
    parameters: { caseReference: "case:synthetic-01", oversightReference: "oversight:synthetic" }, scope: "decision:write" },
  { framework: "NIS2_BSIG", jurisdiction: "DE", entityCategory: "synthetic-covered-entity",
    controls: ["NIS2-2022-2555-ART21-2-I", "BSIG-2025-30", "BSIG-2025-38"], tool: "network.policy",
    operation: "modify", resource: "network:synthetic-segment",
    parameters: { segment: "network:synthetic-segment", changeRef: "change:network-01" }, scope: "network:write" },
  { framework: "GDPR", jurisdiction: "EU", entityCategory: "synthetic-controller",
    controls: ["GDPR-2016-679-ART25"], tool: "data.export", operation: "export", resource: "dataset:synthetic-01",
    parameters: { dataset: "dataset:synthetic-01", purposeReference: "purpose:synthetic", recipientReference: "recipient:synthetic" }, scope: "personal-data:export" },
];

function makeVector(spec, index) {
  const principalId = "principal:operator";
  const agentId = "agent:consequential-writer";
  const tenantId = `tenant:${spec.framework.toLowerCase()}`;
  const audience = "https://receiver.example/tools";
  const issuerId = "receiver:regulatory";
  const executorId = "executor:synthetic-protected-tool";
  const executionPolicy = {
    version: 1,
    policyId: `execution-${spec.framework.toLowerCase()}-v1`,
    delegationRequired: false,
    rules: [{ ruleId: "exact-synthetic-action", principals: [principalId], agents: [agentId], tools: [spec.tool],
      operations: [spec.operation], resources: [spec.resource], allowedScopes: [spec.scope], maxRisk: "high",
      constraints: { exact: spec.parameters, maximums: {} } }],
  };
  const policy = {
    version: 2,
    policyId: `regulatory-${spec.framework.toLowerCase()}-fixture-v1`,
    effectiveFrom: ADDED,
    expiresAt: null,
    profiles: [{ profileId: `${spec.framework.toLowerCase()}-fixture`, framework: spec.framework === "NIS2_BSIG" ? "NIS2" : spec.framework,
      jurisdiction: spec.jurisdiction, entityCategory: spec.entityCategory,
      controlIds: spec.framework === "NIS2_BSIG" ? ["NIS2-2022-2555-ART21-2-I"] : spec.controls.filter((id) =>
        REGULATORY_CONTROL_CATALOG_V2.find((entry) => entry.controlId === id)?.framework === spec.framework) }],
    rules: [],
  };
  if (spec.framework === "NIS2_BSIG") {
    policy.profiles.push({ profileId: "bsig-fixture", framework: "BSIG", jurisdiction: "DE",
      entityCategory: spec.entityCategory, controlIds: ["BSIG-2025-30", "BSIG-2025-38"] });
  }
  policy.rules = policy.profiles.flatMap((profile) => profile.controlIds.map((controlId) => ({
    ruleId: `approval-${controlId.toLowerCase()}`,
    controlId,
    tools: [spec.tool],
    operations: [spec.operation],
    resources: [spec.resource],
    outcome: "REQUIRE_APPROVAL",
    required: true,
    approvalRoles: ["operator-approver"],
    minApprovers: 1,
    separationFromAgent: true,
  })));
  const context = { workflow: `frozen-${spec.framework.toLowerCase()}-evidence`,
    besaRegulatoryV2: { version: 2, policyDigest: hashRegulatoryPolicyBundleV2(policy) } };
  const action = { artifactVersion: 1, principalId, agentId, authority: "https://identity.example",
    tool: spec.tool, operation: spec.operation, resource: spec.resource, requestHash: hashRequest(spec.parameters),
    scopes: [spec.scope], constraints: spec.parameters, expiresAt: EXPIRES,
    nonce: `framework_vector_nonce_${String(index + 1).padStart(6, "0")}`, riskClass: "high",
    contextHash: hashRequest(context) };
  const request = { requestVersion: 1, action, parameters: spec.parameters, context, audience,
    policy: { id: executionPolicy.policyId, version: 1, hash: hashActionPolicy(executionPolicy) }, requestedAt: EVALUATED };
  const evaluation = evaluateRegulatoryPolicyV2(action, policy, new Date(EVALUATED));
  if (evaluation.outcome !== "REQUIRE_APPROVAL") throw new Error(`FIXTURE_OUTCOME_INVALID:${spec.framework}`);
  const approverId = "person:synthetic-reviewer";
  const authorityReference = "org:synthetic-approval-authority";
  const approval = createHumanApprovalV2({
    approvalId: `apv_00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
    actionDigest: evaluation.actionDigest,
    decision: "APPROVE",
    approverId,
    authorityReference,
    role: "operator-approver",
    tenantId,
    audience,
    policyDigest: evaluation.policyDigest,
    approvedAt: EVALUATED,
    expiresAt: EXPIRES,
    nonce: `approval_vector_nonce_${String(index + 1).padStart(6, "0")}`,
  }, approver);
  const rawEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(request), evaluation,
    approvalDigests: [hashHumanApprovalV2(approval)], tenantId, audience, executorId,
    issuedAt: EVALUATED, validUntil: EXPIRES, issuerId }, issuer);
  const evidence = { ...rawEvidence, evidenceId: `rge_00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}` };
  delete evidence.signature;
  evidence.signature = sign(null, Buffer.from(`${EVIDENCE_DOMAIN}${canonicalize(evidence)}`),
    createPrivateKey({ key: Buffer.from(issuer.privateKeyDer, "base64"), type: "pkcs8", format: "der" })).toString("base64");
  const vector = {
    format: "besa-regulatory-evidence-v2",
    verificationTime: EVALUATED,
    action,
    request,
    policy,
    catalog: REGULATORY_CONTROL_CATALOG_V2,
    evidence,
    trustStore: { version: 1, keys: [issuer, approver].map((pair) => ({ publicKeyId: publicKeyId(pair.publicKeyDer),
      publicKey: pair.publicKeyDer, status: "active", addedAt: ADDED })) },
    trustedApprovers: [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId, authorityReference,
      roles: ["operator-approver"] }],
    approvals: [approval],
    expected: { framework: spec.framework, tenantId, audience, executorId, issuerId,
      issuerPublicKeyId: publicKeyId(issuer.publicKeyDer) },
  };
  return vector;
}

const document = {
  format: "besa-regulatory-framework-vectors-v1",
  scope: "Synthetic signed regulatory-policy evidence only; not authority/delegation validation, legal applicability, SCA, execution, or external-effect proof.",
  cases: frameworks.map(makeVector),
};
const serialized = `${JSON.stringify(document, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUTPUT, "utf8") !== serialized) {
    process.stderr.write("framework vectors drift: regenerate and review the conformance fixtures\n");
    process.exitCode = 1;
  } else process.stdout.write("Regulatory framework vectors reproducible\n");
} else {
  writeFileSync(OUTPUT, serialized, { encoding: "utf8", flag: "w" });
  process.stdout.write(`Wrote ${OUTPUT.pathname}\n`);
}
