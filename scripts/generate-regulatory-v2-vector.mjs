#!/usr/bin/env node
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  REGULATORY_CONTROL_CATALOG_V2,
  createHumanApprovalV2,
  createRegulatoryEvidenceV2,
  evaluateRegulatoryPolicyV2,
  hashHumanApprovalV2,
  hashPreExecutionRequest,
  hashRegulatoryPolicyBundleV2,
  hashRequest,
  publicKeyId,
} from "../dist/sdk.js";
import { canonicalize } from "../dist/crypto.js";

const OUTPUT = new URL("../conformance/regulatory-v2-approval.json", import.meta.url);
const BEFORE = "2026-11-30T00:00:00.000Z";
const EVALUATED = "2026-12-01T11:59:30.000Z";
const ISSUED = "2026-12-01T12:00:00.000Z";
const EXPIRES = "2026-12-01T12:10:00.000Z";
const VERIFIED = "2026-12-01T12:01:00.000Z";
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

const issuer = fixedPair("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
const approver = fixedPair("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
const policy = {
  version: 2,
  policyId: "fixture-dora-change-v1",
  effectiveFrom: "2025-01-17T00:00:00.000Z",
  expiresAt: null,
  profiles: [{ profileId: "dora-fixture", framework: "DORA", jurisdiction: "EU",
    entityCategory: "synthetic-financial-entity", controlIds: ["DORA-2024-1774-ART17"] }],
  rules: [{ ruleId: "production-change", controlId: "DORA-2024-1774-ART17",
    tools: ["deployment.release"], operations: ["deploy"], resources: ["environment:production"],
    outcome: "REQUIRE_APPROVAL", required: true, approvalRoles: ["change-approver"], minApprovers: 1,
    separationFromAgent: true }],
};
const parameters = { target: "environment:production", commit: "synthetic-commit-01", changeRef: "change:fixture-01" };
const context = { workflow: "regulatory-v2-conformance",
  besaRegulatoryV2: { version: 2, policyDigest: hashRegulatoryPolicyBundleV2(policy) } };
const audience = "https://receiver.example/tools";
const action = { artifactVersion: 1, principalId: "principal:operator", agentId: "agent:release",
  authority: "https://identity.example", tool: "deployment.release", operation: "deploy",
  resource: "environment:production", requestHash: hashRequest(parameters), scopes: ["deployment:write"],
  constraints: parameters, expiresAt: EXPIRES, nonce: "regulatory_vector_nonce_000001", riskClass: "high",
  contextHash: hashRequest(context) };
const request = { requestVersion: 1, action, parameters, context, audience,
  policy: { id: "execution-policy-v1", version: 1, hash: "a".repeat(64) }, requestedAt: EVALUATED };
const evaluation = evaluateRegulatoryPolicyV2(action, policy, new Date(EVALUATED));
const approval = createHumanApprovalV2({
  approvalId: "apv_00000000-0000-4000-8000-000000000001", actionDigest: evaluation.actionDigest,
  decision: "APPROVE", approverId: "person:change-reviewer", authorityReference: "org:change-control",
  role: "change-approver", tenantId: "tenant:fixture", audience, policyDigest: evaluation.policyDigest,
  approvedAt: ISSUED, expiresAt: EXPIRES, nonce: "approval_vector_nonce_000001",
}, approver);
const evidence = createRegulatoryEvidenceV2({
  requestDigest: hashPreExecutionRequest(request), evaluation,
  approvalDigests: [hashHumanApprovalV2(approval)], tenantId: "tenant:fixture", audience,
  executorId: "executor:deployment", issuedAt: ISSUED, validUntil: EXPIRES, issuerId: "receiver:regulatory",
}, issuer);
const evidenceBody = { ...evidence, evidenceId: "rge_00000000-0000-4000-8000-000000000002" };
delete evidenceBody.signature;
evidenceBody.signature = sign(null, Buffer.from(`${EVIDENCE_DOMAIN}${canonicalize(evidenceBody)}`),
  createPrivateKey({ key: Buffer.from(issuer.privateKeyDer, "base64"), type: "pkcs8", format: "der" })).toString("base64");

const trustStore = { version: 1, keys: [issuer, approver].map((pair) => ({
  publicKeyId: publicKeyId(pair.publicKeyDer), publicKey: pair.publicKeyDer, status: "active", addedAt: BEFORE,
})) };
const vector = {
  format: "besa-regulatory-evidence-v2",
  verificationTime: VERIFIED,
  action,
  request,
  policy,
  catalog: REGULATORY_CONTROL_CATALOG_V2,
  evidence: evidenceBody,
  trustStore,
  trustedApprovers: [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId: "person:change-reviewer",
    authorityReference: "org:change-control", roles: ["change-approver"] }],
  approvals: [approval],
  expected: { tenantId: "tenant:fixture", audience, executorId: "executor:deployment",
    issuerId: "receiver:regulatory", issuerPublicKeyId: publicKeyId(issuer.publicKeyDer) },
};
const serialized = `${JSON.stringify(vector, null, 2)}\n`;
if (process.argv.includes("--check")) {
  const current = readFileSync(OUTPUT, "utf8");
  if (current !== serialized) {
    process.stderr.write("regulatory vector drift: regenerate and review the conformance fixture\n");
    process.exitCode = 1;
  } else {
    process.stdout.write("Regulatory V2 fixture reproducible\n");
  }
} else {
  writeFileSync(OUTPUT, serialized, { encoding: "utf8", flag: "w" });
  process.stdout.write(`Wrote ${OUTPUT.pathname}\n`);
}
