#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { hashPrivacyReferencePolicyV2, hashPrivacyResourceReferenceV2 } from "../dist/sdk.js";

const OUTPUT = new URL("../conformance/privacy-reference-v2.json", import.meta.url);
const action = { artifactVersion: 1, principalId: "principal:synthetic", agentId: "agent:synthetic",
  authority: "https://identity.example.test", tool: "data.export", operation: "export",
  resource: "dataset:synthetic-01", requestHash: "a".repeat(64), scopes: [], constraints: {},
  expiresAt: "2028-08-04T00:00:00.000Z", nonce: "privacy_vector_nonce_000001", riskClass: "high",
  contextHash: "b".repeat(64) };
const tenantId = "tenant:synthetic-controller";
const policy = {
  version: 2,
  policyId: "privacy-policy:synthetic-v2",
  rules: [{
    ruleId: "export-synthetic-dataset",
    tools: [action.tool],
    operations: [action.operation],
    resources: [action.resource],
    purposeReferences: ["purpose:service-request"],
    lawfulBasisReferences: ["basis:controller-review"],
    retentionPolicyReferences: ["retention:30-days"],
    dataCategories: ["personal"],
    recipientReferences: ["recipient:internal-audit"],
    automatedDecisionReferences: [],
    oversightPolicyReferences: [],
  }],
};
const context = {
  artifactVersion: 2,
  tenantId,
  purposeReference: "purpose:service-request",
  lawfulBasisReference: "basis:controller-review",
  resourceDigest: hashPrivacyResourceReferenceV2(action.resource),
  dataCategories: ["personal"],
  retentionPolicyReference: "retention:30-days",
  operation: action.operation,
  recipientReference: "recipient:internal-audit",
  automatedDecisionReference: null,
  oversightPolicyReference: null,
};
const cases = [
  { caseId: "exact-receiver-policy-match", expected: true, context },
  { caseId: "wrong-tenant", expected: false, context: { ...context, tenantId: "tenant:other" } },
  { caseId: "wrong-resource-digest", expected: false, context: { ...context, resourceDigest: "0".repeat(64) } },
  { caseId: "unapproved-purpose", expected: false, context: { ...context, purposeReference: "purpose:other" } },
  { caseId: "unapproved-lawful-basis-reference", expected: false,
    context: { ...context, lawfulBasisReference: "basis:other" } },
  { caseId: "unapproved-retention-reference", expected: false,
    context: { ...context, retentionPolicyReference: "retention:other" } },
  { caseId: "unapproved-data-category", expected: false,
    context: { ...context, dataCategories: ["personal", "health"] } },
  { caseId: "unapproved-recipient", expected: false,
    context: { ...context, recipientReference: "recipient:external" } },
  { caseId: "action-selector-mismatch", expected: false, action: { ...action, tool: "data.delete" }, context },
  { caseId: "unknown-context-field", expected: false, context: { ...context, rawEmail: "synthetic@example.test" } },
  { caseId: "duplicate-data-category", expected: false,
    context: { ...context, dataCategories: ["personal", "personal"] } },
  { caseId: "unknown-policy-field", expected: false, policy: { ...policy, unknown: true }, context },
];

const document = {
  format: "besa-privacy-reference-v2",
  scope: "Synthetic receiver-owned reference allowlist semantics only; no legal-truth, applicability, identity, execution or external-effect verification.",
  tenantId,
  action,
  controlIds: ["GDPR-2016-679-ART25"],
  policy,
  policyDigest: hashPrivacyReferencePolicyV2(policy),
  cases,
};
const serialized = `${JSON.stringify(document, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUTPUT, "utf8") !== serialized) {
    process.stderr.write("privacy reference vectors drift: regenerate and review the conformance fixtures\n");
    process.exitCode = 1;
  } else process.stdout.write("Privacy reference vectors reproducible\n");
} else {
  writeFileSync(OUTPUT, serialized, { encoding: "utf8", flag: "w" });
  process.stdout.write(`Wrote ${OUTPUT.pathname}\n`);
}
