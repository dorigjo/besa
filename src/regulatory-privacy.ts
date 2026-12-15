import { canonicalize, sha256Hex } from "./crypto.js";
import type { ActionEnvelopeV1 } from "./action.js";

export type PrivacyDataCategoryV2 =
  | "personal" | "special-category" | "criminal-offence" | "biometric" | "health" | "financial" | "children";
export type PrivacyOperationV2 = "read" | "export" | "disclose" | "delete" | "process" | "automated-decision";

export interface PrivacyActionContextV2 {
  artifactVersion: 2;
  tenantId: string;
  purposeReference: string;
  lawfulBasisReference: string;
  resourceDigest: string;
  dataCategories: PrivacyDataCategoryV2[];
  retentionPolicyReference: string;
  operation: PrivacyOperationV2;
  recipientReference: string | null;
  automatedDecisionReference: string | null;
  oversightPolicyReference: string | null;
}

export interface PrivacyReferenceRuleV2 {
  ruleId: string;
  tools: string[];
  operations: PrivacyOperationV2[];
  resources: string[];
  purposeReferences: string[];
  lawfulBasisReferences: string[];
  retentionPolicyReferences: string[];
  dataCategories: PrivacyDataCategoryV2[];
  recipientReferences: string[];
  automatedDecisionReferences: string[];
  oversightPolicyReferences: string[];
}

export interface PrivacyReferencePolicyV2 {
  version: 2;
  policyId: string;
  rules: PrivacyReferenceRuleV2[];
}

const REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const CATEGORIES = new Set<PrivacyDataCategoryV2>([
  "personal", "special-category", "criminal-offence", "biometric", "health", "financial", "children",
]);
const OPERATIONS = new Set<PrivacyOperationV2>([
  "read", "export", "disclose", "delete", "process", "automated-decision",
]);

export function hashPrivacyResourceReferenceV2(resource: string): string {
  if (typeof resource !== "string" || !REFERENCE.test(resource)) throw new TypeError("PRIVACY_RESOURCE_REFERENCE_INVALID");
  return sha256Hex(`besa:privacy-resource-reference:v2\0${resource}`);
}

function uniqueReferences(value: unknown, min = 0): value is string[] {
  return Array.isArray(value) && value.length >= min && value.length <= 64 &&
    value.every((item) => typeof item === "string" && REFERENCE.test(item)) && new Set(value).size === value.length;
}

export function validatePrivacyReferencePolicyV2(value: unknown): value is PrivacyReferencePolicyV2 {
  try {
    const text = canonicalize(value);
    if (Buffer.byteLength(text, "utf8") > 131_072) return false;
    const policy = JSON.parse(text) as PrivacyReferencePolicyV2;
    return policy !== null && typeof policy === "object" && !Array.isArray(policy) &&
      Object.keys(policy).length === 3 && Object.keys(policy).every((key) => ["version", "policyId", "rules"].includes(key)) &&
      policy.version === 2 && typeof policy.policyId === "string" && REFERENCE.test(policy.policyId) &&
      Array.isArray(policy.rules) && policy.rules.length > 0 && policy.rules.length <= 128 &&
      policy.rules.every((rule) => rule !== null && typeof rule === "object" && !Array.isArray(rule) &&
        Object.keys(rule).length === 11 && Object.keys(rule).every((key) => ["ruleId", "tools", "operations",
          "resources", "purposeReferences", "lawfulBasisReferences", "retentionPolicyReferences", "dataCategories",
          "recipientReferences", "automatedDecisionReferences", "oversightPolicyReferences"].includes(key)) &&
        typeof rule.ruleId === "string" && REFERENCE.test(rule.ruleId) &&
        uniqueReferences(rule.tools, 1) && uniqueReferences(rule.operations, 1) &&
        rule.operations.every((item) => OPERATIONS.has(item as PrivacyOperationV2)) &&
        uniqueReferences(rule.resources, 1) && uniqueReferences(rule.purposeReferences, 1) &&
        uniqueReferences(rule.lawfulBasisReferences, 1) && uniqueReferences(rule.retentionPolicyReferences, 1) &&
        Array.isArray(rule.dataCategories) && rule.dataCategories.length > 0 && rule.dataCategories.length <= CATEGORIES.size &&
        rule.dataCategories.every((item) => CATEGORIES.has(item)) && new Set(rule.dataCategories).size === rule.dataCategories.length &&
        uniqueReferences(rule.recipientReferences) && uniqueReferences(rule.automatedDecisionReferences) &&
        uniqueReferences(rule.oversightPolicyReferences)) &&
      new Set(policy.rules.map((rule) => rule.ruleId)).size === policy.rules.length;
  } catch { return false; }
}

export function hashPrivacyReferencePolicyV2(policy: PrivacyReferencePolicyV2): string {
  if (!validatePrivacyReferencePolicyV2(policy)) throw new TypeError("PRIVACY_REFERENCE_POLICY_INVALID");
  return sha256Hex(`besa:privacy-reference-policy:v2\0${canonicalize(policy)}`);
}

export function matchesPrivacyReferencePolicyV2(value: unknown, action: ActionEnvelopeV1,
  policy: PrivacyReferencePolicyV2, expected: { tenantId: string; controlIds?: string[] }): boolean {
  if (!validatePrivacyReferencePolicyV2(policy) || !validatePrivacyActionContextV2(value, {
    action, tenantId: expected.tenantId, controlIds: expected.controlIds })) return false;
  const context = value as PrivacyActionContextV2;
  const matches = policy.rules.filter((rule) => rule.tools.includes(action.tool) &&
    rule.operations.includes(action.operation as PrivacyOperationV2) && rule.resources.includes(action.resource));
  return matches.length > 0 && matches.every((rule) => rule.purposeReferences.includes(context.purposeReference) &&
    rule.lawfulBasisReferences.includes(context.lawfulBasisReference) &&
    rule.retentionPolicyReferences.includes(context.retentionPolicyReference) &&
    context.dataCategories.every((category) => rule.dataCategories.includes(category)) &&
    (context.recipientReference === null || rule.recipientReferences.includes(context.recipientReference)) &&
    (context.automatedDecisionReference === null || rule.automatedDecisionReferences.includes(context.automatedDecisionReference)) &&
    (context.oversightPolicyReference === null || rule.oversightPolicyReferences.includes(context.oversightPolicyReference)));
}

export function validatePrivacyActionContextV2(value: unknown, expected: {
  action: ActionEnvelopeV1;
  tenantId: string;
  controlIds?: string[];
}): value is PrivacyActionContextV2 {
  try {
    const text = canonicalize(value);
    if (Buffer.byteLength(text, "utf8") > 16_384) return false;
    const context = JSON.parse(text) as PrivacyActionContextV2;
    const keys = ["artifactVersion", "tenantId", "purposeReference", "lawfulBasisReference", "resourceDigest",
      "dataCategories", "retentionPolicyReference", "operation", "recipientReference",
      "automatedDecisionReference", "oversightPolicyReference"];
    return context !== null && typeof context === "object" && !Array.isArray(context) &&
      Object.keys(context).length === keys.length && Object.keys(context).every((key) => keys.includes(key)) &&
      context.artifactVersion === 2 && context.tenantId === expected.tenantId &&
      [context.purposeReference, context.lawfulBasisReference, context.retentionPolicyReference]
        .every((reference) => typeof reference === "string" && REFERENCE.test(reference)) &&
      context.resourceDigest === hashPrivacyResourceReferenceV2(expected.action.resource) &&
      Array.isArray(context.dataCategories) && context.dataCategories.length > 0 && context.dataCategories.length <= 8 &&
      context.dataCategories.every((category) => CATEGORIES.has(category)) &&
      new Set(context.dataCategories).size === context.dataCategories.length &&
      OPERATIONS.has(context.operation) && context.operation === expected.action.operation &&
      [context.recipientReference, context.automatedDecisionReference, context.oversightPolicyReference]
        .every((reference) => reference === null || (typeof reference === "string" && REFERENCE.test(reference))) &&
      (context.operation !== "disclose" || context.recipientReference !== null) &&
      (context.operation !== "automated-decision" || context.automatedDecisionReference !== null) &&
      (!(expected.controlIds ?? []).includes("GDPR-2016-679-ART17") || context.operation === "delete") &&
      (!(expected.controlIds ?? []).includes("GDPR-2016-679-ART22") || context.operation === "automated-decision") &&
      (!(expected.controlIds ?? []).includes("GDPR-2016-679-ART9") ||
        context.dataCategories.some((category) => ["special-category", "criminal-offence", "biometric", "health"].includes(category)));
  } catch { return false; }
}
