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
