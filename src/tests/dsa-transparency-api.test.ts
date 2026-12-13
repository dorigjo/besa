import assert from "node:assert/strict";
import { test } from "node:test";
import { validateDsaTransparencyStatementV2 } from "../dsa-statement-reasons.js";

const statement = {
  decision_visibility: ["DECISION_VISIBILITY_CONTENT_REMOVED"],
  decision_ground: "DECISION_GROUND_INCOMPATIBLE_CONTENT",
  content_type: ["CONTENT_TYPE_TEXT"],
  category: "STATEMENT_CATEGORY_OTHER_VIOLATION_TC",
  incompatible_content_ground: "terms:section-4",
  incompatible_content_explanation: "Synthetic explanation for testing.",
  territorial_scope: ["DE"],
  content_date: "2025-01-02",
  application_date: "2025-01-03",
  decision_facts: "Synthetic facts for testing.",
  source_type: "SOURCE_VOLUNTARY",
  automated_detection: "No",
  automated_decision: "AUTOMATED_DECISION_NOT_AUTOMATED",
  puid: "synthetic_0001",
};

test("DSA official API documented contract accepts a valid synthetic statement", () => {
  assert.equal(validateDsaTransparencyStatementV2(statement), true);
});

test("DSA API contract rejects unknown fields, invalid enums and invalid dates", () => {
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, moderationDecision: "approved" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, category: "UNSUPPORTED" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, application_date: "2025-02-30" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, territorial_scope: ["US"] }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, puid: "contains space" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, puid: "trailing-newline\n" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, content_language: "ZZ" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement,
    content_id: { "EAN-13": "0123456789013" } }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement,
    content_id: { "EAN-13": "0123456789012\n" } }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement,
    content_id: { "EAN-13": "0123456789012" } }), true);
});

test("DSA API contract enforces conditional fields and jurisdictional date limits", () => {
  const missingBasis = { ...statement } as Record<string, unknown>;
  delete missingBasis.incompatible_content_ground;
  assert.equal(validateDsaTransparencyStatementV2(missingBasis), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, application_date: "2019-12-31" }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement,
    decision_visibility: ["DECISION_VISIBILITY_OTHER"] }), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement,
    decision_visibility: ["DECISION_VISIBILITY_OTHER"], decision_visibility_other: "other" }), true);
});

test("DSA API contract is read-only and rejects object accessors", () => {
  const accessor = { ...statement };
  Object.defineProperty(accessor, "decision_facts", { get: () => "Synthetic facts." });
  assert.equal(validateDsaTransparencyStatementV2(accessor), false);
  const nestedAccessor = { ...statement, content_id: {} as Record<string, string> };
  Object.defineProperty(nestedAccessor.content_id, "EAN-13", { get: () => "0123456789012" });
  assert.equal(validateDsaTransparencyStatementV2(nestedAccessor), false);
  const hiddenProperty = { ...statement };
  Object.defineProperty(hiddenProperty, "hidden", { value: "unknown" });
  assert.equal(validateDsaTransparencyStatementV2(hiddenProperty), false);
  assert.equal(validateDsaTransparencyStatementV2({ ...statement, decision_facts: null }), false);
});
