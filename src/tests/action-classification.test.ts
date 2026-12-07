import { test } from "node:test";
import assert from "node:assert/strict";
import type { ActionEnvelopeV1 } from "../action.js";
import {
  ACTION_CLASSIFICATION_REASON,
  authorizeClassifiedAction,
  classifyAction,
  hashActionClassificationPolicy,
  validateActionClassificationPolicy,
  type ActionClassificationPolicyV1,
} from "../action-classification.js";

const NOW = new Date("2026-12-06T12:00:00.000Z");

function action(overrides: Partial<ActionEnvelopeV1> = {}): ActionEnvelopeV1 {
  return {
    artifactVersion: 1,
    principalId: "principal:billing",
    agentId: "agent:support",
    authority: "issuer:policy",
    tool: "billing.refund",
    operation: "refund",
    resource: "customer:123",
    requestHash: "a".repeat(64),
    scopes: ["refund:write"],
    constraints: { amountCents: 480_000, currency: "EUR" },
    expiresAt: "2026-12-06T12:05:00.000Z",
    nonce: "classification_nonce_01",
    riskClass: "high",
    ...overrides,
  };
}

function rule(ruleId: string, outcome: "ALLOW" | "DENY" | "REQUIRE_APPROVAL", maximum = 500_000) {
  return {
    ruleId,
    tools: ["billing.refund"],
    operations: ["refund"],
    resources: ["customer:123"],
    allowedScopes: ["refund:write"],
    maxRisk: "high" as const,
    exactConstraints: { currency: "EUR" },
    maximumConstraints: { amountCents: maximum },
    outcome,
  };
}

function policy(rules = [rule("refund-review", "REQUIRE_APPROVAL")]): ActionClassificationPolicyV1 {
  return { version: 1, policyId: "classification:billing-v1", defaultOutcome: "DENY", rules };
}

const authorizationPolicy = {
  version: 1 as const,
  policyId: "authorization:billing-v1",
  delegationRequired: false,
  rules: [{
    ruleId: "refund-allow",
    principals: ["principal:billing"],
    agents: ["agent:support"],
    tools: ["billing.refund"],
    operations: ["refund"],
    resources: ["customer:123"],
    allowedScopes: ["refund:write"],
    maxRisk: "high" as const,
    constraints: { exact: { currency: "EUR" }, maximums: { amountCents: 500_000 } },
  }],
};

test("classification requires approval for a matching consequential action without authorizing execution", () => {
  const result = classifyAction(action(), policy(), NOW);
  assert.equal(validateActionClassificationPolicy(policy()), true);
  assert.equal(result.classification, "REQUIRE_APPROVAL");
  assert.equal(result.reasonCode, ACTION_CLASSIFICATION_REASON.REQUIRE_APPROVAL);
  assert.match(result.detail, /does not authorize execution/);
});

test("classification policy digest is deterministic and changes with policy semantics", () => {
  const original = policy([rule("refund-review", "REQUIRE_APPROVAL")]);
  const equivalent = JSON.parse(JSON.stringify(original)) as ActionClassificationPolicyV1;
  const changed = policy([rule("refund-review", "DENY")]);
  assert.equal(hashActionClassificationPolicy(original), hashActionClassificationPolicy(equivalent));
  assert.notEqual(hashActionClassificationPolicy(original), hashActionClassificationPolicy(changed));
  assert.throws(() => hashActionClassificationPolicy({ ...original, defaultOutcome: "ALLOW" }));
});

test("classified authorization requires both classification ALLOW and existing policy ALLOW", () => {
  let protectedHandlerCalls = 0;
  const invokeWhenAuthorized = (classificationPolicy: unknown, policyValue: typeof authorizationPolicy) => {
    const result = authorizeClassifiedAction(action(), classificationPolicy, policyValue, NOW);
    if (result.authorization.decision === "allow") protectedHandlerCalls += 1;
    return result;
  };
  const approval = invokeWhenAuthorized(policy(), authorizationPolicy);
  assert.equal(approval.classification.classification, "REQUIRE_APPROVAL");
  assert.equal(approval.authorization.decision, "deny");
  assert.equal(protectedHandlerCalls, 0);

  const allowed = invokeWhenAuthorized(policy([rule("refund-safe", "ALLOW")]), authorizationPolicy);
  assert.equal(allowed.classification.classification, "ALLOW");
  assert.equal(allowed.authorization.decision, "allow");
  assert.equal(protectedHandlerCalls, 1);

  const deniedByAuthorization = invokeWhenAuthorized(policy([rule("refund-safe", "ALLOW")]), {
    ...authorizationPolicy, rules: [],
  });
  assert.equal(deniedByAuthorization.classification.classification, "ALLOW");
  assert.equal(deniedByAuthorization.authorization.decision, "deny");
  assert.equal(protectedHandlerCalls, 1);
});

test("more restrictive matching classification wins regardless of policy rule order", () => {
  const result = classifyAction(action(), policy([
    rule("a-allow", "ALLOW"),
    rule("m-approval", "REQUIRE_APPROVAL"),
    rule("z-deny", "DENY"),
  ]), NOW);
  assert.equal(result.classification, "DENY");
  assert.deepEqual(result.matchedRuleIds, ["a-allow", "m-approval", "z-deny"]);
});

test("unknown, substituted, out-of-limit and expired actions fail closed", () => {
  assert.equal(classifyAction(action({ operation: "delete" }), policy(), NOW).classification, "DENY");
  assert.equal(classifyAction(action({ resource: "customer:other" }), policy(), NOW).classification, "DENY");
  assert.equal(classifyAction(action({ constraints: { amountCents: 500_001, currency: "EUR" } }), policy(), NOW).classification, "DENY");
  assert.equal(classifyAction(action(), policy(), new Date("2026-12-06T12:05:00.000Z")).classification, "DENY");
});

test("invalid policies and unsupported action values return DENY", () => {
  const invalid = { ...policy(), defaultOutcome: "ALLOW" };
  assert.equal(validateActionClassificationPolicy(invalid), false);
  assert.equal(classifyAction(action(), invalid, NOW).reasonCode, ACTION_CLASSIFICATION_REASON.POLICY_INVALID);
  assert.equal(classifyAction({ ...action(), unknownSecurityField: true }, policy(), NOW).classification, "DENY");
});

test("policy validation rejects unsorted selectors and unknown security fields", () => {
  const unsorted = policy([ { ...rule("refund-review", "DENY"), tools: ["z.tool", "a.tool"] } ]);
  const unknown = { ...policy(), allowByDefault: true };
  assert.equal(validateActionClassificationPolicy(unsorted), false);
  assert.equal(validateActionClassificationPolicy(unknown), false);
});

test("classification rejects accessor-backed policy data without invoking the getter", () => {
  const hostile = policy();
  let getterCalls = 0;
  Object.defineProperty(hostile.rules[0], "outcome", {
    enumerable: true,
    get() { getterCalls += 1; return "ALLOW"; },
  });
  const result = classifyAction(action(), hostile, NOW);
  assert.equal(result.classification, "DENY");
  assert.equal(result.reasonCode, ACTION_CLASSIFICATION_REASON.POLICY_INVALID);
  assert.equal(getterCalls, 0);
});
