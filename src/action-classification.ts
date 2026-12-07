import { canonicalize, sha256Hex } from "./crypto.js";
import { checkActionEnvelope, type ActionEnvelopeV1, type JsonObject } from "./action.js";
import type { Decision, RiskLevel } from "./types.js";
import { ACTION_POLICY_REASON, admitAction, type ActionPolicyDecision, type ActionPolicyV1 } from "./action-policy.js";

export type ActionClassification = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";

export interface ActionClassificationRuleV1 {
  ruleId: string;
  tools: string[];
  operations: string[];
  resources: string[];
  allowedScopes: string[];
  maxRisk: RiskLevel;
  exactConstraints: JsonObject;
  maximumConstraints: Record<string, number>;
  outcome: ActionClassification;
}

export interface ActionClassificationPolicyV1 {
  version: 1;
  policyId: string;
  defaultOutcome: "DENY";
  rules: ActionClassificationRuleV1[];
}

export interface ActionClassificationResult {
  classification: ActionClassification;
  reasonCode: string;
  policyId: string;
  matchedRuleIds: string[];
  detail: string;
}

export interface ClassifiedActionAuthorization {
  classification: ActionClassificationResult;
  authorization: ActionPolicyDecision;
}

export const ACTION_CLASSIFICATION_REASON = {
  ALLOW: "ACTION_CLASSIFIED_ALLOW",
  DENY: "ACTION_CLASSIFIED_DENY",
  REQUIRE_APPROVAL: "ACTION_CLASSIFIED_APPROVAL_REQUIRED",
  ACTION_INVALID: "SCHEMA_ACTION_INVALID",
  POLICY_INVALID: "SCHEMA_CLASSIFICATION_POLICY_INVALID",
} as const;

const MAX_RULES = 256;
const MAX_POLICY_BYTES = 262_144;
const NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const CONTROL = /[\u0000-\u001f\u007f]/;
const RISK: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2 };
const OUTCOME_RANK: Record<ActionClassification, number> = {
  ALLOW: 0,
  REQUIRE_APPROVAL: 1,
  DENY: 2,
};

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function boundedText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 2048 &&
    value === value.trim() && value === value.normalize("NFC") && !CONTROL.test(value);
}

function validList(value: unknown, pattern: RegExp): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.length <= 256 &&
    value.every((item) => typeof item === "string" && pattern.test(item) && boundedText(item)) &&
    new Set(value).size === value.length &&
    value.every((item, index) => item === [...value].sort()[index]);
}

function copyActionClassificationPolicy(value: unknown): ActionClassificationPolicyV1 | undefined {
  try {
    const canonical = canonicalize(value);
    if (Buffer.byteLength(canonical, "utf8") > MAX_POLICY_BYTES) return undefined;
    const candidate: unknown = JSON.parse(canonical);
    if (!object(candidate) ||
        Object.keys(candidate).some((key) => !["version", "policyId", "defaultOutcome", "rules"].includes(key)) ||
        candidate.version !== 1 || !boundedText(candidate.policyId) ||
        candidate.defaultOutcome !== "DENY" || !Array.isArray(candidate.rules) ||
        candidate.rules.length < 1 || candidate.rules.length > MAX_RULES) return undefined;

    const ids: string[] = [];
    for (const rule of candidate.rules) {
      if (!object(rule)) return undefined;
      const scopes = rule.allowedScopes;
      if (Object.keys(rule).some((key) => ![
        "ruleId", "tools", "operations", "resources", "allowedScopes", "maxRisk",
        "exactConstraints", "maximumConstraints", "outcome",
      ].includes(key)) || typeof rule.ruleId !== "string" || !NAME.test(rule.ruleId) ||
          !validList(rule.tools, NAME) || !validList(rule.operations, NAME) ||
          !validList(rule.resources, /[\s\S]+/) || !Array.isArray(scopes) ||
          scopes.length > 256 || !scopes.every((scope) => boundedText(scope)) ||
          new Set(scopes).size !== scopes.length ||
          !scopes.every((scope, index) => scope === [...scopes].sort()[index]) ||
          !(rule.maxRisk === "low" || rule.maxRisk === "medium" || rule.maxRisk === "high") ||
          !(rule.outcome === "ALLOW" || rule.outcome === "DENY" || rule.outcome === "REQUIRE_APPROVAL") ||
          !object(rule.exactConstraints) || !object(rule.maximumConstraints)) return undefined;
      ids.push(rule.ruleId);
      for (const [key, constraint] of Object.entries(rule.exactConstraints)) {
        if (!boundedText(key)) return undefined;
        canonicalize(constraint);
      }
      for (const [key, maximum] of Object.entries(rule.maximumConstraints)) {
        if (!boundedText(key) || typeof maximum !== "number" || !Number.isFinite(maximum) || maximum < 0) return undefined;
      }
    }
    if (new Set(ids).size !== ids.length || !ids.every((id, index) => id === [...ids].sort()[index])) return undefined;
    return candidate as unknown as ActionClassificationPolicyV1;
  } catch {
    return undefined;
  }
}

export function validateActionClassificationPolicy(value: unknown): value is ActionClassificationPolicyV1 {
  return copyActionClassificationPolicy(value) !== undefined;
}

export function hashActionClassificationPolicy(value: unknown): string {
  const policy = copyActionClassificationPolicy(value);
  if (!policy) throw new TypeError(ACTION_CLASSIFICATION_REASON.POLICY_INVALID);
  return sha256Hex(`besa:action-classification-policy:v1\0${canonicalize(policy)}`);
}

function matches(rule: ActionClassificationRuleV1, action: ActionEnvelopeV1): boolean {
  return rule.tools.includes(action.tool) && rule.operations.includes(action.operation) &&
    rule.resources.includes(action.resource) && RISK[action.riskClass] <= RISK[rule.maxRisk] &&
    action.scopes.every((scope) => rule.allowedScopes.includes(scope)) &&
    Object.entries(rule.exactConstraints).every(([key, value]) =>
      Object.hasOwn(action.constraints, key) && canonicalize(action.constraints[key]) === canonicalize(value)) &&
    Object.entries(rule.maximumConstraints).every(([key, maximum]) =>
      Object.hasOwn(action.constraints, key) && typeof action.constraints[key] === "number" &&
      action.constraints[key] <= maximum);
}

export function classifyAction(
  actionValue: unknown,
  policyValue: unknown,
  now = new Date(),
): ActionClassificationResult {
  const policy = copyActionClassificationPolicy(policyValue);
  if (!policy) {
    return { classification: "DENY", reasonCode: ACTION_CLASSIFICATION_REASON.POLICY_INVALID,
      policyId: "invalid-policy", matchedRuleIds: [], detail: "classification policy is invalid" };
  }
  const actionCheck = checkActionEnvelope(actionValue, now);
  if (!actionCheck.valid || !actionCheck.action) {
    return { classification: "DENY", reasonCode: ACTION_CLASSIFICATION_REASON.ACTION_INVALID,
      policyId: policy.policyId, matchedRuleIds: [], detail: actionCheck.detail };
  }
  const matched = policy.rules.filter((rule) => matches(rule, actionCheck.action!));
  if (matched.length === 0) {
    return { classification: policy.defaultOutcome, reasonCode: ACTION_CLASSIFICATION_REASON.DENY,
      policyId: policy.policyId, matchedRuleIds: [], detail: "no classification rule matched; default deny applied" };
  }
  const outcome = matched.reduce((current, rule) =>
    OUTCOME_RANK[rule.outcome] > OUTCOME_RANK[current] ? rule.outcome : current, "ALLOW" as ActionClassification);
  const reasonCode = outcome === "ALLOW" ? ACTION_CLASSIFICATION_REASON.ALLOW
    : outcome === "DENY" ? ACTION_CLASSIFICATION_REASON.DENY
      : ACTION_CLASSIFICATION_REASON.REQUIRE_APPROVAL;
  return { classification: outcome, reasonCode, policyId: policy.policyId,
    matchedRuleIds: matched.map((rule) => rule.ruleId).sort(),
    detail: outcome === "ALLOW" ? "classification permits downstream authorization checks"
      : outcome === "DENY" ? "classification denies the action"
        : "approval is required; this result does not authorize execution" };
}

export function authorizeClassifiedAction(
  actionValue: unknown,
  classificationPolicy: unknown,
  authorizationPolicy: ActionPolicyV1,
  now = new Date(),
): ClassifiedActionAuthorization {
  const classification = classifyAction(actionValue, classificationPolicy, now);
  if (classification.classification !== "ALLOW") {
    const decision: Decision = "deny";
    return {
      classification,
      authorization: {
        decision,
        reasonCode: ACTION_POLICY_REASON.ACTION_NOT_GRANTED,
        detail: classification.classification === "REQUIRE_APPROVAL"
          ? "approval classification is not execution authorization"
          : "action classification did not allow downstream authorization",
        policyId: authorizationPolicy?.policyId ?? "invalid-policy",
        delegationRequired: true,
      },
    };
  }
  return { classification, authorization: admitAction(actionValue, authorizationPolicy, now) };
}
