import { createHash } from "node:crypto";
import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const ACTION = "dsa.statement-reasons.submit";
const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const COUNTRY = /^[A-Z]{2}$/;
const ALLOWED_CHANNELS = new Set(["internal-complaint", "out-of-court-settlement", "judicial-redress"]);

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

function validReasonText(value: unknown): value is string {
  return typeof value === "string" && [...value].length > 0 && [...value].length <= 4000 && !CONTROL.test(value);
}

export function hashDsaReasonTextV2(text: string): string {
  if (typeof text !== "string") throw new TypeError("DSA reason text must be a string");
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function createDsaStatementReasonsProfileDefinitionV2(
  profileId: string,
  platformIssuerId: string,
  decisionIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(ID, platformIssuerId) || !exactMatch(ID, decisionIssuerId) || platformIssuerId === decisionIssuerId) {
    throw new TypeError("DSA profile identity is invalid");
  }
  return {
    artifactVersion: 2, profileId, profileVersion: "1.0.0", actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ["platformReference", "decisionReference", "affectedContentReference", "reasonDigest"],
    requiredEvidenceKinds: [
      { kind: "platform-submission-authority", trustedIssuerIds: [platformIssuerId] },
      { kind: "moderation-decision-reference", trustedIssuerIds: [decisionIssuerId] },
    ],
  };
}

/** Local structure and binding checks for a statement sent after a platform decision. */
export function validateDsaStatementReasonsV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const keys = ["version", "platformReference", "decisionReference", "affectedContentReference", "restriction",
    "contentStatus", "factsAndCircumstances", "basisReference", "automatedMeansUsed", "territorialScope",
    "duration", "redressChannels"].sort().join(",");
  if (Object.keys(body).sort().join(",") !== keys || body.version !== 1 ||
      typeof body.platformReference !== "string" || !exactMatch(ID, body.platformReference) ||
      typeof body.decisionReference !== "string" || !exactMatch(ID, body.decisionReference) ||
      typeof body.affectedContentReference !== "string" || !exactMatch(ID, body.affectedContentReference) ||
      (body.restriction !== "content-removal" && body.restriction !== "visibility-restriction" &&
       body.restriction !== "account-restriction" && body.restriction !== "other") ||
      (body.contentStatus !== "illegal-content" && body.contentStatus !== "terms-of-service") ||
      !validReasonText(body.factsAndCircumstances) ||
      typeof body.basisReference !== "string" || !exactMatch(ID, body.basisReference) ||
      typeof body.automatedMeansUsed !== "boolean" ||
      !Array.isArray(body.territorialScope) || body.territorialScope.length < 1 || body.territorialScope.length > 50 ||
      body.territorialScope.some((country) => typeof country !== "string" || !exactMatch(COUNTRY, country)) ||
      new Set(body.territorialScope).size !== body.territorialScope.length ||
      !(body.duration === null || (typeof body.duration === "string" && exactMatch(ID, body.duration))) ||
      !Array.isArray(body.redressChannels) || body.redressChannels.length < 1 || body.redressChannels.length > 3 ||
      body.redressChannels.some((channel) => typeof channel !== "string" || !ALLOWED_CHANNELS.has(channel)) ||
      new Set(body.redressChannels).size !== body.redressChannels.length) return false;
  if (!intent.attributes || intent.attributes.platformReference !== body.platformReference ||
      intent.entityReference !== body.platformReference || intent.jurisdiction !== "EU" ||
      intent.attributes.decisionReference !== body.decisionReference ||
      intent.attributes.affectedContentReference !== body.affectedContentReference ||
      typeof intent.attributes.reasonDigest !== "string" ||
      intent.attributes.reasonDigest !== hashDsaReasonTextV2(body.factsAndCircumstances as string) ||
      input.request.action.tool !== "dsa.statement-reasons" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `moderation-decision:${body.decisionReference}`) return false;
  return true;
}
