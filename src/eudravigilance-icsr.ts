import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { sha256Hex } from "./crypto.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const ACTION = "eudravigilance.icsr.submit";
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const REPORT_ID = /^[\x20-\x7e]{1,100}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ICH_SCHEMA_TREE_SHA256 = "5d0a6bf87530038448cd8c1e8a1a0f015d5c1247802e879f23711713dc7143a6";
const MAX_XML_BYTES = 5 * 1024 * 1024;

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

export interface EudravigilanceIcsrSubmissionV2 {
  version: 1;
  messageIdentifier: string;
  caseReference: string;
  xmlPayload: string;
  xmlPayloadSha256: string;
}

const PAYLOAD_KEYS = ["version", "messageIdentifier", "caseReference", "xmlPayload", "xmlPayloadSha256"]
  .sort().join(",");
const ATTRIBUTE_KEYS = ["messageIdentifier", "caseReference", "senderOrganization"];

export function createEudravigilanceIcsrProfileDefinitionV2(
  profileId: string,
  trustedSenderIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(IDENTIFIER, trustedSenderIssuerId)) throw new TypeError("EudraVigilance profile identity is invalid");
  return {
    artifactVersion: 2,
    profileId,
    profileVersion: "1.0.0",
    actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ATTRIBUTE_KEYS,
    requiredEvidenceKinds: [{ kind: "eudravigilance-sender-authority", trustedIssuerIds: [trustedSenderIssuerId] }],
    payloadSchema: { schemaId: "ICH-E2B-R3-ICSR", version: "1.11",
      sha256: ICH_SCHEMA_TREE_SHA256 },
  };
}

export function hashEudravigilanceXmlV2(xml: string): string {
  return sha256Hex(xml);
}

/** Local intent binding only; the receiver must run the pinned ICH XSD and regional rules callback. */
export function validateEudravigilanceIcsrSubmissionV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  if (Object.keys(body).sort().join(",") !== PAYLOAD_KEYS || body.version !== 1 ||
      typeof body.messageIdentifier !== "string" || !exactMatch(IDENTIFIER, body.messageIdentifier) ||
      typeof body.caseReference !== "string" || !exactMatch(REPORT_ID, body.caseReference) ||
      typeof body.xmlPayload !== "string" || Buffer.byteLength(body.xmlPayload, "utf8") > MAX_XML_BYTES ||
      /<!\s*(?:DOCTYPE|ENTITY)/i.test(body.xmlPayload) || typeof body.xmlPayloadSha256 !== "string" ||
      !exactMatch(SHA256, body.xmlPayloadSha256) || hashEudravigilanceXmlV2(body.xmlPayload) !== body.xmlPayloadSha256) return false;
  const senderOrganization = intent.attributes.senderOrganization;
  if (typeof senderOrganization !== "string" || !exactMatch(IDENTIFIER, senderOrganization) ||
      intent.entityReference !== senderOrganization || intent.jurisdiction !== "EEA" ||
      !intent.evidence.some((item) => item.kind === "eudravigilance-sender-authority" &&
        item.reference === senderOrganization) ||
      intent.attributes.messageIdentifier !== body.messageIdentifier || intent.attributes.caseReference !== body.caseReference ||
      input.request.action.tool !== "eudravigilance.icsr" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `icsr:${body.caseReference}`) return false;
  return true;
}
