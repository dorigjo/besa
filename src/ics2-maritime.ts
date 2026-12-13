import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { hashRequest } from "./signing.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const ACTION = "ics2.maritime.ens.submit";
const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const EORI_REFERENCE = /^[A-Z]{2}[A-Z0-9]{1,15}$/;
const SHA256 = /^[a-f0-9]{64}$/;

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

export interface Ics2MaritimeEnsPayloadV2 {
  version: 1;
  transportMode: "maritime";
  filingMode: "complete" | "partial";
  filingLevel: "master" | "house";
  ensReference: string;
  transportContractReference: string;
  consignmentReference: string;
  carrierEori: string;
  filerEori: string;
  nextFilerEori: string | null;
  declarationPayload: unknown;
  declarationPayloadDigest: string;
}

const PAYLOAD_KEYS = ["version", "transportMode", "filingMode", "filingLevel", "ensReference",
  "transportContractReference", "consignmentReference", "carrierEori", "filerEori",
  "nextFilerEori", "declarationPayload", "declarationPayloadDigest"].sort().join(",");
const ATTRIBUTE_KEYS = ["ensReference", "transportContractReference", "consignmentReference",
  "carrierEori", "filerEori", "filingMode", "filingLevel", "nextFilerEori"];

export function createIcs2MaritimeProfileDefinitionV2(
  profileId: string,
  filingAuthorityIssuerId: string,
  arrangementIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(ID, filingAuthorityIssuerId) || !exactMatch(ID, arrangementIssuerId) ||
      filingAuthorityIssuerId === arrangementIssuerId) throw new TypeError("ICS2 maritime profile identity is invalid");
  return {
    artifactVersion: 2,
    profileId,
    profileVersion: "1.0.0",
    actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ATTRIBUTE_KEYS,
    requiredEvidenceKinds: [
      { kind: "ens-filing-authority", trustedIssuerIds: [filingAuthorityIssuerId] },
      { kind: "multiple-filing-arrangement", trustedIssuerIds: [arrangementIssuerId] },
    ],
  };
}

/** Local intent checks only; official ICS2 schemas, issuer facts, and customs responses need separate validation. */
export function validateIcs2MaritimeEnsV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  if (Object.keys(body).sort().join(",") !== PAYLOAD_KEYS || body.version !== 1 ||
      body.transportMode !== "maritime" ||
      body.filingMode !== "partial" ||
      (body.filingLevel !== "master" && body.filingLevel !== "house") ||
      typeof body.ensReference !== "string" || !exactMatch(ID, body.ensReference) ||
      typeof body.transportContractReference !== "string" || !exactMatch(ID, body.transportContractReference) ||
      typeof body.consignmentReference !== "string" || !exactMatch(ID, body.consignmentReference) ||
      typeof body.carrierEori !== "string" || !exactMatch(EORI_REFERENCE, body.carrierEori) ||
      typeof body.filerEori !== "string" || !exactMatch(EORI_REFERENCE, body.filerEori) ||
      !(body.nextFilerEori === null || (typeof body.nextFilerEori === "string" && exactMatch(EORI_REFERENCE, body.nextFilerEori))) ||
      typeof body.declarationPayloadDigest !== "string" || !exactMatch(SHA256, body.declarationPayloadDigest)) return false;
  if (intent.entityReference !== body.filerEori || intent.jurisdiction !== "EU") return false;
  if (!intent.evidence.some((item) => item.kind === "ens-filing-authority" &&
      item.reference === body.filerEori) ||
      !intent.evidence.some((item) => item.kind === "multiple-filing-arrangement" &&
      item.reference === body.transportContractReference)) return false;
  if (body.filerEori === body.nextFilerEori) return false;
  try {
    if (hashRequest(body.declarationPayload) !== body.declarationPayloadDigest) return false;
  } catch { return false; }
  const attrs = intent.attributes;
  if (!attrs || Object.keys(attrs).sort().join(",") !== [...ATTRIBUTE_KEYS].sort().join(",") ||
      ATTRIBUTE_KEYS.some((key) => attrs[key] !== (key === "nextFilerEori" && body[key] === null ? "none" : body[key])) ||
      input.request.action.tool !== "ics2.maritime.ens" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `ens:${body.ensReference}`) return false;
  return true;
}
