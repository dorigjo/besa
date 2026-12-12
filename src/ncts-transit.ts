import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { hashRequest } from "./signing.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const NCTS_ACTION = "ncts.transit.submit";
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const OFFICE = /^[A-Z]{2}[A-Z0-9]{6,8}$/;
const DIGEST = /^[a-f0-9]{64}$/;

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

/** Local admission contract; issuer identities are explicitly selected by the profile publisher. */
export function createNctsTransitProfileDefinitionV2(
  profileId: string,
  guaranteeIssuerId: string,
  filingAuthorityIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(IDENTIFIER, guaranteeIssuerId) || !exactMatch(IDENTIFIER, filingAuthorityIssuerId) ||
      guaranteeIssuerId === filingAuthorityIssuerId) throw new TypeError("NCTS evidence issuer IDs are invalid");
  return {
    artifactVersion: 2,
    profileId,
    profileVersion: "1.0.0",
    actionType: NCTS_ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: [
    "declarationReference", "procedureCode", "holderReference", "declarantReference",
    "departureOfficeReference", "destinationOfficeReference", "guaranteeReference",
    ],
    requiredEvidenceKinds: [
      { kind: "transit-guarantee-coverage", trustedIssuerIds: [guaranteeIssuerId] },
      { kind: "transit-filing-authority", trustedIssuerIds: [filingAuthorityIssuerId] },
    ],
  };
}

export interface NctsTransitSubmissionPayloadV2 {
  messageType: "IE015";
  phase: "NCTS-P5" | "NCTS-P6";
  procedureCode: "T1" | "T2" | "T2F";
  declarationReference: string;
  holderReference: string;
  declarantReference: string;
  departureOfficeReference: string;
  destinationOfficeReference: string;
  guaranteeReference: string;
  declarationPayload: unknown;
  declarationPayloadDigest: string;
}

const PAYLOAD_KEYS = ["declarationPayload", "declarationPayloadDigest", "declarationReference",
  "declarantReference", "departureOfficeReference", "destinationOfficeReference", "guaranteeReference",
  "holderReference", "messageType", "phase", "procedureCode"].sort().join(",");
const ATTRIBUTE_KEYS = ["declarationReference", "procedureCode", "holderReference", "declarantReference",
  "departureOfficeReference", "destinationOfficeReference", "guaranteeReference"];

function exactAttributes(value: unknown): value is Record<string, string> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return Object.keys(record).sort().join(",") === [...ATTRIBUTE_KEYS].sort().join(",") &&
    Object.values(record).every((item) => typeof item === "string" && exactMatch(IDENTIFIER, item));
}

/** Structural and binding checks only; it is not an official NCTS schema validator. */
export function validateNctsTransitSubmissionV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== NCTS_ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const record = payload as Record<string, unknown>;
  if (Object.keys(record).sort().join(",") !== PAYLOAD_KEYS || record.messageType !== "IE015" ||
      (record.phase !== "NCTS-P5" && record.phase !== "NCTS-P6") ||
      (record.procedureCode !== "T1" && record.procedureCode !== "T2" && record.procedureCode !== "T2F") ||
      typeof record.declarationReference !== "string" || !exactMatch(IDENTIFIER, record.declarationReference) ||
      typeof record.holderReference !== "string" || !exactMatch(IDENTIFIER, record.holderReference) ||
      typeof record.declarantReference !== "string" || !exactMatch(IDENTIFIER, record.declarantReference) ||
      typeof record.guaranteeReference !== "string" || !exactMatch(IDENTIFIER, record.guaranteeReference) ||
      typeof record.departureOfficeReference !== "string" || !exactMatch(OFFICE, record.departureOfficeReference) ||
      typeof record.destinationOfficeReference !== "string" || !exactMatch(OFFICE, record.destinationOfficeReference) ||
      typeof record.declarationPayloadDigest !== "string" || !exactMatch(DIGEST, record.declarationPayloadDigest)) return false;
  try {
    if (hashRequest(record.declarationPayload) !== record.declarationPayloadDigest) return false;
  } catch { return false; }
  if (!exactAttributes(intent.attributes) ||
      intent.entityReference !== record.holderReference || intent.jurisdiction !== "EU" ||
      intent.attributes.declarationReference !== record.declarationReference ||
      intent.attributes.procedureCode !== record.procedureCode ||
      intent.attributes.holderReference !== record.holderReference ||
      intent.attributes.declarantReference !== record.declarantReference ||
      intent.attributes.departureOfficeReference !== record.departureOfficeReference ||
      intent.attributes.destinationOfficeReference !== record.destinationOfficeReference ||
      intent.attributes.guaranteeReference !== record.guaranteeReference ||
      input.request.action.tool !== "ncts.transit" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `transit-declaration:${record.declarationReference}`) return false;
  return true;
}
