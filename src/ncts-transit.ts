import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { hashRequest } from "./signing.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  OperationProfileReceiverConfigV2, SignedOperationProfileV2 } from "./operation-profile.js";
import { withOperationProfileAdmissionV2 } from "./operation-profile.js";
import { NCTS_LIFECYCLE_PROFILE_ADMISSION } from "./operation-profile-internal.js";
import type { PreExecutionRuntimeConfig } from "./pre-execution-runtime.js";

const NCTS_ACTION = "ncts.transit.submit";
const NCTS_LIFECYCLE_ACTIONS = { IE013: "ncts.transit.amend", IE014: "ncts.transit.invalidate" } as const;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const OFFICE = /^[A-Z]{2}[A-Z0-9]{6,8}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MAX_STATE_AGE_MS = 60_000;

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
      !intent.evidence.some((item) => item.kind === "transit-guarantee-coverage" &&
        item.reference === record.guaranteeReference) ||
      !intent.evidence.some((item) => item.kind === "transit-filing-authority" &&
        item.reference === record.declarantReference) ||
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

export type NctsTransitLifecycleActionV2 = "amend" | "invalidate";

const LIFECYCLE_ATTRIBUTES = ["declarationDigest", "departureOfficeReference", "holderReference", "messageType",
  "mrn", "mutationPayloadDigest", "observedAt", "stateAttestationDigest"].sort();

export function createNctsTransitLifecycleProfileDefinitionV2(
  profileId: string,
  action: NctsTransitLifecycleActionV2,
  stateIssuerId: string,
  filingAuthorityIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  const actionType = action === "amend" ? NCTS_LIFECYCLE_ACTIONS.IE013 : NCTS_LIFECYCLE_ACTIONS.IE014;
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(IDENTIFIER, stateIssuerId) || !exactMatch(IDENTIFIER, filingAuthorityIssuerId) ||
      stateIssuerId === filingAuthorityIssuerId) throw new TypeError("NCTS lifecycle evidence issuer IDs are invalid");
  return {
    artifactVersion: 2, profileId, profileVersion: "1.0.0", actionType,
    payloadParameter: "submissionPayload", requiredAttributes: [...LIFECYCLE_ATTRIBUTES],
    requiredEvidenceKinds: [
      { kind: "transit-active-declaration-state", trustedIssuerIds: [stateIssuerId] },
      { kind: "transit-lifecycle-authority", trustedIssuerIds: [filingAuthorityIssuerId] },
    ],
  };
}

export interface NctsTransitLifecyclePayloadV2 {
  version: 1;
  messageType: "IE013" | "IE014";
  phase: "NCTS-P6";
  mrn: string;
  holderReference: string;
  departureOfficeReference: string;
  declarationDigest: string;
  mutationPayload: unknown;
  mutationPayloadDigest: string;
  stateAttestation: {
    version: 1;
    mrn: string;
    holderReference: string;
    departureOfficeReference: string;
    status: "ACCEPTED_NOT_RELEASED";
    controlNotified: false;
    observedAt: string;
    declarationDigest: string;
  };
}

function nctsLifecycleAuthorizationDigest(actionType: string, payload: Record<string, unknown>): string {
  return hashRequest({ actionType, mrn: payload.mrn, holderReference: payload.holderReference,
    declarationDigest: payload.declarationDigest, mutationPayloadDigest: payload.mutationPayloadDigest });
}

/** Local pre-submission contract; it does not validate IE013/IE014 XSDs or establish Customs acceptance. */
export function validateNctsTransitLifecycleV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
  now = new Date(),
): boolean {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const actionType = body.messageType === "IE013" ? NCTS_LIFECYCLE_ACTIONS.IE013 :
    body.messageType === "IE014" ? NCTS_LIFECYCLE_ACTIONS.IE014 : undefined;
  const operation = body.messageType === "IE013" ? "amend" : body.messageType === "IE014" ? "invalidate" : undefined;
  const keys = "declarationDigest,departureOfficeReference,holderReference,messageType,mrn,mutationPayload,mutationPayloadDigest,phase,stateAttestation,version";
  if (!actionType || !operation || profile.actionType !== actionType || Object.keys(body).sort().join(",") !== keys ||
      body.version !== 1 || body.phase !== "NCTS-P6" || typeof body.mrn !== "string" ||
      typeof body.holderReference !== "string" || typeof body.departureOfficeReference !== "string" ||
      typeof body.declarationDigest !== "string" || typeof body.mutationPayloadDigest !== "string" ||
      !exactMatch(IDENTIFIER, body.mrn) || !exactMatch(IDENTIFIER, body.holderReference) ||
      !exactMatch(OFFICE, body.departureOfficeReference) || !exactMatch(DIGEST, body.declarationDigest) ||
      !exactMatch(DIGEST, body.mutationPayloadDigest)) return false;
  try { if (hashRequest(body.mutationPayload) !== body.mutationPayloadDigest) return false; } catch { return false; }
  const state = body.stateAttestation;
  if (!state || typeof state !== "object" || Array.isArray(state)) return false;
  const stateBody = state as Record<string, unknown>;
  const stateKeys = "controlNotified,declarationDigest,departureOfficeReference,holderReference,mrn,observedAt,status,version";
  const observedAt = typeof stateBody.observedAt === "string" && UTC.test(stateBody.observedAt)
    ? Date.parse(stateBody.observedAt) : Number.NaN;
  const nowMs = now instanceof Date ? now.getTime() : Number.NaN;
  if (Object.keys(stateBody).sort().join(",") !== stateKeys || stateBody.version !== 1 ||
      stateBody.mrn !== body.mrn || stateBody.holderReference !== body.holderReference ||
      stateBody.departureOfficeReference !== body.departureOfficeReference ||
      stateBody.declarationDigest !== body.declarationDigest || stateBody.status !== "ACCEPTED_NOT_RELEASED" ||
      stateBody.controlNotified !== false || !Number.isFinite(observedAt) ||
      new Date(observedAt).toISOString() !== stateBody.observedAt || !Number.isFinite(nowMs) ||
      observedAt > nowMs || nowMs - observedAt > MAX_STATE_AGE_MS) return false;
  let stateDigest: string;
  let authorizationDigest: string;
  try {
    stateDigest = hashRequest(stateBody);
    authorizationDigest = nctsLifecycleAuthorizationDigest(actionType, body);
  } catch { return false; }
  const attributes = intent.attributes;
  return profile.actionType === actionType && intent.entityReference === body.holderReference &&
    intent.jurisdiction === "IE" && attributes && Object.keys(attributes).sort().join(",") === LIFECYCLE_ATTRIBUTES.join(",") &&
    attributes.messageType === body.messageType && attributes.mrn === body.mrn &&
    attributes.holderReference === body.holderReference && attributes.departureOfficeReference === body.departureOfficeReference &&
    attributes.declarationDigest === body.declarationDigest && attributes.mutationPayloadDigest === body.mutationPayloadDigest &&
    attributes.observedAt === stateBody.observedAt && attributes.stateAttestationDigest === stateDigest &&
    intent.evidence.some((item) => item.kind === "transit-active-declaration-state" &&
      item.reference === body.mrn && item.digest === stateDigest) &&
    intent.evidence.some((item) => item.kind === "transit-lifecycle-authority" &&
      item.reference === body.mrn && item.digest === authorizationDigest) &&
    input.request.action.tool === "ncts.transit" && input.request.action.operation === operation &&
    input.request.action.resource === `transit-declaration:${body.mrn}`;
}

export function withNctsTransitLifecycleAdmissionV2<TResult>(
  runtime: PreExecutionRuntimeConfig,
  receiver: OperationProfileReceiverConfigV2,
  action: NctsTransitLifecycleActionV2,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
) {
  const actionType = action === "amend" ? NCTS_LIFECYCLE_ACTIONS.IE013 : NCTS_LIFECYCLE_ACTIONS.IE014;
  if (receiver.profiles.length !== 1 || receiver.profiles[0]?.profile.actionType !== actionType) {
    throw new TypeError("receiver must pin exactly the matching NCTS lifecycle profile");
  }
  const lifecycleReceiver = { ...receiver,
    [NCTS_LIFECYCLE_PROFILE_ADMISSION]: true,
    validateOperation: (profile, payload, intent, input) =>
      validateNctsTransitLifecycleV2(profile, payload, intent, input, runtime.clock?.() ?? new Date()),
  } as OperationProfileReceiverConfigV2;
  return withOperationProfileAdmissionV2(runtime, lifecycleReceiver, execute);
}
