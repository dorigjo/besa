import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { sha256Hex } from "./crypto.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const ACTION = "ffice.flightplan.submit";
const UPDATE_ACTION = "ffice.flightplan.update";
const CANCELLATION_ACTION = "ffice.flightplan.cancel";
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const GUFI = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const FIXM_TREE_SHA256 = "cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21";
const MAX_XML_BYTES = 1_048_576;

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

export interface FficeFiledFlightPlanPayloadV2 {
  version: 1;
  messageType: "FILED_FLIGHT_PLAN";
  flightId: string;
  operatorReference: string;
  messageIdentifier: string;
  xmlPayload: string;
  xmlPayloadSha256: string;
}

export interface FficeLifecyclePayloadV2 {
  version: 1;
  messageType: "FLIGHT_PLAN_UPDATE" | "FLIGHT_CANCELLATION";
  flightId: string;
  operatorReference: string;
  messageIdentifier: string;
  activePlanMessageIdentifier: string;
  activePlanVersion: number;
  operatorFlightPlanVersion?: number;
  xmlPayload: string;
  xmlPayloadSha256: string;
}

const PAYLOAD_KEYS = ["version", "messageType", "flightId", "operatorReference", "messageIdentifier",
  "xmlPayload", "xmlPayloadSha256"].sort().join(",");
const ATTRIBUTE_KEYS = ["flightId", "operatorReference", "messageIdentifier", "messageType"];

export function createFficeFiledFlightPlanProfileDefinitionV2(
  profileId: string,
  filingAuthorityIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(profileId) ||
      !exactMatch(IDENTIFIER, filingAuthorityIssuerId)) throw new TypeError("FF-ICE profile identity is invalid");
  return {
    artifactVersion: 2,
    profileId,
    profileVersion: "1.0.0",
    actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ATTRIBUTE_KEYS,
    requiredEvidenceKinds: [{ kind: "ffice-filing-authority", trustedIssuerIds: [filingAuthorityIssuerId] }],
    payloadSchema: { schemaId: "FIXM-FFICE-FiledFlightPlan", version: "4.3.0",
      sha256: FIXM_TREE_SHA256 },
  };
}

function createFficeLifecycleProfileDefinitionV2(profileId: string, actionType: string, schemaId: string,
  filingAuthorityIssuerId: string, activePlanIssuerId: string, messageType: FficeLifecyclePayloadV2["messageType"],
): OperationProfileDefinitionBodyV2 {
  if (!/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(profileId) ||
      !exactMatch(IDENTIFIER, filingAuthorityIssuerId) || !exactMatch(IDENTIFIER, activePlanIssuerId) ||
      filingAuthorityIssuerId === activePlanIssuerId) throw new TypeError("FF-ICE lifecycle profile identity is invalid");
  const requiredAttributes = [...ATTRIBUTE_KEYS.filter((key) => key !== "messageType"),
    "activePlanMessageIdentifier", "activePlanVersion", "messageType",
    ...(messageType === "FLIGHT_PLAN_UPDATE" ? ["operatorFlightPlanVersion"] : [])];
  return {
    artifactVersion: 2, profileId, profileVersion: "1.0.0", actionType, payloadParameter: "submissionPayload",
    requiredAttributes,
    requiredEvidenceKinds: [
      { kind: "ffice-filing-authority", trustedIssuerIds: [filingAuthorityIssuerId] },
      { kind: "ffice-active-plan", trustedIssuerIds: [activePlanIssuerId] },
    ],
    payloadSchema: { schemaId, version: "4.3.0", sha256: FIXM_TREE_SHA256 },
  };
}

export function createFficeFlightPlanUpdateProfileDefinitionV2(profileId: string,
  filingAuthorityIssuerId: string, activePlanIssuerId: string): OperationProfileDefinitionBodyV2 {
  return createFficeLifecycleProfileDefinitionV2(profileId, UPDATE_ACTION, "FIXM-FFICE-FlightPlanUpdate",
    filingAuthorityIssuerId, activePlanIssuerId, "FLIGHT_PLAN_UPDATE");
}

export function createFficeFlightPlanCancellationProfileDefinitionV2(profileId: string,
  filingAuthorityIssuerId: string, activePlanIssuerId: string): OperationProfileDefinitionBodyV2 {
  return createFficeLifecycleProfileDefinitionV2(profileId, CANCELLATION_ACTION, "FIXM-FFICE-FlightCancellation",
    filingAuthorityIssuerId, activePlanIssuerId, "FLIGHT_CANCELLATION");
}

export function hashFficeXmlPayloadV2(value: string): string {
  return sha256Hex(value);
}

/** Local intent binding only; the receiver's required payload validator must run the pinned official XSD. */
export function validateFficeFiledFlightPlanV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  if (Object.keys(body).sort().join(",") !== PAYLOAD_KEYS || body.version !== 1 ||
      body.messageType !== "FILED_FLIGHT_PLAN" || typeof body.flightId !== "string" ||
      !exactMatch(GUFI, body.flightId) || typeof body.operatorReference !== "string" ||
      !exactMatch(IDENTIFIER, body.operatorReference) || typeof body.messageIdentifier !== "string" ||
      !exactMatch(IDENTIFIER, body.messageIdentifier) || typeof body.xmlPayload !== "string" ||
      Buffer.byteLength(body.xmlPayload, "utf8") > MAX_XML_BYTES ||
      /<!\s*(?:DOCTYPE|ENTITY)/i.test(body.xmlPayload) || typeof body.xmlPayloadSha256 !== "string" ||
      !exactMatch(SHA256, body.xmlPayloadSha256) || hashFficeXmlPayloadV2(body.xmlPayload) !== body.xmlPayloadSha256) return false;
  if (!intent.evidence.some((item) => item.kind === "ffice-filing-authority" &&
      item.reference === body.operatorReference) ||
      intent.entityReference !== body.operatorReference || intent.jurisdiction !== "GLOBAL" ||
      intent.attributes.flightId !== body.flightId || intent.attributes.operatorReference !== body.operatorReference ||
      intent.attributes.messageIdentifier !== body.messageIdentifier || intent.attributes.messageType !== body.messageType ||
      input.request.action.tool !== "ffice.flightplan" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `flight-plan:${body.flightId}`) return false;
  return true;
}

const LIFECYCLE_BASE_KEYS = ["activePlanMessageIdentifier", "activePlanVersion", "flightId", "messageIdentifier",
  "messageType", "operatorReference", "version", "xmlPayload", "xmlPayloadSha256"];

function validateFficeLifecycleV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput,
  actionType: string, messageType: FficeLifecyclePayloadV2["messageType"]): boolean {
  if (profile.actionType !== actionType || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const expectedKeys = [...LIFECYCLE_BASE_KEYS,
    ...(messageType === "FLIGHT_PLAN_UPDATE" ? ["operatorFlightPlanVersion"] : [])].sort().join(",");
  if (Object.keys(body).sort().join(",") !== expectedKeys || body.version !== 1 || body.messageType !== messageType ||
      typeof body.flightId !== "string" || !exactMatch(GUFI, body.flightId) ||
      typeof body.operatorReference !== "string" || !exactMatch(IDENTIFIER, body.operatorReference) ||
      typeof body.messageIdentifier !== "string" || !exactMatch(IDENTIFIER, body.messageIdentifier) ||
      typeof body.activePlanMessageIdentifier !== "string" || !exactMatch(IDENTIFIER, body.activePlanMessageIdentifier) ||
      !Number.isSafeInteger(body.activePlanVersion) || (body.activePlanVersion as number) < 1 ||
      typeof body.xmlPayload !== "string" || Buffer.byteLength(body.xmlPayload, "utf8") < 1 ||
      Buffer.byteLength(body.xmlPayload, "utf8") > MAX_XML_BYTES ||
      Buffer.from(body.xmlPayload, "utf8").toString("utf8") !== body.xmlPayload ||
      /<!\s*(?:DOCTYPE|ENTITY)/i.test(body.xmlPayload) || typeof body.xmlPayloadSha256 !== "string" ||
      !exactMatch(SHA256, body.xmlPayloadSha256) || hashFficeXmlPayloadV2(body.xmlPayload) !== body.xmlPayloadSha256 ||
      body.messageIdentifier === body.activePlanMessageIdentifier) return false;
  const expectedSchema = messageType === "FLIGHT_PLAN_UPDATE" ? "FIXM-FFICE-FlightPlanUpdate" : "FIXM-FFICE-FlightCancellation";
  if (profile.payloadSchema?.schemaId !== expectedSchema || profile.payloadSchema.version !== "4.3.0" ||
      profile.payloadSchema.sha256 !== FIXM_TREE_SHA256) return false;
  if (messageType === "FLIGHT_PLAN_UPDATE" &&
      (!Number.isSafeInteger(body.operatorFlightPlanVersion) ||
       body.operatorFlightPlanVersion !== (body.activePlanVersion as number) + 1)) return false;
  const activePlan = intent.evidence.find((item) => item.kind === "ffice-active-plan");
  const authority = intent.evidence.find((item) => item.kind === "ffice-filing-authority");
  return !!activePlan && activePlan.reference === body.activePlanMessageIdentifier && !!authority &&
    authority.reference === body.operatorReference &&
    intent.entityReference === body.operatorReference && intent.jurisdiction === "GLOBAL" &&
    intent.attributes.flightId === body.flightId && intent.attributes.operatorReference === body.operatorReference &&
    intent.attributes.messageIdentifier === body.messageIdentifier &&
    intent.attributes.activePlanMessageIdentifier === body.activePlanMessageIdentifier &&
    intent.attributes.activePlanVersion === String(body.activePlanVersion) && intent.attributes.messageType === messageType &&
    (messageType !== "FLIGHT_PLAN_UPDATE" ||
      intent.attributes.operatorFlightPlanVersion === String(body.operatorFlightPlanVersion)) &&
    input.request.action.tool === "ffice.flightplan" &&
    input.request.action.operation === (messageType === "FLIGHT_PLAN_UPDATE" ? "update" : "cancel") &&
    input.request.action.resource === `flight-plan:${body.flightId}`;
}

export function validateFficeFlightPlanUpdateV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput): boolean {
  return validateFficeLifecycleV2(profile, payload, intent, input, UPDATE_ACTION, "FLIGHT_PLAN_UPDATE");
}

export function validateFficeFlightPlanCancellationV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput): boolean {
  return validateFficeLifecycleV2(profile, payload, intent, input, CANCELLATION_ACTION, "FLIGHT_CANCELLATION");
}
