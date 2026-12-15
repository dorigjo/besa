import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { hashRequest } from "./signing.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  OperationProfileReceiverConfigV2, SignedOperationProfileV2 } from "./operation-profile.js";
import { withOperationProfileAdmissionV2 } from "./operation-profile.js";
import type { PreExecutionRuntimeConfig } from "./pre-execution-runtime.js";

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const URN = /^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function exact(pattern: RegExp, value: unknown): value is string {
  return typeof value === "string" && pattern.exec(value)?.[0] === value;
}

function profileDefinition(profileId: string, actionType: string, requiredAttributes: string[],
  requiredEvidenceKinds: Array<{ kind: string; trustedIssuerIds: string[] }>,
  profileVersion = "1.0.0"): OperationProfileDefinitionBodyV2 {
  if (!exact(URN, profileId)) throw new TypeError("operation profile ID is invalid");
  return { artifactVersion: 2, profileId, profileVersion, actionType,
    payloadParameter: "submissionPayload", requiredAttributes, requiredEvidenceKinds };
}

export function createChedPreNotificationProfileDefinitionV2(
  profileId: string, operatorAuthorityIssuerId: string, consignmentEvidenceIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exact(ID, operatorAuthorityIssuerId) || !exact(ID, consignmentEvidenceIssuerId) ||
      operatorAuthorityIssuerId === consignmentEvidenceIssuerId) throw new TypeError("CHED evidence issuer IDs are invalid");
  return profileDefinition(profileId, "ched.notification.submit",
    ["operatorReference", "notificationReference", "consignmentReference", "consignmentDocumentDigest", "bcpReference", "chedType", "plannedArrivalAt"], [
      { kind: "ched-submission-authority", trustedIssuerIds: [operatorAuthorityIssuerId] },
      { kind: "ched-consignment-document", trustedIssuerIds: [consignmentEvidenceIssuerId] },
    ], "2.1.0");
}

export interface ChedPreNotificationPayloadV2 {
  version: 3;
  part: "I";
  chedType: "CHED-A" | "CHED-P" | "CHED-PP" | "CHED-D";
  operatorReference: string;
  notificationReference: string;
  consignmentReference: string;
  consignmentDocumentDigest: string;
  bcpReference: string;
  plannedArrivalAt: string;
  notificationPayload: {
    part: "I";
    chedType: "CHED-A" | "CHED-P" | "CHED-PP" | "CHED-D";
    operatorReference: string;
    consignmentReference: string;
    bcpReference: string;
    plannedArrivalAt: string;
    [field: string]: unknown;
  };
  notificationDigest: string;
}

export interface ChedNoticePolicyV2 {
  /** Receiver-owned versioned policy, configured from competent-authority rules or stricter controls. */
  policyVersion: string;
  rule: "EU_2019_1013_ART1_1";
  calendarId: string;
  timeZone: string;
  submissionCutoffLocalTime: string;
  workingWeekdays: number[];
  holidays: string[];
  minimumWorkingDaysBefore: number;
}

function snapshotChedNoticePolicy(value: unknown): ChedNoticePolicyV2 | null {
  if (value === undefined) return null;
  try {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return null;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    if (Object.keys(descriptors).sort().join(",") !==
        "calendarId,holidays,minimumWorkingDaysBefore,policyVersion,rule,submissionCutoffLocalTime,timeZone,workingWeekdays" ||
        Object.values(descriptors).some((descriptor) => !descriptor.enumerable || !Object.hasOwn(descriptor, "value"))) return null;
    const policyVersion = descriptors.policyVersion?.value;
    const rule = descriptors.rule?.value;
    const calendarId = descriptors.calendarId?.value;
    const timeZone = descriptors.timeZone?.value;
    const submissionCutoffLocalTime = descriptors.submissionCutoffLocalTime?.value;
    const workingWeekdays = descriptors.workingWeekdays?.value;
    const holidays = descriptors.holidays?.value;
    const minimumWorkingDaysBefore = descriptors.minimumWorkingDaysBefore?.value;
    if (!exact(/^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/u, policyVersion) ||
        rule !== "EU_2019_1013_ART1_1" || !exact(/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u, calendarId) ||
        !exact(/^[A-Za-z0-9_+./-]{1,128}$/u, timeZone) ||
        !exact(/^(?:[01]\d|2[0-3]):[0-5]\d$/u, submissionCutoffLocalTime) || !Array.isArray(workingWeekdays) ||
        workingWeekdays.length < 1 || workingWeekdays.length > 7 ||
        workingWeekdays.some((day) => !Number.isInteger(day) || day < 0 || day > 6) ||
        new Set(workingWeekdays).size !== workingWeekdays.length || !Array.isArray(holidays) || holidays.length > 5000 ||
        holidays.some((day) => !exact(/^\d{4}-\d{2}-\d{2}$/u, day) || !isValidCalendarDate(day)) ||
        new Set(holidays).size !== holidays.length || !Number.isSafeInteger(minimumWorkingDaysBefore) ||
        minimumWorkingDaysBefore < 1 || minimumWorkingDaysBefore > 10) return null;
    new Intl.DateTimeFormat("en-US", { timeZone, calendar: "gregory", numberingSystem: "latn" });
    return { policyVersion, rule, calendarId, timeZone, submissionCutoffLocalTime,
      workingWeekdays: [...workingWeekdays].sort((a, b) => a - b), holidays: [...holidays].sort(), minimumWorkingDaysBefore };
  } catch {
    return null;
  }
}

function isValidCalendarDate(value: string): boolean {
  const timestamp = Date.parse(`${value}T00:00:00.000Z`);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString().slice(0, 10) === value;
}

function localCalendarDate(value: Date, timeZone: string): string {
  const parts = new Intl.DateTimeFormat("en-US", { timeZone, calendar: "gregory", numberingSystem: "latn",
    year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(value);
  const fields = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${fields.year}-${fields.month}-${fields.day}`;
}

function localCalendarTime(value: Date, timeZone: string): string {
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone, hourCycle: "h23", hour: "2-digit", minute: "2-digit",
    second: "2-digit" })
    .formatToParts(value);
  const fields = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${fields.hour}:${fields.minute}:${fields.second}`;
}

function meetsChedWorkingDayLeadTime(now: Date, arrivalAt: Date, policy: ChedNoticePolicyV2): boolean {
  const holidays = new Set(policy.holidays);
  const workdays = new Set(policy.workingWeekdays);
  const arrivalDate = localCalendarDate(arrivalAt, policy.timeZone);
  let date = localCalendarDate(now, policy.timeZone);
  const submissionDate = date;
  const submissionIsBeforeCutoff = localCalendarTime(now, policy.timeZone) <= `${policy.submissionCutoffLocalTime}:00`;
  let counted = 0;
  for (let scanned = 0; scanned < 370 && date < arrivalDate && counted < policy.minimumWorkingDaysBefore; scanned++) {
    const day = new Date(`${date}T00:00:00.000Z`).getUTCDay();
    if (workdays.has(day) && !holidays.has(date) && (date !== submissionDate || submissionIsBeforeCutoff)) counted++;
    date = new Date(Date.parse(`${date}T00:00:00.000Z`) + 86_400_000).toISOString().slice(0, 10);
  }
  return counted >= policy.minimumWorkingDaysBefore;
}

export function validateChedPreNotificationV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput, now = new Date(),
  noticePolicy?: ChedNoticePolicyV2): boolean {
  if (profile.actionType !== "ched.notification.submit" || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const keys = "bcpReference,chedType,consignmentDocumentDigest,consignmentReference,notificationDigest,notificationPayload,notificationReference,operatorReference,part,plannedArrivalAt,version";
  let payloadDigestMatches = false;
  try { payloadDigestMatches = hashRequest(body.notificationPayload) === body.notificationDigest; } catch { /* malformed payload */ }
  const nowMs = now instanceof Date ? now.getTime() : Number.NaN;
  const arrivalAt = typeof body.plannedArrivalAt === "string" && exact(ISO_UTC, body.plannedArrivalAt)
    ? Date.parse(body.plannedArrivalAt) : Number.NaN;
  const payloadArrival = body.notificationPayload && typeof body.notificationPayload === "object" && !Array.isArray(body.notificationPayload)
    ? (body.notificationPayload as Record<string, unknown>).plannedArrivalAt : undefined;
  const normalizedPayload = body.notificationPayload && typeof body.notificationPayload === "object" && !Array.isArray(body.notificationPayload)
    ? body.notificationPayload as Record<string, unknown> : undefined;
  const pinnedNoticePolicy = snapshotChedNoticePolicy(noticePolicy);
  const noticePolicyValid = pinnedNoticePolicy !== null && Number.isFinite(nowMs) && Number.isFinite(arrivalAt) &&
    meetsChedWorkingDayLeadTime(now, new Date(arrivalAt), pinnedNoticePolicy);
  return Object.keys(body).sort().join(",") === keys && body.version === 3 && body.part === "I" &&
    ["CHED-A", "CHED-P", "CHED-PP", "CHED-D"].includes(body.chedType as string) &&
    exact(ID, body.operatorReference) && exact(ID, body.notificationReference) &&
    exact(ID, body.consignmentReference) && exact(SHA256, body.consignmentDocumentDigest) &&
    exact(ID, body.bcpReference) && exact(SHA256, body.notificationDigest) && payloadDigestMatches &&
    Number.isFinite(nowMs) && Number.isFinite(arrivalAt) && new Date(arrivalAt).toISOString() === body.plannedArrivalAt &&
    payloadArrival === body.plannedArrivalAt && normalizedPayload?.part === body.part &&
    normalizedPayload.chedType === body.chedType && normalizedPayload.operatorReference === body.operatorReference &&
    normalizedPayload.consignmentReference === body.consignmentReference && normalizedPayload.bcpReference === body.bcpReference &&
    nowMs < arrivalAt && noticePolicyValid &&
    intent.evidence.some((item) => item.kind === "ched-submission-authority" &&
      item.reference === body.operatorReference) &&
    intent.evidence.some((item) => item.kind === "ched-consignment-document" &&
      item.reference === body.consignmentReference && item.digest === body.consignmentDocumentDigest) &&
    intent.entityReference === body.operatorReference && intent.jurisdiction === "EU" &&
    intent.attributes.operatorReference === body.operatorReference &&
    intent.attributes.notificationReference === body.notificationReference &&
    intent.attributes.consignmentReference === body.consignmentReference &&
    intent.attributes.consignmentDocumentDigest === body.consignmentDocumentDigest &&
    intent.attributes.bcpReference === body.bcpReference && intent.attributes.chedType === body.chedType &&
    intent.attributes.plannedArrivalAt === body.plannedArrivalAt &&
    input.request.action.tool === "ched.notification" && input.request.action.operation === "submit" &&
    input.request.action.resource === `consignment:${body.consignmentReference}`;
}

export function createEprelPublicationProfileDefinitionV2(
  profileId: string, supplierAuthorityIssuerId: string, productEvidenceIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exact(ID, supplierAuthorityIssuerId) || !exact(ID, productEvidenceIssuerId) ||
      supplierAuthorityIssuerId === productEvidenceIssuerId) throw new TypeError("EPREL evidence issuer IDs are invalid");
  return profileDefinition(profileId, "eprel.model.register",
    ["supplierReference", "modelIdentifier", "modelVersion", "operationType", "technicalDocumentationDigest"], [
      { kind: "eprel-supplier-authority", trustedIssuerIds: [supplierAuthorityIssuerId] },
      { kind: "eprel-product-evidence", trustedIssuerIds: [productEvidenceIssuerId] },
    ], "2.0.0");
}

export interface EprelModelPublicationPayloadV2 {
  version: 1;
  operationType: "PREREGISTER_PRODUCT_MODEL" | "REGISTER_PRODUCT_MODEL" | "UPDATE_PRODUCT_MODEL" |
    "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET";
  supplierReference: string;
  modelIdentifier: string;
  modelVersion: string;
  technicalDocumentationDigest: string;
  modelPayload: unknown;
  modelPayloadDigest: string;
}

export function validateEprelModelPublicationV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput): boolean {
  if (profile.actionType !== "eprel.model.register" || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const keys = "modelIdentifier,modelPayload,modelPayloadDigest,modelVersion,operationType,supplierReference,technicalDocumentationDigest,version";
  if (Object.keys(body).sort().join(",") !== keys || body.version !== 1 ||
      !["PREREGISTER_PRODUCT_MODEL", "REGISTER_PRODUCT_MODEL", "UPDATE_PRODUCT_MODEL",
        "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET"].includes(body.operationType as string) || !exact(ID, body.supplierReference) ||
      !exact(ID, body.modelIdentifier) || !exact(ID, body.modelVersion) ||
      !exact(SHA256, body.technicalDocumentationDigest) || !exact(SHA256, body.modelPayloadDigest)) return false;
  try { if (hashRequest(body.modelPayload) !== body.modelPayloadDigest) return false; } catch { return false; }
  if (!body.modelPayload || typeof body.modelPayload !== "object" || Array.isArray(body.modelPayload)) return false;
  const model = body.modelPayload as Record<string, unknown>;
  if (model.OPERATION_TYPE !== body.operationType || !model.MODEL_VERSION || typeof model.MODEL_VERSION !== "object" ||
      Array.isArray(model.MODEL_VERSION)) return false;
  const modelVersion = model.MODEL_VERSION as Record<string, unknown>;
  if (modelVersion.MODEL_IDENTIFIER !== body.modelIdentifier) return false;
  const createsModel = body.operationType === "REGISTER_PRODUCT_MODEL" || body.operationType === "PREREGISTER_PRODUCT_MODEL";
  const registrationNumber = modelVersion.EPREL_MODEL_REGISTRATION_NUMBER;
  if (createsModel ? Object.hasOwn(modelVersion, "EPREL_MODEL_REGISTRATION_NUMBER") :
      !exact(/^[0-9]+$/u, registrationNumber)) return false;
  if (body.operationType === "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET") {
    const endDate = modelVersion.ON_MARKET_END_DATE;
    if (typeof endDate !== "string" || !/^\d{4}-\d{2}-\d{2}Z?$/u.test(endDate)) return false;
    const date = endDate.endsWith("Z") ? endDate.slice(0, -1) : endDate;
    const parsedDate = new Date(`${date}T00:00:00.000Z`);
    if (!Number.isFinite(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) return false;
  }
  const changeReason = model.REASON_FOR_CHANGE;
  const reasonComment = model.REASON_COMMENT;
  if (changeReason !== undefined && (body.operationType !== "UPDATE_PRODUCT_MODEL" ||
      !["CORRECT_TYPO", "LABEL_SCALE_RANGE_CHANGE", "CHANGE_REQUESTED_BY_MSA",
        "ADDED_INFORMATION_NO_EFFECT_ON_DECLARATION", "REQUEST_CHANGE_BY_EXTERNAL_BODY"].includes(changeReason as string))) return false;
  if (reasonComment !== undefined && (body.operationType !== "UPDATE_PRODUCT_MODEL" || typeof reasonComment !== "string" ||
      reasonComment.length === 0 || CONTROL.test(reasonComment))) return false;
  if (reasonComment !== undefined && changeReason === undefined) return false;
  if (!intent.evidence.some((item) => item.kind === "eprel-product-evidence" &&
      item.reference === body.modelIdentifier && item.digest === body.technicalDocumentationDigest)) return false;
  if (!intent.evidence.some((item) => item.kind === "eprel-supplier-authority" &&
      item.reference === body.supplierReference)) return false;
  return intent.entityReference === body.supplierReference && intent.jurisdiction === "EU" &&
    intent.attributes.supplierReference === body.supplierReference &&
    intent.attributes.modelIdentifier === body.modelIdentifier && intent.attributes.modelVersion === body.modelVersion &&
    intent.attributes.operationType === body.operationType && intent.attributes.technicalDocumentationDigest === body.technicalDocumentationDigest &&
    input.request.action.tool === "eprel.model" && input.request.action.operation === "register" &&
    input.request.action.resource === `product-model:${body.modelIdentifier}`;
}

export function createDiwassReceiptProfileDefinitionV2(
  profileId: string, facilityAuthorityIssuerId: string, movementEvidenceIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exact(ID, facilityAuthorityIssuerId) || !exact(ID, movementEvidenceIssuerId) ||
      facilityAuthorityIssuerId === movementEvidenceIssuerId) throw new TypeError("DIWASS evidence issuer IDs are invalid");
  return profileDefinition(profileId, "diwass.receipt.confirm",
    ["facilityReference", "movementDocumentReference", "receiptReference", "receivedAt", "receiptStatus"], [
      { kind: "diwass-facility-authority", trustedIssuerIds: [facilityAuthorityIssuerId] },
      { kind: "diwass-movement-document", trustedIssuerIds: [movementEvidenceIssuerId] },
      { kind: "diwass-receipt-attestation", trustedIssuerIds: [facilityAuthorityIssuerId] },
    ], "2.0.0");
}

export interface DiwassReceiptConfirmationPayloadV2 {
  version: 1;
  facilityReference: string;
  movementDocumentReference: string;
  receiptReference: string;
  receivedAt: string;
  receiptStatus: "received" | "partially-received" | "not-received";
  documentDigest: string;
  receiptAttestationDigest: string;
}

export function validateDiwassReceiptConfirmationV2(profile: SignedOperationProfileV2, payload: unknown,
  intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput, now = new Date()): boolean {
  if (profile.actionType !== "diwass.receipt.confirm" || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const keys = "documentDigest,facilityReference,movementDocumentReference,receiptAttestationDigest,receiptReference,receiptStatus,receivedAt,version";
  if (Object.keys(body).sort().join(",") !== keys || body.version !== 1 || !exact(ID, body.facilityReference) ||
      !exact(ID, body.movementDocumentReference) || !exact(ID, body.receiptReference) ||
      !exact(SHA256, body.documentDigest) || !exact(SHA256, body.receiptAttestationDigest) ||
      !["received", "partially-received", "not-received"].includes(body.receiptStatus as string) ||
      !exact(ISO_UTC, body.receivedAt) || !Number.isFinite(Date.parse(body.receivedAt)) ||
      new Date(body.receivedAt).toISOString() !== body.receivedAt || !(now instanceof Date) ||
      !Number.isFinite(now.getTime()) || Date.parse(body.receivedAt) > now.getTime() ||
      CONTROL.test(body.receiptStatus as string)) return false;
  const { receiptAttestationDigest, ...claim } = body;
  let expectedAttestationDigest: string;
  try { expectedAttestationDigest = hashRequest(claim); } catch { return false; }
  if (receiptAttestationDigest !== expectedAttestationDigest) return false;
  return intent.evidence.some((item) => item.kind === "diwass-facility-authority" &&
      item.reference === body.facilityReference) &&
    intent.evidence.some((item) => item.kind === "diwass-movement-document" &&
      item.reference === body.movementDocumentReference && item.digest === body.documentDigest) &&
    intent.evidence.some((item) => item.kind === "diwass-receipt-attestation" &&
      item.reference === body.receiptReference && item.digest === receiptAttestationDigest) &&
    intent.entityReference === body.facilityReference && intent.jurisdiction === "EU" &&
    intent.attributes.facilityReference === body.facilityReference &&
    intent.attributes.movementDocumentReference === body.movementDocumentReference &&
    intent.attributes.receiptReference === body.receiptReference && intent.attributes.receivedAt === body.receivedAt &&
    intent.attributes.receiptStatus === body.receiptStatus &&
    input.request.action.tool === "diwass.receipt" && input.request.action.operation === "confirm" &&
    input.request.action.resource === `waste-movement:${body.movementDocumentReference}`;
}

function withDomainAdmission<TResult>(runtime: PreExecutionRuntimeConfig, receiver: OperationProfileReceiverConfigV2,
  actionType: string, validator: NonNullable<OperationProfileReceiverConfigV2["validateOperation"]>,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>) {
  if (receiver.profiles.length !== 1 || receiver.profiles[0]?.profile.actionType !== actionType) {
    throw new TypeError("receiver must pin exactly the matching domain profile");
  }
  return withOperationProfileAdmissionV2(runtime, { ...receiver, validateOperation: validator }, execute);
}

export function withChedPreNotificationAdmissionV2<TResult>(runtime: PreExecutionRuntimeConfig,
  receiver: OperationProfileReceiverConfigV2, execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
  noticePolicy: ChedNoticePolicyV2) {
  const pinnedNoticePolicy = snapshotChedNoticePolicy(noticePolicy);
  if (pinnedNoticePolicy === null) throw new TypeError("CHED notice policy is invalid");
  return withDomainAdmission(runtime, receiver, "ched.notification.submit",
    (profile, payload, intent, input) => validateChedPreNotificationV2(profile, payload, intent, input,
      runtime.clock?.() ?? new Date(), pinnedNoticePolicy), execute);
}

export function withEprelModelPublicationAdmissionV2<TResult>(runtime: PreExecutionRuntimeConfig,
  receiver: OperationProfileReceiverConfigV2, execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>) {
  return withDomainAdmission(runtime, receiver, "eprel.model.register", validateEprelModelPublicationV2, execute);
}

export function withDiwassReceiptConfirmationAdmissionV2<TResult>(runtime: PreExecutionRuntimeConfig,
  receiver: OperationProfileReceiverConfigV2, execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>) {
  return withDomainAdmission(runtime, receiver, "diwass.receipt.confirm",
    (profile, payload, intent, input) => validateDiwassReceiptConfirmationV2(profile, payload, intent, input,
      runtime.clock?.() ?? new Date()), execute);
}
