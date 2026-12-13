import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createDiwassReceiptProfileDefinitionV2, validateDiwassReceiptConfirmationV2,
  createEprelPublicationProfileDefinitionV2, validateEprelModelPublicationV2,
  createChedPreNotificationProfileDefinitionV2, validateChedPreNotificationV2,
} from "../top10-domain-profiles.js";
import { createOperationProfileV2, createOperationProfileIntentV2 } from "../operation-profile.js";
import { generateKeyPair } from "../crypto.js";
import { hashRequest } from "../signing.js";
import type { PreExecutionAdmissionInput } from "../pre-execution.js";

const ISSUED = "2026-01-01T00:00:00.000Z";
const EXPIRES = "2027-01-01T00:00:00.000Z";
const issuerKey = generateKeyPair();
const digest = (value: unknown) => hashRequest(value);
function input(tool: string, operation: string, resource: string): PreExecutionAdmissionInput {
  return { request: { action: { tool, operation, resource } } } as unknown as PreExecutionAdmissionInput;
}

test("CHED binds a Part I notification to its operator, consignment, BCP and action", () => {
  const definition = createChedPreNotificationProfileDefinitionV2("urn:example.test:ched", "issuer:operator", "issuer:documents");
  assert.deepEqual(definition.requiredEvidenceKinds.map((x) => x.kind), ["ched-submission-authority", "ched-consignment-document"]);
  const profile = createOperationProfileV2(definition, "publisher:test", issuerKey, ISSUED, EXPIRES);
  const plannedArrivalAt = "2026-12-14T10:00:00.000Z";
  const notificationPayload = { part: "I" as const, chedType: "CHED-P" as const, operatorReference: "operator:test",
    consignmentReference: "CN-1", bcpReference: "bcp:DE123", synthetic: true,
    commodities: [{ code: "010121", quantity: 1 }], plannedArrivalAt };
  const consignmentDocumentDigest = "c".repeat(64);
  const payload = { version: 3 as const, part: "I" as const, chedType: "CHED-P" as const,
    operatorReference: "operator:test", notificationReference: "notification:1", consignmentReference: "CN-1",
    consignmentDocumentDigest, bcpReference: "bcp:DE123", plannedArrivalAt, notificationPayload,
    notificationDigest: digest(notificationPayload) };
  const pin = { profile, tenantId: "tenant:test", entityReference: payload.operatorReference,
    destination: "receiver:traces", jurisdiction: "EU" };
  const intent = createOperationProfileIntentV2(pin, payload, [
    { kind: "ched-submission-authority", issuerId: "issuer:operator", reference: payload.operatorReference, digest: "e".repeat(64) },
    { kind: "ched-consignment-document", issuerId: "issuer:documents", reference: payload.consignmentReference,
      digest: payload.consignmentDocumentDigest },
  ], {
    operatorReference: payload.operatorReference, notificationReference: payload.notificationReference,
    consignmentReference: payload.consignmentReference, consignmentDocumentDigest: payload.consignmentDocumentDigest,
    bcpReference: payload.bcpReference, chedType: payload.chedType,
    plannedArrivalAt: payload.plannedArrivalAt,
  });
  const receiverNoticePolicy = { policyVersion: "authority-notice-2026-01", rule: "EU_2019_1013_ART1_1" as const,
    calendarId: "bcp:DE123:calendar-2026", timeZone: "Europe/Berlin", workingWeekdays: [1, 2, 3, 4, 5],
    submissionCutoffLocalTime: "17:00", holidays: ["2026-12-14"], minimumWorkingDaysBefore: 1 };
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T16:00:00.000Z"), receiverNoticePolicy), true,
  "the configured local Friday is one working day before the holiday Monday arrival");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T16:00:01.000Z"), receiverNoticePolicy), false,
  "the submission date does not count after the receiver-configured local cutoff");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-14T08:00:00.000Z"), receiverNoticePolicy), false,
  "a same-day submission does not satisfy one working day even when arrival is later");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-12T10:00:00.000Z"), receiverNoticePolicy), false,
  "a weekend and configured holiday do not count as working days");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"),
    { ...receiverNoticePolicy, minimumWorkingDaysBefore: 0 }), false,
  "invalid receiver policy must fail closed");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"),
    { ...receiverNoticePolicy, minimumWorkingDaysBefore: 11 }), false,
  "unsafe receiver policy integer must fail closed");
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"),
    { ...receiverNoticePolicy, unexpected: true } as typeof receiverNoticePolicy), false,
  "receiver policy extensions must fail closed");
  let getterCalled = false;
  const accessorPolicy = Object.defineProperty({}, "policyVersion", {
    enumerable: true, get() { getterCalled = true; return receiverNoticePolicy.policyVersion; },
  }) as typeof receiverNoticePolicy;
  for (const [key, value] of Object.entries(receiverNoticePolicy)) {
    if (key !== "policyVersion") Object.defineProperty(accessorPolicy, key, { enumerable: true, value });
  }
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), accessorPolicy), false,
  "accessor-backed receiver policies must fail closed");
  assert.equal(getterCalled, false, "policy validation must not invoke accessors");
  assert.equal(validateChedPreNotificationV2(profile, { ...payload, version: 2 }, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false,
  "the pre-evidence-separation payload version must not be interpreted under the updated profile");
  const substitutedAuthority = { ...intent, evidence: intent.evidence.map((item) => item.kind === "ched-submission-authority"
    ? { ...item, reference: "operator:other" } : item) };
  assert.equal(validateChedPreNotificationV2(profile, payload, substitutedAuthority,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false);
  const substitutedConsignmentEvidence = { ...intent, evidence: intent.evidence.map((item) => item.kind === "ched-consignment-document"
    ? { ...item, digest: payload.notificationDigest } : item) };
  assert.notEqual(payload.consignmentDocumentDigest, payload.notificationDigest);
  assert.equal(validateChedPreNotificationV2(profile, payload, substitutedConsignmentEvidence,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false,
  "consignment evidence digest must be independently bound from notification payload digest");
  assert.equal(validateChedPreNotificationV2(profile, { ...payload, part: "II" }, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false);
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:other"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false);
  assert.equal(validateChedPreNotificationV2(profile, { ...payload, notificationPayload: { synthetic: false } }, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false);
  for (const [field, value] of [["operatorReference", "operator:other"], ["consignmentReference", "CN-2"],
    ["bcpReference", "bcp:FR001"], ["chedType", "CHED-A"], ["part", "II"]] as const) {
    const changed = { ...notificationPayload, [field]: value };
    const mutated = { ...payload, notificationPayload: changed, notificationDigest: digest(changed) };
    assert.equal(validateChedPreNotificationV2(profile, mutated, intent,
      input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-11T10:00:00.000Z"), receiverNoticePolicy), false,
    `inner ${field} mutation must be rejected even when the payload digest is recomputed`);
  }
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date(plannedArrivalAt), receiverNoticePolicy), false);
});

test("EPREL binds a supplier model operation to its exact payload and documentation digest", () => {
  const definition = createEprelPublicationProfileDefinitionV2("urn:example.test:eprel", "issuer:supplier", "issuer:product");
  const profile = createOperationProfileV2(definition, "publisher:test", issuerKey, ISSUED, EXPIRES);
  const modelPayload = { OPERATION_TYPE: "REGISTER_PRODUCT_MODEL", MODEL_VERSION: { MODEL_IDENTIFIER: "MODEL-1" } };
  const payload = { version: 1 as const, operationType: "REGISTER_PRODUCT_MODEL" as const, supplierReference: "supplier:test",
    modelIdentifier: "MODEL-1", modelVersion: "1", technicalDocumentationDigest: "b".repeat(64),
    modelPayload, modelPayloadDigest: digest(modelPayload) };
  const pin = { profile, tenantId: "tenant:test", entityReference: payload.supplierReference,
    destination: "receiver:eprel", jurisdiction: "EU" };
  const intent = createOperationProfileIntentV2(pin, payload, [
    { kind: "eprel-supplier-authority", issuerId: "issuer:supplier", reference: payload.supplierReference, digest: "e".repeat(64) },
    { kind: "eprel-product-evidence", issuerId: "issuer:product", reference: payload.modelIdentifier,
      digest: payload.technicalDocumentationDigest },
  ], {
    supplierReference: payload.supplierReference, modelIdentifier: payload.modelIdentifier,
    modelVersion: payload.modelVersion, operationType: payload.operationType,
    technicalDocumentationDigest: payload.technicalDocumentationDigest,
  });
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), true);
  const substitutedSupplierAuthority = { ...intent, evidence: intent.evidence.map((item) => item.kind === "eprel-supplier-authority"
    ? { ...item, reference: "supplier:other" } : item) };
  assert.equal(validateEprelModelPublicationV2(profile, payload, substitutedSupplierAuthority,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  assert.equal(validateEprelModelPublicationV2(profile, { ...payload, modelPayloadDigest: "c".repeat(64) }, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "register", "product-model:other")), false);
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "publish", "product-model:MODEL-1")), false);
  assert.equal(validateEprelModelPublicationV2(profile, { ...payload, operationType: "PUBLISH_PRODUCT_MODEL" }, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);

  const updateModelPayload = { OPERATION_TYPE: "UPDATE_PRODUCT_MODEL", MODEL_VERSION: {
    EPREL_MODEL_REGISTRATION_NUMBER: "123456789", MODEL_IDENTIFIER: "MODEL-1" } };
  const updatePayload = { ...payload, operationType: "UPDATE_PRODUCT_MODEL" as const,
    modelPayload: updateModelPayload, modelPayloadDigest: digest(updateModelPayload) };
  const updateIntent = createOperationProfileIntentV2(pin, updatePayload, [
    { kind: "eprel-supplier-authority", issuerId: "issuer:supplier", reference: payload.supplierReference, digest: "e".repeat(64) },
    { kind: "eprel-product-evidence", issuerId: "issuer:product", reference: payload.modelIdentifier,
      digest: payload.technicalDocumentationDigest },
  ], { supplierReference: payload.supplierReference, modelIdentifier: payload.modelIdentifier,
    modelVersion: payload.modelVersion, operationType: updatePayload.operationType,
    technicalDocumentationDigest: payload.technicalDocumentationDigest });
  assert.equal(validateEprelModelPublicationV2(profile, updatePayload, updateIntent,
    input("eprel.model", "register", "product-model:MODEL-1")), true);
  const nonNumericRegistration = { ...updatePayload, modelPayload: { ...updateModelPayload, MODEL_VERSION: {
    ...updateModelPayload.MODEL_VERSION, EPREL_MODEL_REGISTRATION_NUMBER: "EPREL-123" } } };
  nonNumericRegistration.modelPayloadDigest = digest(nonNumericRegistration.modelPayload);
  const nonNumericIntent = createOperationProfileIntentV2(pin, nonNumericRegistration, updateIntent.evidence,
    updateIntent.attributes);
  assert.equal(validateEprelModelPublicationV2(profile, nonNumericRegistration, nonNumericIntent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  const mismatchedOperation = { ...updatePayload, modelPayload: { ...updateModelPayload, OPERATION_TYPE: "REGISTER_PRODUCT_MODEL" } };
  mismatchedOperation.modelPayloadDigest = digest(mismatchedOperation.modelPayload);
  const mismatchedIntent = createOperationProfileIntentV2(pin, mismatchedOperation, updateIntent.evidence,
    updateIntent.attributes);
  assert.equal(validateEprelModelPublicationV2(profile, mismatchedOperation, mismatchedIntent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  const createWithRegistrationNumber = { ...payload, modelPayload: { ...modelPayload, MODEL_VERSION: {
    MODEL_IDENTIFIER: "MODEL-1", EPREL_MODEL_REGISTRATION_NUMBER: "123456789" } } };
  createWithRegistrationNumber.modelPayloadDigest = digest(createWithRegistrationNumber.modelPayload);
  assert.equal(validateEprelModelPublicationV2(profile, createWithRegistrationNumber, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  const endDateModelPayload = { OPERATION_TYPE: "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET", MODEL_VERSION: {
    EPREL_MODEL_REGISTRATION_NUMBER: "123456789", MODEL_IDENTIFIER: "MODEL-1", ON_MARKET_END_DATE: "2026-12-01Z" } };
  const endDatePayload = { ...payload, operationType: "DECLARE_END_DATE_OF_PLACEMENT_ON_MARKET" as const,
    modelPayload: endDateModelPayload, modelPayloadDigest: digest(endDateModelPayload) };
  const endDateIntent = createOperationProfileIntentV2(pin, endDatePayload, updateIntent.evidence, {
    ...updateIntent.attributes, operationType: endDatePayload.operationType });
  assert.equal(validateEprelModelPublicationV2(profile, endDatePayload, endDateIntent,
    input("eprel.model", "register", "product-model:MODEL-1")), true);
  const invalidDatePayload = { ...endDatePayload, modelPayload: { ...endDateModelPayload,
    MODEL_VERSION: { ...endDateModelPayload.MODEL_VERSION, ON_MARKET_END_DATE: "2026-02-30" } } };
  invalidDatePayload.modelPayloadDigest = digest(invalidDatePayload.modelPayload);
  const invalidDateIntent = createOperationProfileIntentV2(pin, invalidDatePayload, updateIntent.evidence, endDateIntent.attributes);
  assert.equal(validateEprelModelPublicationV2(profile, invalidDatePayload, invalidDateIntent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
});

test("DIWASS receipt confirmation binds facility authority and movement evidence references", () => {
  const definition = createDiwassReceiptProfileDefinitionV2("urn:example.test:diwass", "issuer:facility", "issuer:movement");
  assert.deepEqual(definition.requiredEvidenceKinds.map((x) => x.kind), ["diwass-facility-authority", "diwass-movement-document",
    "diwass-receipt-attestation"]);
  const profile = createOperationProfileV2(definition, "publisher:test", issuerKey, ISSUED, EXPIRES);
  const receiptClaim = { version: 1 as const, facilityReference: "facility:test", movementDocumentReference: "movement:123",
    receiptReference: "receipt:1", receivedAt: "2026-12-12T10:30:00.000Z", receiptStatus: "received" as const,
    documentDigest: "d".repeat(64) };
  const payload = { ...receiptClaim, receiptAttestationDigest: digest(receiptClaim) };
  const pin = { profile, tenantId: "tenant:test", entityReference: payload.facilityReference,
    destination: "receiver:diwass", jurisdiction: "EU" };
  const intent = createOperationProfileIntentV2(pin, payload, [
    { kind: "diwass-facility-authority", issuerId: "issuer:facility", reference: payload.facilityReference, digest: "e".repeat(64) },
    { kind: "diwass-movement-document", issuerId: "issuer:movement", reference: payload.movementDocumentReference,
      digest: payload.documentDigest },
    { kind: "diwass-receipt-attestation", issuerId: "issuer:facility", reference: payload.receiptReference,
      digest: payload.receiptAttestationDigest },
  ], {
    facilityReference: payload.facilityReference, movementDocumentReference: payload.movementDocumentReference,
    receiptReference: payload.receiptReference, receivedAt: payload.receivedAt, receiptStatus: payload.receiptStatus,
  });
  assert.equal(validateDiwassReceiptConfirmationV2(profile, payload, intent,
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T11:00:00.000Z")), true);
  const substitutedFacilityAuthority = { ...intent, evidence: intent.evidence.map((entry) => entry.kind === "diwass-facility-authority"
    ? { ...entry, reference: "facility:other" } : entry) };
  assert.equal(validateDiwassReceiptConfirmationV2(profile, payload, substitutedFacilityAuthority,
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T11:00:00.000Z")), false);
  assert.equal(validateDiwassReceiptConfirmationV2(profile, { ...payload, receivedAt: "2026-12-12" }, intent,
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T11:00:00.000Z")), false);
  assert.equal(validateDiwassReceiptConfirmationV2(profile, payload, intent,
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T10:29:59.999Z")), false);
  assert.equal(validateDiwassReceiptConfirmationV2(profile, payload, intent,
    input("diwass.receipt", "confirm", "waste-movement:other")), false);
  assert.equal(validateDiwassReceiptConfirmationV2(profile, { ...payload, receiptStatus: "not-received" }, intent,
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T11:00:00.000Z")), false);
  assert.equal(validateDiwassReceiptConfirmationV2(profile, payload, { ...intent, evidence: intent.evidence.map((entry) =>
    entry.kind === "diwass-receipt-attestation" ? { ...entry, digest: "f".repeat(64) } : entry) },
    input("diwass.receipt", "confirm", "waste-movement:movement:123"), new Date("2026-12-12T11:00:00.000Z")), false);
});
