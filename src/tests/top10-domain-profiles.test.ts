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
  const plannedArrivalAt = "2026-12-13T10:00:00.000Z";
  const notificationPayload = { synthetic: true, commodities: [{ code: "010121", quantity: 1 }], plannedArrivalAt };
  const payload = { version: 1 as const, part: "I" as const, chedType: "CHED-P" as const,
    operatorReference: "operator:test", notificationReference: "notification:1", consignmentReference: "CN-1",
    bcpReference: "bcp:DE123", plannedArrivalAt, notificationPayload, notificationDigest: digest(notificationPayload) };
  const pin = { profile, tenantId: "tenant:test", entityReference: payload.operatorReference,
    destination: "receiver:traces", jurisdiction: "EU" };
  const intent = createOperationProfileIntentV2(pin, payload, [
    { kind: "ched-submission-authority", issuerId: "issuer:operator", reference: "authority:1", digest: "e".repeat(64) },
    { kind: "ched-consignment-document", issuerId: "issuer:documents", reference: payload.consignmentReference,
      digest: payload.notificationDigest },
  ], {
    operatorReference: payload.operatorReference, notificationReference: payload.notificationReference,
    consignmentReference: payload.consignmentReference, bcpReference: payload.bcpReference, chedType: payload.chedType,
    plannedArrivalAt: payload.plannedArrivalAt,
  });
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-12T10:00:00.000Z")), true);
  assert.equal(validateChedPreNotificationV2(profile, { ...payload, part: "II" }, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-12T10:00:00.000Z")), false);
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:other"), new Date("2026-12-12T10:00:00.000Z")), false);
  assert.equal(validateChedPreNotificationV2(profile, { ...payload, notificationPayload: { synthetic: false } }, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date("2026-12-12T10:00:00.000Z")), false);
  assert.equal(validateChedPreNotificationV2(profile, payload, intent,
    input("ched.notification", "submit", "consignment:CN-1"), new Date(plannedArrivalAt)), false);
});

test("EPREL binds a supplier model operation to its exact payload and documentation digest", () => {
  const definition = createEprelPublicationProfileDefinitionV2("urn:example.test:eprel", "issuer:supplier", "issuer:product");
  const profile = createOperationProfileV2(definition, "publisher:test", issuerKey, ISSUED, EXPIRES);
  const modelPayload = { synthetic: true, energyClass: "A" };
  const payload = { version: 1 as const, operationType: "REGISTER_PRODUCT_MODEL" as const, supplierReference: "supplier:test",
    modelIdentifier: "MODEL-1", modelVersion: "1", technicalDocumentationDigest: "b".repeat(64),
    modelPayload, modelPayloadDigest: digest(modelPayload) };
  const pin = { profile, tenantId: "tenant:test", entityReference: payload.supplierReference,
    destination: "receiver:eprel", jurisdiction: "EU" };
  const intent = createOperationProfileIntentV2(pin, payload, [
    { kind: "eprel-supplier-authority", issuerId: "issuer:supplier", reference: "authority:1", digest: "e".repeat(64) },
    { kind: "eprel-product-evidence", issuerId: "issuer:product", reference: payload.modelIdentifier,
      digest: payload.technicalDocumentationDigest },
  ], {
    supplierReference: payload.supplierReference, modelIdentifier: payload.modelIdentifier,
    modelVersion: payload.modelVersion, operationType: payload.operationType,
    technicalDocumentationDigest: payload.technicalDocumentationDigest,
  });
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), true);
  assert.equal(validateEprelModelPublicationV2(profile, { ...payload, modelPayloadDigest: "c".repeat(64) }, intent,
    input("eprel.model", "register", "product-model:MODEL-1")), false);
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "register", "product-model:other")), false);
  assert.equal(validateEprelModelPublicationV2(profile, payload, intent,
    input("eprel.model", "publish", "product-model:MODEL-1")), false);
  assert.equal(validateEprelModelPublicationV2(profile, { ...payload, operationType: "PUBLISH_PRODUCT_MODEL" }, intent,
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
    { kind: "diwass-facility-authority", issuerId: "issuer:facility", reference: "authority:1", digest: "e".repeat(64) },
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
