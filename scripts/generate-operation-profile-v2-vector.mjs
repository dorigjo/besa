import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { addTrustAnchor, createOperationProfileIntentV2, createOperationProfileV2, emptyTrustStore } from "../dist/sdk.js";

const output = new URL("../conformance/operation-profile-v2.json", import.meta.url);
const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
const seed = Buffer.from("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60", "hex");
const privateObject = createPrivateKey({ key: Buffer.concat([prefix, seed]), type: "pkcs8", format: "der" });
const pair = { privateKeyDer: privateObject.export({ type: "pkcs8", format: "der" }).toString("base64"),
  publicKeyDer: createPublicKey(privateObject).export({ type: "spki", format: "der" }).toString("base64") };
const issuedAt = "2026-12-01T12:00:00.000Z";
const expiresAt = "2027-12-01T12:00:00.000Z";
const profile = createOperationProfileV2({
  artifactVersion: 2,
  profileId: "urn:example.org:besa:profile:invoice-payment",
  profileVersion: "1.0.0",
  actionType: "invoice.payment.submit",
  payloadParameter: "submissionPayload",
  requiredAttributes: ["paymentReference"],
  requiredEvidenceKinds: [{ kind: "authorization-reference", trustedIssuerIds: ["issuer:synthetic"] }],
  payloadSchema: { schemaId: "example.invoice.v1", version: "1.0", sha256: "b".repeat(64) },
}, "profile-publisher:synthetic", pair, issuedAt, expiresAt);
const pin = { profile, tenantId: "tenant:fixture", entityReference: "entity:merchant",
  destination: "receiver:payments", jurisdiction: "EU" };
const payload = { paymentReference: "payment:fixture-01", amountMinor: 1250, currency: "EUR" };
const evidence = [{ kind: "authorization-reference", issuerId: "issuer:synthetic",
  reference: "authorization:fixture-01", digest: "a".repeat(64) }];
const intent = createOperationProfileIntentV2(pin, payload, evidence, { paymentReference: "payment:fixture-01" });
const trustStore = addTrustAnchor(emptyTrustStore(), pair.publicKeyDer, "2026-11-01T00:00:00.000Z");
const vector = { format: "besa-operation-profile-v2", verificationTime: "2026-12-02T00:00:00.000Z",
  profile, profileDigest: intent.profileDigest, receiverPin: { tenantId: pin.tenantId,
    entityReference: pin.entityReference, destination: pin.destination, jurisdiction: pin.jurisdiction,
    receiverConfigDigest: intent.receiverConfigDigest }, trustStore, intent, payload,
  expected: { profileSignatureValid: true, receiverPinValid: true, legalApplicabilityVerified: false,
    externalEvidenceTruthVerified: false, externalExecutionVerified: false } };
const text = `${JSON.stringify(vector, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(output, "utf8") !== text) throw new Error("Operation profile V2 vector is stale");
} else writeFileSync(output, text, "utf8");
console.log("Operation profile V2 vector reproducible");
