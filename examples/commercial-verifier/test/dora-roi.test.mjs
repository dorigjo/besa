import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { hashRequest, validateReceiverSubmissionProfilesV2 } from "@dorigjo/besa";
import { validateOfficialRegulatoryPayload } from "../src/official-schema.mjs";
import { verifyTenantRegulatorySubmissionBinding } from "../src/engine.mjs";

const pin = { schemaId: "EBA_DORA_ROI_XBRLCSV_4_0", version: "4.0.0.0",
  sha256: "fc84e496bc46e1b679ef4c2584ea7440dfc74bdaa5f5ed86b68d82fe2700288a" };
const at = new Date("2026-12-11T00:00:00.000Z");
const fixture = (name) => fileURLToPath(new URL(`../../../conformance/fixtures/dora-roi/${name}`, import.meta.url));
const validSamplePath = process.env.BESA_DORA_SAMPLE_PATH ?? fixture("positive.zip");
const invalidSamplePath = process.env.BESA_DORA_INVALID_SAMPLE_PATH ?? fixture("negative.zip");
const enabled = process.env.BESA_DORA_ARELLE_PYTHON && process.env.BESA_DORA_SCHEMA_ROOT;

test("DORA RoI official schema pin is receiver-bound and rejects unsupported variants", async () => {
  const profile = { entityReference: "BESA0000000000000054", destination: "https://receiver.example.test/dora",
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v2"],
    actionTypes: ["dora.roi.submit"], officialPayloadSchema: pin };
  const policy = { profiles: [{ framework: "DORA", jurisdiction: "EU" }] };
  assert.equal(validateReceiverSubmissionProfilesV2({ DORA_ROI: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ DORA_ROI: { ...profile,
    officialPayloadSchema: { ...pin, sha256: "0".repeat(64) } } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ DORA_ROI: { ...profile, jurisdiction: "US" } }, policy), false);
  assert.equal((await validateOfficialRegulatoryPayload(pin, "not-a-dora-archive", at,
    "dora.roi.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "BESA_DORA_ROI_ZIP_V1:AA==", at,
    "dora.roi.amend")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "BESA_DORA_ROI_ZIP_V1:AA==",
    new Date("2025-03-30T23:59:59.999Z"), "dora.roi.submit")).reasonCode,
  "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "BESA_DORA_ROI_ZIP_V1:AA==",
    new Date("2025-03-31T00:00:00Z"), "dora.roi.submit")).reasonCode,
  enabled ? "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE");
});

test("EBA DORA RoI full taxonomy validation gates exact submission admission", { skip: !enabled }, async () => {
  const validBytes = await readFile(validSamplePath);
  const invalidBytes = await readFile(invalidSamplePath);
  const validPayload = `BESA_DORA_ROI_ZIP_V1:${validBytes.toString("base64")}`;
  const invalidPayload = `BESA_DORA_ROI_ZIP_V1:${invalidBytes.toString("base64")}`;
  const profile = { entityReference: "BESA0000000000000054", destination: "https://receiver.example.test/dora",
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v2"],
    actionTypes: ["dora.roi.submit"], officialPayloadSchema: pin };
  const regulatory = { policy: { profiles: [{ framework: "DORA", jurisdiction: "EU" }] },
    submissionProfiles: { DORA_ROI: profile } };
  const makeInput = (payload) => ({ request: {
    action: { principalId: "principal:synthetic-dora", agentId: "agent:synthetic-dora",
      tool: "dora", operation: "roi.submit" }, audience: profile.destination,
    parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: {
      version: 2, profileId: "DORA_ROI", schemaVersion: "v2", actionType: "dora.roi.submit",
      entityReference: profile.entityReference, destination: profile.destination,
      reportingPeriod: "2025", payloadDigest: hashRequest(payload), authorizationReference: "auth:synthetic-dora",
      evidenceReferences: ["evidence:synthetic-dora"],
      payloadValidation: { kind: "schema", pin },
      attributes: { reportingEntityReference: profile.entityReference, jurisdiction: "EU",
        reportingPeriod: "2025", reportDigest: "a".repeat(64) },
    } },
  } });
  const valid = await verifyTenantRegulatorySubmissionBinding(makeInput(validPayload), regulatory, profile.destination, at);
  assert.deepEqual({ valid: valid.valid, reasonCode: valid.reasonCode },
    { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" });
  const rejected = await verifyTenantRegulatorySubmissionBinding(makeInput(invalidPayload), regulatory,
    profile.destination, at);
  assert.equal(rejected.valid, false);
  assert.equal(rejected.reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
});
