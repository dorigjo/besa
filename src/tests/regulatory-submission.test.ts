import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { REGULATORY_SUBMISSION_PROFILES_V2, validateRegulatorySubmissionV2 } from "../sdk.js";

const profileIds = Object.keys(REGULATORY_SUBMISSION_PROFILES_V2) as Array<keyof typeof REGULATORY_SUBMISSION_PROFILES_V2>;

function submission(profileId: keyof typeof REGULATORY_SUBMISSION_PROFILES_V2) {
  const profile = REGULATORY_SUBMISSION_PROFILES_V2[profileId];
  const entityReference = "entity:synthetic";
  const reportingPeriod = profile.requiredAttributes.includes("reportingPeriod") ? "2026" : null;
  const formats = ("attributeFormats" in profile ? profile.attributeFormats : {}) as Record<string, string>;
  return {
    version: 2 as const,
    profileId,
    schemaVersion: "v1",
    actionType: "report.submit",
    entityReference,
    destination: "authority:synthetic",
    reportingPeriod,
    payloadDigest: "a".repeat(64),
    authorizationReference: "authorization:synthetic",
    evidenceReferences: ["evidence:synthetic"],
    attributes: Object.fromEntries(profile.requiredAttributes.map((name) => [name,
      name === profile.entityAttribute ? entityReference : name === "reportingPeriod" ? reportingPeriod :
        formats[name] === "sha256" ? "a".repeat(64) :
          formats[name] === "iso3166-alpha2" ? "DE" :
            formats[name] === "utc-iso8601"
              ? "2026-10-10T12:00:00.000Z" : `reference:${name}`])),
  };
}

test("all ten additional regulatory submission envelopes validate strictly", () => {
  assert.equal(profileIds.length, 10);
  for (const id of profileIds) {
    assert.equal(Object.isFrozen(REGULATORY_SUBMISSION_PROFILES_V2[id]), true, `${id} profile must be immutable`);
    assert.equal(Object.isFrozen(REGULATORY_SUBMISSION_PROFILES_V2[id].requiredAttributes), true,
      `${id} attributes must be immutable`);
    if ("optionalAttributes" in REGULATORY_SUBMISSION_PROFILES_V2[id]) {
      assert.equal(Object.isFrozen(REGULATORY_SUBMISSION_PROFILES_V2[id].optionalAttributes), true,
        `${id} optional attributes must be immutable`);
    }
    const value = submission(id);
    assert.equal(validateRegulatorySubmissionV2(value), true, id);
    if (id === "EUDR") {
      assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: {
        ...value.attributes, operatorAccessIdentifier: "operator-access:synthetic",
      } }), true, "EUDR may carry the optional multi-operator API context");
    }
    assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: { ...value.attributes, extra: "x" } }), false, id);
    assert.equal(validateRegulatorySubmissionV2({ ...value, payloadDigest: "not-a-digest" }), false, id);
    assert.equal(validateRegulatorySubmissionV2({ ...value, schemaVersion: "latest" }), false, id);
    assert.equal(validateRegulatorySubmissionV2({ ...value, evidenceReferences: [] }), false, id);
    assert.equal(validateRegulatorySubmissionV2({ ...value, entityReference: "entity:substituted" }), false, id);
    if (value.reportingPeriod !== null) {
      assert.equal(validateRegulatorySubmissionV2({ ...value, reportingPeriod: "2025" }), false, id);
    }
    if ("attributeFormats" in REGULATORY_SUBMISSION_PROFILES_V2[id]) {
      const formats = REGULATORY_SUBMISSION_PROFILES_V2[id].attributeFormats as Record<string, string>;
      for (const name of Object.keys(formats)) {
        assert.equal(validateRegulatorySubmissionV2({ ...value,
          attributes: { ...value.attributes, [name]: "invalid-format" } }), false, `${id}.${name}`);
      }
    }
  }
});
test("TypeScript profile attributes match the frozen cross-language registry", () => {
  const vectors = JSON.parse(readFileSync("conformance/regulatory-submissions-v2.json", "utf8")) as {
    cases: Array<{ profileId: string; entityAttribute: string; jurisdictionAttribute: string | null;
      payloadParameter: string; requiredAttributes: string[]; optionalAttributes?: string[];
      attributeFormats?: Record<string, string> }>;
  };
  assert.deepEqual(vectors.cases.map((entry) => [entry.profileId, entry.entityAttribute,
    entry.jurisdictionAttribute, entry.payloadParameter, entry.requiredAttributes,
    entry.optionalAttributes ?? [], entry.attributeFormats ?? {}]),
  profileIds.map((profileId) => [profileId,
    REGULATORY_SUBMISSION_PROFILES_V2[profileId].entityAttribute,
    REGULATORY_SUBMISSION_PROFILES_V2[profileId].jurisdictionAttribute,
    "submissionPayload",
    [...REGULATORY_SUBMISSION_PROFILES_V2[profileId].requiredAttributes],
    "optionalAttributes" in REGULATORY_SUBMISSION_PROFILES_V2[profileId]
      ? [...(REGULATORY_SUBMISSION_PROFILES_V2[profileId].optionalAttributes as readonly string[])] : [],
    "attributeFormats" in REGULATORY_SUBMISSION_PROFILES_V2[profileId]
      ? REGULATORY_SUBMISSION_PROFILES_V2[profileId].attributeFormats ?? {} : {}]));
});
