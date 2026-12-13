import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { REGULATORY_SUBMISSION_PROFILES_V2, validateReceiverSubmissionProfilesV2, validateRegulatoryPolicyBundleV2,
  validateRegulatorySubmissionV2 } from "../sdk.js";
import { evaluateFdaPriorNoticeTimingV2 } from "../regulatory-submission-rules.js";

const profileIds = Object.keys(REGULATORY_SUBMISSION_PROFILES_V2) as Array<keyof typeof REGULATORY_SUBMISSION_PROFILES_V2>;

function submission(profileId: keyof typeof REGULATORY_SUBMISSION_PROFILES_V2) {
  const profile = REGULATORY_SUBMISSION_PROFILES_V2[profileId];
  const entityReference = profileId === "INTRASTAT_DE" ? "1234567890123456" :
    profileId === "DORA_ROI" ? "BESA0000000000000054" : profileId === "NCTS_P6_IE" ? "holder:synthetic" : "entity:synthetic";
  const reportingPeriod = profile.requiredAttributes.includes("reportingPeriod") ? "2026" : null;
  const formats = ("attributeFormats" in profile ? profile.attributeFormats : {}) as Record<string, string>;
  const payloadValidation = profileId === "NCTS_P6_IE" ? { kind: "schema" as const, pin: {
    schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C",
    version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083",
  } } : undefined;
  return {
    version: 2 as const,
    profileId,
    schemaVersion: "v1",
    actionType: profileId === "EU_EMIR" ? "emir.report.submit" : profileId === "NCTS_P6_IE" ? "ncts.transit.submit" :
      profileId === "DORA_ROI" ? "dora.roi.submit" :
        profileId === "DORA_INCIDENT" ? "dora.incident.report.submit" :
          profileId === "CRA" ? "cra.report.submit" :
            profileId === "CARF_DAC8" ? "carf.report.submit" :
              profileId === "ICS2_MARITIME" ? "ics2.ens.submit" :
              profileId === "FDA_PRIOR_NOTICE" ? "fda.prior-notice.submit" : "report.submit",
    entityReference,
    destination: "authority:synthetic",
    reportingPeriod,
    payloadDigest: "a".repeat(64),
    authorizationReference: "authorization:synthetic",
    evidenceReferences: ["evidence:synthetic"],
    ...(payloadValidation ? { payloadValidation } : {}),
    attributes: Object.fromEntries(profile.requiredAttributes.map((name) => [name,
      name === profile.entityAttribute ? entityReference : name === "reportingPeriod" ? reportingPeriod :
        name === "jurisdiction" && profileId === "DORA_ROI" ? "EU" :
        name === "jurisdiction" && profileId === "NCTS_P6_IE" ? "IE" :
        formats[name] === "sha256" ? "a".repeat(64) :
          formats[name] === "dora-incident-submission-type" ? "initial notification" :
          formats[name] === "iso3166-alpha2" ? "DE" :
          formats[name] === "utc-iso8601"
              ? name === "arrivalAt" ? "2027-01-15T12:00:00.000Z" : "2027-01-15T11:00:00.000Z" :
                formats[name] === "fda-arrival-mode" ? "AIR" :
                  formats[name] === "fda-submission-method" ? "ACE" :
                    profileId === "INTRASTAT_DE" && name === "flow" ? "A" : `reference:${name}`])),
  };
}

test("all additional regulatory submission envelopes validate strictly", () => {
  assert.equal(profileIds.length, 14);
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
    if (id === "FDA_PRIOR_NOTICE") {
      assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: {
        ...value.attributes, arrivalMode: "INTERNATIONAL_MAIL", shipmentSentAt: "2027-01-15T11:00:00.000Z",
      } }), true);
      assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: {
        ...value.attributes, arrivalMode: "INTERNATIONAL_MAIL",
      } }), false);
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
          attributes: { ...value.attributes, [name]: formats[name] === "bounded-text" ? "\u0000" : "invalid-format" } }),
        false, `${id}.${name}`);
      }
    }
  }
});

test("ICS2 maritime profile pins only the official Release 3 F10 contract and sender", () => {
  const pin = { schemaId: "ICS2_MARITIME_IE3F10_V3_XSD", version: "V3",
    sha256: "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef" };
  const base = { ICS2_MARITIME: { entityReference: "eori:de:synthetic", destination: "audience:ics2",
    jurisdiction: "EU", payloadParameter: "submissionPayload", schemaVersions: ["v1"],
    actionTypes: ["ics2.ens.submit"], officialPayloadSchema: pin,
    technicalSenderBinding: { principalId: "principal:itsp", senderReference: "party:synthetic" } } };
  assert.equal(validateReceiverSubmissionProfilesV2(base, { profiles: [{ framework: "ICS2_MARITIME", jurisdiction: "EU" }] }), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ ICS2_MARITIME: { ...base.ICS2_MARITIME,
    actionTypes: ["ics2.ens.amend"] } }, { profiles: [{ framework: "ICS2_MARITIME", jurisdiction: "EU" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ ICS2_MARITIME: { ...base.ICS2_MARITIME,
    officialPayloadSchema: { ...pin, version: "V2" } } }, { profiles: [{ framework: "ICS2_MARITIME", jurisdiction: "EU" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ ICS2_MARITIME: { ...base.ICS2_MARITIME,
    technicalSenderBinding: { principalId: "principal:itsp", senderReference: "party:substituted" } } },
  { profiles: [{ framework: "ICS2_MARITIME", jurisdiction: "EU" }] }), true,
  "receiver may configure its sender reference, but submitted bindings must match that exact configuration");
  const envelope = submission("ICS2_MARITIME");
  assert.equal(validateRegulatorySubmissionV2({ ...envelope, actionType: "ics2.ens.submit" }), true);
  assert.equal(validateRegulatorySubmissionV2({ ...envelope, actionType: "ics2.ens.amend" }), false);
});

test("NCTS P6 submission envelope requires the receiver-pinned Irish schema and holder identity", () => {
  const value = submission("NCTS_P6_IE");
  const pin = { schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C", version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083" };
  assert.equal(validateRegulatorySubmissionV2({ ...value, payloadValidation: { kind: "schema", pin } }), true);
  assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: { ...value.attributes, jurisdiction: "GB" },
    payloadValidation: { kind: "schema", pin } }), false);
  assert.equal(validateRegulatorySubmissionV2({ ...value, actionType: "ncts.transit.amend",
    payloadValidation: { kind: "schema", pin } }), false);
  assert.equal(validateRegulatorySubmissionV2({ ...value, payloadValidation: { kind: "schema", pin: { ...pin, sha256: "0".repeat(64) } } }), false);
  const { payloadValidation: _payloadValidation, ...envelopeOnly } = value;
  assert.equal(validateRegulatorySubmissionV2(envelopeOnly), false, "NCTS P6 cannot use an envelope-only fallback");
  const receiver = { NCTS_P6_IE: { entityReference: "holder:synthetic", destination: "https://ncts.example.test/ie",
    payloadParameter: "submissionPayload", jurisdiction: "IE", schemaVersions: ["v1"],
    actionTypes: ["ncts.transit.submit"], officialPayloadSchema: pin } };
  const policy = { profiles: [{ framework: "NCTS_P6_IE", jurisdiction: "IE" }] };
  assert.equal(validateReceiverSubmissionProfilesV2(receiver, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ NCTS_P6_IE: { ...receiver.NCTS_P6_IE, jurisdiction: "EU" } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ NCTS_P6_IE: { ...receiver.NCTS_P6_IE,
    officialPayloadSchema: { ...pin, version: "P5" } } }, policy), false);
  const lifecyclePins = {
    "ncts.transit.amend": { schemaId: "NCTS_P6_DDNTA_6_4_1_CC013C", version: pin.version,
      sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" },
    "ncts.transit.invalidate": { schemaId: "NCTS_P6_DDNTA_6_4_1_CC014C", version: pin.version,
      sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" },
  };
  const amend = { ...value, actionType: "ncts.transit.amend", attributes: {
    jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "holder:synthetic",
    declarantReference: "holder:synthetic", departureOfficeReference: "IE3KMA8M",
    destinationOfficeReference: "IE3KMB8M", guaranteeReference: "GUARANTEE-001" },
  payloadValidation: { kind: "schema" as const, pin: lifecyclePins["ncts.transit.amend"] } };
  assert.equal(validateRegulatorySubmissionV2(amend), true);
  assert.equal(validateRegulatorySubmissionV2({ ...amend, payloadValidation: { kind: "schema", pin } }), false,
    "an IE015 pin cannot be downgraded into an amendment contract");
  const invalidate = { ...value, actionType: "ncts.transit.invalidate", attributes: {
    jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "holder:synthetic",
    departureOfficeReference: "IE3KMA8M" },
  payloadValidation: { kind: "schema" as const, pin: lifecyclePins["ncts.transit.invalidate"] } };
  assert.equal(validateRegulatorySubmissionV2(invalidate), true);
  const actionScoped = { ...receiver.NCTS_P6_IE, actionTypes: ["ncts.transit.amend", "ncts.transit.invalidate"],
    officialPayloadSchemas: lifecyclePins };
  delete (actionScoped as { officialPayloadSchema?: unknown }).officialPayloadSchema;
  assert.equal(validateReceiverSubmissionProfilesV2({ NCTS_P6_IE: actionScoped }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ NCTS_P6_IE: { ...actionScoped,
    officialPayloadSchemas: { ...lifecyclePins, "ncts.transit.amend": lifecyclePins["ncts.transit.invalidate"] } } }, policy), false,
    "CC014C cannot substitute for CC013C");
  assert.equal(validateReceiverSubmissionProfilesV2({ NCTS_P6_IE: { ...actionScoped,
    actionTypes: ["ncts.transit.amend", "ncts.transit.invalidate", "ncts.transit.submit"] } }, policy), false,
    "every enabled NCTS action must have an exact pin");
});

test("NCTS P6 receiver profiles compose with source-mapped regulatory policy", () => {
  const controlId = "EU-UCC-952-2013-ART89-233";
  const policy = { version: 2, policyId: "ncts-p6-receiver", effectiveFrom: "2026-03-24T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "ncts-p6-ie", framework: "NCTS_P6_IE", jurisdiction: "IE",
      entityCategory: "holder-of-transit-procedure", controlIds: [controlId] }], rules: [] };
  const pin = { schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C", version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083" };
  const receiver = { NCTS_P6_IE: { entityReference: "holder:synthetic", destination: "https://ncts.example.test/ie",
    payloadParameter: "submissionPayload", jurisdiction: "IE", schemaVersions: ["v1"],
    actionTypes: ["ncts.transit.submit"], officialPayloadSchema: pin } };
  assert.equal(validateRegulatoryPolicyBundleV2(policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2(receiver, policy), true);
  assert.equal(validateRegulatoryPolicyBundleV2({ ...policy, profiles: [{ ...policy.profiles[0],
    controlIds: ["EU-UCC-952-2013-ART127"] }] }), false, "a different framework's control cannot be substituted");
  assert.equal(validateReceiverSubmissionProfilesV2(receiver, { ...policy,
    profiles: [{ ...policy.profiles[0], jurisdiction: "EU" }] }), false,
  "the receiver's Irish national profile must not be silently generalized to EU");
});

test("DORA incident envelopes bind the Annex II submission type and reclassification explanation", () => {
  const value = submission("DORA_INCIDENT");
  assert.equal(validateRegulatorySubmissionV2(value), true);
  assert.equal(validateRegulatorySubmissionV2({ ...value, actionType: "dora.roi.submit" }), false);
  assert.equal(validateRegulatorySubmissionV2({ ...value, attributes: {
    ...value.attributes, submissionType: "unrecognized report",
  } }), false);
  const reclassification = { ...value, attributes: {
    ...value.attributes, submissionType: "major incident reclassified as non-major",
  } };
  assert.equal(validateRegulatorySubmissionV2(reclassification), false);
  assert.equal(validateRegulatorySubmissionV2({ ...reclassification, attributes: {
    ...reclassification.attributes, otherInformation: "Synthetic reason: the classification threshold was not met.",
  } }), true);
  assert.equal(validateRegulatorySubmissionV2({ ...reclassification, attributes: {
    ...reclassification.attributes, otherInformation: " \t ",
  } }), false);
});

test("FDA prior-notice timing follows transport and filing-method windows without asserting receipt", () => {
  const at = new Date("2026-12-11T12:00:00.000Z");
  const attrs = { submissionMethod: "ACE", arrivalMode: "AIR", arrivalAt: "2026-12-11T16:00:00.000Z" };
  assert.deepEqual(evaluateFdaPriorNoticeTimingV2(attrs, at),
    { valid: true, reasonCode: "FDA_PRIOR_NOTICE_TIMING_WINDOW_OPEN" });
  assert.equal(evaluateFdaPriorNoticeTimingV2({ ...attrs, arrivalAt: "2026-12-11T15:59:59.999Z" }, at).reasonCode,
    "FDA_PRIOR_NOTICE_MINIMUM_NOTICE_NOT_MET");
  assert.equal(evaluateFdaPriorNoticeTimingV2({ ...attrs, submissionMethod: "PNSI",
    arrivalAt: "2026-12-27T12:00:00.000Z" }, at).reasonCode,
  "FDA_PRIOR_NOTICE_MAXIMUM_LOOKAHEAD_EXCEEDED");
  assert.equal(evaluateFdaPriorNoticeTimingV2({ ...attrs, arrivalMode: "WATER",
    arrivalAt: "2026-12-11T19:59:59.999Z" }, at).reasonCode,
  "FDA_PRIOR_NOTICE_MINIMUM_NOTICE_NOT_MET");
  assert.deepEqual(evaluateFdaPriorNoticeTimingV2({ submissionMethod: "PNSI", arrivalMode: "INTERNATIONAL_MAIL",
    arrivalAt: "2026-12-20T12:00:00.000Z", shipmentSentAt: "2026-12-12T12:00:00.000Z" }, at),
  { valid: true, reasonCode: "FDA_PRIOR_NOTICE_MAIL_SUBMISSION_WINDOW_OPEN" });
  assert.equal(evaluateFdaPriorNoticeTimingV2({ submissionMethod: "PNSI", arrivalMode: "INTERNATIONAL_MAIL",
    arrivalAt: "2026-12-20T12:00:00.000Z", shipmentSentAt: "2026-12-10T12:00:00.000Z" }, at).valid, false);
  assert.equal(evaluateFdaPriorNoticeTimingV2({ ...attrs, submissionMethod: "CALLER_ASSERTED" }, at).valid, false);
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

test("TypeScript accepts exactly the frozen receiver validator pins", () => {
  const vectors = JSON.parse(readFileSync("conformance/regulatory-submissions-v2.json", "utf8")) as {
    payloadValidationPins: Array<{ profileId: keyof typeof REGULATORY_SUBMISSION_PROFILES_V2;
      kind: "schema" | "contract"; pin: Record<string, string> }>;
  };
  for (const entry of vectors.payloadValidationPins) {
    const schemaActions: Record<string, string> = {
      EUDR_DDS_V4_ACCEPTANCE: "eudr.dds.submit", EUDR_DDS_V4_PRODUCTION: "eudr.dds.submit",
      EUDR_SD_V4_ACCEPTANCE: "eudr.sd.submit", EUDR_SD_V4_PRODUCTION: "eudr.sd.submit",
      ICS2_AIR_IE3F20_XSD: "ics2.ens.submit", ICS2_MARITIME_IE3F10_V3_XSD: "ics2.ens.submit",
      DAC7_SK_DPI_OECD_V1_0: "dac7.submit",
      UPU_M33_ITMATT_V1_6_STRICT: "postal.itmatt.exchange",
      INTRASTAT_DE_INSTAT_XML_6_2: "intrastat.report.submit",
      NCTS_P6_DDNTA_6_4_1_CC015C: "ncts.transit.submit",
      NCTS_P6_DDNTA_6_4_1_CC013C: "ncts.transit.amend",
      NCTS_P6_DDNTA_6_4_1_CC014C: "ncts.transit.invalidate",
      EU_EMIR_ART9_INCOMING_DATTAR_1_1_0: "emir.report.submit",
      EU_EMIR_ART7B_AAR_CSV_2026_04: "emir.aar.submit",
      EBA_DORA_ROI_XBRLCSV_4_0: "dora.roi.submit",
    };
    const aar = entry.pin.schemaId === "EU_EMIR_ART7B_AAR_CSV_2026_04";
    const dora = entry.pin.schemaId === "EBA_DORA_ROI_XBRLCSV_4_0";
    const reportingLei = "BESA0000000000000054";
    const candidate = { ...submission(entry.profileId),
      actionType: schemaActions[entry.pin.schemaId] ?? "report.submit",
      ...(dora ? { entityReference: reportingLei, reportingPeriod: "2026",
        attributes: { reportingEntityReference: reportingLei, jurisdiction: "EU",
          reportingPeriod: "2026", reportDigest: "a".repeat(64) } } : {}),
      ...(aar ? { entityReference: reportingLei, reportingPeriod: "2026-07",
        attributes: { reportingCounterpartyReference: reportingLei, reportingDate: "2026-07-31" } } : {}),
      ...(entry.pin.schemaId === "NCTS_P6_DDNTA_6_4_1_CC013C" ? { attributes: {
        jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "holder:synthetic",
        declarantReference: "holder:synthetic", departureOfficeReference: "IE3KMA8M",
        destinationOfficeReference: "IE3KMB8M", guaranteeReference: "GUARANTEE-001" } } : {}),
      ...(entry.pin.schemaId === "NCTS_P6_DDNTA_6_4_1_CC014C" ? { attributes: {
        jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "holder:synthetic",
        departureOfficeReference: "IE3KMA8M" } } : {}),
      payloadValidation: { kind: entry.kind, pin: entry.pin } };
    assert.equal(validateRegulatorySubmissionV2(candidate), true, entry.pin.schemaId ?? entry.pin.contractId);
    const mutated = structuredClone(candidate);
    const pin = mutated.payloadValidation.pin as Record<string, string>;
    if ("sha256" in pin) pin.sha256 = "f".repeat(64);
    assert.equal(validateRegulatorySubmissionV2(mutated), false, "changed receiver pin must be rejected");
  }
  const known = vectors.payloadValidationPins[0];
  assert.ok(known);
  const unsupported = { ...submission(known.profileId), payloadValidation: {
    kind: known.kind, pin: { ...known.pin, schemaId: "unknown-schema", contractId: "unknown-contract" },
  } };
  assert.equal(validateRegulatorySubmissionV2(unsupported), false);
});

test("EMIR submission pin is receiver-owned, EU-scoped, action-bound, and not a validator result", () => {
  const pin = { schemaId: "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0", version: "1.1.0",
    sha256: "cdff94d4b4de8dc5b6981190c2130622b68a77c26cda0bf813fd4c1f2fd06a7a" };
  const policy = { profiles: [{ framework: "EU_EMIR", jurisdiction: "EU" }] };
  const receiver = { EU_EMIR: { entityReference: "counterparty:synthetic", destination: "https://tr.example.test",
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["emir.report.submit"], officialPayloadSchema: pin } };
  assert.equal(validateReceiverSubmissionProfilesV2(receiver, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...receiver.EU_EMIR, jurisdiction: "US" } },
    { profiles: [{ framework: "EU_EMIR", jurisdiction: "US" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...receiver.EU_EMIR,
    actionTypes: ["emir.report.cancel"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...receiver.EU_EMIR,
    officialPayloadSchema: { ...pin, sha256: "0".repeat(64) } } }, policy), false);

  const value = { ...submission("EU_EMIR"), actionType: "emir.report.submit",
    payloadValidation: { kind: "schema", pin } };
  assert.equal(validateRegulatorySubmissionV2(value), true);
  assert.equal(validateRegulatorySubmissionV2({ ...value, actionType: "emir.report.correct" }), false);

  const aarPin = { schemaId: "EU_EMIR_ART7B_AAR_CSV_2026_04", version: "2026-04",
    sha256: "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319" } as const;
  const aarLei = "BESA0000000000000054";
  const actionScoped = { EU_EMIR: { entityReference: aarLei, destination: "https://nca.example.test/emir",
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["emir.report.submit", "emir.aar.submit"], officialPayloadSchemas: {
      "emir.report.submit": pin, "emir.aar.submit": aarPin,
    }, representativenessRequired: true } };
  assert.equal(validateReceiverSubmissionProfilesV2(actionScoped, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...actionScoped.EU_EMIR,
    actionTypes: ["emir.aar.submit"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...actionScoped.EU_EMIR,
    officialPayloadSchemas: { ...actionScoped.EU_EMIR.officialPayloadSchemas, "emir.aar.submit": pin } } }, policy), false);
  const aarSubmission = { ...submission("EU_EMIR"), actionType: "emir.aar.submit", entityReference: aarLei,
    reportingPeriod: "2026-07", attributes: { reportingCounterpartyReference: aarLei, reportingDate: "2026-07-31" },
    payloadValidation: { kind: "schema" as const, pin: aarPin } };
  assert.equal(validateRegulatorySubmissionV2(aarSubmission), true);
  assert.equal(validateRegulatorySubmissionV2({ ...aarSubmission,
    attributes: { ...aarSubmission.attributes, reportingDate: "2026-06-30" } }), false);
  assert.equal(validateRegulatorySubmissionV2({ ...aarSubmission,
    payloadValidation: { kind: "schema", pin } }), false);
});
