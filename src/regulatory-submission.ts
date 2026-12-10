import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { BesaAdmissionError } from "./pre-execution-runtime.js";
import { hashRequest } from "./signing.js";
import {
  withRegulatoryPreExecutionAdmission,
  type RegulatoryPreExecutionConfig,
  type RegulatoryPreExecutionInput,
} from "./regulatory-runtime.js";

const PROFILE_DEFINITIONS_V2 = {
  CRA: Object.freeze({ source: "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", instrument: "EU 2024/2847",
    provision: "Articles 13-16", appliesFrom: "Article 14 from 2026-09-11; most provisions from 2027-12-11",
    framework: "CRA",
    entityAttribute: "manufacturerReference", jurisdictionAttribute: null,
    requiredAttributes: ["manufacturerReference", "productReference", "incidentOrChangeReference", "reportingStage"] }),
  CARF_DAC8: Object.freeze({ source: "https://eur-lex.europa.eu/eli/dir/2023/2226/oj", instrument: "EU 2023/2226",
    provision: "Articles 8ad-8ae; Annex VI", appliesFrom: "2026-01-01",
    framework: "CARF_DAC8",
    entityAttribute: "reportingEntityReference", jurisdictionAttribute: "jurisdiction",
    attributeFormats: { reportDigest: "sha256" },
    requiredAttributes: ["reportingEntityReference", "jurisdiction", "reportingPeriod", "reportDigest"] }),
  EU_EMIR: Object.freeze({ source: "https://www.esma.europa.eu/data-reporting/emir-reporting", instrument: "EU EMIR REFIT",
    provision: "Reporting RTS/ITS; ESMA schemas and validation rules", appliesFrom: "2024-04-29",
    framework: "EU_EMIR",
    entityAttribute: "reportingCounterpartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["reportingCounterpartyReference", "tradeRepositoryReference", "transactionReference", "lifecycleEvent"] }),
  ICS2_AIR: Object.freeze({ source: "https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en", instrument: "Union Customs Code / ICS2",
    provision: "Entry Summary Declaration; air pre-loading filing", appliesFrom: "operator and filing-model dependent",
    framework: "ICS2_AIR",
    entityAttribute: "filingPartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["filingPartyReference", "technicalSenderReference", "shipmentReference", "airWaybillReference", "filingStage"] }),
  EUDR: Object.freeze({ source: "https://environment.ec.europa.eu/topics/forests/eu-deforestation-regulation-eudr_en", instrument: "EU 2023/1115 as amended",
    provision: "Articles 4, 9-12, 31, 38(2)-(3); Delegated Regulation (EU) 2026/2102 Annex I", appliesFrom: "2026-12-30 (large/medium and micro/small covered by EUTR); 2027-06-30 (other qualifying micro/small); 2027-12-30 (products added by EU 2026/2102)",
    framework: "EUDR",
    entityAttribute: "operatorReference", jurisdictionAttribute: null,
    attributeFormats: { geolocationEvidenceDigest: "sha256" },
    optionalAttributes: ["operatorAccessIdentifier"],
    requiredAttributes: ["operatorReference", "productClassification", "dueDiligenceStatementReference", "geolocationEvidenceDigest"] }),
  CPSC: Object.freeze({ source: "https://www.cpsc.gov/Business--Manufacturing/Business-Education/Business-Guidance/Certificates", instrument: "US CPSA section 14; 16 CFR Parts 1107, 1109, 1110",
    provision: "Certificate and eFiling requirements", appliesFrom: "2026-07-08; FTZ entries 2027-01-08",
    framework: "CPSC",
    entityAttribute: "responsiblePartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["responsiblePartyReference", "productReference", "certificateReference", "testingEvidenceReference"] }),
  DAC7: Object.freeze({ source: "https://taxation-customs.ec.europa.eu/taxation/tax-transparency-cooperation/administrative-co-operation-and-mutual-assistance/dac7_en", instrument: "EU 2021/514",
    provision: "Directive 2011/16/EU as amended; Annex V", appliesFrom: "2023-01-01",
    framework: "DAC7",
    entityAttribute: "platformOperatorReference", jurisdictionAttribute: "submissionJurisdiction",
    attributeFormats: { sellerDataDigest: "sha256" },
    requiredAttributes: ["platformOperatorReference", "reportingPeriod", "sellerDataDigest", "submissionJurisdiction"] }),
  INTRASTAT_DE: Object.freeze({ source: "https://www.gesetze-im-internet.de/ahstatg/BJNR175110021.html", instrument: "EU Intrastat framework; German AHStatG",
    provision: "AHStatG section 6; national reporting rules", appliesFrom: "period- and threshold-dependent",
    framework: "INTRASTAT_DE",
    entityAttribute: "reportingEntityReference", jurisdictionAttribute: "country",
    attributeFormats: { country: "iso3166-alpha2" },
    requiredAttributes: ["reportingEntityReference", "country", "flow", "commodityCode", "reportingPeriod"] }),
  FDA_PRIOR_NOTICE: Object.freeze({ source: "https://www.fda.gov/industry/fda-import-process/prior-notice-imported-foods", instrument: "21 CFR Part 1 Subpart I",
    provision: "21 CFR 1.276-1.285", appliesFrom: "shipment- and transport-specific",
    framework: "FDA_PRIOR_NOTICE",
    entityAttribute: "submitterReference", jurisdictionAttribute: null,
    attributeFormats: { arrivalAt: "utc-iso8601" },
    requiredAttributes: ["submitterReference", "shipmentReference", "arrivalMode", "arrivalAt"] }),
  POSTAL_CUSTOMS: Object.freeze({ source: "https://www.upu.int/en/Postal-Solutions/Technical-Solutions/Products/CDS---Customs-Declaration-System", instrument: "UPU EDI / destination customs rules",
    provision: "ITMATT and applicable EAD requirements", appliesFrom: "destination- and operator-specific",
    framework: "POSTAL_CUSTOMS",
    entityAttribute: "postalOperatorReference", jurisdictionAttribute: "destinationCountry",
    attributeFormats: { destinationCountry: "iso3166-alpha2", declarationDigest: "sha256" },
    requiredAttributes: ["postalOperatorReference", "itemReference", "destinationCountry", "messageType", "declarationDigest"] }),
} as const;

for (const profile of Object.values(PROFILE_DEFINITIONS_V2)) {
  Object.freeze(profile.requiredAttributes);
  if ("optionalAttributes" in profile) Object.freeze(profile.optionalAttributes);
}
export const REGULATORY_SUBMISSION_PROFILES_V2 = Object.freeze(PROFILE_DEFINITIONS_V2);

export type RegulatorySubmissionProfileIdV2 = keyof typeof REGULATORY_SUBMISSION_PROFILES_V2;

export interface RegulatorySubmissionV2 {
  version: 2;
  profileId: RegulatorySubmissionProfileIdV2;
  schemaVersion: string;
  actionType: string;
  entityReference: string;
  destination: string;
  reportingPeriod: string | null;
  payloadDigest: string;
  authorizationReference: string;
  evidenceReferences: string[];
  attributes: Record<string, string>;
}

export type RegulatorySubmissionAttributeFormatV2 = "sha256" | "iso3166-alpha2" | "utc-iso8601";

export interface ReceiverSubmissionProfileV2 {
  entityReference: string;
  destination: string;
  payloadParameter: string;
  jurisdiction: string;
  schemaVersions: string[];
  actionTypes: string[];
  /** ICS2 receiver-owned mapping; does not itself attest EORI registration or legal filing authority. */
  technicalSenderBinding?: { senderReference: string; principalId: string };
  /** EUDR V4 BodyIdentity mapping; does not attest EUDR scope or operator authority. */
  operatorAccessBinding?: { operatorAccessIdentifier: string; principalId: string };
}

export function validateReceiverSubmissionProfilesV2(value: unknown, policy?: { profiles?: readonly { framework: string; jurisdiction: string }[] }): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const entries = Object.entries(value);
  const id = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
  return entries.length > 0 && entries.length <= Object.keys(REGULATORY_SUBMISSION_PROFILES_V2).length &&
    entries.every(([profileId, candidate]) => {
      if (!KNOWN_PROFILES.has(profileId) || !candidate || typeof candidate !== "object" || Array.isArray(candidate)) return false;
      const profile = candidate as Record<string, unknown>;
      const baseKeys = ["actionTypes", "destination", "entityReference", "jurisdiction", "payloadParameter", "schemaVersions"];
      const bindingKey = profileId === "ICS2_AIR" ? "technicalSenderBinding" :
        profileId === "EUDR" ? "operatorAccessBinding" : undefined;
      const keys = bindingKey && Object.hasOwn(profile, bindingKey) ? [...baseKeys, bindingKey] : baseKeys;
      if (Object.keys(profile).sort().join(",") !== keys.sort().join(",") ||
          ![profile.entityReference, profile.destination, profile.payloadParameter, profile.jurisdiction].every((item) =>
            typeof item === "string" && id.test(item)) || profile.payloadParameter === "besaRegulatorySubmissionV2" ||
          !Array.isArray(profile.schemaVersions) || profile.schemaVersions.length < 1 ||
          profile.schemaVersions.some((version) => typeof version !== "string" || !/^v[1-9][0-9]{0,2}$/.test(version)) ||
          new Set(profile.schemaVersions).size !== profile.schemaVersions.length ||
          !Array.isArray(profile.actionTypes) || profile.actionTypes.length < 1 ||
          profile.actionTypes.some((action) => typeof action !== "string" || !id.test(action)) ||
          new Set(profile.actionTypes).size !== profile.actionTypes.length) return false;
      if (profileId === "ICS2_AIR") {
        const binding = profile.technicalSenderBinding as Record<string, unknown> | undefined;
        if (!binding || typeof binding !== "object" || Array.isArray(binding) ||
            Object.keys(binding).sort().join(",") !== "principalId,senderReference" ||
            ![binding.senderReference, binding.principalId].every((item) => typeof item === "string" && id.test(item))) return false;
      } else if (Object.hasOwn(profile, "technicalSenderBinding")) return false;
      if (profileId === "EUDR") {
        const binding = profile.operatorAccessBinding as Record<string, unknown> | undefined;
        if (binding !== undefined && (!binding || typeof binding !== "object" || Array.isArray(binding) ||
            Object.keys(binding).sort().join(",") !== "operatorAccessIdentifier,principalId" ||
            ![binding.operatorAccessIdentifier, binding.principalId].every((item) => typeof item === "string" && id.test(item)))) return false;
      } else if (Object.hasOwn(profile, "operatorAccessBinding")) return false;
      const definition = REGULATORY_SUBMISSION_PROFILES_V2[profileId as RegulatorySubmissionProfileIdV2];
      return !policy || policy.profiles?.some((item) => item.framework === definition.framework &&
        item.jurisdiction === profile.jurisdiction) === true;
    });
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const PERIOD = /^(?:\d{4}|\d{4}-Q[1-4]|\d{4}-(?:0[1-9]|1[0-2]))$/;
const KNOWN_PROFILES = new Set(Object.keys(REGULATORY_SUBMISSION_PROFILES_V2));

export function validateRegulatorySubmissionV2(value: unknown): value is RegulatorySubmissionV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  if (Object.keys(item).sort().join(",") !== ["actionType", "attributes", "authorizationReference", "destination",
      "entityReference", "evidenceReferences", "payloadDigest", "profileId", "reportingPeriod", "schemaVersion", "version"].sort().join(",") ||
      item.version !== 2 || typeof item.profileId !== "string" || !KNOWN_PROFILES.has(item.profileId) ||
      typeof item.schemaVersion !== "string" || !/^v[1-9][0-9]{0,2}$/.test(item.schemaVersion) ||
      typeof item.actionType !== "string" || !ID.test(item.actionType) ||
      typeof item.entityReference !== "string" || !ID.test(item.entityReference) ||
      typeof item.destination !== "string" || !ID.test(item.destination) ||
      typeof item.authorizationReference !== "string" || !ID.test(item.authorizationReference) ||
      typeof item.payloadDigest !== "string" || !DIGEST.test(item.payloadDigest) ||
      !(item.reportingPeriod === null || (typeof item.reportingPeriod === "string" && PERIOD.test(item.reportingPeriod))) ||
      !Array.isArray(item.evidenceReferences) || item.evidenceReferences.length < 1 || item.evidenceReferences.length > 32 ||
      item.evidenceReferences.some((x) => typeof x !== "string" || !ID.test(x)) ||
      new Set(item.evidenceReferences).size !== item.evidenceReferences.length ||
      !item.attributes || typeof item.attributes !== "object" || Array.isArray(item.attributes)) return false;
  const profile = REGULATORY_SUBMISSION_PROFILES_V2[item.profileId as RegulatorySubmissionProfileIdV2];
  const attributes = item.attributes as Record<string, unknown>;
  const required = [...profile.requiredAttributes];
  const optional = "optionalAttributes" in profile ? profile.optionalAttributes : [];
  const actual = Object.keys(attributes).sort().join(",");
  if (actual !== required.sort().join(",") &&
      actual !== [...profile.requiredAttributes, ...optional].sort().join(",")) return false;
  if (attributes[profile.entityAttribute] !== item.entityReference ||
      (profile.requiredAttributes.includes("reportingPeriod") &&
        (typeof item.reportingPeriod !== "string" || attributes.reportingPeriod !== item.reportingPeriod))) return false;
  if (!profile.requiredAttributes.every((key) => typeof attributes[key] === "string" && ID.test(attributes[key] as string))) return false;
  const attributeFormats = "attributeFormats" in profile ? profile.attributeFormats : undefined;
  for (const [key, format] of Object.entries(attributeFormats ?? {})) {
    const value = attributes[key];
    if (typeof value !== "string") return false;
    if (format === "sha256" && !DIGEST.test(value)) return false;
    if (format === "iso3166-alpha2" && !/^[A-Z]{2}$/.test(value)) return false;
    if (format === "utc-iso8601" && (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) ||
        !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value)) return false;
  }
  return true;
}

/** Validate the receiver-owned profile envelope before existing exact-action authorization and execution. */
export function withRegulatorySubmissionAdmission<TResult>(
  config: RegulatoryPreExecutionConfig,
  receiverProfiles: Partial<Record<RegulatorySubmissionProfileIdV2, ReceiverSubmissionProfileV2>>,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
): (input: RegulatoryPreExecutionInput) => ReturnType<ReturnType<typeof withRegulatoryPreExecutionAdmission>> {
  if (!validateReceiverSubmissionProfilesV2(receiverProfiles)) {
    throw new TypeError("receiver submission profile configuration is invalid");
  }
  const pinnedProfiles = structuredClone(receiverProfiles);
  const admitted = withRegulatoryPreExecutionAdmission(config, execute);
  return async (input) => {
    const submission = input?.request?.parameters?.besaRegulatorySubmissionV2;
    if (!validateRegulatorySubmissionV2(submission)) throw new BesaAdmissionError("REGULATORY_SUBMISSION_SCHEMA_INVALID");
    const pinned = pinnedProfiles[submission.profileId];
    const profile = REGULATORY_SUBMISSION_PROFILES_V2[submission.profileId];
    const action = input?.request?.action;
    const audience = input?.request?.audience;
    if (!pinned || submission.entityReference !== pinned.entityReference || submission.destination !== pinned.destination ||
        !pinned.schemaVersions.includes(submission.schemaVersion) || !pinned.actionTypes.includes(submission.actionType) ||
        (profile.jurisdictionAttribute !== null && submission.attributes[profile.jurisdictionAttribute] !== pinned.jurisdiction)) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED");
    }
    if (!action || typeof action !== "object" || typeof action.principalId !== "string" ||
        audience !== submission.destination ||
        submission.actionType !== `${action.tool}.${action.operation}`) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_BINDING_INVALID");
    }
    if (submission.profileId === "ICS2_AIR" &&
        (action.principalId !== pinned.technicalSenderBinding?.principalId ||
          submission.attributes.technicalSenderReference !== pinned.technicalSenderBinding?.senderReference)) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");
    }
    if (submission.profileId === "EUDR" &&
        ((pinned.operatorAccessBinding &&
          (action.principalId !== pinned.operatorAccessBinding.principalId ||
            submission.attributes.operatorAccessIdentifier !== pinned.operatorAccessBinding.operatorAccessIdentifier)) ||
          (submission.attributes.operatorAccessIdentifier !== undefined && !pinned.operatorAccessBinding))) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
    }
    const activeProfiles = config.regulatoryPolicy?.profiles.filter((item) => item.framework === profile.framework) ?? [];
    if (!activeProfiles.some((item) => item.jurisdiction === pinned.jurisdiction)) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED");
    }
    let payloadDigest: string;
    try {
      const parameters = input.request.parameters as Record<string, unknown>;
      if (!Object.hasOwn(parameters, pinned.payloadParameter)) {
        throw new Error("payload parameter missing");
      }
      payloadDigest = hashRequest(parameters[pinned.payloadParameter]);
    } catch {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_PAYLOAD_INVALID");
    }
    if (payloadDigest !== submission.payloadDigest) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH");
    }
    if (submission.evidenceReferences.length === 0 ||
        (submission.reportingPeriod !== null && submission.attributes.reportingPeriod !== undefined &&
          submission.reportingPeriod !== submission.attributes.reportingPeriod)) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_BINDING_INVALID");
    }
    // The full envelope is already inside the canonical request and action digest. Reaching the
    // underlying runtime additionally enforces receiver policy, trust, approval and replay.
    if (profile.requiredAttributes.length === 0) throw new BesaAdmissionError("REGULATORY_PROFILE_UNSUPPORTED");
    return admitted(input);
  };
}
