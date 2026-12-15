import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { BesaAdmissionError } from "./pre-execution-runtime.js";
import { hashRequest } from "./signing.js";
import { evaluateFdaPriorNoticeTimingV2 } from "./regulatory-submission-rules.js";
import {
  withRegulatoryPreExecutionAdmission,
  type RegulatoryPreExecutionConfig,
  type RegulatoryPreExecutionInput,
} from "./regulatory-runtime.js";

const PROFILE_DEFINITIONS_V2 = {
  DORA_ROI: Object.freeze({ source: "https://eur-lex.europa.eu/eli/reg_impl/2024/2956/oj", instrument: "EU 2024/2956",
    provision: "DORA Article 28(3), standard Register of Information templates",
    appliesFrom: "Implementing Regulation (EU) 2024/2956 from 2025-01-17; EBA RoI reporting module 4.0 effective 2025-03-31 (published 2024-12-19)",
    framework: "DORA", entityAttribute: "reportingEntityReference", jurisdictionAttribute: "jurisdiction",
    attributeFormats: { reportDigest: "sha256" },
    requiredAttributes: ["reportingEntityReference", "jurisdiction", "reportingPeriod", "reportDigest"] }),
  DORA_INCIDENT: Object.freeze({ source: "https://eur-lex.europa.eu/eli/reg_impl/2025/302/oj",
    instrument: "EU 2025/302 and EU 2025/301",
    provision: "DORA Article 19(4); 2025/302 Annexes I-II; 2025/301 reporting stages",
    framework: "DORA", entityAttribute: "reportingEntityReference", jurisdictionAttribute: "jurisdiction",
    attributeFormats: { jurisdiction: "iso3166-alpha2", submissionType: "dora-incident-submission-type",
      reportDigest: "sha256", otherInformation: "bounded-text" },
    optionalAttributes: ["otherInformation"],
    requiredAttributes: ["reportingEntityReference", "jurisdiction", "incidentReference", "submissionType", "reportDigest"],
    actionRequirements: { "dora.incident.report.submit": ["reportingEntityReference", "jurisdiction",
      "incidentReference", "submissionType", "reportDigest"] } }),
  CRA: Object.freeze({ source: "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", instrument: "EU 2024/2847",
    provision: "Articles 13-16", appliesFrom: "Article 14 from 2026-09-11; most provisions from 2027-12-11",
    framework: "CRA",
    entityAttribute: "manufacturerReference", jurisdictionAttribute: null,
    requiredAttributes: ["manufacturerReference", "productReference", "incidentOrChangeReference", "reportingStage"],
    actionRequirements: { "cra.report.submit": ["manufacturerReference", "productReference", "incidentOrChangeReference", "reportingStage"] } }),
  CARF_DAC8: Object.freeze({ source: "https://eur-lex.europa.eu/eli/dir/2023/2226/oj", instrument: "EU 2023/2226",
    provision: "Articles 8ad-8ae; Annex VI", appliesFrom: "2026-01-01",
    framework: "CARF_DAC8",
    entityAttribute: "reportingEntityReference", jurisdictionAttribute: "jurisdiction",
    attributeFormats: { reportDigest: "sha256" },
    requiredAttributes: ["reportingEntityReference", "jurisdiction", "reportingPeriod", "reportDigest"],
    actionRequirements: {
      "carf.report.submit": ["reportingEntityReference", "jurisdiction", "reportingPeriod", "reportDigest"],
      "tax-report.submit.submit": ["reportingEntityReference", "jurisdiction", "reportingPeriod", "reportDigest"],
    } }),
  EU_EMIR: Object.freeze({ source: "https://www.esma.europa.eu/data-reporting/emir-reporting", instrument: "EU EMIR REFIT",
    provision: "Reporting RTS/ITS; ESMA schemas and validation rules", appliesFrom: "2024-04-29",
    framework: "EU_EMIR",
    entityAttribute: "reportingCounterpartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["reportingCounterpartyReference", "tradeRepositoryReference", "transactionReference", "lifecycleEvent"],
    actionRequirements: { "emir.aar.submit": ["reportingCounterpartyReference", "reportingDate"] } }),
  ICS2_AIR: Object.freeze({ source: "https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en", instrument: "Union Customs Code / ICS2",
    provision: "Entry Summary Declaration; air pre-loading filing", appliesFrom: "operator and filing-model dependent",
    framework: "ICS2_AIR",
    entityAttribute: "filingPartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["filingPartyReference", "technicalSenderReference", "shipmentReference", "airWaybillReference", "filingStage"] }),
  ICS2_MARITIME: Object.freeze({ source: "https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en", instrument: "Union Customs Code / ICS2 Release 3",
    provision: "Maritime Entry Summary Declaration filing; filing model and filing-party responsibility are operator-dependent",
    appliesFrom: "V3 message contract available from 2025-05-06; confirm local filing model and national rollout",
    framework: "ICS2_MARITIME", entityAttribute: "filingPartyReference", jurisdictionAttribute: null,
    requiredAttributes: ["filingPartyReference", "technicalSenderReference", "shipmentReference", "transportDocumentReference", "filingStage"] }),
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
    requiredAttributes: ["responsiblePartyReference", "productReference", "certificateReference", "testingEvidenceReference"],
    actionRequirements: {
      "cpsc.certificate.efile": ["responsiblePartyReference", "productReference", "certificateReference", "testingEvidenceReference"],
      "cpsc.certificate.submit": ["responsiblePartyReference", "productReference", "certificateReference", "testingEvidenceReference"],
    } }),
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
  NCTS_P6_IE: Object.freeze({ source: "https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software",
    instrument: "Union Customs Code (EU) 952/2013; shared NCTS-P6 DDNTA 6.4.1-v1.00",
    provision: "IE-configured CC015C submission, CC013C declaration amendment, and CC014C invalidation-request contracts over shared DDNTA schemas; national adaptations, lifecycle eligibility, guarantee coverage, and customs acceptance are not established",
    appliesFrom: "Irish Revenue DDNTA 6.4.1 system update 2026-03-24",
    framework: "NCTS_P6_IE", entityAttribute: "holderReference", jurisdictionAttribute: "jurisdiction",
    requiredAttributes: ["jurisdiction", "declarationReference", "holderReference", "declarantReference",
      "departureOfficeReference", "destinationOfficeReference", "guaranteeReference"],
    actionRequirements: { "ncts.transit.submit": ["jurisdiction", "declarationReference", "holderReference", "declarantReference",
      "departureOfficeReference", "destinationOfficeReference", "guaranteeReference"],
      "ncts.transit.amend": ["jurisdiction", "declarationReference", "holderReference", "declarantReference",
        "departureOfficeReference", "destinationOfficeReference", "guaranteeReference"],
      "ncts.transit.invalidate": ["jurisdiction", "declarationReference", "holderReference", "departureOfficeReference"] } }),
  FDA_PRIOR_NOTICE: Object.freeze({ source: "https://www.fda.gov/industry/fda-import-process/prior-notice-imported-foods", instrument: "21 CFR Part 1 Subpart I",
    provision: "21 CFR 1.276-1.285", appliesFrom: "shipment- and transport-specific",
    framework: "FDA_PRIOR_NOTICE",
    entityAttribute: "submitterReference", jurisdictionAttribute: null,
    optionalAttributes: ["shipmentSentAt"],
    attributeFormats: { arrivalAt: "utc-iso8601", shipmentSentAt: "utc-iso8601",
      arrivalMode: "fda-arrival-mode", submissionMethod: "fda-submission-method" },
    requiredAttributes: ["submitterReference", "shipmentReference", "submissionMethod", "arrivalMode", "arrivalAt"],
    actionRequirements: { "fda.prior-notice.submit": ["submitterReference", "shipmentReference", "submissionMethod", "arrivalMode", "arrivalAt"] } }),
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
  if ("actionRequirements" in profile) {
    for (const required of Object.values(profile.actionRequirements)) Object.freeze(required);
    Object.freeze(profile.actionRequirements);
  }
}
export const REGULATORY_SUBMISSION_PROFILES_V2 = Object.freeze(PROFILE_DEFINITIONS_V2);

export type RegulatorySubmissionProfileIdV2 = keyof typeof REGULATORY_SUBMISSION_PROFILES_V2;

const REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2 = Object.freeze({
  EBA_DORA_ROI_XBRLCSV_4_0: Object.freeze({
    schemaId: "EBA_DORA_ROI_XBRLCSV_4_0",
    version: "4.0.0.0",
    sha256: "fc84e496bc46e1b679ef4c2584ea7440dfc74bdaa5f5ed86b68d82fe2700288a",
    source: "https://eba.europa.eu/risk-and-data-analysis/reporting/reporting-frameworks/reporting-framework-40",
    actionType: "dora.roi.submit",
    availableFrom: "2024-12-19",
    effectiveFrom: "2025-03-31",
  }),
  EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3: Object.freeze({
    schemaId: "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3",
    version: "1.3",
    sha256: "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c",
    source: "https://eur-lex.europa.eu/eli/reg_impl/2025/2263/oj",
    effectiveFrom: "2026-01-01",
  }),
  EUDR_DDS_V4_ACCEPTANCE: Object.freeze({ schemaId: "EUDR_DDS_V4_ACCEPTANCE", version: "V4",
    sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888",
    source: "https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRDueDiligenceStatementServiceV4?xsd=1..7",
    actionTypes: ["eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw"] }),
  EUDR_DDS_V4_PRODUCTION: Object.freeze({ schemaId: "EUDR_DDS_V4_PRODUCTION", version: "V4",
    sha256: "816af5a0e7d0d129e107059bd0d7d7b40f12a2911dad8b7a457e7b501e49704b",
    source: "https://eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRDueDiligenceStatementServiceV4?xsd=1..7",
    actionTypes: ["eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw"] }),
  EUDR_SD_V4_ACCEPTANCE: Object.freeze({ schemaId: "EUDR_SD_V4_ACCEPTANCE", version: "V4",
    sha256: "8f30b1d2d6dbfa3ea3a64d5f9307d1ec91b9a1808f4222f00252708eb3a0a93a",
    source: "https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRSimplifiedDeclarationServiceV4?xsd=1..7",
    actionTypes: ["eudr.sd.submit", "eudr.sd.update", "eudr.sd.withdraw"] }),
  EUDR_SD_V4_PRODUCTION: Object.freeze({ schemaId: "EUDR_SD_V4_PRODUCTION", version: "V4",
    sha256: "13469ff1dae054b5240b395540eb9788adfab652c93bdb57cc6e14fe41c30231",
    source: "https://eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRSimplifiedDeclarationServiceV4?xsd=1..7",
    actionTypes: ["eudr.sd.submit", "eudr.sd.update", "eudr.sd.withdraw"] }),
  ICS2_AIR_IE3F20_XSD: Object.freeze({ schemaId: "ICS2_AIR_IE3F20_XSD", version: "V2",
    sha256: "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e",
    source: "https://www.bmf.gv.at/themen/zoll/ACCS/ics2-import-control-system/ICS2-Spezifikationen.html",
    actionType: "ics2.ens.submit" }),
  ICS2_MARITIME_IE3F10_V3_XSD: Object.freeze({ schemaId: "ICS2_MARITIME_IE3F10_V3_XSD", version: "V3",
    sha256: "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef",
    source: "https://www.bmf.gv.at/themen/zoll/ACCS/ics2-import-control-system/ICS2-Spezifikationen.html",
    actionType: "ics2.ens.submit" }),
  DAC7_SK_DPI_OECD_V1_0: Object.freeze({ schemaId: "DAC7_SK_DPI_OECD_V1_0", version: "1.0",
    sha256: "5bff87ee8216923a75c750f54545b20b0921d677fb4833f3081a16476c5df638",
    source: "https://www.financnasprava.sk/sk/infoservis/avi",
    actionType: "dac7.submit" }),
  UPU_M33_ITMATT_V1_6_STRICT: Object.freeze({ schemaId: "UPU_M33_ITMATT_V1_6_STRICT", version: "1.6.0",
    sha256: "95bf584b759c8224e8c296f83666bd2e07287917c4297fbdd674efb23614037f",
    source: "https://www.upu.int/en/postal-solutions/programmes-services/standards",
    actionType: "postal.itmatt.exchange" }),
  INTRASTAT_DE_INSTAT_XML_6_2: Object.freeze({ schemaId: "INTRASTAT_DE_INSTAT_XML_6_2", version: "6.2",
    sha256: "709140613eb99f727f6503b61b275d39c61baf6002e877eccae7092a06ca75f2",
    source: "https://erhebungsportal.estatistik.de/Erhebungsportal/informationen/informationen-zur-meldungsabgabe-3749",
    actionType: "intrastat.report.submit" }),
  EU_EMIR_ART9_INCOMING_DATTAR_1_1_0: Object.freeze({ schemaId: "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0", version: "1.1.0",
    sha256: "cdff94d4b4de8dc5b6981190c2130622b68a77c26cda0bf813fd4c1f2fd06a7a",
    source: "https://www.esma.europa.eu/data-reporting/emir-reporting", actionType: "emir.report.submit" }),
  EU_EMIR_ART7B_AAR_CSV_2026_04: Object.freeze({ schemaId: "EU_EMIR_ART7B_AAR_CSV_2026_04", version: "2026-04",
    sha256: "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319",
    source: "https://www.esma.europa.eu/sites/default/files/2026-04/AAR_reporting_templates.zip",
    actionType: "emir.aar.submit" }),
  NCTS_P6_DDNTA_6_4_1_CC015C: Object.freeze({ schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C",
    version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083",
    source: "https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software",
    actionType: "ncts.transit.submit" }),
  NCTS_P6_DDNTA_6_4_1_CC013C: Object.freeze({ schemaId: "NCTS_P6_DDNTA_6_4_1_CC013C",
    version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3",
    source: "https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software",
    actionType: "ncts.transit.amend" }),
  NCTS_P6_DDNTA_6_4_1_CC014C: Object.freeze({ schemaId: "NCTS_P6_DDNTA_6_4_1_CC014C",
    version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
    sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3",
    source: "https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software",
    actionType: "ncts.transit.invalidate" }),
});

const REGULATORY_OFFICIAL_PAYLOAD_CONTRACTS_V2 = Object.freeze({
  CPSC_EFILING_API_V4_IMPORT: Object.freeze({
    contractId: "CPSC_EFILING_API_V4_IMPORT",
    version: "4.0",
    sha256: "327d4b2c337427e33287e7bed6fc04fcdbb347be26327c0503e54093fa81fa52",
    source: "https://www.cpsc.gov/s3fs-public/eFiling-API-Specifications_V4.pdf",
  }),
});

const strictSubmissionActions = new Set<string>();
function collectStrictActions(value: unknown): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const record = value as Record<string, unknown>;
  if (typeof record.actionType === "string") strictSubmissionActions.add(record.actionType);
  if (Array.isArray(record.actionTypes)) {
    for (const action of record.actionTypes) if (typeof action === "string") strictSubmissionActions.add(action);
  }
  if (record.actionRequirements && typeof record.actionRequirements === "object" && !Array.isArray(record.actionRequirements)) {
    for (const action of Object.keys(record.actionRequirements)) strictSubmissionActions.add(action);
  }
}
Object.values(PROFILE_DEFINITIONS_V2).forEach(collectStrictActions);
Object.values(REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2).forEach(collectStrictActions);
export const STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2: readonly string[] = Object.freeze(
  [...strictSubmissionActions].sort(),
);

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
  /** Receiver-selected validator identity; this pin is included in the signed request, not a validation result. */
  payloadValidation?: ReceiverSubmissionPayloadValidationV2;
}

export type RegulatorySubmissionAttributeFormatV2 = "sha256" | "iso3166-alpha2" | "utc-iso8601" |
  "fda-arrival-mode" | "fda-submission-method" | "aar-report-date" |
  "dora-incident-submission-type" | "bounded-text";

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
  /** Receiver-selected filing path; prevents a submitter choosing the more permissive timing window. */
  submissionMethod?: "ACE" | "PNSI";
  /** ICS2 Air submission must explicitly select official-schema validation or envelope-only binding. */
  payloadValidationMode?: "OFFICIAL_SCHEMA" | "ENVELOPE_ONLY";
  /** Required with the EMIR AAR CSV pin; supplied by the receiver after applicability review, never inferred by BESA. */
  representativenessRequired?: boolean;
  /** ICS2 technical sender identity is distinct from the legal filer/declarant. */
  /** Optional receiver-owned pin for a supported official payload schema, distinct from BESA envelope version. */
  officialPayloadSchema?: {
    schemaId: keyof typeof REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2;
    version: string;
    sha256: string;
  };
  /** Action-scoped pins allow one EMIR receiver to keep Article 9 and Article 7b payload formats distinct. */
  officialPayloadSchemas?: Partial<Record<"emir.report.submit" | "emir.aar.submit" | "ncts.transit.submit" |
    "ncts.transit.amend" | "ncts.transit.invalidate", NonNullable<ReceiverSubmissionProfileV2["officialPayloadSchema"]>>>;
  /** Receiver-owned pin for a documented API payload contract; not a machine-readable authority schema. */
  officialPayloadContract?: {
    contractId: keyof typeof REGULATORY_OFFICIAL_PAYLOAD_CONTRACTS_V2;
    version: string;
    sha256: string;
  };
  /** Receiver-owned CARF MessageSpec bindings; the XML payload must match these exact values. */
  officialPayloadBindings?: {
    transmittingCountry: string;
    receivingCountry: string;
    reportingPeriod: string;
  };
}

export interface EudrV4SoapBodyIdentityV2 {
  namespace: "http://ec.europa.eu/tracesnt/body/v4";
  element: "BodyIdentity";
  childElement: "OperatorAccessIdentifier";
  childNamespace: null;
  value: string;
}

export interface EudrV4SoapInvocationV2 {
  method: "POST";
  endpoint: string;
  contentType: "text/xml; charset=utf-8";
  soapAction: string;
  operationName: string;
  operationBodyXml: string;
  bodyIdentity: EudrV4SoapBodyIdentityV2 | null;
}

type EudrV4SoapRoute = Pick<EudrV4SoapInvocationV2, "soapAction" | "operationName"> & {
  service: "EUDRDueDiligenceStatementServiceV4" | "EUDRSimplifiedDeclarationServiceV4";
};

const EUDR_V4_SOAP_ROUTES: Readonly<Record<string, EudrV4SoapRoute>> = Object.freeze({
  "eudr.dds.submit": { service: "EUDRDueDiligenceStatementServiceV4", operationName: "submitDds",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4/submitDds" },
  "eudr.dds.amend": { service: "EUDRDueDiligenceStatementServiceV4", operationName: "amendDds",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4/amendDds" },
  "eudr.dds.withdraw": { service: "EUDRDueDiligenceStatementServiceV4", operationName: "withdrawDds",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4/withdrawDds" },
  "eudr.sd.submit": { service: "EUDRSimplifiedDeclarationServiceV4", operationName: "submitSd",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4/submitSd" },
  "eudr.sd.update": { service: "EUDRSimplifiedDeclarationServiceV4", operationName: "updateSd",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4/updateSd" },
  "eudr.sd.withdraw": { service: "EUDRSimplifiedDeclarationServiceV4", operationName: "withdrawSd",
    soapAction: "http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4/withdrawSd" },
});

const EUDR_V4_SCHEMA_ENDPOINTS: Readonly<Record<string, string>> = Object.freeze({
  EUDR_DDS_V4_ACCEPTANCE: "https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRDueDiligenceStatementServiceV4",
  EUDR_DDS_V4_PRODUCTION: "https://eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRDueDiligenceStatementServiceV4",
  EUDR_SD_V4_ACCEPTANCE: "https://acceptance.eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRSimplifiedDeclarationServiceV4",
  EUDR_SD_V4_PRODUCTION: "https://eudr.webcloud.ec.europa.eu/tracesnt/ws/EUDRSimplifiedDeclarationServiceV4",
});

export type ReceiverSubmissionPayloadValidationV2 =
  | { kind: "schema"; pin: NonNullable<ReceiverSubmissionProfileV2["officialPayloadSchema"]> }
  | { kind: "contract"; pin: NonNullable<ReceiverSubmissionProfileV2["officialPayloadContract"]> };

export type ReceiverSubmissionPayloadValidatorV2 = (
  validation: ReceiverSubmissionPayloadValidationV2,
  payload: unknown,
  actionType: string,
  at: Date,
  receiverProfile?: ReceiverSubmissionProfileV2,
  submission?: RegulatorySubmissionV2,
) => { valid: boolean } | Promise<{ valid: boolean }>;

export function validateReceiverSubmissionProfilesV2(value: unknown, policy?: { profiles?: readonly { framework: string; jurisdiction: string }[] }): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const entries = Object.entries(value);
  const id = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
  return entries.length > 0 && entries.length <= Object.keys(REGULATORY_SUBMISSION_PROFILES_V2).length &&
    entries.every(([profileId, candidate]) => {
      if (!KNOWN_PROFILES.has(profileId) || !candidate || typeof candidate !== "object" || Array.isArray(candidate)) return false;
      const profile = candidate as Record<string, unknown>;
      const aarPinned = profileId === "EU_EMIR" &&
        ((profile.officialPayloadSchema as Record<string, unknown> | undefined)?.schemaId === "EU_EMIR_ART7B_AAR_CSV_2026_04" ||
          ((profile.officialPayloadSchemas as Record<string, Record<string, unknown>> | undefined)?.["emir.aar.submit"]?.schemaId ===
            "EU_EMIR_ART7B_AAR_CSV_2026_04"));
      const baseKeys = ["actionTypes", "destination", "entityReference", "jurisdiction", "payloadParameter", "schemaVersions"];
      const optionalKeys = [
        ...(profileId === "ICS2_AIR" || profileId === "ICS2_MARITIME" ? ["technicalSenderBinding"] : []),
        ...(profileId === "EUDR" ? ["operatorAccessBinding"] : []),
        ...(profileId === "FDA_PRIOR_NOTICE" ? ["submissionMethod"] : []),
        ...(profileId === "ICS2_AIR" ? ["payloadValidationMode"] : []),
        ...(aarPinned ? ["representativenessRequired"] : []),
        ...(profileId === "DORA_ROI" || profileId === "CARF_DAC8" || profileId === "EUDR" || profileId === "ICS2_AIR" || profileId === "ICS2_MARITIME" || profileId === "DAC7" || profileId === "POSTAL_CUSTOMS" || profileId === "INTRASTAT_DE" || profileId === "EU_EMIR" || profileId === "NCTS_P6_IE" ? ["officialPayloadSchema"] : []),
        ...(profileId === "EU_EMIR" ? ["officialPayloadSchemas"] : []),
        ...(profileId === "NCTS_P6_IE" ? ["officialPayloadSchemas"] : []),
        ...(profileId === "CPSC" ? ["officialPayloadContract"] : []),
        ...(profileId === "CARF_DAC8" ? ["officialPayloadBindings"] : []),
      ];
      const keys = [...baseKeys, ...optionalKeys.filter((key) => Object.hasOwn(profile, key))];
      if (Object.keys(profile).sort().join(",") !== keys.sort().join(",") ||
          ![profile.entityReference, profile.destination, profile.payloadParameter, profile.jurisdiction].every((item) =>
            typeof item === "string" && id.test(item)) || profile.payloadParameter === "besaRegulatorySubmissionV2" ||
          !Array.isArray(profile.schemaVersions) || profile.schemaVersions.length < 1 ||
          profile.schemaVersions.some((version) => typeof version !== "string" || !/^v[1-9][0-9]{0,2}$/.test(version)) ||
          new Set(profile.schemaVersions).size !== profile.schemaVersions.length ||
          !Array.isArray(profile.actionTypes) || profile.actionTypes.length < 1 ||
          profile.actionTypes.some((action) => typeof action !== "string" || !id.test(action)) ||
          new Set(profile.actionTypes).size !== profile.actionTypes.length) return false;
      const profileActions = profile.actionTypes as string[];
      if (profileId === "ICS2_AIR" || profileId === "ICS2_MARITIME") {
        if (!(profileActions.length === 1 && (profileId === "ICS2_AIR"
          ? ["ics2.ens.submit", "ics2.ens.amend"].includes(profileActions[0])
          : profileActions[0] === "ics2.ens.submit"))) return false;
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
      if (profileId === "FDA_PRIOR_NOTICE") {
        if (profile.jurisdiction !== "US" || !["ACE", "PNSI"].includes(profile.submissionMethod as string)) return false;
      } else if (Object.hasOwn(profile, "submissionMethod")) return false;
      if (profileId === "ICS2_AIR" && profileActions.some((action) => action.startsWith("ics2.ens."))) {
        const hasSchemaPin = Object.hasOwn(profile, "officialPayloadSchema");
        if ((profile.payloadValidationMode !== "OFFICIAL_SCHEMA" && profile.payloadValidationMode !== "ENVELOPE_ONLY") ||
            (profile.payloadValidationMode === "OFFICIAL_SCHEMA" && !hasSchemaPin) ||
            (profile.payloadValidationMode === "ENVELOPE_ONLY" &&
              (hasSchemaPin || profileActions.includes("ics2.ens.submit"))) ||
            (profile.payloadValidationMode === "OFFICIAL_SCHEMA" &&
              (profileActions.length !== 1 || profileActions[0] !== "ics2.ens.submit"))) return false;
      } else if (Object.hasOwn(profile, "payloadValidationMode")) return false;
      if (profileId === "EUDR" && profileActions.some((action) =>
        ["eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw", "eudr.sd.submit", "eudr.sd.update", "eudr.sd.withdraw"].includes(action)) &&
          !Object.hasOwn(profile, "officialPayloadSchema")) return false;
      if (profileId === "ICS2_MARITIME" && !Object.hasOwn(profile, "officialPayloadSchema")) return false;
      if (profileId === "NCTS_P6_IE") {
        const nctsActions = ["ncts.transit.submit", "ncts.transit.amend", "ncts.transit.invalidate"];
        if (profile.jurisdiction !== "IE" || profileActions.some((action) => !nctsActions.includes(action)) ||
            (!Object.hasOwn(profile, "officialPayloadSchema") && !Object.hasOwn(profile, "officialPayloadSchemas")) ||
            (Object.hasOwn(profile, "officialPayloadSchema") &&
              (profileActions.length !== 1 || profileActions[0] !== "ncts.transit.submit")) ||
            (Object.hasOwn(profile, "officialPayloadSchemas") && Object.hasOwn(profile, "officialPayloadSchema"))) return false;
      }
      if (profileId === "CPSC" && profileActions.includes("cpsc.certificate.submit") &&
          !Object.hasOwn(profile, "officialPayloadContract")) return false;
      if (Object.hasOwn(profile, "officialPayloadSchema")) {
        const pin = profile.officialPayloadSchema as Record<string, unknown> | undefined;
        const known = pin && typeof pin.schemaId === "string"
          ? REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2[pin.schemaId as keyof typeof REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2]
          : undefined;
        const knownActions = known as { actionType?: string; actionTypes?: readonly string[] } | undefined;
        const ownerProfile = pin?.schemaId === "EBA_DORA_ROI_XBRLCSV_4_0" ? "DORA_ROI"
          : pin?.schemaId === "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3" ? "CARF_DAC8"
          : typeof pin?.schemaId === "string" && pin.schemaId.startsWith("EUDR_") ? "EUDR"
            : pin?.schemaId === "ICS2_AIR_IE3F20_XSD" ? "ICS2_AIR"
              : pin?.schemaId === "ICS2_MARITIME_IE3F10_V3_XSD" ? "ICS2_MARITIME"
          : pin?.schemaId === "DAC7_SK_DPI_OECD_V1_0" ? "DAC7"
            : pin?.schemaId === "UPU_M33_ITMATT_V1_6_STRICT" ? "POSTAL_CUSTOMS"
              : pin?.schemaId === "INTRASTAT_DE_INSTAT_XML_6_2" ? "INTRASTAT_DE"
                : typeof pin?.schemaId === "string" && pin.schemaId.startsWith("NCTS_P6_DDNTA_6_4_1_") ? "NCTS_P6_IE"
                  : pin?.schemaId === "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0" || pin?.schemaId === "EU_EMIR_ART7B_AAR_CSV_2026_04" ? "EU_EMIR" : undefined;
        const allowsProfileAction = knownActions?.actionTypes
          ? knownActions.actionTypes.some((action) => profileActions.includes(action))
          : typeof knownActions?.actionType === "string" && profileActions.includes(knownActions.actionType);
        if ((profileId !== "DORA_ROI" && profileId !== "CARF_DAC8" && profileId !== "EUDR" && profileId !== "ICS2_AIR" && profileId !== "ICS2_MARITIME" && profileId !== "DAC7" && profileId !== "POSTAL_CUSTOMS" && profileId !== "INTRASTAT_DE" && profileId !== "EU_EMIR" && profileId !== "NCTS_P6_IE") || !pin || typeof pin !== "object" || Array.isArray(pin) || !known ||
            ownerProfile !== profileId ||
            Object.keys(pin).sort().join(",") !== "schemaId,sha256,version" ||
            pin.schemaId !== known.schemaId || pin.version !== known.version || pin.sha256 !== known.sha256 ||
            ((profileId === "EUDR" || profileId === "ICS2_AIR" || profileId === "ICS2_MARITIME") && (profile.jurisdiction !== "EU" ||
              !allowsProfileAction)) ||
            (profileId === "EUDR" && (!knownActions?.actionTypes ||
              profileActions.some((action) => !knownActions.actionTypes?.includes(action))))) return false;
        if (profileId === "ICS2_AIR" && !profileActions.includes("ics2.ens.submit")) return false;
        if (profileId === "ICS2_MARITIME" && (profileActions.length !== 1 || profileActions[0] !== "ics2.ens.submit")) return false;
        if (profileId === "DORA_ROI" && profile.jurisdiction !== "EU") return false;
        if (profileId === "DORA_ROI" && profileActions.includes("dora.roi.submit") &&
            (!validLei(profile.entityReference as string) || !Object.hasOwn(profile, "officialPayloadSchema"))) return false;
        if (profileId === "DORA_ROI" && Object.hasOwn(profile, "officialPayloadSchema") &&
            !profileActions.includes("dora.roi.submit")) return false;
        if (profileId === "DAC7" && pin.schemaId === "DAC7_SK_DPI_OECD_V1_0" &&
            (profile.jurisdiction !== "SK" || !profileActions.includes("dac7.submit"))) return false;
        if (profileId === "POSTAL_CUSTOMS" && pin.schemaId === "UPU_M33_ITMATT_V1_6_STRICT" &&
            !profileActions.includes("postal.itmatt.exchange")) return false;
        if (profileId === "INTRASTAT_DE" && (profile.jurisdiction !== "DE" ||
          typeof profile.entityReference !== "string" || !/^\d{16}$/.test(profile.entityReference) ||
            !profileActions.includes("intrastat.report.submit"))) return false;
        if (profileId === "NCTS_P6_IE" && profile.jurisdiction !== "IE") return false;
        if (profileId === "EU_EMIR" && (profile.jurisdiction !== "EU" ||
          !profileActions.some((action) => action === "emir.report.submit" || action === "emir.aar.submit") ||
          (pin.schemaId === "EU_EMIR_ART7B_AAR_CSV_2026_04" &&
            (!aarPinned || !profileActions.includes("emir.aar.submit") ||
              !validLei(profile.entityReference as string) || typeof profile.representativenessRequired !== "boolean")) ||
          (profileActions.includes("emir.aar.submit") && !aarPinned))) return false;
      }
      if (Object.hasOwn(profile, "officialPayloadSchemas")) {
        const schemas = profile.officialPayloadSchemas as Record<string, unknown> | undefined;
        const allowedActions = profileId === "EU_EMIR" ? ["emir.report.submit", "emir.aar.submit"]
          : profileId === "NCTS_P6_IE" ? ["ncts.transit.submit", "ncts.transit.amend", "ncts.transit.invalidate"] : [];
        const requiredSchemaActions = profileActions.filter((action) => allowedActions.includes(action));
        if ((profileId !== "EU_EMIR" && profileId !== "NCTS_P6_IE") ||
            (profileId === "EU_EMIR" && profile.jurisdiction !== "EU") ||
            (profileId === "NCTS_P6_IE" && profile.jurisdiction !== "IE") ||
            Object.hasOwn(profile, "officialPayloadSchema") || !schemas ||
            typeof schemas !== "object" || Array.isArray(schemas) || Object.keys(schemas).length === 0 ||
            Object.keys(schemas).some((action) => !allowedActions.includes(action) ||
              !profileActions.includes(action)) ||
            requiredSchemaActions.some((action) => !Object.hasOwn(schemas, action)) ||
            Object.keys(schemas).length !== requiredSchemaActions.length ||
            Object.entries(schemas).some(([action, pin]) =>
              !validSubmissionPayloadValidation(profileId, { kind: "schema", pin }, action))) return false;
      }
      if (profileId === "EU_EMIR" && aarPinned && (!validLei(profile.entityReference as string) ||
          !profileActions.includes("emir.aar.submit") || typeof profile.representativenessRequired !== "boolean")) return false;
      if (Object.hasOwn(profile, "officialPayloadContract")) {
        const pin = profile.officialPayloadContract as Record<string, unknown> | undefined;
        const known = pin && typeof pin.contractId === "string"
          ? REGULATORY_OFFICIAL_PAYLOAD_CONTRACTS_V2[pin.contractId as keyof typeof REGULATORY_OFFICIAL_PAYLOAD_CONTRACTS_V2]
          : undefined;
        if (profileId !== "CPSC" || profile.jurisdiction !== "US" || !pin || typeof pin !== "object" ||
            Array.isArray(pin) || !known || Object.keys(pin).sort().join(",") !== "contractId,sha256,version" ||
            pin.contractId !== known.contractId || pin.version !== known.version || pin.sha256 !== known.sha256 ||
            !profileActions.includes("cpsc.certificate.submit")) return false;
      }
      const carfPin = profile.officialPayloadSchema as Record<string, unknown> | undefined;
      if (profileId === "CARF_DAC8" && carfPin?.schemaId === "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3") {
        const bindings = profile.officialPayloadBindings as Record<string, unknown> | undefined;
        if (!bindings || Object.keys(bindings).sort().join(",") !==
            "receivingCountry,reportingPeriod,transmittingCountry" ||
            ![bindings.transmittingCountry, bindings.receivingCountry].every((country) =>
              typeof country === "string" && /^[A-Z]{2}$/.test(country)) ||
            typeof bindings.reportingPeriod !== "string" ||
            !/^\d{4}-(?:0[1-9]|1[0-2])-\d{2}$/.test(bindings.reportingPeriod) ||
            Number.isNaN(Date.parse(`${bindings.reportingPeriod}T00:00:00.000Z`)) ||
            new Date(`${bindings.reportingPeriod}T00:00:00.000Z`).toISOString().slice(0, 10) !== bindings.reportingPeriod ||
            !profileActions.includes("carf.report.submit")) return false;
      } else if (Object.hasOwn(profile, "officialPayloadBindings")) return false;
      const definition = REGULATORY_SUBMISSION_PROFILES_V2[profileId as RegulatorySubmissionProfileIdV2];
      return !policy || policy.profiles?.some((item) => item.framework === definition.framework &&
        item.jurisdiction === profile.jurisdiction) === true;
    });
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const PERIOD = /^(?:\d{4}|\d{4}-Q[1-4]|\d{4}-(?:0[1-9]|1[0-2]))$/;
const KNOWN_PROFILES = new Set(Object.keys(REGULATORY_SUBMISSION_PROFILES_V2));

function validLei(value: string): boolean {
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(value)) return false;
  let remainder = 0;
  for (const char of value.slice(0, 18)) {
    const expanded = /[A-Z]/.test(char) ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of expanded) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  for (const digit of value.slice(18)) remainder = (remainder * 10 + Number(digit)) % 97;
  return remainder === 1;
}

function validSubmissionPayloadValidation(profileId: string, value: unknown, actionType: string): value is ReceiverSubmissionPayloadValidationV2 {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).sort().join(",") !== "kind,pin") return false;
  const validation = value as Record<string, unknown>;
  if (!validation.pin || typeof validation.pin !== "object" || Array.isArray(validation.pin)) return false;
  const pin = validation.pin as Record<string, unknown>;
  if (validation.kind === "schema") {
    const known = typeof pin.schemaId === "string"
      ? REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2[pin.schemaId as keyof typeof REGULATORY_OFFICIAL_PAYLOAD_SCHEMAS_V2]
      : undefined;
    const knownActions = known as { actionType?: string; actionTypes?: readonly string[] } | undefined;
    const owner = pin.schemaId === "EBA_DORA_ROI_XBRLCSV_4_0" ? "DORA_ROI"
      : pin.schemaId === "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3" ? "CARF_DAC8"
      : typeof pin.schemaId === "string" && pin.schemaId.startsWith("EUDR_") ? "EUDR"
        : pin.schemaId === "ICS2_AIR_IE3F20_XSD" ? "ICS2_AIR"
          : pin.schemaId === "ICS2_MARITIME_IE3F10_V3_XSD" ? "ICS2_MARITIME"
          : pin.schemaId === "DAC7_SK_DPI_OECD_V1_0" ? "DAC7"
            : pin.schemaId === "UPU_M33_ITMATT_V1_6_STRICT" ? "POSTAL_CUSTOMS"
        : pin.schemaId === "INTRASTAT_DE_INSTAT_XML_6_2" ? "INTRASTAT_DE"
          : typeof pin.schemaId === "string" && pin.schemaId.startsWith("NCTS_P6_DDNTA_6_4_1_") ? "NCTS_P6_IE"
            : pin.schemaId === "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0" || pin.schemaId === "EU_EMIR_ART7B_AAR_CSV_2026_04" ? "EU_EMIR" : undefined;
    return !!known && owner === profileId && Object.keys(pin).sort().join(",") === "schemaId,sha256,version" &&
      pin.schemaId === known.schemaId && pin.version === known.version && pin.sha256 === known.sha256 &&
      (typeof knownActions?.actionType !== "string" || knownActions.actionType === actionType) &&
      (!Array.isArray(knownActions?.actionTypes) || knownActions.actionTypes.includes(actionType));
  }
  if (validation.kind === "contract") {
    const known = pin.contractId === "CPSC_EFILING_API_V4_IMPORT"
      ? REGULATORY_OFFICIAL_PAYLOAD_CONTRACTS_V2.CPSC_EFILING_API_V4_IMPORT : undefined;
    return profileId === "CPSC" && !!known && Object.keys(pin).sort().join(",") === "contractId,sha256,version" &&
      pin.contractId === known.contractId && pin.version === known.version && pin.sha256 === known.sha256;
  }
  return false;
}

function sameSubmissionPayloadValidation(
  actual: ReceiverSubmissionPayloadValidationV2 | undefined,
  expected: ReceiverSubmissionPayloadValidationV2 | undefined,
): boolean {
  if (!actual || !expected) return actual === expected;
  if (actual.kind !== expected.kind) return false;
  return actual.kind === "schema" && expected.kind === "schema"
    ? actual.pin.schemaId === expected.pin.schemaId && actual.pin.version === expected.pin.version &&
      actual.pin.sha256 === expected.pin.sha256
    : actual.kind === "contract" && expected.kind === "contract" &&
      actual.pin.contractId === expected.pin.contractId && actual.pin.version === expected.pin.version &&
      actual.pin.sha256 === expected.pin.sha256;
}

function expectedPayloadValidationForAction(
  profile: ReceiverSubmissionProfileV2 | undefined,
  actionType: string,
): ReceiverSubmissionPayloadValidationV2 | undefined {
  const schema = profile?.officialPayloadSchemas?.[actionType as keyof NonNullable<ReceiverSubmissionProfileV2["officialPayloadSchemas"]>] ??
    profile?.officialPayloadSchema;
  if (schema) return { kind: "schema", pin: schema };
  if (profile?.officialPayloadContract) return { kind: "contract", pin: profile.officialPayloadContract };
  return undefined;
}

export function validateRegulatorySubmissionV2(value: unknown): value is RegulatorySubmissionV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  const baseKeys = ["actionType", "attributes", "authorizationReference", "destination", "entityReference",
    "evidenceReferences", "payloadDigest", "profileId", "reportingPeriod", "schemaVersion", "version"];
  const keys = Object.keys(item).sort().join(",");
  if ((keys !== baseKeys.slice().sort().join(",") &&
      keys !== [...baseKeys, "payloadValidation"].sort().join(",")) ||
      item.version !== 2 || typeof item.profileId !== "string" || !KNOWN_PROFILES.has(item.profileId) ||
      (Object.hasOwn(item, "payloadValidation") && !validSubmissionPayloadValidation(item.profileId, item.payloadValidation, item.actionType as string)) ||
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
  if (item.profileId === "ICS2_MARITIME" && item.actionType !== "ics2.ens.submit") return false;
  const actionRequirements = "actionRequirements" in profile
    ? profile.actionRequirements[item.actionType as keyof typeof profile.actionRequirements] : undefined;
  const requiredAttributes = actionRequirements ?? profile.requiredAttributes;
  const required = [...requiredAttributes];
  const optional = "optionalAttributes" in profile ? profile.optionalAttributes : [];
  const actual = Object.keys(attributes).sort().join(",");
  if (actual !== required.sort().join(",") &&
      actual !== [...requiredAttributes, ...optional].sort().join(",")) return false;
  if (attributes[profile.entityAttribute] !== item.entityReference ||
      (requiredAttributes.includes("reportingPeriod") &&
        (typeof item.reportingPeriod !== "string" || attributes.reportingPeriod !== item.reportingPeriod))) return false;
  const formats = "attributeFormats" in profile
    ? profile.attributeFormats as Record<string, RegulatorySubmissionAttributeFormatV2> : undefined;
  const unstructuredFormats = new Set(["dora-incident-submission-type", "bounded-text"]);
  if (!requiredAttributes.every((key) => typeof attributes[key] === "string" &&
      (unstructuredFormats.has(formats?.[key] ?? "") || ID.test(attributes[key] as string)))) return false;
  const payloadValidation = item.payloadValidation as ReceiverSubmissionPayloadValidationV2 | undefined;
  if (item.profileId === "EU_EMIR" && item.actionType === "emir.aar.submit" &&
      (!payloadValidation || payloadValidation.kind !== "schema" ||
       payloadValidation.pin.schemaId !== "EU_EMIR_ART7B_AAR_CSV_2026_04" ||
       !validLei(attributes.reportingCounterpartyReference as string) ||
       !/^\d{4}-(?:01-31|07-31)$/.test(attributes.reportingDate as string) ||
       !Number.isFinite(Date.parse(`${attributes.reportingDate as string}T00:00:00Z`)) ||
       new Date(`${attributes.reportingDate as string}T00:00:00Z`).toISOString().slice(0, 10) !== attributes.reportingDate)) return false;
  const attributeFormats = formats;
  const optionalAttributes = "optionalAttributes" in profile ? profile.optionalAttributes : [];
  for (const [key, format] of Object.entries(attributeFormats ?? {})) {
    const value = attributes[key];
    if (value === undefined && optionalAttributes.includes(key)) continue;
    if (typeof value !== "string") return false;
    if (format === "sha256" && !DIGEST.test(value)) return false;
    if (format === "iso3166-alpha2" && !/^[A-Z]{2}$/.test(value)) return false;
    if (format === "utc-iso8601" && (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) ||
        !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value)) return false;
    if (format === "aar-report-date" && (!/^\d{4}-(?:01-31|07-31)$/.test(value) ||
        !Number.isFinite(Date.parse(`${value}T00:00:00Z`)) || new Date(`${value}T00:00:00Z`).toISOString().slice(0, 10) !== value)) return false;
    if (format === "fda-arrival-mode" && !["ROAD", "RAIL", "AIR", "WATER", "INTERNATIONAL_MAIL"].includes(value)) return false;
    if (format === "fda-submission-method" && !["ACE", "PNSI"].includes(value)) return false;
    if (format === "dora-incident-submission-type" && !["initial notification", "intermediate report",
      "final report", "major incident reclassified as non-major"].includes(value)) return false;
    if (format === "bounded-text" && (Array.from(value).length < 1 || Array.from(value).length > 4096 || value.trim().length === 0 ||
        /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(value))) return false;
  }
  if (item.profileId === "DORA_INCIDENT" && (item.actionType !== "dora.incident.report.submit" ||
      item.reportingPeriod !== null || (attributes.submissionType === "major incident reclassified as non-major" &&
        typeof attributes.otherInformation !== "string"))) return false;
  if (item.profileId === "INTRASTAT_DE" && (attributes.country !== "DE" ||
      !/^\d{16}$/.test(item.entityReference) || !["A", "D"].includes(attributes.flow as string))) return false;
  if (item.profileId === "NCTS_P6_IE") {
    const nctsSchemaByAction: Record<string, string> = {
      "ncts.transit.submit": "NCTS_P6_DDNTA_6_4_1_CC015C",
      "ncts.transit.amend": "NCTS_P6_DDNTA_6_4_1_CC013C",
      "ncts.transit.invalidate": "NCTS_P6_DDNTA_6_4_1_CC014C",
    };
    if (item.reportingPeriod !== null || attributes.jurisdiction !== "IE" ||
        item.entityReference !== attributes.holderReference || !payloadValidation ||
        payloadValidation.kind !== "schema" ||
        payloadValidation.pin.schemaId !== nctsSchemaByAction[item.actionType]) return false;
  }
  if (item.profileId === "FDA_PRIOR_NOTICE" &&
      (attributes.arrivalMode === "INTERNATIONAL_MAIL" ? typeof attributes.shipmentSentAt !== "string"
        : attributes.shipmentSentAt !== undefined)) return false;
  return true;
}

/** Validate the receiver-owned profile envelope before existing exact-action authorization and execution. */
export function withRegulatorySubmissionAdmission<TResult>(
  config: RegulatoryPreExecutionConfig,
  receiverProfiles: Partial<Record<RegulatorySubmissionProfileIdV2, ReceiverSubmissionProfileV2>>,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
  options: { validatePayload?: ReceiverSubmissionPayloadValidatorV2 } = {},
): (input: RegulatoryPreExecutionInput) => ReturnType<ReturnType<typeof withRegulatoryPreExecutionAdmission>> {
  if (!validateReceiverSubmissionProfilesV2(receiverProfiles)) {
    throw new TypeError("receiver submission profile configuration is invalid");
  }
  const pinnedProfiles = structuredClone(receiverProfiles);
  const receiverNow = () => config.clock ? config.clock() : new Date();
  const admitted = withRegulatoryPreExecutionAdmission(config, async (admissionInput) => {
    const finalSubmission = admissionInput.request.parameters.besaRegulatorySubmissionV2;
    if (validateRegulatorySubmissionV2(finalSubmission) && finalSubmission.profileId === "FDA_PRIOR_NOTICE") {
      const timing = evaluateFdaPriorNoticeTimingV2(finalSubmission.attributes, receiverNow());
      if (!timing.valid) throw new BesaAdmissionError(timing.reasonCode);
    }
    if (validateRegulatorySubmissionV2(finalSubmission)) {
      const finalProfile = pinnedProfiles[finalSubmission.profileId];
      if (!finalProfile) throw new BesaAdmissionError("REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED");
      const validation = expectedPayloadValidationForAction(finalProfile, finalSubmission.actionType);
      if (validation) {
        if (typeof options.validatePayload !== "function") {
          throw new BesaAdmissionError("REGULATORY_OFFICIAL_PAYLOAD_VALIDATOR_UNAVAILABLE");
        }
        let result: { valid: boolean };
        try {
          result = await options.validatePayload(validation,
            admissionInput.request.parameters[finalProfile.payloadParameter], finalSubmission.actionType,
            receiverNow(), finalProfile, finalSubmission);
        } catch {
          throw new BesaAdmissionError("REGULATORY_OFFICIAL_PAYLOAD_VALIDATION_UNAVAILABLE");
        }
        if (!result || typeof result !== "object" || typeof result.valid !== "boolean") {
          throw new BesaAdmissionError("REGULATORY_OFFICIAL_PAYLOAD_VALIDATION_UNAVAILABLE");
        }
        if (!result.valid) throw new BesaAdmissionError("REGULATORY_OFFICIAL_PAYLOAD_INVALID");
      }
    }
    return execute(admissionInput);
  });
  return async (input) => {
    const submission = input?.request?.parameters?.besaRegulatorySubmissionV2;
    if (!validateRegulatorySubmissionV2(submission)) throw new BesaAdmissionError("REGULATORY_SUBMISSION_SCHEMA_INVALID");
    const pinned = pinnedProfiles[submission.profileId];
    const profile = REGULATORY_SUBMISSION_PROFILES_V2[submission.profileId];
    const expectedPayloadValidation = expectedPayloadValidationForAction(pinned, submission.actionType);
    const validatorPinMatches = sameSubmissionPayloadValidation(submission.payloadValidation, expectedPayloadValidation);
    const action = input?.request?.action;
    const audience = input?.request?.audience;
    if (!pinned || submission.entityReference !== pinned.entityReference || submission.destination !== pinned.destination ||
        !pinned.schemaVersions.includes(submission.schemaVersion) || !pinned.actionTypes.includes(submission.actionType) ||
        !validatorPinMatches ||
        (profile.jurisdictionAttribute !== null && submission.attributes[profile.jurisdictionAttribute] !== pinned.jurisdiction)) {
      throw new BesaAdmissionError(!validatorPinMatches
        ? "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH" : "REGULATORY_SUBMISSION_PROFILE_NOT_ACCEPTED");
    }
    if (!action || typeof action !== "object" || typeof action.principalId !== "string" ||
        audience !== submission.destination ||
        submission.actionType !== `${action.tool}.${action.operation}`) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_BINDING_INVALID");
    }
    if ((submission.profileId === "ICS2_AIR" || submission.profileId === "ICS2_MARITIME") &&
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
    if (submission.profileId === "FDA_PRIOR_NOTICE") {
      if (submission.attributes.submissionMethod !== pinned.submissionMethod) {
        throw new BesaAdmissionError("FDA_PRIOR_NOTICE_METHOD_NOT_ACCEPTED");
      }
      const timing = evaluateFdaPriorNoticeTimingV2(submission.attributes, receiverNow());
      if (!timing.valid) throw new BesaAdmissionError(timing.reasonCode);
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

/**
 * Customer-hosted EUDR V4 SOAP adapter boundary. The receiver pin selects the HTTPS endpoint,
 * while authenticated admission selects the operation and the only BodyIdentity value exposed
 * to the transport. The injected transport remains responsible for WS-Security, TLS verification,
 * SOAP serialization and authenticated response handling.
 */
export function withEudrV4SoapSubmissionAdmissionV2<TResult>(
  config: RegulatoryPreExecutionConfig,
  receiverProfiles: Partial<Record<RegulatorySubmissionProfileIdV2, ReceiverSubmissionProfileV2>>,
  submit: (invocation: EudrV4SoapInvocationV2) => TResult | Promise<TResult>,
  options: { validatePayload?: ReceiverSubmissionPayloadValidatorV2 } = {},
): (input: RegulatoryPreExecutionInput) => ReturnType<ReturnType<typeof withRegulatoryPreExecutionAdmission>> {
  const pinnedProfiles = structuredClone(receiverProfiles);
  if (typeof submit !== "function" || Object.keys(pinnedProfiles).length !== 1 ||
      !pinnedProfiles.EUDR || !validateReceiverSubmissionProfilesV2(pinnedProfiles, config.regulatoryPolicy)) {
    throw new TypeError("EUDR SOAP adapter requires one valid receiver-pinned EUDR profile");
  }
  const pinned = pinnedProfiles.EUDR;
  const schemaId = pinned.officialPayloadSchema?.schemaId;
  const endpoint = typeof schemaId === "string" ? EUDR_V4_SCHEMA_ENDPOINTS[schemaId] : undefined;
  if (!endpoint) throw new TypeError("EUDR SOAP adapter requires a supported official V4 schema pin");

  return withRegulatorySubmissionAdmission(config, pinnedProfiles, async (input) => {
    const submission = input.request.parameters.besaRegulatorySubmissionV2;
    if (!validateRegulatorySubmissionV2(submission) || submission.profileId !== "EUDR") {
      throw new BesaAdmissionError("EUDR_SOAP_SUBMISSION_INVALID");
    }
    const route = EUDR_V4_SOAP_ROUTES[submission.actionType];
    const expectedService = schemaId?.includes("_DDS_") ? "EUDRDueDiligenceStatementServiceV4"
      : schemaId?.includes("_SD_") ? "EUDRSimplifiedDeclarationServiceV4" : undefined;
    const payload = input.request.parameters[pinned.payloadParameter];
    if (!route || route.service !== expectedService || typeof payload !== "string") {
      throw new BesaAdmissionError("EUDR_SOAP_ACTION_OR_PAYLOAD_UNSUPPORTED");
    }
    const binding = pinned.operatorAccessBinding;
    if (binding && (input.request.action.principalId !== binding.principalId ||
        submission.attributes.operatorAccessIdentifier !== binding.operatorAccessIdentifier)) {
      throw new BesaAdmissionError("REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED");
    }
    const bodyIdentity = binding ? Object.freeze({
      namespace: "http://ec.europa.eu/tracesnt/body/v4" as const,
      element: "BodyIdentity" as const,
      childElement: "OperatorAccessIdentifier" as const,
      childNamespace: null,
      value: binding.operatorAccessIdentifier,
    }) : null;
    return submit(Object.freeze({
      method: "POST" as const,
      endpoint,
      contentType: "text/xml; charset=utf-8" as const,
      soapAction: route.soapAction,
      operationName: route.operationName,
      operationBodyXml: payload,
      bodyIdentity,
    }));
  }, options);
}
