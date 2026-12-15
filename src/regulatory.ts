import { randomUUID, sign as ed25519Sign, verify as ed25519Verify } from "node:crypto";
import {
  canonicalize, privateKeyFromDer, publicKeyFromDer, publicKeyId, sha256Hex,
  type KeyPair, validateKeyPair,
} from "./crypto.js";
import { hashActionEnvelope, validateActionEnvelope, type ActionEnvelopeV1 } from "./action.js";
import { hashPreExecutionRequest, type PreExecutionRequestV1 } from "./pre-execution.js";
import { checkTrustedKey } from "./trust.js";
import type { TrustStore } from "./types.js";

export type RegulatoryFrameworkV2 = "DORA" | "PSD2" | "EU_AI_ACT" | "NIS2" | "BSIG" | "GDPR" |
  "CRA" | "CARF_DAC8" | "EU_EMIR" | "ICS2_AIR" | "ICS2_MARITIME" | "EUDR" | "CPSC" | "DAC7" | "INTRASTAT_DE" |
  "FDA_PRIOR_NOTICE" | "POSTAL_CUSTOMS" | "NCTS_P6_IE";
export type RegulatoryOutcomeV2 = "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "NOT_APPLICABLE" | "INDETERMINATE";
export type LegalReviewStatusV2 = "REQUIRES_LEGAL_REVIEW" | "TECHNICAL_MAPPING_ONLY";

export interface RegulatoryControlCatalogEntryV2 {
  controlId: string;
  framework: RegulatoryFrameworkV2;
  regulationId: string;
  article: string;
  officialSource: string;
  sourceVersion: string;
  appliesFrom: string;
  expiresAt?: string;
  entityCategories: readonly string[];
  technicalMapping: string;
  externalEvidence: readonly string[];
  limitations: readonly string[];
  legalReviewStatus: LegalReviewStatusV2;
}

// These catalog entries identify source provisions and possible technical support.
// They do not determine legal scope or create a default mandatory policy.
export const REGULATORY_CONTROL_CATALOG_V2: readonly RegulatoryControlCatalogEntryV2[] = Object.freeze(([
  { controlId: "DORA-2022-2554-ART9-2", framework: "DORA", regulationId: "EU 2022/2554", article: "9(2)", officialSource: "https://eur-lex.europa.eu/eli/reg/2022/2554/oj", sourceVersion: "OJ 2022/2554", appliesFrom: "2025-01-17T00:00:00.000Z", entityCategories: ["financial-entity"], technicalMapping: "Bind a receiver-owned security policy decision to an exact protected action.", externalEvidence: ["Entity scope and critical-function classification"], limitations: ["DORA does not prescribe BESA or a cryptographic admission API."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "DORA-2024-1774-ART12", framework: "DORA", regulationId: "EU 2024/1774", article: "12(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj", sourceVersion: "OJ 2024/1774", appliesFrom: "2025-01-17T00:00:00.000Z", entityCategories: ["financial-entity"], technicalMapping: "Emit purpose-limited evidence suitable for a separately governed logging system.", externalEvidence: ["Retention, clock source, tamper controls and incident process"], limitations: ["A signed receipt alone does not satisfy logging, monitoring, retention or incident obligations."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "DORA-2024-1774-ART17", framework: "DORA", regulationId: "EU 2024/1774", article: "17(1)(a)-(h)", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj", sourceVersion: "OJ 2024/1774", appliesFrom: "2025-01-17T00:00:00.000Z", entityCategories: ["financial-entity"], technicalMapping: "Bind a receiver-controlled change approval to the exact action and configured approver role; action parameters can carry a change reference, target and approved revision.", externalEvidence: ["Change ticket validity, security testing, QA, fallback plan and emergency-change re-evaluation"], limitations: ["BESA does not validate change-management systems, testing, rollback readiness or emergency procedures."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "DORA-2024-1774-ART20", framework: "DORA", regulationId: "EU 2024/1774", article: "20(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj", sourceVersion: "OJ 2024/1774", appliesFrom: "2025-01-17T00:00:00.000Z", entityCategories: ["financial-entity"], technicalMapping: "Bind a distinct configured principal and agent identity to the exact action, subject to receiver-owned issuer trust.", externalEvidence: ["Unique account assignment, identity lifecycle, organizational ownership and identity-provider validation"], limitations: ["A BESA key or signed claim does not itself establish a natural person's identity or an entity's lifecycle controls."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "DORA-2024-1774-ART21", framework: "DORA", regulationId: "EU 2024/1774", article: "21(a)-(h)", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj", sourceVersion: "OJ 2024/1774", appliesFrom: "2025-01-17T00:00:00.000Z", entityCategories: ["financial-entity"], technicalMapping: "Apply configured least-privilege action scope, independent approval roles, audience binding and receiver-side replay protection.", externalEvidence: ["Need-to-know/use assessment, account reviews, access withdrawal, authentication strength and emergency access process"], limitations: ["The runtime decision does not implement periodic access reviews, account lifecycle or organizational access-control policies."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "PSD2-2015-2366-ART97-2", framework: "PSD2", regulationId: "EU 2015/2366", article: "97(2)", officialSource: "https://eur-lex.europa.eu/eli/dir/2015/2366/oj", sourceVersion: "consolidated text must be selected by operator", appliesFrom: "2018-09-14T00:00:00.000Z", entityCategories: ["payment-service-provider"], technicalMapping: "Bind payment intent amount and payee digests to the exact resource action.", externalEvidence: ["Payment-provider SCA evidence and applicable exemption decision"], limitations: ["BESA signatures are not SCA and do not establish PSD2 applicability or exemption."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "PSD2-2018-389-ART5", framework: "PSD2", regulationId: "EU 2018/389", article: "5(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2018/389/oj", sourceVersion: "OJ 2018/389", appliesFrom: "2019-09-14T00:00:00.000Z", entityCategories: ["payment-service-provider"], technicalMapping: "Bind trusted external dynamic-linking evidence to the amount and payee used by the protected action.", externalEvidence: ["Payment-provider generated or verified SCA/dynamic-linking evidence"], limitations: ["A locally created approval cannot substitute for provider SCA."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART9-ANNEX-III", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "9(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2027-12-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-iii"], technicalMapping: "Bind a receiver policy reference to a specific high-risk action and risk-control version.", externalEvidence: ["Provider role, high-risk classification, risk-management system and Annex III scope"], limitations: ["BESA does not perform the AI risk-management lifecycle or determine high-risk classification."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART9-ANNEX-I", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "9(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2028-08-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-i"], technicalMapping: "Bind a receiver policy reference to a specific high-risk action and risk-control version.", externalEvidence: ["Provider role, high-risk classification, risk-management system and Annex I scope"], limitations: ["BESA does not perform the AI risk-management lifecycle or determine high-risk classification."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART12-ANNEX-III", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "12(1)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2027-12-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-iii"], technicalMapping: "Bind a configured action to a versioned logging/control reference for traceability.", externalEvidence: ["Provider role, high-risk classification, logging configuration and record-retention controls"], limitations: ["An admission receipt does not implement the provider's logging system or required retention."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART12-ANNEX-I", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "12(1)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2028-08-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-i"], technicalMapping: "Bind a configured action to a versioned logging/control reference for traceability.", externalEvidence: ["Provider role, high-risk classification, logging configuration and record-retention controls"], limitations: ["An admission receipt does not implement the provider's logging system or required retention."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART14-4-E-ANNEX-III", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "14(4)(e)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2027-12-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-iii"], technicalMapping: "Support an operator-configured intervention or safe-stop boundary for a high-risk AI system.", externalEvidence: ["Provider role, high-risk classification, deployer oversight assignment and tested safe-stop procedure"], limitations: ["BESA authorization is not itself a safe-stop function or meaningful human oversight."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART14-4-E-ANNEX-I", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "14(4)(e)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2028-08-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-i"], technicalMapping: "Support an operator-configured intervention or safe-stop boundary for a high-risk AI system.", externalEvidence: ["Provider role, high-risk classification, deployer oversight assignment and tested safe-stop procedure"], limitations: ["BESA authorization is not itself a safe-stop function or meaningful human oversight."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART15-ANNEX-III", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "15(1)-(5)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2027-12-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-iii"], technicalMapping: "Bind sensitive operations to a receiver-owned security policy and versioned system-control reference.", externalEvidence: ["Provider role, high-risk classification, accuracy/robustness/cybersecurity evidence and Annex III scope"], limitations: ["BESA does not test or establish system accuracy, robustness or cybersecurity."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART15-ANNEX-I", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "15(1)-(5)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2028-08-02T00:00:00.000Z", entityCategories: ["high-risk-ai-provider-annex-i"], technicalMapping: "Bind sensitive operations to a receiver-owned security policy and versioned system-control reference.", externalEvidence: ["Provider role, high-risk classification, accuracy/robustness/cybersecurity evidence and Annex I scope"], limitations: ["BESA does not test or establish system accuracy, robustness or cybersecurity."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART26-ANNEX-III", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "26(1)-(5)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2027-12-02T00:00:00.000Z", entityCategories: ["high-risk-ai-deployer-annex-iii"], technicalMapping: "Bind an operator-controlled use policy and action evidence to a high-risk deployment context.", externalEvidence: ["Deployer role, high-risk classification, instructions for use and Annex III scope"], limitations: ["BESA does not implement the deployer's wider operational duties or determine high-risk classification."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "AI-ACT-2024-1689-ART26-ANNEX-I", framework: "EU_AI_ACT", regulationId: "EU 2024/1689", article: "26(1)-(5)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27", sourceVersion: "consolidated text 2026-07-27; amended by EU 2026/1744", appliesFrom: "2028-08-02T00:00:00.000Z", entityCategories: ["high-risk-ai-deployer-annex-i"], technicalMapping: "Bind an operator-controlled use policy and action evidence to a high-risk deployment context.", externalEvidence: ["Deployer role, high-risk classification, instructions for use and Annex I scope"], limitations: ["BESA does not implement the deployer's wider operational duties or determine high-risk classification."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "NIS2-2022-2555-ART21-2-I", framework: "NIS2", regulationId: "EU 2022/2555", article: "21(2)(i)", officialSource: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj", sourceVersion: "member-state implementation and entity scope must be reviewed", appliesFrom: "2024-10-18T00:00:00.000Z", entityCategories: ["essential-entity", "important-entity"], technicalMapping: "Apply configured access-control, asset and privileged-action constraints at the receiver.", externalEvidence: ["Entity classification, national implementation and risk-management system"], limitations: ["A runtime gate does not implement all NIS2 measures or incident reporting."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "NIS2-2024-2690-ANNEX-11-12", framework: "NIS2", regulationId: "EU 2024/2690", article: "Annex 11.1-11.2 and 12.1", officialSource: "https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj", sourceVersion: "OJ 2024/2690; entered into force 2024-11-07", appliesFrom: "2024-11-07T00:00:00.000Z", entityCategories: ["2024-2690-relevant-entity"], technicalMapping: "Support receiver-configured logical access policy and asset-classification references for the entity types covered by this implementing regulation.", externalEvidence: ["Covered service/provider category, NIS2 entity scope and asset classification"], limitations: ["This implementing regulation applies only to its specified relevant entity types; it does not cover every NIS2 entity or implement organizational access reviews, account lifecycle, authentication strength or physical controls."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "BSIG-2025-30", framework: "BSIG", regulationId: "BSIG (current German text)", article: "§ 30", officialSource: "https://www.gesetze-im-internet.de/bsig_2025/__30.html", sourceVersion: "official consolidated text amended 2026-11-30", appliesFrom: "2025-12-06T00:00:00.000Z", entityCategories: ["BSIG-covered-entity"], technicalMapping: "Support operator-configured, least-privilege authorization for protected operations.", externalEvidence: ["German entity scope, sector category and current statute version"], limitations: ["BESA cannot determine statutory scope or satisfy organizational risk-management measures."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "BSIG-2025-38", framework: "BSIG", regulationId: "BSIG (current German text)", article: "§ 38", officialSource: "https://www.gesetze-im-internet.de/bsig_2025/__38.html", sourceVersion: "official consolidated text amended 2026-11-30", appliesFrom: "2025-12-06T00:00:00.000Z", entityCategories: ["BSIG-covered-entity"], technicalMapping: "Support auditable management-controlled authorization boundaries.", externalEvidence: ["Management accountability, entity scope and governance evidence"], limitations: ["Cryptographic evidence does not establish management training or discharge statutory duties."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "CRA-2024-2847-ART14", framework: "CRA", regulationId: "EU 2024/2847", article: "14(1)-(3)", officialSource: "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", sourceVersion: "OJ L 2024/2847; applicability date 2026-09-11 for Article 14", appliesFrom: "2026-09-11T00:00:00.000Z", entityCategories: ["manufacturer-of-product-with-digital-elements"], technicalMapping: "Require receiver-approved exact incident/vulnerability notification payload and recipient before a protected submission action.", externalEvidence: ["Manufacturer scope, incident/vulnerability facts, reporting deadline, CSIRT/ENISA routing and applicable report content"], limitations: ["BESA does not establish exploitability/severity, meet a reporting deadline by itself, submit through the single platform or prove authority receipt."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "CARF-DAC8-2023-2226-ART8AD", framework: "CARF_DAC8", regulationId: "EU 2023/2226; EU 2025/2263", article: "8ad(6); Annex VI; Implementing Regulation 2015/2378 Annex XVIII", officialSource: "https://eur-lex.europa.eu/eli/reg_impl/2025/2263/oj", sourceVersion: "EU exchange-format XSD 1.3 in Annex XVIII; applicable from 2026-01-01; OECD exchange XSD 1.5 (2025) is a distinct version", appliesFrom: "2026-01-01T00:00:00.000Z", entityCategories: ["reporting-crypto-asset-service-provider"], technicalMapping: "Bind a receiver-authorized reporting-period submission to the reporting entity, jurisdiction and report digest.", externalEvidence: ["RCASP scope, due-diligence/reportable-user facts, local transposition, national domestic filing schema and competent-authority receipt"], limitations: ["Annex XVIII specifies the Member State automatic exchange format, not a universal RCASP domestic submission format. Only the private commercial-verifier reference validates EU exchange XSD 1.3; OECD v1.5 and domestic schemas are not validated. BESA does not determine reportability or validate tax facts."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EMIR-2012-648-ART9", framework: "EU_EMIR", regulationId: "EU 648/2012 as amended", article: "9", officialSource: "https://www.esma.europa.eu/data-reporting/emir-reporting", sourceVersion: "EMIR REFIT reporting RTS/ITS applicable 2024-04-29; ESMA page reviewed 2026-12-10", appliesFrom: "2024-04-29T00:00:00.000Z", entityCategories: ["EMIR-reporting-counterparty-or-entity"], technicalMapping: "Bind exact lifecycle report digest, counterparty and trade-repository destination to an approved report/correction action.", externalEvidence: ["Reportability, reporting responsibility, validated XML, TR acceptance, reconciliation and underlying transaction truth"], limitations: ["BESA does not evaluate economic correctness or validate the official EMIR XML schemas and TR validation rules."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EMIR-2012-648-ART7B", framework: "EU_EMIR", regulationId: "EU 648/2012 as amended; Delegated Regulation (EU) 2026/305", article: "7b; RTS Article 10 and Annexes II-III", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2026/305/oj", sourceVersion: "OJ 2026/305 in force 2026-02-26; ESMA AAR templates 2026-04 and instructions snapshot July 2026", appliesFrom: "2026-02-26T00:00:00.000Z", entityCategories: ["counterparty-subject-to-EMIR-Article-7a-active-account-obligation"], technicalMapping: "Bind the exact four-template AAR report bundle, receiver-owned reporting counterparty, reporting date, selected representativeness-template applicability, and policy to a single-use protected submit action.", externalEvidence: ["Whether the counterparty is subject to Article 7a/7b, whether Annex III representativeness reporting applies, source exposure data, reporting entity LEI registration, competent-authority destination and any filing acknowledgement"], limitations: ["The local validator checks pinned ESMA template structure and selected field constraints only. It does not determine applicability, calculate exposures, submit the report, or authenticate/verify NCA acknowledgement or acceptance."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "ICS2-UCC-952-2013-ART127", framework: "ICS2_AIR", regulationId: "EU 952/2013", article: "127-132", officialSource: "https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en", sourceVersion: "BESA technical profile catalogued 2026-12-10; legal filing model, rollout and national arrangements vary", appliesFrom: "2026-12-10T00:00:00.000Z", entityCategories: ["economic-operator-with-ENS-duty-or-authority"], technicalMapping: "Bind the exact shipment, filer, destination and filing stage to a receiver-approved ENS action.", externalEvidence: ["Filing responsibility, complete mode-specific data, customs risk analysis, authority response and any hold/do-not-load instruction"], limitations: ["Catalog date is not a legal applicability date. BESA is not customs clearance, security screening, ICS2 schema validation or authority acceptance and cannot override a hold."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "ICS2-MARITIME-UCC-952-2013-ART127", framework: "ICS2_MARITIME", regulationId: "EU 952/2013", article: "127-132", officialSource: "https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en", sourceVersion: "ICS2 Release 3 public technical materials; national filing arrangements must be confirmed", appliesFrom: "operator and filing-model dependent", entityCategories: ["economic-operator-with-maritime-ENS-duty-or-authority"], technicalMapping: "Bind the exact maritime ENS payload, filing party, authenticated technical sender, receiving audience and submission action before the customer-controlled sender transmits it.", externalEvidence: ["EORI and sender registration, filing responsibility, vessel/consignment references, customs response and any risk-mitigation referral"], limitations: ["BESA does not perform customs risk analysis, establish ENS completeness, authenticate Commission responses, provide STI/UUM&DS connectivity, pass mandatory self-conformance, or establish clearance; a do-not-load/referral must not be overridden."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EU-UCC-952-2013-ART89-233", framework: "NCTS_P6_IE", regulationId: "EU 952/2013 (Union Customs Code)", article: "89; 233(1)(a)-(c)", officialSource: "https://eur-lex.europa.eu/eli/reg/2013/952/oj/eng", sourceVersion: "UCC consolidated text 2022-12-12; NCTS-P6 DDNTA 6.4.1-v1.00 / XSD 60.4.16; Irish national qualification not established", appliesFrom: "2016-06-01T00:00:00.000Z", entityCategories: ["holder-of-transit-procedure", "authorized-customs-representative"], technicalMapping: "Bind the configured holder/declarant, transit declaration or lifecycle operation, guarantee reference, receiver audience and exact payload to a single-use protected submission.", externalEvidence: ["Whether transit and guarantee requirements apply, guarantee validity/coverage, holder or representative authority, current national message rules and customs acknowledgement"], limitations: ["Article 89 guarantee requirements have exceptions and are not inferred by BESA. The shared DDNTA XSD is not Irish national qualification. BESA does not establish guarantee validity, customs acceptance or authorization to move goods."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EUDR-2023-1115-ART4", framework: "EUDR", regulationId: "EU 2023/1115 as amended", article: "4, 9-12, 38(2)-(3)", officialSource: "https://eur-lex.europa.eu/eli/reg/2023/1115/oj", sourceVersion: "Regulation (EU) 2023/1115 as amended by EU 2025/2650; Commission implementation page reviewed 2026-12-10", appliesFrom: "2026-12-30T00:00:00.000Z", entityCategories: ["large-medium-operator", "micro-small-eutr-covered-operator"], technicalMapping: "Bind a due-diligence statement reference, product and evidence digest to an approved declaration or amendment for the scope/date selected by the operator.", externalEvidence: ["Operator size/scope and EUTR coverage; commodity coverage; geolocation truth; legality; risk assessment; TRACES validation and authority acknowledgement"], limitations: ["Entity/product classification and transitional eligibility are external inputs, not determined by BESA. Cryptographic integrity does not prove product origin or compliance; no TRACES connector is implemented."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EUDR-2023-1115-ART38-3", framework: "EUDR", regulationId: "EU 2023/1115 as amended", article: "38(3)", officialSource: "https://eur-lex.europa.eu/eli/reg/2023/1115/oj", sourceVersion: "Regulation (EU) 2023/1115 as amended by EU 2025/2650; Commission implementation page reviewed 2026-12-10", appliesFrom: "2027-06-30T00:00:00.000Z", entityCategories: ["other-micro-small-operator"], technicalMapping: "Bind the exact declaration action under the deferred applicability lifecycle selected by the operator.", externalEvidence: ["Operator size and establishment date; EUTR product coverage; applicable product and activity scope"], limitations: ["BESA does not establish that an operator qualifies for the transition or that a product/action is in scope; legal review required."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "EUDR-2026-2102-ANNEX-I", framework: "EUDR", regulationId: "EU 2026/2102 amending EU 2023/1115", article: "Annex; application date", officialSource: "https://eur-lex.europa.eu/eli/reg_del/2026/2102/oj", sourceVersion: "Delegated Regulation (EU) 2026/2102, OJ 2026-09-17", appliesFrom: "2027-12-30T00:00:00.000Z", entityCategories: ["operator-added-annex-i-products"], technicalMapping: "Bind declaration actions for products added to Annex I by EU 2026/2102 to their exact payload and evidence digest.", externalEvidence: ["Product CN code and commodity scope; operator classification; production and geolocation evidence; TRACES validation"], limitations: ["BESA does not classify products or prove environmental facts. The added-products scope and delayed application date require operator/legal confirmation."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "CPSC-CPSA-14", framework: "CPSC", regulationId: "US CPSA section 14; 16 CFR 1110", article: "15 U.S.C. 2063; 16 CFR 1110", officialSource: "https://www.cpsc.gov/Business--Manufacturing/Business-Education/Business-Guidance/Certificates", sourceVersion: "CPSC certificate/eFiling page reviewed 2026-12-10", appliesFrom: "2026-07-08T00:00:00.000Z", entityCategories: ["importer-or-domestic-certifier-as-applicable"], technicalMapping: "Bind the exact certificate data digest, product and responsible party to an authorized certificate/eFiling action.", externalEvidence: ["Whether certification is required, product rule, test reports/lab, certificate truth, ACE filing and CPSC validation"], limitations: ["BESA does not issue or authenticate certificates, test products or integrate CPSC Product Registry/ACE."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "DAC7-2021-514-ART8AC", framework: "DAC7", regulationId: "EU 2021/514", article: "8ac; Annex V", officialSource: "https://taxation-customs.ec.europa.eu/taxation/tax-transparency-cooperation/administrative-co-operation-and-mutual-assistance/dac7_en", sourceVersion: "Commission DAC7 page reviewed 2026-12-10; national schemas may differ", appliesFrom: "2023-01-01T00:00:00.000Z", entityCategories: ["reporting-platform-operator"], technicalMapping: "Bind a platform's exact period report digest and submission jurisdiction to an approved filing/correction.", externalEvidence: ["Platform and seller reportability, due diligence/accuracy, national schema, authority receipt and correction rules"], limitations: ["BESA does not classify reportable sellers, calculate tax, verify seller data or submit national tax files."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "INTRASTAT-2019-2152-ART5", framework: "INTRASTAT_DE", regulationId: "EU 2019/2152 and German AHStatG", article: "Article 5; AHStatG § 6", officialSource: "https://www.gesetze-im-internet.de/ahstatg/BJNR175110021.html", sourceVersion: "BESA technical profile catalogued 2026-12-10; thresholds/schemas remain country- and period-dependent", appliesFrom: "2026-12-10T00:00:00.000Z", entityCategories: ["Germany-Intrastat-reporting-entity"], technicalMapping: "Bind receiver-approved reporting entity, flow, commodity and period to an exact report digest.", externalEvidence: ["Direction-specific threshold, reporting obligation, current national nomenclature/schema and Destatis acceptance"], limitations: ["Catalog date is not a legal applicability date. BESA does not determine reporting obligation or validate commodity data; German thresholds must not be generalized or hardcoded globally."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "FDA-21CFR-1-279", framework: "FDA_PRIOR_NOTICE", regulationId: "21 CFR Part 1 Subpart I", article: "21 CFR 1.279-1.285", officialSource: "https://www.fda.gov/industry/fda-import-process/prior-notice-imported-foods", sourceVersion: "BESA technical profile catalogued 2026-12-10; shipment/mode timing and enforcement notices change", appliesFrom: "2026-12-10T00:00:00.000Z", entityCategories: ["prior-notice-submitter"], technicalMapping: "Bind an exact shipment notification digest, submitter and mode/timing references to an authorized prior-notice submission.", externalEvidence: ["Food/shipment coverage, complete data, arrival deadline, FDA confirmation, inspection/hold status and entry decision"], limitations: ["Catalog date is not a legal applicability date. BESA does not validate food admissibility, guarantee timing or FDA receipt, or establish that a shipment is cleared for entry."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "UPU-EAD-ITMATT", framework: "POSTAL_CUSTOMS", regulationId: "UPU EDI standards and destination customs rules", article: "ITMATT/EAD applicable technical specifications", officialSource: "https://www.upu.int/en/Postal-Solutions/Technical-Solutions/Products/CDS---Customs-Declaration-System", sourceVersion: "BESA technical profile catalogued 2026-12-10; destination/operator/mail-class requirements vary", appliesFrom: "2026-12-10T00:00:00.000Z", entityCategories: ["designated-postal-operator-or-authorized-declarant"], technicalMapping: "Bind an exact postal declaration digest, item, destination and EDI message type to an approved transmission.", externalEvidence: ["Destination data requirements, customs response authenticity, risk referral, hold/do-not-load and release status"], limitations: ["Catalog date is not a legal applicability date. BESA has no restricted specification access claim, destination schema validator or customs/UPU connector; it cannot represent clearance."], legalReviewStatus: "TECHNICAL_MAPPING_ONLY" },
  { controlId: "GDPR-2016-679-ART5", framework: "GDPR", regulationId: "EU 2016/679", article: "5(1)(b),(c),(e)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; applicability fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Require receiver-bound purpose, data-resource and retention-policy references for configured personal-data actions.", externalEvidence: ["Actual purposes, minimisation assessment, retention schedule and lawful processing context"], limitations: ["References are not proof of lawfulness or compliance; hashes and pseudonymous references may remain personal data."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART6", framework: "GDPR", regulationId: "EU 2016/679", article: "6(1)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; applicability fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Bind a receiver-configured lawful-basis reference to the exact action context.", externalEvidence: ["Controller's selected lawful basis and supporting facts"], limitations: ["BESA does not determine or validate the lawful basis."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART9", framework: "GDPR", regulationId: "EU 2016/679", article: "9(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; exception and applicability fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Support explicit receiver policy for special-category data references and exact actions.", externalEvidence: ["Special-category classification and applicable Article 9(2) condition"], limitations: ["BESA does not infer a special-category condition or establish that processing is lawful."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART17", framework: "GDPR", regulationId: "EU 2016/679", article: "17(1)-(3)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; right and exception fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Bind configured deletion requests to an exact resource and action before protected execution.", externalEvidence: ["Verified request, controller decision, applicable exception, downstream deletion and retention evidence"], limitations: ["Admission is not proof of deletion; BESA does not decide the right or exceptions and cannot make evidence retention automatically lawful."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART22", framework: "GDPR", regulationId: "EU 2016/679", article: "22(1)-(4)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; decision and exception fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Permit receiver policy to require independent approval before a configured automated-decision action.", externalEvidence: ["Whether Article 22 applies, exceptions, safeguards and meaningful human intervention"], limitations: ["A signed approval does not establish meaningful human intervention or resolve Article 22 applicability."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART25", framework: "GDPR", regulationId: "EU 2016/679", article: "25(1)-(2)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; applicability fact-specific", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Bind purpose, data-resource and minimal-scope policy references without putting raw personal data in receipts.", externalEvidence: ["Controller purposes, lawful basis and processing context"], limitations: ["Hashes may remain personal data; BESA cannot determine lawful basis."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
  { controlId: "GDPR-2016-679-ART32", framework: "GDPR", regulationId: "EU 2016/679", article: "32(1)", officialSource: "https://eur-lex.europa.eu/eli/reg/2016/679/oj", sourceVersion: "OJ 2016/679; risk-based application", appliesFrom: "2018-05-25T00:00:00.000Z", entityCategories: ["controller", "processor"], technicalMapping: "Support access restrictions and integrity-protected records around processing actions.", externalEvidence: ["Risk assessment, security measures and operational controls"], limitations: ["A receipt is not a complete security-of-processing measure."], legalReviewStatus: "REQUIRES_LEGAL_REVIEW" },
] satisfies RegulatoryControlCatalogEntryV2[]).map((entry) => Object.freeze({ ...entry,
  entityCategories: Object.freeze([...entry.entityCategories]),
  externalEvidence: Object.freeze([...entry.externalEvidence]),
  limitations: Object.freeze([...entry.limitations]),
})));

export interface RegulatoryProfileV2 {
  profileId: string;
  framework: RegulatoryFrameworkV2;
  jurisdiction: string;
  entityCategory: string;
  controlIds: string[];
  applicability?: RegulatoryApplicabilityV2;
}

export interface RegulatoryApplicabilityV2 {
  determination: "APPLICABLE" | "NOT_APPLICABLE" | "INDETERMINATE";
  assessedAt: string;
  validFrom: string;
  validUntil: string;
  assessmentReference: string;
  evidenceReferences: string[];
}

export interface RegulatoryRuleV2 {
  ruleId: string;
  controlId: string;
  tools: string[];
  operations: string[];
  resources: string[];
  outcome: Exclude<RegulatoryOutcomeV2, "INDETERMINATE">;
  required: boolean;
  approvalRoles: string[];
  minApprovers: number;
  separationFromAgent: boolean;
}

export interface RegulatoryPolicyBundleV2 {
  version: 2;
  policyId: string;
  effectiveFrom: string;
  expiresAt: string | null;
  profiles: RegulatoryProfileV2[];
  rules: RegulatoryRuleV2[];
}

export interface RegulatoryControlResultV2 {
  controlId: string;
  ruleId: string | null;
  outcome: RegulatoryOutcomeV2;
  reasonCode: string;
  required: boolean;
  approvalRoles: string[];
  minApprovers: number;
  separationFromAgent: boolean;
}

export interface RegulatoryEvaluationV2 {
  version: 2;
  policyId: string;
  policyDigest: string;
  catalogDigest: string;
  actionDigest: string;
  evaluatedAt: string;
  outcome: RegulatoryOutcomeV2;
  reasonCode: string;
  profiles: string[];
  controls: RegulatoryControlResultV2[];
}

export interface HumanApprovalV2 {
  artifactVersion: 2;
  approvalId: string;
  actionDigest: string;
  decision: "APPROVE" | "REJECT";
  approverId: string;
  authorityReference: string;
  role: string;
  tenantId: string;
  audience: string;
  policyDigest: string;
  approvedAt: string;
  expiresAt: string;
  nonce: string;
  issuerPublicKey: string;
  issuerPublicKeyId: string;
  algorithm: "ed25519";
  signature: string;
}

export interface TrustedApproverBindingV2 {
  publicKeyId: string;
  approverId: string;
  authorityReference: string;
  roles: string[];
}

export interface RegulatoryEvidenceV2 {
  artifactVersion: 2;
  evidenceId: string;
  requestDigest: string;
  evaluation: RegulatoryEvaluationV2;
  outcome: RegulatoryOutcomeV2;
  reasonCode: string;
  approvalDigests: string[];
  tenantId: string;
  audience: string;
  executorId: string;
  issuedAt: string;
  validUntil: string;
  issuerId: string;
  issuerPublicKey: string;
  issuerPublicKeyId: string;
  algorithm: "ed25519";
  signature: string;
}

const CONTROL_BY_ID = new Map(REGULATORY_CONTROL_CATALOG_V2.map((item) => [item.controlId, item]));
const HASH = /^[a-f0-9]{64}$/;
const TEXT = /^[^\u0000-\u001f\u007f]{1,512}$/;
const NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const APPROVAL_DOMAIN = "besa:regulatory-human-approval-v2\0";
const EVIDENCE_DOMAIN = "besa:regulatory-evidence-v2\0";

export function regulatoryControlCatalogDigestV2(): string {
  return sha256Hex(`besa:regulatory-control-catalog:v2\0${canonicalize(REGULATORY_CONTROL_CATALOG_V2)}`);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function iso(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function strictCopy<T>(value: unknown, maxBytes = 262_144): T | undefined {
  try {
    const text = canonicalize(value);
    if (Buffer.byteLength(text, "utf8") > maxBytes) return undefined;
    return JSON.parse(text) as T;
  } catch { return undefined; }
}

function fields(value: Record<string, unknown>, allowed: string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key));
}

export function validateRegulatoryPolicyBundleV2(value: unknown): value is RegulatoryPolicyBundleV2 {
  const bundle = strictCopy<RegulatoryPolicyBundleV2>(value);
  if (!bundle || !isObject(bundle) || !fields(bundle, ["version", "policyId", "effectiveFrom", "expiresAt", "profiles", "rules"]) ||
      bundle.version !== 2 || typeof bundle.policyId !== "string" || !TEXT.test(bundle.policyId) ||
      !iso(bundle.effectiveFrom) || !(bundle.expiresAt === null || iso(bundle.expiresAt)) ||
      (bundle.expiresAt !== null && Date.parse(bundle.expiresAt) <= Date.parse(bundle.effectiveFrom)) ||
      !Array.isArray(bundle.profiles) || bundle.profiles.length < 1 || bundle.profiles.length > 32 ||
      !Array.isArray(bundle.rules) || bundle.rules.length > 512) return false;
  const profileIds: string[] = [];
  for (const profile of bundle.profiles) {
    if (!isObject(profile) || !fields(profile, ["profileId", "framework", "jurisdiction", "entityCategory", "controlIds", "applicability"]) ||
        typeof profile.profileId !== "string" || !NAME.test(profile.profileId) ||
        !["DORA", "PSD2", "EU_AI_ACT", "NIS2", "BSIG", "GDPR", "CRA", "CARF_DAC8", "EU_EMIR",
          "ICS2_AIR", "EUDR", "CPSC", "DAC7", "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS", "NCTS_P6_IE"]
          .includes(profile.framework) ||
        typeof profile.jurisdiction !== "string" || !TEXT.test(profile.jurisdiction) ||
        typeof profile.entityCategory !== "string" || !TEXT.test(profile.entityCategory) ||
        !Array.isArray(profile.controlIds) || profile.controlIds.length < 1 || profile.controlIds.length > 128 ||
        profile.controlIds.some((id) => {
          const control = typeof id === "string" ? CONTROL_BY_ID.get(id) : undefined;
          return control?.framework !== profile.framework ||
            (profile.framework === "EUDR" && !control.entityCategories.includes(profile.entityCategory));
        }) ||
        new Set(profile.controlIds).size !== profile.controlIds.length) return false;
    if (profile.applicability !== undefined) {
      const applicability = profile.applicability;
      if (!isObject(applicability) || !fields(applicability,
        ["determination", "assessedAt", "validFrom", "validUntil", "assessmentReference", "evidenceReferences"]) ||
          !["APPLICABLE", "NOT_APPLICABLE", "INDETERMINATE"].includes(applicability.determination) ||
          !iso(applicability.assessedAt) || !iso(applicability.validFrom) || !iso(applicability.validUntil) ||
          Date.parse(applicability.validUntil) <= Date.parse(applicability.validFrom) ||
          Date.parse(applicability.assessedAt) > Date.parse(applicability.validUntil) ||
          typeof applicability.assessmentReference !== "string" || !NAME.test(applicability.assessmentReference) ||
          !Array.isArray(applicability.evidenceReferences) || applicability.evidenceReferences.length < 1 ||
          applicability.evidenceReferences.length > 16 ||
          applicability.evidenceReferences.some((reference) => typeof reference !== "string" || !NAME.test(reference)) ||
          new Set(applicability.evidenceReferences).size !== applicability.evidenceReferences.length) return false;
    }
    profileIds.push(profile.profileId);
  }
  if (new Set(profileIds).size !== profileIds.length) return false;
  const ruleIds: string[] = [];
  for (const rule of bundle.rules) {
    if (!isObject(rule) || !fields(rule, ["ruleId", "controlId", "tools", "operations", "resources", "outcome", "required", "approvalRoles", "minApprovers", "separationFromAgent"]) ||
        typeof rule.ruleId !== "string" || !NAME.test(rule.ruleId) || typeof rule.controlId !== "string" ||
        !CONTROL_BY_ID.has(rule.controlId) || !["ALLOW", "DENY", "REQUIRE_APPROVAL", "NOT_APPLICABLE"].includes(rule.outcome) ||
        typeof rule.required !== "boolean" || !Number.isSafeInteger(rule.minApprovers) || rule.minApprovers < 0 || rule.minApprovers > 8 ||
        typeof rule.separationFromAgent !== "boolean" || !Array.isArray(rule.approvalRoles) ||
        rule.approvalRoles.some((role) => typeof role !== "string" || !NAME.test(role)) ||
        new Set(rule.approvalRoles).size !== rule.approvalRoles.length ||
        ![rule.tools, rule.operations, rule.resources].every((list) => Array.isArray(list) && list.length > 0 && list.length <= 128 &&
          list.every((item) => typeof item === "string" && TEXT.test(item)) && new Set(list).size === list.length)) return false;
    if (rule.outcome === "REQUIRE_APPROVAL" && (rule.minApprovers < 1 || rule.approvalRoles.length < 1)) return false;
    ruleIds.push(rule.ruleId);
  }
  return new Set(ruleIds).size === ruleIds.length;
}

export function hashRegulatoryPolicyBundleV2(value: unknown): string {
  if (!validateRegulatoryPolicyBundleV2(value)) throw new TypeError("REGULATORY_POLICY_INVALID");
  return sha256Hex(`besa:regulatory-policy-bundle:v2\0${canonicalize(value)}`);
}

function actionMatches(rule: RegulatoryRuleV2, action: ActionEnvelopeV1): boolean {
  return rule.tools.includes(action.tool) && rule.operations.includes(action.operation) &&
    rule.resources.includes(action.resource);
}

const RANK: Record<RegulatoryOutcomeV2, number> = {
  ALLOW: 0, NOT_APPLICABLE: 1, REQUIRE_APPROVAL: 2, INDETERMINATE: 3, DENY: 4,
};

export function evaluateRegulatoryPolicyV2(
  actionValue: unknown, bundleValue: unknown, at = new Date(),
): RegulatoryEvaluationV2 {
  const bundle = strictCopy<RegulatoryPolicyBundleV2>(bundleValue);
  const action = strictCopy<ActionEnvelopeV1>(actionValue);
  const actionCheck = action ? validateActionEnvelope(action) : undefined;
  if (!bundle || !validateRegulatoryPolicyBundleV2(bundle) || !actionCheck?.ok || !actionCheck.action ||
      !Number.isFinite(at.getTime())) {
    return { version: 2, policyId: "invalid", policyDigest: "0".repeat(64),
      catalogDigest: regulatoryControlCatalogDigestV2(), actionDigest: "0".repeat(64),
      evaluatedAt: Number.isFinite(at.getTime()) ? at.toISOString() : "1970-01-01T00:00:00.000Z",
      outcome: "INDETERMINATE", reasonCode: "REGULATORY_INPUT_INVALID", profiles: [], controls: [] };
  }
  const validatedAction = actionCheck.action;
  const digest = hashRegulatoryPolicyBundleV2(bundle);
  const actionDigest = hashActionEnvelope(validatedAction);
  if (Date.parse(bundle.effectiveFrom) > at.getTime() ||
      (bundle.expiresAt !== null && Date.parse(bundle.expiresAt) <= at.getTime())) {
    return { version: 2, policyId: bundle.policyId, policyDigest: digest,
      catalogDigest: regulatoryControlCatalogDigestV2(), actionDigest,
      evaluatedAt: at.toISOString(), outcome: "INDETERMINATE", reasonCode: "REGULATORY_POLICY_NOT_CURRENT",
      profiles: bundle.profiles.map((profile) => profile.profileId).sort(), controls: [] };
  }
  const selected = new Map<string, RegulatoryProfileV2[]>();
  for (const profile of bundle.profiles) {
    for (const controlId of profile.controlIds) {
      const profiles = selected.get(controlId) ?? [];
      profiles.push(profile);
      selected.set(controlId, profiles);
    }
  }
  const results: RegulatoryControlResultV2[] = [];
  for (const controlId of [...selected.keys()].sort()) {
    const profiles = selected.get(controlId)!;
    const scoped = profiles.filter((profile) => profile.applicability !== undefined);
    if (scoped.length > 0) {
      const statuses = new Set(scoped.map((profile) => profile.applicability!.determination));
      const validityFailed = scoped.some((profile) => {
        const applicability = profile.applicability!;
        return Date.parse(applicability.assessedAt) > at.getTime() ||
          Date.parse(applicability.validFrom) > at.getTime() || Date.parse(applicability.validUntil) <= at.getTime();
      });
      if (scoped.length !== profiles.length || statuses.size !== 1 || validityFailed) {
        results.push({ controlId, ruleId: null, outcome: "INDETERMINATE",
          reasonCode: scoped.length !== profiles.length || statuses.size !== 1
            ? "REGULATORY_APPLICABILITY_CONTEXT_CONFLICT" : "REGULATORY_APPLICABILITY_OUTSIDE_VALIDITY",
          required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false });
        continue;
      }
      const determination = scoped[0]!.applicability!.determination;
      if (determination === "INDETERMINATE") {
        results.push({ controlId, ruleId: null, outcome: "INDETERMINATE",
          reasonCode: "REGULATORY_APPLICABILITY_UNDETERMINED", required: true,
          approvalRoles: [], minApprovers: 0, separationFromAgent: false });
        continue;
      }
      if (determination === "NOT_APPLICABLE") {
        results.push({ controlId, ruleId: null, outcome: "NOT_APPLICABLE",
          reasonCode: "REGULATORY_OPERATOR_DETERMINED_NOT_APPLICABLE", required: false,
          approvalRoles: [], minApprovers: 0, separationFromAgent: false });
        continue;
      }
    }
    const catalog = CONTROL_BY_ID.get(controlId);
    if (!catalog || Date.parse(catalog.appliesFrom) > at.getTime() ||
        (catalog.expiresAt && Date.parse(catalog.expiresAt) <= at.getTime())) {
      results.push({ controlId, ruleId: null, outcome: "INDETERMINATE", reasonCode: "REGULATORY_CONTROL_LIFECYCLE_UNKNOWN",
        required: true, approvalRoles: [], minApprovers: 0, separationFromAgent: false });
      continue;
    }
    const matches = bundle.rules.filter((rule) => rule.controlId === controlId && actionMatches(rule, validatedAction));
    if (matches.length === 0) {
      results.push({ controlId, ruleId: null, outcome: "INDETERMINATE", reasonCode: "REGULATORY_ACTION_CLASSIFICATION_MISSING",
        required: false, approvalRoles: [], minApprovers: 0, separationFromAgent: false });
      continue;
    }
    for (const rule of matches) results.push({ controlId, ruleId: rule.ruleId, outcome: rule.outcome,
      reasonCode: `REGULATORY_${rule.outcome}`, required: rule.required, approvalRoles: [...rule.approvalRoles].sort(),
      minApprovers: rule.minApprovers, separationFromAgent: rule.separationFromAgent });
  }
  const overall = results.reduce<RegulatoryOutcomeV2>((value, current) => RANK[current.outcome] > RANK[value] ? current.outcome : value,
    results.length === 0 ? "NOT_APPLICABLE" : "ALLOW");
  return { version: 2, policyId: bundle.policyId, policyDigest: digest,
    catalogDigest: regulatoryControlCatalogDigestV2(), actionDigest,
    evaluatedAt: at.toISOString(), outcome: overall,
    reasonCode: overall === "ALLOW" ? "REGULATORY_CONTROLS_ALLOW" :
      overall === "NOT_APPLICABLE" ? "REGULATORY_NOT_APPLICABLE" :
        overall === "REQUIRE_APPROVAL" ? "REGULATORY_APPROVAL_REQUIRED" :
          overall === "DENY" ? "REGULATORY_CONTROL_DENIED" : "REGULATORY_CONTROL_INDETERMINATE",
    profiles: bundle.profiles.map((profile) => profile.profileId).sort(), controls: results };
}

function approvalBody(value: HumanApprovalV2): Omit<HumanApprovalV2, "signature"> {
  const { signature: _signature, ...body } = value;
  return body;
}

export function createHumanApprovalV2(input: Omit<HumanApprovalV2,
  "artifactVersion" | "approvalId" | "issuerPublicKey" | "issuerPublicKeyId" | "algorithm" | "signature"> & { approvalId?: string },
keyPair: KeyPair): HumanApprovalV2 {
  if (!validateKeyPair(keyPair)) throw new TypeError("REGULATORY_APPROVAL_KEY_INVALID");
  const body: Omit<HumanApprovalV2, "signature"> = {
    artifactVersion: 2, approvalId: input.approvalId ?? `apv_${randomUUID()}`,
    actionDigest: input.actionDigest, decision: input.decision, approverId: input.approverId,
    authorityReference: input.authorityReference, role: input.role, tenantId: input.tenantId,
    audience: input.audience, policyDigest: input.policyDigest, approvedAt: input.approvedAt,
    expiresAt: input.expiresAt, nonce: input.nonce, issuerPublicKey: keyPair.publicKeyDer,
    issuerPublicKeyId: publicKeyId(keyPair.publicKeyDer), algorithm: "ed25519",
  };
  const signature = ed25519Sign(null, Buffer.from(`${APPROVAL_DOMAIN}${canonicalize(body)}`, "utf8"),
    privateKeyFromDer(keyPair.privateKeyDer)).toString("base64");
  return { ...body, signature };
}

export function hashHumanApprovalV2(value: unknown): string {
  const approval = strictCopy<HumanApprovalV2>(value, 65_536);
  if (!approval || !verifyHumanApprovalShape(approval)) throw new TypeError("REGULATORY_APPROVAL_INVALID");
  return sha256Hex(`besa:regulatory-human-approval:v2\0${canonicalize(approval)}`);
}

function verifyHumanApprovalShape(a: HumanApprovalV2): boolean {
  const allowed = ["artifactVersion", "approvalId", "actionDigest", "decision", "approverId", "authorityReference", "role", "tenantId", "audience", "policyDigest", "approvedAt", "expiresAt", "nonce", "issuerPublicKey", "issuerPublicKeyId", "algorithm", "signature"];
  try {
    return isObject(a) && fields(a, allowed) && Object.keys(a).length === allowed.length &&
      a.artifactVersion === 2 && typeof a.approvalId === "string" && /^apv_[0-9a-f-]{36}$/.test(a.approvalId) &&
      HASH.test(a.actionDigest) && (a.decision === "APPROVE" || a.decision === "REJECT") &&
      [a.approverId, a.authorityReference, a.role, a.tenantId, a.audience].every((value) => typeof value === "string" && TEXT.test(value)) &&
      HASH.test(a.policyDigest) && iso(a.approvedAt) && iso(a.expiresAt) && Date.parse(a.approvedAt) < Date.parse(a.expiresAt) &&
      typeof a.nonce === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(a.nonce) &&
      typeof a.issuerPublicKey === "string" && publicKeyId(a.issuerPublicKey) === a.issuerPublicKeyId &&
      a.algorithm === "ed25519" && typeof a.signature === "string" &&
      Buffer.from(a.signature, "base64").length === 64 && Buffer.from(a.signature, "base64").toString("base64") === a.signature;
  } catch { return false; }
}

export function verifyHumanApprovalV2(value: unknown, expected: {
  action: ActionEnvelopeV1; policyDigest: string; tenantId: string; audience: string;
}, trustStore: TrustStore, at = new Date(), purpose: "verify" | "admit" = "verify"):
  { valid: boolean; reasonCode: string; approval?: HumanApprovalV2 } {
  const approval = strictCopy<HumanApprovalV2>(value, 65_536);
  if (!approval || !verifyHumanApprovalShape(approval)) return { valid: false, reasonCode: "SCHEMA_REGULATORY_APPROVAL_INVALID" };
  try {
    const body = approvalBody(approval);
    const validSignature = ed25519Verify(null, Buffer.from(`${APPROVAL_DOMAIN}${canonicalize(body)}`, "utf8"),
      publicKeyFromDer(approval.issuerPublicKey), Buffer.from(approval.signature, "base64"));
    if (!validSignature) return { valid: false, reasonCode: "SIGNATURE_REGULATORY_APPROVAL_INVALID" };
    if (approval.actionDigest !== hashActionEnvelope(expected.action) || approval.policyDigest !== expected.policyDigest ||
        approval.tenantId !== expected.tenantId || approval.audience !== expected.audience) {
      return { valid: false, reasonCode: "REGULATORY_APPROVAL_BINDING_MISMATCH" };
    }
    if (approval.decision !== "APPROVE") return { valid: false, reasonCode: "REGULATORY_APPROVAL_REJECTED" };
    if (!Number.isFinite(at.getTime()) || Date.parse(approval.approvedAt) > at.getTime() || Date.parse(approval.expiresAt) <= at.getTime()) {
      return { valid: false, reasonCode: "REGULATORY_APPROVAL_EXPIRED_OR_NOT_YET_VALID" };
    }
    const trust = checkTrustedKey(trustStore, approval.issuerPublicKey, approval.approvedAt, purpose, at);
    if (!trust.valid) return { valid: false, reasonCode: "REGULATORY_APPROVER_UNTRUSTED" };
    return { valid: true, reasonCode: "REGULATORY_APPROVAL_VALID", approval };
  } catch { return { valid: false, reasonCode: "REGULATORY_APPROVAL_VERIFIER_ERROR" }; }
}

export function satisfyRegulatoryApprovalsV2(
  evaluation: RegulatoryEvaluationV2, action: ActionEnvelopeV1, approvals: unknown[], trustStore: TrustStore,
  context: { tenantId: string; audience: string; approvers: TrustedApproverBindingV2[] }, at = new Date(),
  purpose: "verify" | "admit" = "verify",
): { allowed: boolean; reasonCode: string; approvalDigests: string[] } {
  if (evaluation.outcome === "DENY" || evaluation.outcome === "INDETERMINATE") {
    return { allowed: false, reasonCode: evaluation.reasonCode, approvalDigests: [] };
  }
  const requirements = evaluation.controls.filter((item) => item.outcome === "REQUIRE_APPROVAL");
  if (requirements.length === 0) return { allowed: evaluation.outcome === "ALLOW" || evaluation.outcome === "NOT_APPLICABLE",
    reasonCode: evaluation.outcome === "NOT_APPLICABLE" ? "REGULATORY_NOT_APPLICABLE_CONTINUE_AUTHORIZATION" : "REGULATORY_CONTROLS_ALLOW",
    approvalDigests: [] };
  const verified = approvals.map((item) => verifyHumanApprovalV2(item, {
    action, policyDigest: evaluation.policyDigest, tenantId: context.tenantId, audience: context.audience,
  }, trustStore, at, purpose));
  if (verified.some((result) => !result.valid || !result.approval)) {
    return { allowed: false, reasonCode: verified.find((result) => !result.valid)?.reasonCode ?? "REGULATORY_APPROVAL_REQUIRED", approvalDigests: [] };
  }
  const valid = verified.map((result) => result.approval!);
  for (const approval of valid) {
    const binding = context.approvers.find((item) => item.publicKeyId === approval.issuerPublicKeyId);
    if (!binding || binding.approverId !== approval.approverId ||
        binding.authorityReference !== approval.authorityReference || !binding.roles.includes(approval.role)) {
      return { allowed: false, reasonCode: "REGULATORY_APPROVER_IDENTITY_OR_AUTHORITY_UNBOUND", approvalDigests: [] };
    }
  }
  for (const requirement of requirements) {
    const candidates = valid.filter((approval) => requirement.approvalRoles.includes(approval.role) &&
      (!requirement.separationFromAgent || approval.approverId !== action.agentId));
    if (new Set(candidates.map((approval) => approval.approverId)).size < requirement.minApprovers) {
      return { allowed: false, reasonCode: "REGULATORY_APPROVAL_QUORUM_UNSATISFIED", approvalDigests: [] };
    }
  }
  const ids = valid.map((approval) => approval.approverId);
  if (new Set(ids).size !== ids.length) return { allowed: false, reasonCode: "REGULATORY_APPROVER_NOT_DISTINCT", approvalDigests: [] };
  return { allowed: true, reasonCode: "REGULATORY_APPROVALS_SATISFIED",
    approvalDigests: valid.map(hashHumanApprovalV2).sort() };
}

export function createRegulatoryEvidenceV2(input: {
  requestDigest: string;
  evaluation: RegulatoryEvaluationV2;
  outcome?: RegulatoryOutcomeV2;
  reasonCode?: string;
  approvalDigests?: string[];
  tenantId: string;
  audience: string;
  executorId: string;
  issuedAt: string;
  validUntil: string;
  issuerId: string;
}, keyPair: KeyPair): RegulatoryEvidenceV2 {
  if (!validateKeyPair(keyPair)) throw new TypeError("REGULATORY_EVIDENCE_KEY_INVALID");
  const approvalDigests = [...(input.approvalDigests ?? [])].sort();
  const body: Omit<RegulatoryEvidenceV2, "signature"> = {
    artifactVersion: 2,
    evidenceId: `rge_${randomUUID()}`,
    requestDigest: input.requestDigest,
    evaluation: input.evaluation,
    outcome: input.outcome ?? input.evaluation.outcome,
    reasonCode: input.reasonCode ?? input.evaluation.reasonCode,
    approvalDigests,
    tenantId: input.tenantId,
    audience: input.audience,
    executorId: input.executorId,
    issuedAt: input.issuedAt,
    validUntil: input.validUntil,
    issuerId: input.issuerId,
    issuerPublicKey: keyPair.publicKeyDer,
    issuerPublicKeyId: publicKeyId(keyPair.publicKeyDer),
    algorithm: "ed25519",
  };
  if (!validateRegulatoryEvidenceBody(body)) throw new TypeError("REGULATORY_EVIDENCE_INVALID");
  const signature = ed25519Sign(null, Buffer.from(`${EVIDENCE_DOMAIN}${canonicalize(body)}`, "utf8"),
    privateKeyFromDer(keyPair.privateKeyDer)).toString("base64");
  return { ...body, signature };
}

export function createRegulatoryEvidenceForAdmissionV2(input: {
  request: PreExecutionRequestV1;
  evaluation: RegulatoryEvaluationV2;
  outcome?: RegulatoryOutcomeV2;
  reasonCode?: string;
  approvalDigests?: string[];
  tenantId: string;
  audience: string;
  executorId: string;
  issuedAt: string;
  validUntil: string;
  issuerId: string;
}, keyPair: KeyPair): RegulatoryEvidenceV2 {
  return createRegulatoryEvidenceV2({ ...input, requestDigest: hashPreExecutionRequest(input.request) }, keyPair);
}

function validateRegulatoryEvaluation(value: unknown): value is RegulatoryEvaluationV2 {
  if (!isObject(value) || !fields(value, ["version", "policyId", "policyDigest", "catalogDigest", "actionDigest", "evaluatedAt", "outcome", "reasonCode", "profiles", "controls"]) ||
      value.version !== 2 || typeof value.policyId !== "string" || !TEXT.test(value.policyId) ||
      typeof value.policyDigest !== "string" || !HASH.test(value.policyDigest) ||
      typeof value.catalogDigest !== "string" || !HASH.test(value.catalogDigest) ||
      typeof value.actionDigest !== "string" || !HASH.test(value.actionDigest) || !iso(value.evaluatedAt) ||
      !["ALLOW", "DENY", "REQUIRE_APPROVAL", "NOT_APPLICABLE", "INDETERMINATE"].includes(String(value.outcome)) ||
      typeof value.reasonCode !== "string" || !/^[A-Z][A-Z0-9_]{0,127}$/.test(value.reasonCode) ||
      !Array.isArray(value.profiles) || value.profiles.length > 32 || value.profiles.some((id) => typeof id !== "string" || !NAME.test(id)) ||
      !Array.isArray(value.controls) || value.controls.length > 512) return false;
  return value.profiles.every((id) => NAME.test(id)) && new Set(value.profiles).size === value.profiles.length &&
    value.controls.every((control) => isObject(control) &&
      fields(control, ["controlId", "ruleId", "outcome", "reasonCode", "required", "approvalRoles", "minApprovers", "separationFromAgent"]) &&
      typeof control.controlId === "string" && CONTROL_BY_ID.has(control.controlId) &&
      (control.ruleId === null || (typeof control.ruleId === "string" && NAME.test(control.ruleId))) &&
      ["ALLOW", "DENY", "REQUIRE_APPROVAL", "NOT_APPLICABLE", "INDETERMINATE"].includes(String(control.outcome)) &&
      typeof control.reasonCode === "string" && /^[A-Z][A-Z0-9_]{0,127}$/.test(control.reasonCode) &&
      typeof control.required === "boolean" && Number.isSafeInteger(control.minApprovers) &&
      (control.minApprovers as number) >= 0 && (control.minApprovers as number) <= 8 &&
      typeof control.separationFromAgent === "boolean" && Array.isArray(control.approvalRoles) &&
      control.approvalRoles.every((role) => typeof role === "string" && NAME.test(role)) &&
      new Set(control.approvalRoles).size === control.approvalRoles.length &&
      (control.outcome !== "REQUIRE_APPROVAL" || ((control.minApprovers as number) > 0 && control.approvalRoles.length > 0)));
}

function validateRegulatoryEvidenceBody(value: unknown): value is Omit<RegulatoryEvidenceV2, "signature"> {
  if (!isObject(value) || !fields(value, ["artifactVersion", "evidenceId", "requestDigest", "evaluation", "outcome", "reasonCode", "approvalDigests", "tenantId", "audience", "executorId", "issuedAt", "validUntil", "issuerId", "issuerPublicKey", "issuerPublicKeyId", "algorithm"]) ||
      Object.keys(value).length !== 16 || value.artifactVersion !== 2 ||
      typeof value.evidenceId !== "string" || !/^rge_[0-9a-f-]{36}$/.test(value.evidenceId) ||
      typeof value.requestDigest !== "string" || !HASH.test(value.requestDigest) || !validateRegulatoryEvaluation(value.evaluation) ||
      !["ALLOW", "DENY", "REQUIRE_APPROVAL", "NOT_APPLICABLE", "INDETERMINATE"].includes(String(value.outcome)) ||
      typeof value.reasonCode !== "string" || !/^[A-Z][A-Z0-9_]{0,127}$/.test(value.reasonCode) ||
      !Array.isArray(value.approvalDigests) || value.approvalDigests.some((item) => typeof item !== "string" || !HASH.test(item)) ||
      new Set(value.approvalDigests).size !== value.approvalDigests.length ||
      ![value.tenantId, value.audience, value.executorId, value.issuerId].every((item) => typeof item === "string" && TEXT.test(item)) ||
      !iso(value.issuedAt) || !iso(value.validUntil) || Date.parse(value.validUntil) <= Date.parse(value.issuedAt) ||
      typeof value.issuerPublicKey !== "string" || publicKeyId(value.issuerPublicKey) !== value.issuerPublicKeyId ||
      value.algorithm !== "ed25519") return false;
  try { publicKeyFromDer(value.issuerPublicKey as string); return true; } catch { return false; }
}

export function hashRegulatoryEvidenceV2(value: unknown): string {
  const evidence = strictCopy<RegulatoryEvidenceV2>(value, 262_144);
  if (!evidence || !verifyRegulatoryEvidenceShape(evidence)) throw new TypeError("REGULATORY_EVIDENCE_INVALID");
  return sha256Hex(`besa:regulatory-evidence-artifact:v2\0${canonicalize(evidence)}`);
}

function verifyRegulatoryEvidenceShape(value: RegulatoryEvidenceV2): boolean {
  const { signature: _signature, ...body } = value;
  try {
    return validateRegulatoryEvidenceBody(body) && typeof value.signature === "string" &&
      Buffer.from(value.signature, "base64").length === 64 &&
      Buffer.from(value.signature, "base64").toString("base64") === value.signature;
  } catch { return false; }
}

export function verifyRegulatoryEvidenceV2(value: unknown, expected: {
  action: ActionEnvelopeV1;
  requestDigest: string;
  tenantId: string;
  audience: string;
  executorId: string;
  issuerId: string;
  issuerPublicKeyId: string;
  historicalIssuerPublicKeyIds?: string[];
  policy: RegulatoryPolicyBundleV2;
  approvals?: unknown[];
  trustedApprovers?: TrustedApproverBindingV2[];
}, trustStore: TrustStore, at = new Date(), purpose: "verify" | "admit" = "verify"):
  { valid: boolean; reasonCode: string; evidence?: RegulatoryEvidenceV2 } {
  const evidence = strictCopy<RegulatoryEvidenceV2>(value, 262_144);
  if (!evidence || !verifyRegulatoryEvidenceShape(evidence)) return { valid: false, reasonCode: "SCHEMA_REGULATORY_EVIDENCE_INVALID" };
  try {
    const { signature, ...body } = evidence;
    if (!ed25519Verify(null, Buffer.from(`${EVIDENCE_DOMAIN}${canonicalize(body)}`, "utf8"),
      publicKeyFromDer(evidence.issuerPublicKey), Buffer.from(signature, "base64"))) {
      return { valid: false, reasonCode: "SIGNATURE_REGULATORY_EVIDENCE_INVALID" };
    }
    const trusted = checkTrustedKey(trustStore, evidence.issuerPublicKey, evidence.issuedAt, purpose, at);
    if (!trusted.valid) return { valid: false, reasonCode: "REGULATORY_EVIDENCE_ISSUER_UNTRUSTED" };
    const historicalIssuerKey = purpose === "verify" &&
      expected.historicalIssuerPublicKeyIds?.includes(evidence.issuerPublicKeyId) === true;
    if (!validateRegulatoryPolicyBundleV2(expected.policy) || evidence.issuerId !== expected.issuerId ||
        (evidence.issuerPublicKeyId !== expected.issuerPublicKeyId && !historicalIssuerKey) ||
        evidence.requestDigest !== expected.requestDigest || evidence.tenantId !== expected.tenantId ||
        evidence.audience !== expected.audience || evidence.executorId !== expected.executorId ||
        evidence.evaluation.actionDigest !== hashActionEnvelope(expected.action) ||
        evidence.evaluation.policyDigest !== hashRegulatoryPolicyBundleV2(expected.policy)) {
      return { valid: false, reasonCode: "REGULATORY_EVIDENCE_BINDING_MISMATCH" };
    }
    if (!Number.isFinite(at.getTime()) || Date.parse(evidence.issuedAt) > at.getTime() ||
        Date.parse(evidence.validUntil) <= at.getTime() || Date.parse(evidence.validUntil) > Date.parse(expected.action.expiresAt)) {
      return { valid: false, reasonCode: "REGULATORY_EVIDENCE_EXPIRED_OR_NOT_YET_VALID" };
    }
    const evaluatedAt = new Date(evidence.evaluation.evaluatedAt);
    if (evaluatedAt.getTime() > Date.parse(evidence.issuedAt) ||
        evaluatedAt.getTime() > at.getTime() ||
        evaluatedAt.getTime() < Date.parse(evidence.issuedAt) - 24 * 60 * 60 * 1000) {
      return { valid: false, reasonCode: "REGULATORY_EVALUATION_TIME_INVALID" };
    }
    const historical = evaluateRegulatoryPolicyV2(expected.action, expected.policy, evaluatedAt);
    if (canonicalize(historical.controls) !== canonicalize(evidence.evaluation.controls) ||
        historical.outcome !== evidence.evaluation.outcome || historical.policyDigest !== evidence.evaluation.policyDigest) {
      return { valid: false, reasonCode: "REGULATORY_POLICY_EVALUATION_MISMATCH" };
    }
    if (evidence.outcome !== evidence.evaluation.outcome || evidence.reasonCode !== evidence.evaluation.reasonCode ||
        evidence.evaluation.catalogDigest !== regulatoryControlCatalogDigestV2() ||
        canonicalize(evidence.evaluation.profiles) !== canonicalize(expected.policy.profiles.map((profile) => profile.profileId).sort())) {
      return { valid: false, reasonCode: "REGULATORY_EVIDENCE_SEMANTICS_MISMATCH" };
    }
    const approvalRequired = evidence.evaluation.controls.some((item) => item.outcome === "REQUIRE_APPROVAL");
    if (approvalRequired && (!expected.approvals || !expected.trustedApprovers)) {
      return { valid: false, reasonCode: "REGULATORY_APPROVAL_EVIDENCE_REQUIRED" };
    }
    if (expected.approvals || expected.trustedApprovers) {
      if (!expected.approvals || !expected.trustedApprovers) {
        return { valid: false, reasonCode: "REGULATORY_APPROVAL_VERIFICATION_CONTEXT_INCOMPLETE" };
      }
      const approvalResult = satisfyRegulatoryApprovalsV2(evidence.evaluation, expected.action,
        expected.approvals, trustStore, { tenantId: expected.tenantId, audience: expected.audience,
          approvers: expected.trustedApprovers }, at, purpose);
      if (!approvalResult.allowed || canonicalize(approvalResult.approvalDigests) !== canonicalize(evidence.approvalDigests)) {
        return { valid: false, reasonCode: approvalResult.allowed
          ? "REGULATORY_APPROVAL_EVIDENCE_MISMATCH" : approvalResult.reasonCode };
      }
    }
    return { valid: true, reasonCode: "REGULATORY_EVIDENCE_VALID", evidence };
  } catch { return { valid: false, reasonCode: "REGULATORY_EVIDENCE_VERIFIER_ERROR" }; }
}

export function regulatoryEvidenceDigestV2(value: RegulatoryEvaluationV2): string {
  return sha256Hex(`besa:regulatory-evaluation:v2\0${canonicalize(value)}`);
}
