import { createHash } from "node:crypto";
import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import type { OperationProfileDefinitionBodyV2, OperationProfileIntentV2,
  SignedOperationProfileV2 } from "./operation-profile.js";

const ACTION = "dsa.statement-reasons.submit";
const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const COUNTRY = /^[A-Z]{2}$/;
const ALLOWED_CHANNELS = new Set(["internal-complaint", "out-of-court-settlement", "judicial-redress"]);

const DSA_STATEMENT_FIELDS = new Set([
  "decision_visibility", "decision_visibility_other", "decision_monetary", "decision_monetary_other",
  "decision_provision", "decision_account", "account_type", "decision_facts", "decision_ground",
  "decision_ground_reference_url", "illegal_content_legal_ground", "illegal_content_explanation",
  "incompatible_content_ground", "incompatible_content_explanation", "incompatible_content_illegal",
  "content_type", "content_type_other", "category", "category_addition", "category_specification",
  "content_id", "category_specification_other", "territorial_scope", "content_language", "content_date",
  "application_date", "end_date_account_restriction", "end_date_monetary_restriction",
  "end_date_service_restriction", "end_date_visibility_restriction", "source_type", "source_identity",
  "automated_detection", "automated_decision", "puid",
]);
const DECISION_VISIBILITY = new Set([
  "DECISION_VISIBILITY_CONTENT_REMOVED", "DECISION_VISIBILITY_CONTENT_DISABLED",
  "DECISION_VISIBILITY_CONTENT_DEMOTED", "DECISION_VISIBILITY_CONTENT_AGE_RESTRICTED",
  "DECISION_VISIBILITY_CONTENT_INTERACTION_RESTRICTED", "DECISION_VISIBILITY_CONTENT_LABELLED",
  "DECISION_VISIBILITY_OTHER",
]);
const DECISION_MONETARY = new Set([
  "DECISION_MONETARY_SUSPENSION", "DECISION_MONETARY_TERMINATION", "DECISION_MONETARY_OTHER",
]);
const DECISION_PROVISION = new Set([
  "DECISION_PROVISION_PARTIAL_SUSPENSION", "DECISION_PROVISION_TOTAL_SUSPENSION",
  "DECISION_PROVISION_PARTIAL_TERMINATION", "DECISION_PROVISION_TOTAL_TERMINATION",
]);
const DECISION_ACCOUNT = new Set(["DECISION_ACCOUNT_SUSPENDED", "DECISION_ACCOUNT_TERMINATED"]);
const CONTENT_TYPES = new Set([
  "CONTENT_TYPE_APP", "CONTENT_TYPE_AUDIO", "CONTENT_TYPE_IMAGE", "CONTENT_TYPE_PRODUCT",
  "CONTENT_TYPE_SYNTHETIC_MEDIA", "CONTENT_TYPE_TEXT", "CONTENT_TYPE_VIDEO", "CONTENT_TYPE_OTHER",
]);
const STATEMENT_CATEGORIES = new Set([
  "STATEMENT_CATEGORY_ANIMAL_WELFARE", "STATEMENT_CATEGORY_CONSUMER_INFORMATION",
  "STATEMENT_CATEGORY_CYBER_VIOLENCE", "STATEMENT_CATEGORY_CYBER_VIOLENCE_AGAINST_WOMEN",
  "STATEMENT_CATEGORY_DATA_PROTECTION_AND_PRIVACY_VIOLATIONS", "STATEMENT_CATEGORY_ILLEGAL_OR_HARMFUL_SPEECH",
  "STATEMENT_CATEGORY_INTELLECTUAL_PROPERTY_INFRINGEMENTS",
  "STATEMENT_CATEGORY_NEGATIVE_EFFECTS_ON_CIVIC_DISCOURSE_OR_ELECTIONS",
  "STATEMENT_CATEGORY_NOT_SPECIFIED_NOTICE", "STATEMENT_CATEGORY_OTHER_VIOLATION_TC",
  "STATEMENT_CATEGORY_PROTECTION_OF_MINORS", "STATEMENT_CATEGORY_RISK_FOR_PUBLIC_SECURITY",
  "STATEMENT_CATEGORY_SCAMS_AND_FRAUD", "STATEMENT_CATEGORY_SELF_HARM",
  "STATEMENT_CATEGORY_UNSAFE_AND_PROHIBITED_PRODUCTS", "STATEMENT_CATEGORY_VIOLENCE",
]);
const CATEGORY_SPECIFICATIONS = new Set([
  "KEYWORD_ANIMAL_HARM", "KEYWORD_ADULT_SEXUAL_MATERIAL", "KEYWORD_AGE_SPECIFIC_RESTRICTIONS",
  "KEYWORD_AGE_SPECIFIC_RESTRICTIONS_MINORS", "KEYWORD_BIOMETRIC_DATA_BREACH",
  "KEYWORD_BULLYING_AGAINST_GIRLS", "KEYWORD_CHILD_SEXUAL_ABUSE_MATERIAL",
  "KEYWORD_CHILD_SEXUAL_ABUSE_MATERIAL_DEEPFAKE", "KEYWORD_CONTENT_PROMOTING_EATING_DISORDERS",
  "KEYWORD_COORDINATED_HARM", "KEYWORD_COPYRIGHT_INFRINGEMENT", "KEYWORD_CYBER_BULLYING_INTIMIDATION",
  "KEYWORD_CYBER_HARASSMENT", "KEYWORD_CYBER_HARASSMENT_AGAINST_WOMEN", "KEYWORD_CYBER_INCITEMENT",
  "KEYWORD_CYBER_STALKING", "KEYWORD_CYBER_STALKING_AGAINST_WOMEN", "KEYWORD_DATA_FALSIFICATION",
  "KEYWORD_DEFAMATION", "KEYWORD_DESIGN_INFRINGEMENT", "KEYWORD_DISCRIMINATION",
  "KEYWORD_MISINFORMATION_DISINFORMATION", "KEYWORD_FEMALE_GENDERED_DISINFORMATION",
  "KEYWORD_GEOGRAPHIC_INDICATIONS_INFRINGEMENTS", "KEYWORD_GEOGRAPHICAL_REQUIREMENTS",
  "KEYWORD_GOODS_SERVICES_NOT_PERMITTED", "KEYWORD_GROOMING_SEXUAL_ENTICEMENT_MINORS",
  "KEYWORD_HATE_SPEECH", "KEYWORD_HIDDEN_ADVERTISEMENT", "KEYWORD_HUMAN_EXPLOITATION",
  "KEYWORD_HUMAN_TRAFFICKING", "KEYWORD_ILLEGAL_ORGANIZATIONS", "KEYWORD_IMPERSONATION_ACCOUNT_HIJACKING",
  "KEYWORD_INAUTHENTIC_ACCOUNTS", "KEYWORD_INAUTHENTIC_LISTINGS", "KEYWORD_INAUTHENTIC_USER_REVIEWS",
  "KEYWORD_INCITEMENT_AGAINST_WOMEN", "KEYWORD_INCITEMENT_VIOLENCE_HATRED",
  "KEYWORD_INSUFFICIENT_INFORMATION_ON_TRADERS", "KEYWORD_LANGUAGE_REQUIREMENTS",
  "KEYWORD_MISLEADING_INFO_CONSUMER_RIGHTS", "KEYWORD_MISLEADING_INFO_GOODS_SERVICES",
  "KEYWORD_MISSING_PROCESSING_GROUND", "KEYWORD_NON_CONSENSUAL_IMAGE_SHARING",
  "KEYWORD_NON_CONSENSUAL_IMAGE_SHARING_AGAINST_WOMEN", "KEYWORD_NON_CONSENSUAL_MATERIAL_DEEPFAKE",
  "KEYWORD_NON_CONSENSUAL_MATERIAL_DEEPFAKE_AGAINST_WOMEN", "KEYWORD_NONCOMPLIANCE_PRICING",
  "KEYWORD_NUDITY", "KEYWORD_PATENT_INFRINGEMENT", "KEYWORD_PHISHING", "KEYWORD_PROHIBITED_PRODUCTS",
  "KEYWORD_PYRAMID_SCHEMES", "KEYWORD_RIGHT_TO_BE_FORGOTTEN", "KEYWORD_OTHER",
  "KEYWORD_RISK_ENVIRONMENTAL_DAMAGE", "KEYWORD_RISK_PUBLIC_HEALTH", "KEYWORD_SELF_MUTILATION",
  "KEYWORD_STALKING", "KEYWORD_SUICIDE", "KEYWORD_TERRORIST_CONTENT", "KEYWORD_TRADE_SECRET_INFRINGEMENT",
  "KEYWORD_TRADEMARK_INFRINGEMENT", "KEYWORD_TRAFFICKING_WOMEN_GIRLS", "KEYWORD_UNLAWFUL_SALE_ANIMALS",
  "KEYWORD_UNSAFE_CHALLENGES", "KEYWORD_UNSAFE_PRODUCTS", "KEYWORD_VIOLATION_EU_LAW",
  "KEYWORD_VIOLATION_NATIONAL_LAW",
]);
const EEA_COUNTRIES = new Set([
  "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU", "IE", "IS",
  "IT", "LI", "LT", "LU", "LV", "MT", "NL", "NO", "PL", "PT", "RO", "SE", "SI", "SK",
]);
const ISO_639_1 = new Set(("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv " +
  "cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia " +
  "id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv " +
  "mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro " +
  "ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty " +
  "ug uk ur uz ve vi vo wa wo xh yi yo za zh zu").split(" "));
const SOURCE_TYPES = new Set([
  "SOURCE_ARTICLE_16", "SOURCE_TRUSTED_FLAGGER", "SOURCE_TYPE_OTHER_NOTIFICATION", "SOURCE_VOLUNTARY",
]);
const AUTOMATED_DECISIONS = new Set([
  "AUTOMATED_DECISION_FULLY", "AUTOMATED_DECISION_PARTIALLY", "AUTOMATED_DECISION_NOT_AUTOMATED",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function validText(value: unknown, maximum: number): value is string {
  return typeof value === "string" && [...value].length > 0 && [...value].length <= maximum && !CONTROL.test(value);
}

function validDate(value: unknown, earliest: string): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/u.test(value) || value < earliest) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function hasValue(body: Record<string, unknown>, key: string): boolean {
  return Object.hasOwn(body, key) && body[key] !== null && body[key] !== "";
}

function validEnumArray(value: unknown, allowed: Set<string>, minimum = 1): value is string[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype ||
      value.length < minimum || value.length > allowed.size) return false;
  const keys = Reflect.ownKeys(value);
  if (keys.length !== value.length + 1 || !keys.includes("length") ||
      keys.some((key) => typeof key !== "string" || key !== "length" &&
        (!/^(?:0|[1-9]\d*)$/u.test(key) || Number(key) >= value.length))) return false;
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) ||
        typeof descriptor.value !== "string" || !allowed.has(descriptor.value)) return false;
  }
  return new Set(value).size === value.length;
}

function validEan13Identifier(value: unknown): boolean {
  return typeof value === "string" && exactMatch(/^\d{13}$/u, value);
}

/**
 * Validates the Commission-documented DSA Transparency Database statement
 * payload contract updated 2025-07-01. The Commission does not publish a JSON
 * Schema; this is structural validation, not legal or content adequacy review.
 */
export function validateDsaTransparencyStatementV2(payload: unknown): boolean {
  if (!isRecord(payload) || Object.keys(payload).some((key) => !DSA_STATEMENT_FIELDS.has(key)) ||
      Reflect.ownKeys(payload).length !== Object.keys(payload).length ||
      Object.getOwnPropertySymbols(payload).length !== 0 ||
      Object.values(Object.getOwnPropertyDescriptors(payload)).some((descriptor) => !("value" in descriptor))) {
    return false;
  }
  const body = payload;
  if (Object.values(body).some((value) => value === null || value === "" || Array.isArray(value) && value.length === 0)) {
    return false;
  }
  const actionFields = ["decision_visibility", "decision_monetary", "decision_provision", "decision_account"];
  if (!actionFields.some((key) => hasValue(body, key))) return false;
  if (hasValue(body, "decision_visibility") && !validEnumArray(body.decision_visibility, DECISION_VISIBILITY)) return false;
  if (hasValue(body, "decision_monetary") &&
      (typeof body.decision_monetary !== "string" || !DECISION_MONETARY.has(body.decision_monetary))) return false;
  if (hasValue(body, "decision_provision") &&
      (typeof body.decision_provision !== "string" || !DECISION_PROVISION.has(body.decision_provision))) return false;
  if (hasValue(body, "decision_account") &&
      (typeof body.decision_account !== "string" || !DECISION_ACCOUNT.has(body.decision_account))) return false;
  if ((Array.isArray(body.decision_visibility) && body.decision_visibility.includes("DECISION_VISIBILITY_OTHER")) !==
      hasValue(body, "decision_visibility_other") ||
      (body.decision_monetary === "DECISION_MONETARY_OTHER") !== hasValue(body, "decision_monetary_other")) return false;
  if (hasValue(body, "decision_visibility_other") && !validText(body.decision_visibility_other, 500) ||
      hasValue(body, "decision_monetary_other") && !validText(body.decision_monetary_other, 500)) return false;
  if (hasValue(body, "account_type") && body.account_type !== "ACCOUNT_TYPE_BUSINESS" &&
      body.account_type !== "ACCOUNT_TYPE_PRIVATE") return false;
  if (!validText(body.decision_facts, 5000) ||
      (body.decision_ground !== "DECISION_GROUND_ILLEGAL_CONTENT" &&
       body.decision_ground !== "DECISION_GROUND_INCOMPATIBLE_CONTENT")) return false;
  if (hasValue(body, "decision_ground_reference_url")) {
    if (typeof body.decision_ground_reference_url !== "string") return false;
    try {
      const url = new URL(body.decision_ground_reference_url);
      if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password) return false;
    } catch { return false; }
  }
  const illegal = body.decision_ground === "DECISION_GROUND_ILLEGAL_CONTENT";
  const hasIllegalGround = hasValue(body, "illegal_content_legal_ground");
  const hasIllegalExplanation = hasValue(body, "illegal_content_explanation");
  const hasTermsGround = hasValue(body, "incompatible_content_ground");
  const hasTermsExplanation = hasValue(body, "incompatible_content_explanation");
  if ((illegal && (!hasIllegalGround || !hasIllegalExplanation)) ||
      (body.decision_ground === "DECISION_GROUND_INCOMPATIBLE_CONTENT" && (!hasTermsGround || !hasTermsExplanation)) ||
      hasIllegalGround && !validText(body.illegal_content_legal_ground, 500) ||
      hasIllegalExplanation && !validText(body.illegal_content_explanation, 2000) ||
      hasTermsGround && !validText(body.incompatible_content_ground, 500) ||
      hasTermsExplanation && !validText(body.incompatible_content_explanation, 2000)) return false;
  if (hasValue(body, "incompatible_content_illegal") &&
      body.incompatible_content_illegal !== "Yes" && body.incompatible_content_illegal !== "No") return false;
  if (!validEnumArray(body.content_type, CONTENT_TYPES) ||
      (body.content_type.includes("CONTENT_TYPE_OTHER") !== hasValue(body, "content_type_other")) ||
      hasValue(body, "content_type_other") && !validText(body.content_type_other, 500)) return false;
  if (typeof body.category !== "string" || !STATEMENT_CATEGORIES.has(body.category)) return false;
  if (hasValue(body, "category_addition") && !validEnumArray(body.category_addition, STATEMENT_CATEGORIES)) return false;
  if (hasValue(body, "category_specification") && !validEnumArray(body.category_specification, CATEGORY_SPECIFICATIONS)) return false;
  if (Array.isArray(body.category_specification) && body.category_specification.includes("KEYWORD_OTHER") !==
      hasValue(body, "category_specification_other")) return false;
  if (hasValue(body, "category_specification_other") && !validText(body.category_specification_other, 500)) return false;
  if (hasValue(body, "content_id")) {
    if (!isRecord(body.content_id) || Reflect.ownKeys(body.content_id).length !== 1 ||
        Object.values(Object.getOwnPropertyDescriptors(body.content_id)).some((descriptor) => !("value" in descriptor)) ||
        !validEan13Identifier(body.content_id["EAN-13"])) return false;
  }
  if (!validEnumArray(body.territorial_scope, EEA_COUNTRIES) ||
      hasValue(body, "content_language") &&
        (typeof body.content_language !== "string" || !ISO_639_1.has(body.content_language.toLowerCase()) ||
         body.content_language !== body.content_language.toUpperCase()) ||
      !validDate(body.content_date, "2000-01-01") || !validDate(body.application_date, "2020-01-01")) return false;
  for (const [key, actionKey] of [
    ["end_date_visibility_restriction", "decision_visibility"],
    ["end_date_monetary_restriction", "decision_monetary"],
    ["end_date_service_restriction", "decision_provision"],
    ["end_date_account_restriction", "decision_account"],
  ] as const) {
    if (hasValue(body, key) && (!validDate(body[key], body.application_date) || !hasValue(body, actionKey))) return false;
  }
  if (typeof body.source_type !== "string" || !SOURCE_TYPES.has(body.source_type) ||
      hasValue(body, "source_identity") && !validText(body.source_identity, 500) ||
      (body.automated_detection !== "Yes" && body.automated_detection !== "No") ||
      typeof body.automated_decision !== "string" || !AUTOMATED_DECISIONS.has(body.automated_decision) ||
      typeof body.puid !== "string" || !exactMatch(/^[A-Za-z0-9_-]{1,500}$/u, body.puid)) return false;
  return true;
}

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

function validReasonText(value: unknown): value is string {
  return typeof value === "string" && [...value].length > 0 && [...value].length <= 4000 && !CONTROL.test(value);
}

export function hashDsaReasonTextV2(text: string): string {
  if (typeof text !== "string") throw new TypeError("DSA reason text must be a string");
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function createDsaStatementReasonsProfileDefinitionV2(
  profileId: string,
  platformIssuerId: string,
  decisionIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(ID, platformIssuerId) || !exactMatch(ID, decisionIssuerId) || platformIssuerId === decisionIssuerId) {
    throw new TypeError("DSA profile identity is invalid");
  }
  return {
    artifactVersion: 2, profileId, profileVersion: "1.0.0", actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ["platformReference", "decisionReference", "affectedContentReference", "reasonDigest"],
    requiredEvidenceKinds: [
      { kind: "platform-submission-authority", trustedIssuerIds: [platformIssuerId] },
      { kind: "moderation-decision-reference", trustedIssuerIds: [decisionIssuerId] },
    ],
  };
}

export function createDsaTransparencyDatabaseProfileDefinitionV2(
  profileId: string,
  platformIssuerId: string,
  decisionIssuerId: string,
  privacyReviewIssuerId: string,
): OperationProfileDefinitionBodyV2 {
  if (!exactMatch(/^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/, profileId) ||
      !exactMatch(ID, platformIssuerId) || !exactMatch(ID, decisionIssuerId) ||
      !exactMatch(ID, privacyReviewIssuerId) ||
      new Set([platformIssuerId, decisionIssuerId, privacyReviewIssuerId]).size !== 3) {
    throw new TypeError("DSA Transparency Database profile identity is invalid");
  }
  return {
    artifactVersion: 2, profileId, profileVersion: "1.0.0", actionType: ACTION,
    payloadParameter: "submissionPayload",
    requiredAttributes: ["platformReference", "decisionReference", "puid"],
    requiredEvidenceKinds: [
      { kind: "platform-submission-authority", trustedIssuerIds: [platformIssuerId] },
      { kind: "moderation-decision-reference", trustedIssuerIds: [decisionIssuerId] },
      { kind: "statement-privacy-review", trustedIssuerIds: [privacyReviewIssuerId] },
    ],
  };
}

/** Receiver-side callback for the protected Commission API submission boundary. */
export function validateDsaTransparencyDatabaseSubmissionV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !validateDsaTransparencyStatementV2(payload) || !intent.attributes) return false;
  const body = payload as Record<string, unknown>;
  const attributes = intent.attributes;
  if (Object.keys(attributes).sort().join(",") !== "decisionReference,platformReference,puid" ||
      typeof attributes.platformReference !== "string" || !exactMatch(ID, attributes.platformReference) ||
      typeof attributes.decisionReference !== "string" || !exactMatch(ID, attributes.decisionReference) ||
      typeof attributes.puid !== "string" || attributes.puid !== body.puid ||
      !intent.evidence.some((item) => item.kind === "platform-submission-authority" &&
        item.reference === attributes.platformReference) ||
      !intent.evidence.some((item) => item.kind === "moderation-decision-reference" &&
        item.reference === attributes.decisionReference) ||
      intent.entityReference !== attributes.platformReference || intent.jurisdiction !== "EU" ||
      input.request.action.tool !== "dsa.statement-reasons" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `moderation-decision:${attributes.decisionReference}`) return false;
  return true;
}

/** Local structure and binding checks for a statement sent after a platform decision. */
export function validateDsaStatementReasonsV2(
  profile: SignedOperationProfileV2,
  payload: unknown,
  intent: OperationProfileIntentV2,
  input: PreExecutionAdmissionInput,
): boolean {
  if (profile.actionType !== ACTION || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const body = payload as Record<string, unknown>;
  const keys = ["version", "platformReference", "decisionReference", "affectedContentReference", "restriction",
    "contentStatus", "factsAndCircumstances", "basisReference", "automatedMeansUsed", "territorialScope",
    "duration", "redressChannels"].sort().join(",");
  if (Object.keys(body).sort().join(",") !== keys || body.version !== 1 ||
      typeof body.platformReference !== "string" || !exactMatch(ID, body.platformReference) ||
      typeof body.decisionReference !== "string" || !exactMatch(ID, body.decisionReference) ||
      typeof body.affectedContentReference !== "string" || !exactMatch(ID, body.affectedContentReference) ||
      (body.restriction !== "content-removal" && body.restriction !== "visibility-restriction" &&
       body.restriction !== "account-restriction" && body.restriction !== "other") ||
      (body.contentStatus !== "illegal-content" && body.contentStatus !== "terms-of-service") ||
      !validReasonText(body.factsAndCircumstances) ||
      typeof body.basisReference !== "string" || !exactMatch(ID, body.basisReference) ||
      typeof body.automatedMeansUsed !== "boolean" ||
      !Array.isArray(body.territorialScope) || body.territorialScope.length < 1 || body.territorialScope.length > 50 ||
      body.territorialScope.some((country) => typeof country !== "string" || !exactMatch(COUNTRY, country)) ||
      new Set(body.territorialScope).size !== body.territorialScope.length ||
      !(body.duration === null || (typeof body.duration === "string" && exactMatch(ID, body.duration))) ||
      !Array.isArray(body.redressChannels) || body.redressChannels.length < 1 || body.redressChannels.length > 3 ||
      body.redressChannels.some((channel) => typeof channel !== "string" || !ALLOWED_CHANNELS.has(channel)) ||
      new Set(body.redressChannels).size !== body.redressChannels.length) return false;
  if (!intent.evidence.some((item) => item.kind === "moderation-decision-reference" &&
      item.reference === body.decisionReference)) return false;
  if (!intent.evidence.some((item) => item.kind === "platform-submission-authority" &&
      item.reference === body.platformReference)) return false;
  if (!intent.attributes || intent.attributes.platformReference !== body.platformReference ||
      intent.entityReference !== body.platformReference || intent.jurisdiction !== "EU" ||
      intent.attributes.decisionReference !== body.decisionReference ||
      intent.attributes.affectedContentReference !== body.affectedContentReference ||
      typeof intent.attributes.reasonDigest !== "string" ||
      intent.attributes.reasonDigest !== hashDsaReasonTextV2(body.factsAndCircumstances as string) ||
      input.request.action.tool !== "dsa.statement-reasons" || input.request.action.operation !== "submit" ||
      input.request.action.resource !== `moderation-decision:${body.decisionReference}`) return false;
  return true;
}
