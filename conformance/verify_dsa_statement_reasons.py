"""Independent local contract checks for DSA Article 17 statement submission."""

import hashlib
import re
from datetime import date
from urllib.parse import urlsplit

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
TEXT = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]{1,4000}$")
COUNTRY = re.compile(r"^[A-Z]{2}$")
CHANNELS = {"internal-complaint", "out-of-court-settlement", "judicial-redress"}
FIELDS = {"version", "platformReference", "decisionReference", "affectedContentReference", "restriction",
          "contentStatus", "factsAndCircumstances", "basisReference", "automatedMeansUsed", "territorialScope",
          "duration", "redressChannels"}

DSA_API_FIELDS = {
    "decision_visibility", "decision_visibility_other", "decision_monetary", "decision_monetary_other",
    "decision_provision", "decision_account", "account_type", "decision_facts", "decision_ground",
    "decision_ground_reference_url", "illegal_content_legal_ground", "illegal_content_explanation",
    "incompatible_content_ground", "incompatible_content_explanation", "incompatible_content_illegal",
    "content_type", "content_type_other", "category", "category_addition", "category_specification",
    "content_id", "category_specification_other", "territorial_scope", "content_language", "content_date",
    "application_date", "end_date_account_restriction", "end_date_monetary_restriction",
    "end_date_service_restriction", "end_date_visibility_restriction", "source_type", "source_identity",
    "automated_detection", "automated_decision", "puid",
}
DSA_VISIBILITY = {"DECISION_VISIBILITY_CONTENT_REMOVED", "DECISION_VISIBILITY_CONTENT_DISABLED",
    "DECISION_VISIBILITY_CONTENT_DEMOTED", "DECISION_VISIBILITY_CONTENT_AGE_RESTRICTED",
    "DECISION_VISIBILITY_CONTENT_INTERACTION_RESTRICTED", "DECISION_VISIBILITY_CONTENT_LABELLED",
    "DECISION_VISIBILITY_OTHER"}
DSA_MONETARY = {"DECISION_MONETARY_SUSPENSION", "DECISION_MONETARY_TERMINATION", "DECISION_MONETARY_OTHER"}
DSA_PROVISION = {"DECISION_PROVISION_PARTIAL_SUSPENSION", "DECISION_PROVISION_TOTAL_SUSPENSION",
    "DECISION_PROVISION_PARTIAL_TERMINATION", "DECISION_PROVISION_TOTAL_TERMINATION"}
DSA_ACCOUNT = {"DECISION_ACCOUNT_SUSPENDED", "DECISION_ACCOUNT_TERMINATED"}
DSA_CONTENT_TYPES = {"CONTENT_TYPE_APP", "CONTENT_TYPE_AUDIO", "CONTENT_TYPE_IMAGE", "CONTENT_TYPE_PRODUCT",
    "CONTENT_TYPE_SYNTHETIC_MEDIA", "CONTENT_TYPE_TEXT", "CONTENT_TYPE_VIDEO", "CONTENT_TYPE_OTHER"}
DSA_CATEGORIES = {"STATEMENT_CATEGORY_ANIMAL_WELFARE", "STATEMENT_CATEGORY_CONSUMER_INFORMATION",
    "STATEMENT_CATEGORY_CYBER_VIOLENCE", "STATEMENT_CATEGORY_CYBER_VIOLENCE_AGAINST_WOMEN",
    "STATEMENT_CATEGORY_DATA_PROTECTION_AND_PRIVACY_VIOLATIONS", "STATEMENT_CATEGORY_ILLEGAL_OR_HARMFUL_SPEECH",
    "STATEMENT_CATEGORY_INTELLECTUAL_PROPERTY_INFRINGEMENTS",
    "STATEMENT_CATEGORY_NEGATIVE_EFFECTS_ON_CIVIC_DISCOURSE_OR_ELECTIONS",
    "STATEMENT_CATEGORY_NOT_SPECIFIED_NOTICE", "STATEMENT_CATEGORY_OTHER_VIOLATION_TC",
    "STATEMENT_CATEGORY_PROTECTION_OF_MINORS", "STATEMENT_CATEGORY_RISK_FOR_PUBLIC_SECURITY",
    "STATEMENT_CATEGORY_SCAMS_AND_FRAUD", "STATEMENT_CATEGORY_SELF_HARM",
    "STATEMENT_CATEGORY_UNSAFE_AND_PROHIBITED_PRODUCTS", "STATEMENT_CATEGORY_VIOLENCE"}
DSA_EEA = {"AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU",
    "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MT", "NL", "NO", "PL", "PT", "RO", "SE", "SI", "SK"}
DSA_SOURCES = {"SOURCE_ARTICLE_16", "SOURCE_TRUSTED_FLAGGER", "SOURCE_TYPE_OTHER_NOTIFICATION", "SOURCE_VOLUNTARY"}
DSA_AUTOMATION = {"AUTOMATED_DECISION_FULLY", "AUTOMATED_DECISION_PARTIALLY", "AUTOMATED_DECISION_NOT_AUTOMATED"}
DSA_ISO_639_1 = set(("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv "
    "cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia "
    "id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv "
    "mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro "
    "ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty "
    "ug uk ur uz ve vi vo wa wo xh yi yo za zh zu").split())
DSA_COUNTRY_KEYWORDS = {
    "KEYWORD_ANIMAL_HARM", "KEYWORD_ADULT_SEXUAL_MATERIAL", "KEYWORD_AGE_SPECIFIC_RESTRICTIONS",
    "KEYWORD_AGE_SPECIFIC_RESTRICTIONS_MINORS", "KEYWORD_BIOMETRIC_DATA_BREACH", "KEYWORD_BULLYING_AGAINST_GIRLS",
    "KEYWORD_CHILD_SEXUAL_ABUSE_MATERIAL", "KEYWORD_CHILD_SEXUAL_ABUSE_MATERIAL_DEEPFAKE",
    "KEYWORD_CONTENT_PROMOTING_EATING_DISORDERS", "KEYWORD_COORDINATED_HARM", "KEYWORD_COPYRIGHT_INFRINGEMENT",
    "KEYWORD_CYBER_BULLYING_INTIMIDATION", "KEYWORD_CYBER_HARASSMENT", "KEYWORD_CYBER_HARASSMENT_AGAINST_WOMEN",
    "KEYWORD_CYBER_INCITEMENT", "KEYWORD_CYBER_STALKING", "KEYWORD_CYBER_STALKING_AGAINST_WOMEN",
    "KEYWORD_DATA_FALSIFICATION", "KEYWORD_DEFAMATION", "KEYWORD_DESIGN_INFRINGEMENT", "KEYWORD_DISCRIMINATION",
    "KEYWORD_MISINFORMATION_DISINFORMATION", "KEYWORD_FEMALE_GENDERED_DISINFORMATION",
    "KEYWORD_GEOGRAPHIC_INDICATIONS_INFRINGEMENTS", "KEYWORD_GEOGRAPHICAL_REQUIREMENTS",
    "KEYWORD_GOODS_SERVICES_NOT_PERMITTED", "KEYWORD_GROOMING_SEXUAL_ENTICEMENT_MINORS", "KEYWORD_HATE_SPEECH",
    "KEYWORD_HIDDEN_ADVERTISEMENT", "KEYWORD_HUMAN_EXPLOITATION", "KEYWORD_HUMAN_TRAFFICKING",
    "KEYWORD_ILLEGAL_ORGANIZATIONS", "KEYWORD_IMPERSONATION_ACCOUNT_HIJACKING", "KEYWORD_INAUTHENTIC_ACCOUNTS",
    "KEYWORD_INAUTHENTIC_LISTINGS", "KEYWORD_INAUTHENTIC_USER_REVIEWS", "KEYWORD_INCITEMENT_AGAINST_WOMEN",
    "KEYWORD_INCITEMENT_VIOLENCE_HATRED", "KEYWORD_INSUFFICIENT_INFORMATION_ON_TRADERS", "KEYWORD_LANGUAGE_REQUIREMENTS",
    "KEYWORD_MISLEADING_INFO_CONSUMER_RIGHTS", "KEYWORD_MISLEADING_INFO_GOODS_SERVICES",
    "KEYWORD_MISSING_PROCESSING_GROUND", "KEYWORD_NON_CONSENSUAL_IMAGE_SHARING",
    "KEYWORD_NON_CONSENSUAL_IMAGE_SHARING_AGAINST_WOMEN", "KEYWORD_NON_CONSENSUAL_MATERIAL_DEEPFAKE",
    "KEYWORD_NON_CONSENSUAL_MATERIAL_DEEPFAKE_AGAINST_WOMEN", "KEYWORD_NONCOMPLIANCE_PRICING", "KEYWORD_NUDITY",
    "KEYWORD_PATENT_INFRINGEMENT", "KEYWORD_PHISHING", "KEYWORD_PROHIBITED_PRODUCTS", "KEYWORD_PYRAMID_SCHEMES",
    "KEYWORD_RIGHT_TO_BE_FORGOTTEN", "KEYWORD_OTHER", "KEYWORD_RISK_ENVIRONMENTAL_DAMAGE", "KEYWORD_RISK_PUBLIC_HEALTH",
    "KEYWORD_SELF_MUTILATION", "KEYWORD_STALKING", "KEYWORD_SUICIDE", "KEYWORD_TERRORIST_CONTENT",
    "KEYWORD_TRADE_SECRET_INFRINGEMENT", "KEYWORD_TRADEMARK_INFRINGEMENT", "KEYWORD_TRAFFICKING_WOMEN_GIRLS",
    "KEYWORD_UNLAWFUL_SALE_ANIMALS", "KEYWORD_UNSAFE_CHALLENGES", "KEYWORD_UNSAFE_PRODUCTS",
    "KEYWORD_VIOLATION_EU_LAW", "KEYWORD_VIOLATION_NATIONAL_LAW"}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _dsa_text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value)


def _dsa_enum_array(value, allowed):
    return isinstance(value, list) and bool(value) and all(isinstance(item, str) and item in allowed for item in value) and len(set(value)) == len(value)


def _dsa_date(value, earliest):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) or value < earliest:
        return False
    try:
        date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _dsa_option(value, allowed):
    return isinstance(value, str) and value in allowed


def _dsa_ean13(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]{13}", value) is not None


def verify_dsa_transparency_statement(payload):
    """Validate the Commission-documented API payload contract, not legal adequacy."""
    require(isinstance(payload, dict) and set(payload) <= DSA_API_FIELDS and
            all(value is not None and value != "" and
                not (isinstance(value, list) and not value) for value in payload.values()),
            "DSA_API_FIELDS_INVALID")
    has = lambda key: key in payload and payload[key] != ""
    require(any(has(key) for key in ("decision_visibility", "decision_monetary", "decision_provision", "decision_account")),
            "DSA_API_DECISION_REQUIRED")
    if has("decision_visibility"):
        require(_dsa_enum_array(payload["decision_visibility"], DSA_VISIBILITY), "DSA_API_VISIBILITY_INVALID")
    for key, allowed in (("decision_monetary", DSA_MONETARY), ("decision_provision", DSA_PROVISION),
                         ("decision_account", DSA_ACCOUNT)):
        if has(key):
            require(isinstance(payload[key], str) and payload[key] in allowed, "DSA_API_DECISION_INVALID")
    require((isinstance(payload.get("decision_visibility"), list) and
             "DECISION_VISIBILITY_OTHER" in payload["decision_visibility"]) == has("decision_visibility_other") and
            (payload.get("decision_monetary") == "DECISION_MONETARY_OTHER") == has("decision_monetary_other"),
            "DSA_API_OTHER_DECISION_REQUIRED")
    for key in ("decision_visibility_other", "decision_monetary_other"):
        if has(key):
            require(_dsa_text(payload[key], 500), "DSA_API_TEXT_INVALID")
    if has("account_type"):
        require(_dsa_option(payload["account_type"], {"ACCOUNT_TYPE_BUSINESS", "ACCOUNT_TYPE_PRIVATE"}),
                "DSA_API_ACCOUNT_TYPE_INVALID")
    require(_dsa_text(payload.get("decision_facts"), 5000) and _dsa_option(payload.get("decision_ground"), {
        "DECISION_GROUND_ILLEGAL_CONTENT", "DECISION_GROUND_INCOMPATIBLE_CONTENT"}), "DSA_API_GROUNDS_INVALID")
    if has("decision_ground_reference_url"):
        try:
            parts = urlsplit(payload["decision_ground_reference_url"])
            require(parts.scheme in {"http", "https"} and bool(parts.hostname) and not parts.username and not parts.password,
                    "DSA_API_URL_INVALID")
        except (TypeError, ValueError):
            raise ValueError("DSA_API_URL_INVALID")
    illegal = payload["decision_ground"] == "DECISION_GROUND_ILLEGAL_CONTENT"
    has_illegal_ground = has("illegal_content_legal_ground")
    has_illegal_explanation = has("illegal_content_explanation")
    has_terms_ground = has("incompatible_content_ground")
    has_terms_explanation = has("incompatible_content_explanation")
    require(not illegal or has_illegal_ground and has_illegal_explanation,
            "DSA_API_ILLEGAL_GROUND_INVALID")
    require(illegal or has_terms_ground and has_terms_explanation,
            "DSA_API_TERMS_GROUND_INVALID")
    require(not has_illegal_ground or _dsa_text(payload["illegal_content_legal_ground"], 500),
            "DSA_API_ILLEGAL_GROUND_INVALID")
    require(not has_illegal_explanation or _dsa_text(payload["illegal_content_explanation"], 2000),
            "DSA_API_ILLEGAL_GROUND_INVALID")
    require(not has_terms_ground or _dsa_text(payload["incompatible_content_ground"], 500),
            "DSA_API_TERMS_GROUND_INVALID")
    require(not has_terms_explanation or _dsa_text(payload["incompatible_content_explanation"], 2000),
            "DSA_API_TERMS_GROUND_INVALID")
    if has("incompatible_content_illegal"):
        require(_dsa_option(payload["incompatible_content_illegal"], {"Yes", "No"}), "DSA_API_BOOLEAN_INVALID")
    require(_dsa_enum_array(payload.get("content_type"), DSA_CONTENT_TYPES) and
            ("CONTENT_TYPE_OTHER" in payload["content_type"]) == has("content_type_other") and
            (not has("content_type_other") or _dsa_text(payload["content_type_other"], 500)),
            "DSA_API_CONTENT_TYPE_INVALID")
    require(_dsa_option(payload.get("category"), DSA_CATEGORIES), "DSA_API_CATEGORY_INVALID")
    if has("category_addition"):
        require(_dsa_enum_array(payload["category_addition"], DSA_CATEGORIES), "DSA_API_CATEGORY_ADDITION_INVALID")
    if has("category_specification"):
        require(_dsa_enum_array(payload["category_specification"], DSA_COUNTRY_KEYWORDS) and
                ("KEYWORD_OTHER" in payload["category_specification"]) == has("category_specification_other"),
                "DSA_API_CATEGORY_SPECIFICATION_INVALID")
    if has("category_specification_other"):
        require(_dsa_text(payload["category_specification_other"], 500), "DSA_API_OTHER_KEYWORD_INVALID")
    if has("content_id"):
        require(isinstance(payload["content_id"], dict) and set(payload["content_id"]) == {"EAN-13"} and
                _dsa_ean13(payload["content_id"]["EAN-13"]), "DSA_API_CONTENT_ID_INVALID")
    require(_dsa_enum_array(payload.get("territorial_scope"), DSA_EEA) and
            _dsa_date(payload.get("content_date"), "2000-01-01") and
            _dsa_date(payload.get("application_date"), "2020-01-01"), "DSA_API_SCOPE_OR_DATE_INVALID")
    if has("content_language"):
        require(isinstance(payload["content_language"], str) and payload["content_language"].isupper() and
                payload["content_language"].lower() in DSA_ISO_639_1,
                "DSA_API_LANGUAGE_INVALID")
    for key, action_key in (("end_date_visibility_restriction", "decision_visibility"),
                            ("end_date_monetary_restriction", "decision_monetary"),
                            ("end_date_service_restriction", "decision_provision"),
                            ("end_date_account_restriction", "decision_account")):
        if has(key):
            require(_dsa_date(payload[key], payload["application_date"]) and has(action_key), "DSA_API_END_DATE_INVALID")
    require(_dsa_option(payload.get("source_type"), DSA_SOURCES) and
            (not has("source_identity") or _dsa_text(payload["source_identity"], 500)) and
            _dsa_option(payload.get("automated_detection"), {"Yes", "No"}) and
            _dsa_option(payload.get("automated_decision"), DSA_AUTOMATION) and
            isinstance(payload.get("puid"), str) and re.fullmatch(r"[A-Za-z0-9_-]{1,500}", payload["puid"]),
            "DSA_API_SOURCE_AUTOMATION_PUID_INVALID")
    return {"valid": True, "documentedContractValidated": True, "officialJsonSchema": False,
            "personalDataReviewed": False, "puidUniquenessChecked": False, "authorityAcceptanceVerified": False}

def verify_dsa_statement(payload, attributes, evidence, request, receiver):
    require(isinstance(payload, dict) and set(payload) == FIELDS and payload.get("version") == 1,
            "DSA_PAYLOAD_FIELDS_INVALID")
    require(all(isinstance(payload.get(key), str) and ID.fullmatch(payload[key]) for key in
                ("platformReference", "decisionReference", "affectedContentReference", "basisReference")),
            "DSA_REFERENCE_INVALID")
    require(payload["restriction"] in {"content-removal", "visibility-restriction", "account-restriction", "other"} and
            payload["contentStatus"] in {"illegal-content", "terms-of-service"} and
            isinstance(payload["factsAndCircumstances"], str) and TEXT.fullmatch(payload["factsAndCircumstances"]) and
            isinstance(payload["automatedMeansUsed"], bool), "DSA_REASON_INVALID")
    scope = payload["territorialScope"]
    require(isinstance(scope, list) and 1 <= len(scope) <= 50 and all(
        isinstance(item, str) and COUNTRY.fullmatch(item) for item in scope) and len(set(scope)) == len(scope),
        "DSA_SCOPE_INVALID")
    require(payload["duration"] is None or
            (isinstance(payload["duration"], str) and ID.fullmatch(payload["duration"])), "DSA_DURATION_INVALID")
    redress = payload["redressChannels"]
    require(isinstance(redress, list) and 1 <= len(redress) <= 3 and all(item in CHANNELS for item in redress) and
            len(set(redress)) == len(redress), "DSA_REDRESS_INVALID")
    expected_reason = hashlib.sha256(payload["factsAndCircumstances"].encode("utf-8")).hexdigest()
    require(isinstance(attributes, dict) and set(attributes) == {
        "platformReference", "decisionReference", "affectedContentReference", "reasonDigest"} and
        attributes["platformReference"] == payload["platformReference"] and
        attributes["decisionReference"] == payload["decisionReference"] and
        attributes["affectedContentReference"] == payload["affectedContentReference"] and
        attributes["reasonDigest"] == expected_reason, "DSA_INTENT_BINDING_MISMATCH")
    require(isinstance(request, dict) and isinstance(request.get("action"), dict), "DSA_REQUEST_INVALID")
    action = request["action"]
    require(action.get("tool") == "dsa.statement-reasons" and action.get("operation") == "submit" and
            action.get("resource") == "moderation-decision:" + payload["decisionReference"],
            "DSA_ACTION_BINDING_MISMATCH")
    context = request.get("context")
    require(isinstance(receiver, dict) and isinstance(context, dict) and
            receiver.get("entityReference") == payload["platformReference"] and
            receiver.get("tenantId") == context.get("tenantId") and receiver.get("audience") == request.get("audience") and
            receiver.get("jurisdiction") == "EU", "DSA_RECEIVER_BINDING_MISMATCH")
    required = {"platform-submission-authority": receiver.get("platformIssuerId"),
                "moderation-decision-reference": receiver.get("decisionIssuerId")}
    require(isinstance(evidence, list) and len(evidence) == 2, "DSA_EVIDENCE_INVALID")
    seen = set()
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"},
                "DSA_EVIDENCE_INVALID")
        kind = item["kind"]
        require(kind in required and kind not in seen and item["issuerId"] == required[kind] and
                isinstance(item["reference"], str) and ID.fullmatch(item["reference"]) and
                isinstance(item["digest"], str) and re.fullmatch(r"[a-f0-9]{64}", item["digest"]),
                "DSA_EVIDENCE_BINDING_INVALID")
        if kind == "moderation-decision-reference":
            require(item["reference"] == payload["decisionReference"], "DSA_DECISION_EVIDENCE_SUBJECT_MISMATCH")
        if kind == "platform-submission-authority":
            require(item["reference"] == payload["platformReference"], "DSA_PLATFORM_EVIDENCE_SUBJECT_MISMATCH")
        seen.add(kind)
    require(seen == set(required), "DSA_EVIDENCE_REQUIRED")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityDeliveryVerified": False, "legalAdequacyVerified": False}
