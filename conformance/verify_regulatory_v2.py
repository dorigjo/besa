"""Independent Python/OpenSSL verifier for the frozen regulatory-evidence profile.

This verifies the narrow conformance profile in the accompanying vector. It does
not determine legal applicability or verify that an operator's policy is sound.
"""

import base64
from datetime import date, datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import unicodedata
from decimal import Decimal, InvalidOperation
from xml.etree import ElementTree

from check_pre_execution_v1 import require, verify


def js_number(value):
    require(type(value) in (int, float), "CANONICAL_NUMBER_UNSUPPORTED")
    number = float(value)
    require(math.isfinite(number), "CANONICAL_NUMBER_UNSUPPORTED")
    if number == 0:
        return "0"
    sign = "-" if number < 0 else ""
    representation = repr(abs(number)).lower()
    if "e" in representation:
        mantissa, exponent = representation.split("e", 1)
        exponent = int(exponent)
    else:
        mantissa, exponent = representation, 0
    integer, _, fraction = mantissa.partition(".")
    digits = integer + fraction
    point = len(integer) + exponent
    while digits.startswith("0") and digits:
        digits = digits[1:]
        point -= 1
    while digits.endswith("0") and digits:
        digits = digits[:-1]
    length = len(digits)
    if length <= point <= 21:
        result = digits + "0" * (point - length)
    elif 0 < point <= 21:
        result = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        result = "0." + "0" * -point + digits
    else:
        coefficient = digits[0] + ("." + digits[1:] if length > 1 else "")
        power = point - 1
        result = coefficient + "e" + ("+" if power >= 0 else "") + str(power)
    return sign + result


def decimal_meaning(token):
    parts = re.fullmatch(r"(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?", token)
    require(parts is not None, "JSON_NUMBER_INVALID")
    fraction = parts.group(3) or ""
    digits = (parts.group(2) + fraction).lstrip("0")
    if not digits:
        return "0"
    coefficient = digits.rstrip("0")
    exponent_text = parts.group(4) or "0"
    require(len(exponent_text.lstrip("+-")) <= 6, "JSON_NUMBER_UNSUPPORTED")
    exponent = int(exponent_text) - len(fraction) + len(digits) - len(coefficient)
    return parts.group(1) + coefficient + "e" + str(exponent)


def parse_js_number(token):
    try:
        value = float(token)
    except (OverflowError, ValueError):
        raise ValueError("JSON_NUMBER_UNSUPPORTED")
    require(math.isfinite(value) and decimal_meaning(token) == decimal_meaning(js_number(value)),
            "JSON_NUMBER_LOSES_BINARY64_MEANING")
    return value


def canonical_json(value, depth=0, budget=None):
    """BESA-compatible canonical JSON for the supported ECMAScript JSON subset."""
    if budget is None:
        budget = [100_000]
    budget[0] -= 1
    require(budget[0] >= 0 and depth <= 64, "CANONICAL_LIMIT")
    if isinstance(value, dict):
        require(all(isinstance(key, str) for key in value), "CANONICAL_TYPE")
        for key, child in value.items():
            canonical_json(key, depth + 1, budget)
            canonical_json(child, depth + 1, budget)
    elif isinstance(value, list):
        for child in value:
            canonical_json(child, depth + 1, budget)
    elif isinstance(value, str):
        require(not any(0xD800 <= ord(char) <= 0xDFFF for char in value), "CANONICAL_UNPAIRED_SURROGATE")
    elif value is None or type(value) is bool:
        pass
    else:
        require(type(value) in (int, float) and math.isfinite(float(value)), "CANONICAL_NUMBER_UNSUPPORTED")

    def serialize(item):
        if item is None:
            return "null"
        if item is True:
            return "true"
        if item is False:
            return "false"
        if isinstance(item, str):
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if type(item) in (int, float):
            return js_number(item)
        if isinstance(item, list):
            return "[" + ",".join(serialize(child) for child in item) + "]"
        if isinstance(item, dict):
            pairs = []
            lexicographic = sorted(item, key=lambda text: text.encode("utf-16-be"))
            # JSON.stringify enumerates ECMAScript array-index properties before
            # other own properties, even though BESA first inserts keys in
            # lexicographic order. Match that frozen two-stage behavior.
            indices = sorted((key for key in lexicographic if is_array_index(key)), key=int)
            ordered = indices + [key for key in lexicographic if not is_array_index(key)]
            for key in ordered:
                encoded_key = json.dumps(key, ensure_ascii=False, separators=(",", ":"))
                pairs.append(encoded_key + ":" + serialize(item[key]))
            return "{" + ",".join(pairs) + "}"
        raise ValueError("CANONICAL_TYPE")

    try:
        return serialize(value).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise ValueError("CANONICAL_ENCODING_INVALID")


def is_array_index(key):
    if not key or not key.isascii() or not key.isdecimal():
        return False
    if len(key) > 1 and key[0] == "0":
        return False
    value = int(key)
    return value < 0xFFFFFFFF and str(value) == key


def same_json(left, right):
    return canonical_json(left) == canonical_json(right)


PRIVACY_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}\Z")
PRIVACY_OPERATIONS = {"read", "export", "disclose", "delete", "process", "automated-decision"}
PRIVACY_CATEGORIES = {"personal", "special-category", "criminal-offence", "biometric", "health", "financial", "children"}
PRIVACY_POLICY_KEYS = {"version", "policyId", "rules"}
PRIVACY_RULE_KEYS = {"ruleId", "tools", "operations", "resources", "purposeReferences",
                     "lawfulBasisReferences", "retentionPolicyReferences", "dataCategories",
                     "recipientReferences", "automatedDecisionReferences", "oversightPolicyReferences"}
PRIVACY_CONTEXT_KEYS = {"artifactVersion", "tenantId", "purposeReference", "lawfulBasisReference",
                        "resourceDigest", "dataCategories", "retentionPolicyReference", "operation",
                        "recipientReference", "automatedDecisionReference", "oversightPolicyReference"}


def _unique_privacy_refs(value, minimum=0):
    return isinstance(value, list) and minimum <= len(value) <= 64 and all(
        isinstance(item, str) and PRIVACY_REFERENCE.fullmatch(item) for item in value) and len(set(value)) == len(value)


def valid_privacy_reference_policy(policy):
    if not isinstance(policy, dict) or len(canonical_json(policy)) > 131072 or \
            set(policy) != PRIVACY_POLICY_KEYS or type(policy.get("version")) not in (int, float) or \
            policy["version"] != 2 or not isinstance(policy.get("policyId"), str) or \
            not PRIVACY_REFERENCE.fullmatch(policy["policyId"]):
        return False
    rules = policy.get("rules")
    if not isinstance(rules, list) or not 1 <= len(rules) <= 128:
        return False
    rule_ids = []
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != PRIVACY_RULE_KEYS or \
                not isinstance(rule.get("ruleId"), str) or not PRIVACY_REFERENCE.fullmatch(rule["ruleId"]):
            return False
        rule_ids.append(rule["ruleId"])
        if not _unique_privacy_refs(rule.get("tools"), 1) or not _unique_privacy_refs(rule.get("operations"), 1) or \
                any(not isinstance(operation, str) or operation not in PRIVACY_OPERATIONS for operation in rule["operations"]) or \
                not _unique_privacy_refs(rule.get("resources"), 1) or \
                not _unique_privacy_refs(rule.get("purposeReferences"), 1) or \
                not _unique_privacy_refs(rule.get("lawfulBasisReferences"), 1) or \
                not _unique_privacy_refs(rule.get("retentionPolicyReferences"), 1) or \
                not _unique_privacy_refs(rule.get("recipientReferences")) or \
                not _unique_privacy_refs(rule.get("automatedDecisionReferences")) or \
                not _unique_privacy_refs(rule.get("oversightPolicyReferences")):
            return False
        categories = rule.get("dataCategories")
        if not isinstance(categories, list) or not 1 <= len(categories) <= len(PRIVACY_CATEGORIES) or \
                any(not isinstance(category, str) or category not in PRIVACY_CATEGORIES for category in categories) or \
                len(set(categories)) != len(categories):
            return False
    return len(set(rule_ids)) == len(rule_ids)


def matches_privacy_reference_policy(context, action, policy, tenant_id, control_ids):
    if not valid_privacy_reference_policy(policy) or not isinstance(action, dict):
        return False
    if not isinstance(context, dict) or len(canonical_json(context)) > 16384 or \
            set(context) != PRIVACY_CONTEXT_KEYS or \
            type(context.get("artifactVersion")) not in (int, float) or context["artifactVersion"] != 2 or \
            context.get("tenantId") != tenant_id:
        return False
    for key in ("purposeReference", "lawfulBasisReference", "retentionPolicyReference"):
        if not isinstance(context.get(key), str) or not PRIVACY_REFERENCE.fullmatch(context[key]):
            return False
    if not isinstance(action.get("resource"), str) or context.get("resourceDigest") != hashlib.sha256(
            b"besa:privacy-resource-reference:v2\0" + action["resource"].encode("utf-8")).hexdigest():
        return False
    if not isinstance(context.get("operation"), str) or context.get("operation") != action.get("operation") or \
            context.get("operation") not in PRIVACY_OPERATIONS:
        return False
    categories = context.get("dataCategories")
    if not isinstance(categories, list) or not 1 <= len(categories) <= 8 or \
            any(not isinstance(category, str) or category not in PRIVACY_CATEGORIES for category in categories) or \
            len(set(categories)) != len(categories):
        return False
    for key in ("recipientReference", "automatedDecisionReference", "oversightPolicyReference"):
        value = context.get(key)
        if value is not None and (not isinstance(value, str) or not PRIVACY_REFERENCE.fullmatch(value)):
            return False
    if context["operation"] == "disclose" and context.get("recipientReference") is None:
        return False
    if context["operation"] == "automated-decision" and context.get("automatedDecisionReference") is None:
        return False
    if "GDPR-2016-679-ART17" in control_ids and context["operation"] != "delete":
        return False
    if "GDPR-2016-679-ART22" in control_ids and context["operation"] != "automated-decision":
        return False
    if "GDPR-2016-679-ART9" in control_ids and not set(categories).intersection(
            {"special-category", "criminal-offence", "biometric", "health"}):
        return False
    matches = [rule for rule in policy["rules"] if action.get("tool") in rule["tools"] and
               action.get("operation") in rule["operations"] and action.get("resource") in rule["resources"]]
    if not matches:
        return False
    return all(context["purposeReference"] in rule["purposeReferences"] and
               context["lawfulBasisReference"] in rule["lawfulBasisReferences"] and
               context["retentionPolicyReference"] in rule["retentionPolicyReferences"] and
               set(categories).issubset(rule["dataCategories"]) and
               (context["recipientReference"] is None or context["recipientReference"] in rule["recipientReferences"]) and
               (context["automatedDecisionReference"] is None or
                context["automatedDecisionReference"] in rule["automatedDecisionReferences"]) and
               (context["oversightPolicyReference"] is None or
                context["oversightPolicyReference"] in rule["oversightPolicyReferences"])
               for rule in matches)


def load(path):
    def object_pairs(pairs):
        require(len(dict(pairs)) == len(pairs), "DUPLICATE_FIELD")
        return dict(pairs)

    with Path(path).open("rb") as source:
        raw = source.read(1_048_577)
    require(len(raw) <= 1_048_576, "INPUT_SIZE")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                       parse_float=parse_js_number, parse_int=parse_js_number,
                       parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("NUMBER_UNSUPPORTED")))
    canonical_json(value)
    return value


def digest(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\0" + canonical_json(value)).hexdigest()


ICS2_IE3F20_PIN = {
    "schemaId": "ICS2_AIR_IE3F20_XSD",
    "version": "V2",
    "sha256": "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e",
}
ICS2_MARITIME_IE3F10_V3_PIN = {
    "schemaId": "ICS2_MARITIME_IE3F10_V3_XSD",
    "version": "V3",
    "sha256": "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef",
}
ICS2_NAMESPACE = "urn:wco:datamodel:eu:ics2:2"
ICS2_IE3N12_V3_NAMESPACE = "urn:wco:datamodel:eu:ics2:3"
ICS2_IE3N12_V3_PIN = {
    "schemaId": "ICS2_IE3N12_V3",
    "version": "V3",
    "sha256": "9b4d05810a700d48bf88c912033ba07cc119cab8e852c004992bd33bf8b937fe",
}
ICS2_CL768_V3_20 = frozenset(("ASC", "RFI", "RFS", "AMD", "ONG", "DNL"))


def verify_ics2_ie3f20_structure(payload, receiver_pin, expected_lrn):
    """Independent bounded structural subset; this does not replace official XSD validation."""
    if not isinstance(payload, str) or not isinstance(receiver_pin, dict) or \
            receiver_pin != ICS2_IE3F20_PIN or not isinstance(expected_lrn, str) or \
            not re.fullmatch(r"[A-Za-z0-9._/-]{1,35}", expected_lrn):
        return {"valid": False, "reasonCode": "ICS2_RECEIVER_PIN_INVALID"}
    try:
        raw = payload.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return {"valid": False, "reasonCode": "ICS2_XML_REJECTED"}
    if len(raw) > 1_048_576 or re.search(br"<!\s*DOCTYPE", raw, re.IGNORECASE):
        return {"valid": False, "reasonCode": "ICS2_XML_REJECTED"}
    try:
        root = ElementTree.fromstring(raw)
    except (ElementTree.ParseError, RecursionError, ValueError):
        return {"valid": False, "reasonCode": "ICS2_XML_REJECTED"}
    if root.tag != f"{{{ICS2_NAMESPACE}}}IE3F20":
        return {"valid": False, "reasonCode": "ICS2_ROOT_MISMATCH"}
    lrns = root.findall(f"{{{ICS2_NAMESPACE}}}LRN")
    indicators = root.findall(f"{{{ICS2_NAMESPACE}}}SpecificCircumstanceIndicator")
    masses = root.findall(f".//{{{ICS2_NAMESPACE}}}totalGrossMass")
    if len(lrns) != 1 or (lrns[0].text or "").strip() != expected_lrn:
        return {"valid": False, "reasonCode": "ICS2_LRN_BINDING_MISMATCH"}
    if len(indicators) != 1 or (indicators[0].text or "").strip() != "F20" or not masses:
        return {"valid": False, "reasonCode": "ICS2_REQUIRED_FIELD_INVALID"}
    try:
        if any(not (Decimal((mass.text or "").strip()) > 0) for mass in masses):
            return {"valid": False, "reasonCode": "ICS2_MASS_INVALID"}
    except (InvalidOperation, ValueError):
        return {"valid": False, "reasonCode": "ICS2_MASS_INVALID"}
    return {"valid": True, "reasonCode": "ICS2_STRUCTURAL_SUBSET_VALID"}


def verify_ics2_ie3n12_v320_structure(payload, receiver_pin, expected_functional_reference):
    """Independent XML check for the documented IE3N12 v3.20 subset, not full XSD validation."""
    if not isinstance(payload, str) or receiver_pin != ICS2_IE3N12_V3_PIN or \
            not isinstance(expected_functional_reference, str) or \
            not re.fullmatch(r"[A-Za-z0-9._/-]{1,35}", expected_functional_reference):
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_SCHEMA_PIN_UNSUPPORTED"}
    try:
        raw = payload.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_PAYLOAD_REJECTED"}
    if not raw or len(raw) > 1_048_576 or re.search(br"<!\s*(DOCTYPE|ENTITY)", raw, re.IGNORECASE):
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_PAYLOAD_REJECTED"}
    try:
        root = ElementTree.fromstring(raw)
    except (ElementTree.ParseError, RecursionError, ValueError):
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_PAYLOAD_REJECTED"}
    ns = f"{{{ICS2_IE3N12_V3_NAMESPACE}}}"
    if root.tag != f"{ns}IE3N12":
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_MESSAGE_MISMATCH"}

    def children(parent, name):
        return parent.findall(f"{ns}{name}")

    def field(parent, name, maximum, minimum=1):
        values = children(parent, name)
        value = (values[0].text or "").strip() if len(values) == 1 else ""
        return len(values) == 1 and minimum <= len(value) <= maximum

    if not field(root, "functionalReference", 35):
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}
    functional = (children(root, "functionalReference")[0].text or "").strip()
    if functional != expected_functional_reference:
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_CORRELATION_MISMATCH"}

    issue_dates = children(root, "documentIssueDate")
    date_values = children(issue_dates[0], "DateTime") if len(issue_dates) == 1 else []
    issue_date = (date_values[0].text or "").strip() if len(date_values) == 1 else ""
    try:
        parsed_date = datetime.strptime(issue_date, "%Y-%m-%dT%H:%M:%SZ")
        date_valid = parsed_date.strftime("%Y-%m-%dT%H:%M:%SZ") == issue_date
    except ValueError:
        date_valid = False
    if not date_valid:
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}

    risk_statuses = children(root, "preLoadingRiskAssessmentStatus")
    if not 1 <= len(risk_statuses) <= 999:
        return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID"}
    for risk in risk_statuses:
        receptacles = children(risk, "receptacle")
        if len(receptacles) != 1 or not field(receptacles[0], "receptacleIdentificationNumber", 35):
            return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}
        information = children(risk, "houseConsignmentStatusInformation")
        if len(information) > 999:
            return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID"}
        for item in information:
            documents = children(item, "transportDocumentHouseLevel")
            statuses = children(item, "houseConsignmentStatus")
            if len(documents) != 1 or not 1 <= len(statuses) <= 9:
                return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID"}
            if not field(documents[0], "documentNumber", 70) or not field(documents[0], "type", 4, 4):
                return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}
            if children(item, "referralRequestReference"):
                return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}
            for status in statuses:
                codes = children(status, "code")
                if len(codes) != 1 or (codes[0].text or "").strip() not in ICS2_CL768_V3_20:
                    return {"valid": False, "reasonCode": "ICS2_RESPONSE_CODELIST_INVALID"}
                referrals = children(status, "referralRequestReference")
                if len(referrals) > 1 or any(not 1 <= len((ref.text or "").strip()) <= 17 for ref in referrals):
                    return {"valid": False, "reasonCode": "ICS2_RESPONSE_V3_20_FIELD_INVALID"}
    return {"valid": True, "reasonCode": "ICS2_RESPONSE_V3_20_RULES_VALID"}


def valid_regulatory_submission_envelope(value):
    schema = load(Path(__file__).with_name("regulatory-submissions-v2.json"))
    cases = {item["profileId"]: item for item in schema["cases"]}
    keys = {"version", "profileId", "schemaVersion", "actionType", "entityReference", "destination",
            "reportingPeriod", "payloadDigest", "authorizationReference", "evidenceReferences", "attributes"}
    if not isinstance(value, dict) or set(value) not in (keys, keys | {"payloadValidation"}) or value.get("version") != 2:
        return False
    profile_id = value.get("profileId")
    if not isinstance(profile_id, str):
        return False
    case = cases.get(profile_id)
    if case is None:
        return False
    if "payloadValidation" in value:
        validation = value["payloadValidation"]
        if not isinstance(validation, dict) or set(validation) != {"kind", "pin"}:
            return False
        matches = [item for item in schema.get("payloadValidationPins", [])
                   if item.get("profileId") == profile_id and item.get("kind") == validation.get("kind") and
                   same_json(item.get("pin"), validation.get("pin"))]
        if len(matches) != 1:
            return False
        schema_actions = {
            "EBA_DORA_ROI_XBRLCSV_4_0": {"dora.roi.submit"},
            "EUDR_DDS_V4_ACCEPTANCE": {"eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw"},
            "EUDR_DDS_V4_PRODUCTION": {"eudr.dds.submit", "eudr.dds.amend", "eudr.dds.withdraw"},
            "EUDR_SD_V4_ACCEPTANCE": {"eudr.sd.submit", "eudr.sd.update", "eudr.sd.withdraw"},
            "EUDR_SD_V4_PRODUCTION": {"eudr.sd.submit", "eudr.sd.update", "eudr.sd.withdraw"},
            "ICS2_AIR_IE3F20_XSD": {"ics2.ens.submit"},
            "ICS2_MARITIME_IE3F10_V3_XSD": {"ics2.ens.submit"},
            "DAC7_SK_DPI_OECD_V1_0": {"dac7.submit"},
            "UPU_M33_ITMATT_V1_6_STRICT": {"postal.itmatt.exchange"},
            "INTRASTAT_DE_INSTAT_XML_6_2": {"intrastat.report.submit"},
            "NCTS_P6_DDNTA_6_4_1_CC015C": {"ncts.transit.submit"},
            "NCTS_P6_DDNTA_6_4_1_CC013C": {"ncts.transit.amend"},
            "NCTS_P6_DDNTA_6_4_1_CC014C": {"ncts.transit.invalidate"},
            "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0": {"emir.report.submit"},
            "EU_EMIR_ART7B_AAR_CSV_2026_04": {"emir.aar.submit"},
        }
        if validation.get("kind") == "schema":
            allowed_actions = schema_actions.get(validation["pin"].get("schemaId"))
            if allowed_actions is not None and value.get("actionType") not in allowed_actions:
                return False
    aar = value.get("profileId") == "EU_EMIR" and value.get("actionType") == "emir.aar.submit"
    dora_roi = value.get("profileId") == "DORA_ROI" and value.get("actionType") == "dora.roi.submit"
    ncts_p6 = value.get("profileId") == "NCTS_P6_IE"
    if dora_roi and ("payloadValidation" not in value or
                     value["payloadValidation"].get("pin", {}).get("schemaId") != "EBA_DORA_ROI_XBRLCSV_4_0"):
        return False
    if aar and ("payloadValidation" not in value or value["payloadValidation"].get("pin", {}).get("schemaId") !=
                "EU_EMIR_ART7B_AAR_CSV_2026_04"):
        return False
    ncts_schema_by_action = {
        "ncts.transit.submit": "NCTS_P6_DDNTA_6_4_1_CC015C",
        "ncts.transit.amend": "NCTS_P6_DDNTA_6_4_1_CC013C",
        "ncts.transit.invalidate": "NCTS_P6_DDNTA_6_4_1_CC014C",
    }
    if ncts_p6 and (value.get("actionType") not in ncts_schema_by_action or value.get("reportingPeriod") is not None or
                    value.get("attributes", {}).get("jurisdiction") != "IE" or
                    "payloadValidation" not in value or value["payloadValidation"].get("kind") != "schema" or
                    value["payloadValidation"].get("pin", {}).get("schemaId") !=
                    ncts_schema_by_action[value.get("actionType")]):
        return False
    ident = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
    if not all(isinstance(value.get(key), str) and ident.fullmatch(value[key])
               for key in ("actionType", "entityReference", "destination", "authorizationReference")):
        return False
    if not isinstance(value.get("schemaVersion"), str) or not re.fullmatch(r"v[1-9][0-9]{0,2}", value["schemaVersion"]):
        return False
    if not isinstance(value.get("payloadDigest"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["payloadDigest"]):
        return False
    period = value.get("reportingPeriod")
    if period is not None and (not isinstance(period, str) or not re.fullmatch(
            r"(?:[0-9]{4}|[0-9]{4}-Q[1-4]|[0-9]{4}-(?:0[1-9]|1[0-2]))", period)):
        return False
    refs = value.get("evidenceReferences")
    if not isinstance(refs, list) or not 1 <= len(refs) <= 32 or \
            not all(isinstance(ref, str) and ident.fullmatch(ref) for ref in refs) or len(set(refs)) != len(refs):
        return False
    attributes = value.get("attributes")
    required_attributes = case.get("actionRequirements", {}).get(value.get("actionType"), case["requiredAttributes"])
    allowed_attributes = set(required_attributes) | set(case.get("optionalAttributes", []))
    if not isinstance(attributes, dict) or set(attributes) not in (set(required_attributes), allowed_attributes) or \
            not set(attributes).issubset(allowed_attributes) or \
            not all(isinstance(item, str) and (ident.fullmatch(item) or
                case.get("attributeFormats", {}).get(key) in {"dora-incident-submission-type", "bounded-text"})
                for key, item in attributes.items()):
        return False
    if attributes.get(case["entityAttribute"]) != value["entityReference"]:
        return False
    if case["jurisdictionAttribute"] and not attributes.get(case["jurisdictionAttribute"]):
        return False
    if profile_id == "DORA_ROI":
        lei = value["entityReference"]
        if not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", lei) or attributes.get("jurisdiction") != "EU":
            return False
        remainder = 0
        for char in lei[:18]:
            expanded = str(ord(char) - 55) if "A" <= char <= "Z" else char
            for digit in expanded:
                remainder = (remainder * 10 + int(digit)) % 97
        for digit in lei[18:]:
            remainder = (remainder * 10 + int(digit)) % 97
        if remainder != 1:
            return False
    if "reportingPeriod" in required_attributes and (
            not isinstance(period, str) or attributes.get("reportingPeriod") != period):
        return False
    if profile_id == "DORA_INCIDENT":
        if value.get("actionType") != "dora.incident.report.submit" or period is not None:
            return False
        if attributes.get("submissionType") not in {
                "initial notification", "intermediate report", "final report",
                "major incident reclassified as non-major"}:
            return False
        if attributes["submissionType"] == "major incident reclassified as non-major" and not attributes.get("otherInformation"):
            return False
    if aar:
        lei = value["entityReference"]
        if not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", lei):
            return False
        remainder = 0
        for char in lei[:18]:
            expanded = str(ord(char) - 55) if "A" <= char <= "Z" else char
            for digit in expanded:
                remainder = (remainder * 10 + int(digit)) % 97
        for digit in lei[18:]:
            remainder = (remainder * 10 + int(digit)) % 97
        if remainder != 1 or attributes.get("reportingCounterpartyReference") != lei:
            return False
        try:
            report_date = date.fromisoformat(attributes.get("reportingDate", ""))
            if report_date.isoformat() != attributes.get("reportingDate") or (report_date.month, report_date.day) not in ((1, 31), (7, 31)):
                return False
        except ValueError:
            return False
    formats = case.get("attributeFormats", {})
    for key, format_name in formats.items():
        value = attributes.get(key)
        if value is None and key in case.get("optionalAttributes", []):
            continue
        if not isinstance(value, str):
            return False
        if format_name == "sha256" and not re.fullmatch(r"[a-f0-9]{64}", value):
            return False
        if format_name == "iso3166-alpha2" and not re.fullmatch(r"[A-Z]{2}", value):
            return False
        if format_name == "utc-iso8601":
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value):
                return False
            try:
                if datetime.fromisoformat(value[:-1] + "+00:00").strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" != value:
                    return False
            except ValueError:
                return False
        if format_name == "fda-arrival-mode" and value not in ("ROAD", "RAIL", "AIR", "WATER", "INTERNATIONAL_MAIL"):
            return False
        if format_name == "fda-submission-method" and value not in ("ACE", "PNSI"):
            return False
        if format_name == "dora-incident-submission-type" and value not in {
                "initial notification", "intermediate report", "final report",
                "major incident reclassified as non-major"}:
            return False
        if format_name == "bounded-text" and (not 1 <= len(value) <= 4096 or not value.strip() or
                re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value)):
            return False
        if format_name not in {"sha256", "iso3166-alpha2", "utc-iso8601", "fda-arrival-mode", "fda-submission-method",
                               "dora-incident-submission-type", "bounded-text"}:
            return False
    if profile_id == "FDA_PRIOR_NOTICE":
        if attributes.get("arrivalMode") == "INTERNATIONAL_MAIL":
            if not isinstance(attributes.get("shipmentSentAt"), str):
                return False
        elif "shipmentSentAt" in attributes:
            return False
    return True


def utc(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value),
        "INVALID_TIMESTAMP")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def public_key(value):
    decoded = base64.b64decode(value, validate=True)
    require(base64.b64encode(decoded).decode("ascii") == value and len(decoded) == 44 and
            decoded.startswith(bytes.fromhex("302a300506032b6570032100")), "INVALID_ED25519_KEY")
    return decoded


def signed(openssl, artifact, domain, key_field):
    key = public_key(artifact[key_field])
    key_id = hashlib.sha256(key).hexdigest()
    require(artifact[key_field + "Id"] == key_id, "KEY_FINGERPRINT_MISMATCH")
    signature = base64.b64decode(artifact["signature"], validate=True)
    require(len(signature) == 64, "INVALID_SIGNATURE")
    body = {key: value for key, value in artifact.items() if key != "signature"}
    require(verify(openssl, key, domain.encode("ascii") + b"\0" + canonical_json(body), signature),
            "SIGNATURE_INVALID")
    return key_id


def trusted_key(store, key_id, public_der, signed_at):
    require(isinstance(store, dict) and set(store) == {"version", "keys"} and store["version"] == 1,
            "TRUST_STORE_INVALID")
    matches = [anchor for anchor in store["keys"] if anchor.get("publicKeyId") == key_id]
    require(len(matches) == 1, "UNTRUSTED_SIGNER")
    anchor = matches[0]
    status = anchor.get("status")
    signing_time = utc(signed_at)
    require(anchor.get("publicKey") == public_der and utc(anchor.get("addedAt")) <= signing_time,
            "UNTRUSTED_SIGNER")
    if status == "retired":
        require("retiredAt" in anchor and signing_time <= utc(anchor["retiredAt"]), "UNTRUSTED_SIGNER")
    else:
        require(status == "active", "UNTRUSTED_SIGNER")


def verify_operation_profile_vector(openssl, vector):
    profile = vector.get("profile")
    require(isinstance(profile, dict), "OP_PROFILE_SCHEMA_INVALID")
    profile_fields = {"artifactVersion", "profileId", "profileVersion", "actionType", "payloadParameter",
                      "requiredAttributes", "requiredEvidenceKinds", "issuerId", "issuerPublicKey",
                      "issuerPublicKeyId", "issuedAt", "expiresAt", "algorithm", "signature"}
    if "payloadSchema" in profile:
        profile_fields.add("payloadSchema")
    require(set(profile) == profile_fields and profile.get("artifactVersion") == 2 and
            profile.get("algorithm") == "ed25519" and
            isinstance(profile.get("profileId"), str) and
            re.fullmatch(r"urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", profile["profileId"]) and
            isinstance(profile.get("profileVersion"), str) and
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", profile["profileVersion"]) and
            all(bounded_text(profile.get(key), 256) for key in ("actionType", "payloadParameter", "issuerId")) and
            isinstance(profile.get("requiredAttributes"), list) and len(profile["requiredAttributes"]) <= 32 and
            all(bounded_text(name, 256) for name in profile["requiredAttributes"]) and
            len(set(profile["requiredAttributes"])) == len(profile["requiredAttributes"]) and
            isinstance(profile.get("requiredEvidenceKinds"), list) and len(profile["requiredEvidenceKinds"]) <= 16,
            "OP_PROFILE_SCHEMA_INVALID")
    kinds = set()
    for requirement in profile["requiredEvidenceKinds"]:
        require(isinstance(requirement, dict) and set(requirement) == {"kind", "trustedIssuerIds"} and
                bounded_text(requirement.get("kind"), 256) and requirement["kind"] not in kinds and
                isinstance(requirement.get("trustedIssuerIds"), list) and len(requirement["trustedIssuerIds"]) > 0 and
                all(bounded_text(issuer, 256) for issuer in requirement["trustedIssuerIds"]) and
                len(set(requirement["trustedIssuerIds"])) == len(requirement["trustedIssuerIds"]),
                "OP_PROFILE_SCHEMA_INVALID")
        kinds.add(requirement["kind"])
    schema = profile.get("payloadSchema")
    if schema is not None:
        require(isinstance(schema, dict) and set(schema) == {"schemaId", "version", "sha256"} and
                bounded_text(schema.get("schemaId"), 256) and
                isinstance(schema.get("version"), str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}", schema["version"]) and
                isinstance(schema.get("sha256"), str) and re.fullmatch(r"[a-f0-9]{64}", schema["sha256"]),
                "OP_PROFILE_SCHEMA_INVALID")
    now = utc(vector.get("verificationTime"))
    issued = utc(profile.get("issuedAt"))
    expires = utc(profile.get("expiresAt"))
    require(issued <= now < expires, "OP_PROFILE_EXPIRED")
    key_id = signed(openssl, profile, "besa:operation-profile-v2:v1", "issuerPublicKey")
    trusted_key(vector.get("trustStore"), key_id, profile["issuerPublicKey"], profile["issuedAt"])
    signed_profile = {key: value for key, value in profile.items() if key != "signature"}
    profile_digest = hashlib.sha256(b"operation-profile-v2:digest\0" + canonical_json(signed_profile)).hexdigest()
    pin = vector.get("receiverPin")
    require(isinstance(pin, dict) and set(pin) == {"tenantId", "entityReference", "destination", "jurisdiction",
            "receiverConfigDigest"} and all(bounded_text(pin.get(key), 256) for key in
            ("tenantId", "entityReference", "destination", "jurisdiction")), "OP_PROFILE_RECEIVER_PIN_INVALID")
    receiver_body = {"profileId": profile["profileId"], "profileVersion": profile["profileVersion"],
                     "profileDigest": profile_digest, "actionType": profile["actionType"],
                     "payloadParameter": profile["payloadParameter"], "tenantId": pin["tenantId"],
                     "entityReference": pin["entityReference"], "destination": pin["destination"],
                     "jurisdiction": pin["jurisdiction"]}
    receiver_digest = hashlib.sha256(b"operation-profile-v2:receiver\0" + canonical_json(receiver_body)).hexdigest()
    require(vector.get("profileDigest") == profile_digest and pin["receiverConfigDigest"] == receiver_digest,
            "OP_PROFILE_DIGEST_MISMATCH")
    intent = vector.get("intent")
    intent_fields = {"version", "profileId", "profileVersion", "profileDigest", "receiverConfigDigest", "actionType",
                     "entityReference", "destination", "jurisdiction", "payloadDigest", "evidence", "attributes"}
    require(isinstance(intent, dict) and set(intent) == intent_fields and intent.get("version") == 2 and
            all(intent.get(key) == value for key, value in {
                "profileId": profile["profileId"], "profileVersion": profile["profileVersion"],
                "profileDigest": profile_digest, "receiverConfigDigest": receiver_digest,
                "actionType": profile["actionType"], "entityReference": pin["entityReference"],
                "destination": pin["destination"], "jurisdiction": pin["jurisdiction"]}.items()) and
            intent.get("payloadDigest") == digest("besa:request:v1", vector.get("payload")),
            "OP_PROFILE_INTENT_BINDING_INVALID")
    attributes = intent.get("attributes")
    require(isinstance(attributes, dict) and set(attributes) == set(profile["requiredAttributes"]) and
            all(bounded_text(value, 256) for value in attributes.values()), "OP_PROFILE_ATTRIBUTES_INVALID")
    evidence = intent.get("evidence")
    require(isinstance(evidence, list) and len(evidence) == len(profile["requiredEvidenceKinds"]),
            "OP_PROFILE_EVIDENCE_INVALID")
    by_kind = {}
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"} and
                all(bounded_text(item.get(key), 256) for key in ("kind", "issuerId", "reference")) and
                isinstance(item.get("digest"), str) and re.fullmatch(r"[a-f0-9]{64}", item["digest"]) and
                item["kind"] not in by_kind, "OP_PROFILE_EVIDENCE_INVALID")
        by_kind[item["kind"]] = item
    for requirement in profile["requiredEvidenceKinds"]:
        item = by_kind.get(requirement["kind"])
        require(item is not None and item["issuerId"] in requirement["trustedIssuerIds"],
                "OP_PROFILE_EVIDENCE_ISSUER_INVALID")
    return {"valid": True, "profileDigest": profile_digest, "receiverConfigDigest": receiver_digest,
            "legalApplicabilityVerified": False, "externalEvidenceTruthVerified": False,
            "externalExecutionVerified": False}


def bounded_text(value, maximum):
    return (isinstance(value, str) and 0 < len(value) <= maximum and value == value.strip() and
            unicodedata.normalize("NFC", value) == value and
            not any(ord(character) < 0x20 or ord(character) == 0x7f for character in value))


def safe_integer(value, minimum=0):
    return (type(value) in (int, float) and math.isfinite(value) and value.is_integer() if isinstance(value, float)
            else type(value) is int) and minimum <= value <= 9_007_199_254_740_991


def valid_action(action):
    required = {"artifactVersion", "principalId", "agentId", "authority", "tool", "operation", "resource",
                "requestHash", "scopes", "constraints", "expiresAt", "nonce", "riskClass"}
    allowed = required | {"contextHash"}
    if not isinstance(action, dict) or set(action) - allowed or not required.issubset(action):
        return False
    if not safe_integer(action["artifactVersion"]) or action["artifactVersion"] != 1:
        return False
    if not all(bounded_text(action.get(key), 512) for key in ("principalId", "agentId", "authority")):
        return False
    name = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")
    if not all(isinstance(action.get(key), str) and name.fullmatch(action[key]) for key in ("tool", "operation")):
        return False
    if not bounded_text(action.get("resource"), 2048) or not re.fullmatch(r"[a-f0-9]{64}", action.get("requestHash", "")):
        return False
    scopes = action.get("scopes")
    if (not isinstance(scopes, list) or len(scopes) > 64 or
            not all(bounded_text(item, 256) for item in scopes) or len(scopes) != len(set(scopes)) or
            scopes != sorted(scopes, key=lambda item: item.encode("utf-16-be"))):
        return False
    constraints = action.get("constraints")
    if not isinstance(constraints, dict):
        return False
    try:
        canonical_json(constraints)
    except (TypeError, ValueError):
        return False
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", action.get("nonce", "")):
        return False
    if action.get("riskClass") not in ("low", "medium", "high"):
        return False
    if "contextHash" in action and not re.fullmatch(r"[a-f0-9]{64}", action["contextHash"]):
        return False
    try:
        if utc(action.get("expiresAt")).isoformat(timespec="milliseconds").replace("+00:00", "Z") != action["expiresAt"]:
            return False
    except (TypeError, ValueError):
        return False
    return True


def valid_request(request):
    fields = {"requestVersion", "action", "parameters", "context", "audience", "policy", "requestedAt"}
    if (not isinstance(request, dict) or set(request) != fields or
            not safe_integer(request.get("requestVersion")) or request.get("requestVersion") != 1):
        return False
    if not valid_action(request.get("action")) or not isinstance(request.get("parameters"), dict) or not isinstance(request.get("context"), dict):
        return False
    if not bounded_text(request.get("audience"), 512):
        return False
    policy = request.get("policy")
    if (not isinstance(policy, dict) or set(policy) != {"id", "version", "hash"} or
            not bounded_text(policy.get("id"), 512) or not safe_integer(policy.get("version"), 1) or
            not re.fullmatch(r"[a-f0-9]{64}", policy.get("hash", ""))):
        return False
    try:
        timestamp = request.get("requestedAt")
        return utc(timestamp).isoformat(timespec="milliseconds").replace("+00:00", "Z") == timestamp
    except (TypeError, ValueError):
        return False


def evaluate(action, policy, catalog, at):
    catalog_by_id = {entry["controlId"]: entry for entry in catalog}
    selected = {}
    for profile in policy["profiles"]:
        for control_id in profile["controlIds"]:
            entry = catalog_by_id.get(control_id)
            require(entry is not None and entry["framework"] == profile["framework"],
                    "REGULATORY_CONTROL_PROFILE_MISMATCH")
            if profile["framework"] == "EUDR":
                require(profile["entityCategory"] in entry["entityCategories"],
                        "REGULATORY_ENTITY_CATEGORY_MISMATCH")
        if "applicability" in profile:
            assessment = profile["applicability"]
            fields = {"determination", "assessedAt", "validFrom", "validUntil",
                      "assessmentReference", "evidenceReferences"}
            require(isinstance(assessment, dict) and set(assessment) == fields and
                    assessment["determination"] in ("APPLICABLE", "NOT_APPLICABLE", "INDETERMINATE"),
                    "REGULATORY_APPLICABILITY_SCHEMA_INVALID")
            assessed_at = utc(assessment["assessedAt"])
            valid_from = utc(assessment["validFrom"])
            valid_until = utc(assessment["validUntil"])
            references = assessment["evidenceReferences"]
            require(valid_until > valid_from and assessed_at <= valid_until and
                    isinstance(assessment["assessmentReference"], str) and
                    re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", assessment["assessmentReference"]) and
                    isinstance(references, list) and 1 <= len(references) <= 16 and
                    all(isinstance(reference, str) and
                        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", reference) for reference in references) and
                    len(references) == len(set(references)), "REGULATORY_APPLICABILITY_SCHEMA_INVALID")
        for control in profile["controlIds"]:
            selected.setdefault(control, []).append(profile)
    results = []
    rank = {"ALLOW": 0, "NOT_APPLICABLE": 1, "REQUIRE_APPROVAL": 2, "INDETERMINATE": 3, "DENY": 4}
    for control_id in sorted(selected):
        profiles = selected[control_id]
        scoped = [profile for profile in profiles if "applicability" in profile]
        if scoped:
            statuses = {profile["applicability"]["determination"] for profile in scoped}
            validity_failed = any(
                utc(profile["applicability"]["assessedAt"]) > at or
                utc(profile["applicability"]["validFrom"]) > at or
                utc(profile["applicability"]["validUntil"]) <= at
                for profile in scoped
            )
            if len(scoped) != len(profiles) or len(statuses) != 1 or validity_failed:
                reason = ("REGULATORY_APPLICABILITY_CONTEXT_CONFLICT" if
                          len(scoped) != len(profiles) or len(statuses) != 1 else
                          "REGULATORY_APPLICABILITY_OUTSIDE_VALIDITY")
                results.append({"controlId": control_id, "ruleId": None, "outcome": "INDETERMINATE",
                                "reasonCode": reason, "required": True, "approvalRoles": [],
                                "minApprovers": 0, "separationFromAgent": False})
                continue
            determination = scoped[0]["applicability"]["determination"]
            if determination == "INDETERMINATE":
                results.append({"controlId": control_id, "ruleId": None, "outcome": "INDETERMINATE",
                                "reasonCode": "REGULATORY_APPLICABILITY_UNDETERMINED", "required": True,
                                "approvalRoles": [], "minApprovers": 0, "separationFromAgent": False})
                continue
            if determination == "NOT_APPLICABLE":
                results.append({"controlId": control_id, "ruleId": None, "outcome": "NOT_APPLICABLE",
                                "reasonCode": "REGULATORY_OPERATOR_DETERMINED_NOT_APPLICABLE", "required": False,
                                "approvalRoles": [], "minApprovers": 0, "separationFromAgent": False})
                continue
        entry = catalog_by_id.get(control_id)
        if entry is None or utc(entry["appliesFrom"]) > at or (
                entry.get("expiresAt") and utc(entry["expiresAt"]) <= at):
            results.append({"controlId": control_id, "ruleId": None, "outcome": "INDETERMINATE",
                            "reasonCode": "REGULATORY_CONTROL_LIFECYCLE_UNKNOWN", "required": True,
                            "approvalRoles": [], "minApprovers": 0, "separationFromAgent": False})
            continue
        matches = [rule for rule in policy["rules"] if rule["controlId"] == control_id and
                   action["tool"] in rule["tools"] and action["operation"] in rule["operations"] and
                   action["resource"] in rule["resources"]]
        if not matches:
            results.append({"controlId": control_id, "ruleId": None, "outcome": "INDETERMINATE",
                            "reasonCode": "REGULATORY_ACTION_CLASSIFICATION_MISSING", "required": False,
                            "approvalRoles": [], "minApprovers": 0, "separationFromAgent": False})
            continue
        for rule in matches:
            results.append({"controlId": control_id, "ruleId": rule["ruleId"], "outcome": rule["outcome"],
                            "reasonCode": "REGULATORY_" + rule["outcome"], "required": rule["required"],
                            "approvalRoles": sorted(rule["approvalRoles"]), "minApprovers": rule["minApprovers"],
                            "separationFromAgent": rule["separationFromAgent"]})
    outcome = max((item["outcome"] for item in results), key=lambda item: rank[item]) if results else "NOT_APPLICABLE"
    reason = {"ALLOW": "REGULATORY_CONTROLS_ALLOW", "NOT_APPLICABLE": "REGULATORY_NOT_APPLICABLE",
              "REQUIRE_APPROVAL": "REGULATORY_APPROVAL_REQUIRED", "DENY": "REGULATORY_CONTROL_DENIED",
              "INDETERMINATE": "REGULATORY_CONTROL_INDETERMINATE"}[outcome]
    return {"version": 2, "policyId": policy["policyId"],
            "policyDigest": digest("besa:regulatory-policy-bundle:v2", policy),
            "catalogDigest": digest("besa:regulatory-control-catalog:v2", catalog),
            "actionDigest": digest("besa:action-envelope:v1", action), "evaluatedAt": at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "outcome": outcome, "reasonCode": reason,
            "profiles": sorted(profile["profileId"] for profile in policy["profiles"]), "controls": results}


def approvals_check(openssl, approvals, requirements, action, policy_digest, tenant, audience,
                    trusted_approvers, trust_store, at):
    if not requirements:
        require(not approvals, "UNEXPECTED_APPROVAL")
        return []
    require(isinstance(approvals, list) and approvals, "APPROVAL_REQUIRED")
    verified = []
    for approval in approvals:
        key_id = signed(openssl, approval, "besa:regulatory-human-approval-v2", "issuerPublicKey")
        trusted_key(trust_store, key_id, approval["issuerPublicKey"], approval["approvedAt"])
        require(approval["artifactVersion"] == 2 and approval["algorithm"] == "ed25519" and
                approval["decision"] == "APPROVE" and approval["actionDigest"] == digest("besa:action-envelope:v1", action) and
                approval["policyDigest"] == policy_digest and approval["tenantId"] == tenant and
                approval["audience"] == audience and utc(approval["approvedAt"]) <= at < utc(approval["expiresAt"]),
                "APPROVAL_BINDING_INVALID")
        binding = next((item for item in trusted_approvers if item["publicKeyId"] == key_id), None)
        require(binding is not None and binding["approverId"] == approval["approverId"] and
                binding["authorityReference"] == approval["authorityReference"] and
                approval["role"] in binding["roles"], "APPROVER_UNTRUSTED")
        verified.append(approval)
    ids = [approval["approverId"] for approval in verified]
    require(len(ids) == len(set(ids)), "APPROVER_NOT_DISTINCT")
    for requirement in requirements:
        eligible = [approval for approval in verified if approval["role"] in requirement["approvalRoles"] and
                    (not requirement["separationFromAgent"] or approval["approverId"] != action["agentId"])]
        require(len({approval["approverId"] for approval in eligible}) >= requirement["minApprovers"],
                "APPROVAL_QUORUM_UNSATISFIED")
    return sorted(digest("besa:regulatory-human-approval:v2", approval) for approval in verified)


def verify_bundle(openssl, bundle, receiver_context):
    context_fields = {"trustStore", "trustedApprovers", "expected"}
    require(isinstance(receiver_context, dict) and set(receiver_context) == context_fields,
            "EXTERNAL_RECEIVER_CONTEXT_REQUIRED")
    require(isinstance(bundle, dict) and bundle.get("format") == "besa-regulatory-evidence-v2" and
            set(bundle) == {"format", "verificationTime", "action", "request", "policy", "catalog", "evidence",
                            "trustStore", "trustedApprovers", "approvals", "expected"}, "UNSUPPORTED_BUNDLE")
    at = utc(bundle["verificationTime"])
    action, request, policy, catalog, evidence = (bundle[name] for name in
                                                    ("action", "request", "policy", "catalog", "evidence"))
    expected = receiver_context["expected"]
    trust_store = receiver_context["trustStore"]
    trusted_approvers = receiver_context["trustedApprovers"]
    require(same_json(bundle["expected"], expected) and same_json(bundle["trustStore"], trust_store) and
            same_json(bundle["trustedApprovers"], trusted_approvers), "RECEIVER_CONTEXT_MISMATCH")
    require(valid_request(request), "PRE_EXECUTION_REQUEST_SCHEMA_INVALID")
    parameters = request.get("parameters") if isinstance(request, dict) else None
    require(isinstance(parameters, dict), "ACTION_REQUEST_BINDING_MISMATCH")
    require(request["action"] == action, "REQUEST_ACTION_MISMATCH")
    require(request["audience"] == expected["audience"], "AUDIENCE_MISMATCH")
    require(action.get("requestHash") == digest("besa:request:v1", request.get("parameters")) and
            action.get("contextHash") == digest("besa:request:v1", request.get("context")),
            "ACTION_REQUEST_BINDING_MISMATCH")
    submission_profiles = {item["profileId"]: item for item in
                          load(Path(__file__).with_name("regulatory-submissions-v2.json"))["cases"]}
    expected_profile = expected.get("framework")
    if isinstance(expected_profile, str) and expected_profile in submission_profiles:
        submission = parameters.get("besaRegulatorySubmissionV2") if isinstance(parameters, dict) else None
        profile_schema = submission_profiles[expected_profile]
        action_tool = action.get("tool")
        action_operation = action.get("operation")
        policy_profiles = policy.get("profiles")
        matching_profiles = [profile for profile in policy_profiles if isinstance(profile, dict) and
                             profile.get("framework") == expected_profile] if isinstance(policy_profiles, list) else []
        require(valid_regulatory_submission_envelope(submission), "REGULATORY_SUBMISSION_SCHEMA_INVALID")
        expected_payload_validation = expected.get("payloadValidation")
        require(same_json(submission.get("payloadValidation"), expected_payload_validation),
                "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH")
        require(isinstance(action_tool, str) and isinstance(action_operation, str) and
                profile_schema["payloadParameter"] in parameters and
                submission["profileId"] == expected_profile and
                submission["actionType"] == action_tool + "." + action_operation and
                submission["entityReference"] == expected.get("entityReference") and
                submission["destination"] == expected.get("audience") and
                submission["payloadDigest"] == digest("besa:request:v1", parameters.get(profile_schema["payloadParameter"])) and
                any(profile.get("framework") == expected_profile and
                    (profile_schema["jurisdictionAttribute"] is None or
                     profile.get("jurisdiction") == submission["attributes"].get(profile_schema["jurisdictionAttribute"]))
                    for profile in matching_profiles), "REGULATORY_SUBMISSION_BINDING_MISMATCH")
    constraints = action.get("constraints")
    require(isinstance(constraints, dict) and isinstance(parameters, dict) and
            all(key in parameters and same_json(value, parameters[key]) for key, value in constraints.items()),
            "ACTION_CONSTRAINTS_MISMATCH")
    request_digest = digest("besa:pre-execution-request:v1", request)
    evaluation = evidence["evaluation"]
    issuer_id = signed(openssl, evidence, "besa:regulatory-evidence-v2", "issuerPublicKey")
    trusted_key(trust_store, issuer_id, evidence["issuerPublicKey"], evidence["issuedAt"])
    require(expected["issuerPublicKeyId"] == issuer_id and expected["issuerId"] == evidence["issuerId"] and
            evidence["requestDigest"] == request_digest and evidence["tenantId"] == expected["tenantId"] and
            evidence["audience"] == expected["audience"] and evidence["executorId"] == expected["executorId"],
            "EVIDENCE_BINDING_MISMATCH")
    require(utc(evidence["issuedAt"]) <= at < utc(evidence["validUntil"]) <= utc(action["expiresAt"]),
            "EVIDENCE_TIME_INVALID")
    evaluated_at = utc(evaluation["evaluatedAt"])
    require(evaluated_at <= at and evaluated_at <= utc(evidence["issuedAt"]) and
            (utc(evidence["issuedAt"]) - evaluated_at).total_seconds() <= 86_400, "EVALUATION_TIME_INVALID")
    recomputed = evaluate(action, policy, catalog, evaluated_at)
    require(same_json(recomputed, evaluation), "POLICY_EVALUATION_MISMATCH")
    requirements = [control for control in evaluation["controls"] if control["outcome"] == "REQUIRE_APPROVAL"]
    approval_hashes = approvals_check(openssl, bundle["approvals"], requirements, action,
        evaluation["policyDigest"], expected["tenantId"], expected["audience"],
        trusted_approvers, trust_store, at)
    require(evidence["outcome"] == evaluation["outcome"] and evidence["reasonCode"] == evaluation["reasonCode"] and
            evaluation["actionDigest"] == digest("besa:action-envelope:v1", action) and
            evaluation["policyDigest"] == digest("besa:regulatory-policy-bundle:v2", policy) and
            evaluation["catalogDigest"] == digest("besa:regulatory-control-catalog:v2", catalog) and
            evaluation["profiles"] == sorted(profile["profileId"] for profile in policy["profiles"]) and
            sorted(evidence["approvalDigests"]) == approval_hashes, "EVIDENCE_SEMANTICS_MISMATCH")
    require(evaluation["outcome"] in ("ALLOW", "NOT_APPLICABLE") or
            (evaluation["outcome"] == "REQUIRE_APPROVAL" and requirements and approval_hashes),
            "REGULATORY_DECISION_NOT_SATISFIED")
    historically_authorized = evaluation["outcome"] == "ALLOW" or (
        evaluation["outcome"] == "REQUIRE_APPROVAL" and bool(requirements) and bool(approval_hashes))
    submission_envelope_present = isinstance(expected_profile, str) and expected_profile in submission_profiles
    return {"valid": True, "scope": "regulatory-evidence-v2", "outcome": evaluation["outcome"],
            "authorizedNow": False, "historicalAuthorizationVerified": historically_authorized,
            "submissionEnvelopeStatus": "validated" if submission_envelope_present else "not-present",
            "officialPayloadSchemaStatus": "not-performed-by-independent-verifier",
            "regulatoryApplicabilityStatus": "not-verified", "currentTrustStatus": "not-evaluated",
            "authorityAcceptanceStatus": "not-verified", "legalComplianceVerified": False,
            "externalEffectVerified": False}
