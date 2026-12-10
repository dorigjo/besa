"""Independent Python/OpenSSL verifier for the frozen regulatory-evidence profile.

This verifies the narrow conformance profile in the accompanying vector. It does
not determine legal applicability or verify that an operator's policy is sound.
"""

import base64
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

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


def valid_regulatory_submission_envelope(value):
    schema = load(Path(__file__).with_name("regulatory-submissions-v2.json"))
    cases = {item["profileId"]: item for item in schema["cases"]}
    keys = {"version", "profileId", "schemaVersion", "actionType", "entityReference", "destination",
            "reportingPeriod", "payloadDigest", "authorizationReference", "evidenceReferences", "attributes"}
    if not isinstance(value, dict) or set(value) != keys or value.get("version") != 2:
        return False
    profile_id = value.get("profileId")
    if not isinstance(profile_id, str):
        return False
    case = cases.get(profile_id)
    if case is None:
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
    allowed_attributes = set(case["requiredAttributes"]) | set(case.get("optionalAttributes", []))
    if not isinstance(attributes, dict) or not set(case["requiredAttributes"]).issubset(attributes) or \
            not set(attributes).issubset(allowed_attributes) or \
            not all(isinstance(item, str) and ident.fullmatch(item) for item in attributes.values()):
        return False
    if attributes.get(case["entityAttribute"]) != value["entityReference"]:
        return False
    if case["jurisdictionAttribute"] and not attributes.get(case["jurisdictionAttribute"]):
        return False
    if "reportingPeriod" in case["requiredAttributes"] and (
            not isinstance(period, str) or attributes.get("reportingPeriod") != period):
        return False
    formats = case.get("attributeFormats", {})
    for key, format_name in formats.items():
        value = attributes.get(key)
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
        if format_name not in {"sha256", "iso3166-alpha2", "utc-iso8601"}:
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
    require(anchor.get("publicKey") == public_der and anchor.get("status") == "active" and
            utc(anchor.get("addedAt")) <= utc(signed_at), "UNTRUSTED_SIGNER")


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


def verify_bundle(openssl, bundle):
    require(isinstance(bundle, dict) and bundle.get("format") == "besa-regulatory-evidence-v2" and
            set(bundle) == {"format", "verificationTime", "action", "request", "policy", "catalog", "evidence",
                            "trustStore", "trustedApprovers", "approvals", "expected"}, "UNSUPPORTED_BUNDLE")
    at = utc(bundle["verificationTime"])
    action, request, policy, catalog, evidence = (bundle[name] for name in
                                                    ("action", "request", "policy", "catalog", "evidence"))
    expected = bundle["expected"]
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
    trusted_key(bundle["trustStore"], issuer_id, evidence["issuerPublicKey"], evidence["issuedAt"])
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
        bundle["trustedApprovers"], bundle["trustStore"], at)
    require(evidence["outcome"] == evaluation["outcome"] and evidence["reasonCode"] == evaluation["reasonCode"] and
            evaluation["actionDigest"] == digest("besa:action-envelope:v1", action) and
            evaluation["policyDigest"] == digest("besa:regulatory-policy-bundle:v2", policy) and
            evaluation["catalogDigest"] == digest("besa:regulatory-control-catalog:v2", catalog) and
            evaluation["profiles"] == sorted(profile["profileId"] for profile in policy["profiles"]) and
            sorted(evidence["approvalDigests"]) == approval_hashes, "EVIDENCE_SEMANTICS_MISMATCH")
    require(evaluation["outcome"] in ("ALLOW", "NOT_APPLICABLE") or
            (evaluation["outcome"] == "REQUIRE_APPROVAL" and requirements and approval_hashes),
            "REGULATORY_DECISION_NOT_SATISFIED")
    return {"valid": True, "scope": "regulatory-evidence-v2", "outcome": evaluation["outcome"],
            "authorizedNow": False, "legalComplianceVerified": False, "externalEffectVerified": False}
