"""Independent Python/OpenSSL verifier for the frozen regulatory-evidence profile.

This verifies the narrow conformance profile in the accompanying vector. It does
not determine legal applicability or verify that an operator's policy is sound.
"""

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess

from check_pre_execution_v1 import require, verify


def canonical_json(value, depth=0, budget=None):
    """BESA-compatible canonical JSON subset (UTF-16 key order, integer numbers)."""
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
        require(type(value) is int and abs(value) <= 2**53 - 1, "CANONICAL_NUMBER_UNSUPPORTED")
    def ordered(item):
        if isinstance(item, dict):
            return {key: ordered(item[key]) for key in sorted(
                item, key=lambda key: key.encode("utf-16-be"))}
        if isinstance(item, list):
            return [ordered(child) for child in item]
        return item

    try:
        return json.dumps(ordered(value), sort_keys=False, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise ValueError("CANONICAL_ENCODING_INVALID")


def same_json(left, right):
    return canonical_json(left) == canonical_json(right)


def load(path):
    def object_pairs(pairs):
        require(len(dict(pairs)) == len(pairs), "DUPLICATE_FIELD")
        return dict(pairs)

    with Path(path).open("rb") as source:
        raw = source.read(1_048_577)
    require(len(raw) <= 1_048_576, "INPUT_SIZE")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                       parse_float=lambda _value: (_ for _ in ()).throw(ValueError("FLOAT_UNSUPPORTED")),
                       parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("NUMBER_UNSUPPORTED")))
    canonical_json(value)
    return value


def digest(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\0" + canonical_json(value)).hexdigest()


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
    selected = sorted({control for profile in policy["profiles"] for control in profile["controlIds"]})
    results = []
    rank = {"ALLOW": 0, "NOT_APPLICABLE": 1, "REQUIRE_APPROVAL": 2, "INDETERMINATE": 3, "DENY": 4}
    for control_id in selected:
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
    require(request["action"] == action, "REQUEST_ACTION_MISMATCH")
    require(request["audience"] == expected["audience"], "AUDIENCE_MISMATCH")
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
