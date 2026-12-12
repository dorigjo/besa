"""Independent local contract checks for DSA Article 17 statement submission."""

import hashlib
import re

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
TEXT = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]{1,4000}$")
COUNTRY = re.compile(r"^[A-Z]{2}$")
CHANNELS = {"internal-complaint", "out-of-court-settlement", "judicial-redress"}
FIELDS = {"version", "platformReference", "decisionReference", "affectedContentReference", "restriction",
          "contentStatus", "factsAndCircumstances", "basisReference", "automatedMeansUsed", "territorialScope",
          "duration", "redressChannels"}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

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
        seen.add(kind)
    require(seen == set(required), "DSA_EVIDENCE_REQUIRED")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityDeliveryVerified": False, "legalAdequacyVerified": False}
