"""Independent structural checks for the BESA NCTS submission intent.

This verifies the local BESA envelope only. It is not an NCTS XSD validator.
"""

import re

try:
    from .verify_regulatory_v2 import digest
except ImportError:
    from verify_regulatory_v2 import digest


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


PAYLOAD_KEYS = {
    "messageType", "phase", "procedureCode", "declarationReference", "holderReference",
    "declarantReference", "departureOfficeReference", "destinationOfficeReference",
    "guaranteeReference", "declarationPayload", "declarationPayloadDigest",
}
ATTRIBUTE_KEYS = {
    "declarationReference", "procedureCode", "holderReference", "declarantReference",
    "departureOfficeReference", "destinationOfficeReference", "guaranteeReference",
}
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
OFFICE = re.compile(r"^[A-Z]{2}[A-Z0-9]{6,8}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")


def verify_ncts_submission(payload, attributes, evidence, request, receiver):
    require(isinstance(payload, dict) and set(payload) == PAYLOAD_KEYS, "NCTS_PAYLOAD_FIELDS_INVALID")
    require(payload["messageType"] == "IE015", "NCTS_MESSAGE_TYPE_INVALID")
    require(payload["phase"] in ("NCTS-P5", "NCTS-P6"), "NCTS_PHASE_UNSUPPORTED")
    require(payload["procedureCode"] in ("T1", "T2", "T2F"), "NCTS_PROCEDURE_UNSUPPORTED")
    for field in ("declarationReference", "holderReference", "declarantReference", "guaranteeReference"):
        require(isinstance(payload[field], str) and IDENTIFIER.fullmatch(payload[field]) is not None,
                "NCTS_IDENTIFIER_INVALID")
    for field in ("departureOfficeReference", "destinationOfficeReference"):
        require(isinstance(payload[field], str) and OFFICE.fullmatch(payload[field]) is not None,
                "NCTS_OFFICE_INVALID")
    require(isinstance(payload["declarationPayloadDigest"], str) and
            SHA256.fullmatch(payload["declarationPayloadDigest"]) is not None and
            payload["declarationPayloadDigest"] == digest("besa:request:v1", payload["declarationPayload"]),
            "NCTS_DECLARATION_DIGEST_MISMATCH")
    require(isinstance(attributes, dict) and set(attributes) == ATTRIBUTE_KEYS,
            "NCTS_INTENT_ATTRIBUTES_INVALID")
    require(all(attributes[key] == payload[key] for key in ATTRIBUTE_KEYS), "NCTS_INTENT_BINDING_MISMATCH")
    require(isinstance(request, dict) and isinstance(request.get("action"), dict), "NCTS_REQUEST_INVALID")
    action = request["action"]
    require(action.get("tool") == "ncts.transit" and
            action.get("operation") == "submit" and
            action.get("resource") == "transit-declaration:" + payload["declarationReference"],
            "NCTS_ACTION_BINDING_MISMATCH")
    context = request.get("context")
    require(isinstance(receiver, dict) and isinstance(context, dict) and
            receiver.get("entityReference") == payload["holderReference"] and
            receiver.get("audience") == request.get("audience") and receiver.get("jurisdiction") == "EU" and
            receiver.get("tenantId") == context.get("tenantId"), "NCTS_RECEIVER_BINDING_MISMATCH")
    expected_issuers = {
        "transit-guarantee-coverage": receiver.get("guaranteeIssuerId"),
        "transit-filing-authority": receiver.get("filingAuthorityIssuerId"),
    }
    require(isinstance(evidence, list) and len(evidence) == len(expected_issuers), "NCTS_EVIDENCE_INVALID")
    seen = set()
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"},
                "NCTS_EVIDENCE_INVALID")
        kind = item["kind"]
        require(kind in expected_issuers and kind not in seen and item["issuerId"] == expected_issuers[kind] and
                isinstance(item["reference"], str) and IDENTIFIER.fullmatch(item["reference"]) is not None and
                isinstance(item["digest"], str) and SHA256.fullmatch(item["digest"]) is not None,
                "NCTS_EVIDENCE_BINDING_INVALID")
        seen.add(kind)
    require(seen == set(expected_issuers), "NCTS_EVIDENCE_REQUIRED")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "legalApplicabilityVerified": False}
