"""Independent structural checks for the BESA NCTS submission intent.

This verifies the local BESA envelope only. It is not an NCTS XSD validator.
"""

import re
from datetime import datetime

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
    expected_references = {
        "transit-guarantee-coverage": payload["guaranteeReference"],
        "transit-filing-authority": payload["declarantReference"],
    }
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"},
                "NCTS_EVIDENCE_INVALID")
        kind = item["kind"]
        require(kind in expected_issuers and kind not in seen and item["issuerId"] == expected_issuers[kind] and
                isinstance(item["reference"], str) and IDENTIFIER.fullmatch(item["reference"]) is not None and
                item["reference"] == expected_references[kind] and
                isinstance(item["digest"], str) and SHA256.fullmatch(item["digest"]) is not None,
                "NCTS_EVIDENCE_BINDING_INVALID")
        seen.add(kind)
    require(seen == set(expected_issuers), "NCTS_EVIDENCE_REQUIRED")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "legalApplicabilityVerified": False}


def verify_ncts_lifecycle(payload, attributes, evidence, request, receiver, now):
    require(isinstance(payload, dict) and set(payload) == {
        "version", "messageType", "phase", "mrn", "holderReference", "departureOfficeReference",
        "declarationDigest", "mutationPayload", "mutationPayloadDigest", "stateAttestation",
    }, "NCTS_LIFECYCLE_PAYLOAD_FIELDS_INVALID")
    message = payload["messageType"]
    action_type, operation = {
        "IE013": ("ncts.transit.amend", "amend"),
        "IE014": ("ncts.transit.invalidate", "invalidate"),
    }.get(message, (None, None))
    require(payload["version"] == 1 and payload["phase"] == "NCTS-P6" and action_type is not None,
            "NCTS_LIFECYCLE_MESSAGE_INVALID")
    require(all(isinstance(payload[field], str) and IDENTIFIER.fullmatch(payload[field]) is not None
                for field in ("mrn", "holderReference")), "NCTS_LIFECYCLE_IDENTIFIER_INVALID")
    require(isinstance(payload["departureOfficeReference"], str) and
            OFFICE.fullmatch(payload["departureOfficeReference"]) is not None and
            isinstance(payload["declarationDigest"], str) and SHA256.fullmatch(payload["declarationDigest"]) is not None and
            isinstance(payload["mutationPayloadDigest"], str) and SHA256.fullmatch(payload["mutationPayloadDigest"]) is not None and
            payload["mutationPayloadDigest"] == digest("besa:request:v1", payload["mutationPayload"]),
            "NCTS_LIFECYCLE_DIGEST_INVALID")
    state = payload["stateAttestation"]
    state_keys = {"version", "mrn", "holderReference", "departureOfficeReference", "status", "controlNotified",
                  "observedAt", "declarationDigest"}
    require(isinstance(state, dict) and set(state) == state_keys and state["version"] == 1 and
            state["mrn"] == payload["mrn"] and state["holderReference"] == payload["holderReference"] and
            state["departureOfficeReference"] == payload["departureOfficeReference"] and
            state["declarationDigest"] == payload["declarationDigest"] and
            state["status"] == "ACCEPTED_NOT_RELEASED" and state["controlNotified"] is False,
            "NCTS_LIFECYCLE_STATE_INVALID")
    try:
        observed_at = datetime.strptime(state["observedAt"], "%Y-%m-%dT%H:%M:%S.%fZ")
        observed_valid = observed_at.strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z" == state["observedAt"]
        age_ms = (now - observed_at).total_seconds() * 1000
    except (TypeError, ValueError):
        observed_valid, age_ms = False, float("inf")
    require(observed_valid and 0 <= age_ms <= 60_000, "NCTS_LIFECYCLE_STATE_STALE")
    state_digest = digest("besa:request:v1", state)
    authorization_digest = digest("besa:request:v1", {"actionType": action_type, "mrn": payload["mrn"],
        "holderReference": payload["holderReference"], "declarationDigest": payload["declarationDigest"],
        "mutationPayloadDigest": payload["mutationPayloadDigest"]})
    expected_attributes = {"messageType": message, "mrn": payload["mrn"],
        "holderReference": payload["holderReference"], "departureOfficeReference": payload["departureOfficeReference"],
        "declarationDigest": payload["declarationDigest"], "mutationPayloadDigest": payload["mutationPayloadDigest"],
        "observedAt": state["observedAt"], "stateAttestationDigest": state_digest}
    require(attributes == expected_attributes and isinstance(evidence, list) and len(evidence) == 2,
            "NCTS_LIFECYCLE_BINDING_INVALID")
    expected_evidence = {
        "transit-active-declaration-state": (receiver.get("stateIssuerId"), payload["mrn"], state_digest),
        "transit-lifecycle-authority": (receiver.get("filingAuthorityIssuerId"), payload["mrn"], authorization_digest),
    }
    seen = set()
    for item in evidence:
        require(isinstance(item, dict) and set(item) == {"kind", "issuerId", "reference", "digest"} and
                item["kind"] in expected_evidence and item["kind"] not in seen and
                (item["issuerId"], item["reference"], item["digest"]) == expected_evidence[item["kind"]],
                "NCTS_LIFECYCLE_EVIDENCE_INVALID")
        seen.add(item["kind"])
    action = request.get("action") if isinstance(request, dict) else None
    context = request.get("context") if isinstance(request, dict) else None
    require(seen == set(expected_evidence) and isinstance(action, dict) and isinstance(context, dict) and
            receiver.get("entityReference") == payload["holderReference"] and receiver.get("jurisdiction") == "IE" and
            receiver.get("tenantId") == context.get("tenantId") and receiver.get("audience") == request.get("audience") and
            action.get("tool") == "ncts.transit" and action.get("operation") == operation and
            action.get("resource") == "transit-declaration:" + payload["mrn"], "NCTS_LIFECYCLE_ACTION_INVALID")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "legalApplicabilityVerified": False}
