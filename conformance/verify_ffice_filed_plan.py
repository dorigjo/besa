"""Independent FF-ICE filed-flight-plan intent and receiver-binding checks.

This verifies the BESA envelope only. Official XSD validation and external
authority acceptance are separate checks.
"""

import hashlib
import re

from conformance.verify_regulatory_v2 import digest as canonical_digest

FIXM_TREE_SHA256 = "cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21"
GUFI = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
MAX_XML_BYTES = 1_048_576
PAYLOAD_FIELDS = {"version", "messageType", "flightId", "operatorReference", "messageIdentifier",
                  "xmlPayload", "xmlPayloadSha256"}
ATTRIBUTE_FIELDS = {"flightId", "operatorReference", "messageIdentifier", "messageType"}


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def verify_ffice_filed_plan(profile, payload, intent, request, receiver, evidence):
    _require(isinstance(profile, dict) and profile.get("actionType") == "ffice.flightplan.submit" and
             profile.get("payloadSchema") == {"schemaId": "FIXM-FFICE-FiledFlightPlan", "version": "4.3.0",
                                               "sha256": FIXM_TREE_SHA256}, "FFICE_PROFILE_PIN_INVALID")
    _require(isinstance(payload, dict) and set(payload) == PAYLOAD_FIELDS and payload.get("version") == 1 and
             payload.get("messageType") == "FILED_FLIGHT_PLAN", "FFICE_PAYLOAD_INVALID")
    for key, pattern in (("flightId", GUFI), ("operatorReference", IDENTIFIER), ("messageIdentifier", IDENTIFIER)):
        value = payload.get(key)
        _require(isinstance(value, str) and pattern.fullmatch(value), "FFICE_PAYLOAD_REFERENCE_INVALID")
    xml = payload.get("xmlPayload")
    _require(isinstance(xml, str), "FFICE_XML_INVALID")
    try:
        raw_xml = xml.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ValueError("FFICE_XML_ENCODING_INVALID") from error
    _require(bool(raw_xml) and len(raw_xml) <= MAX_XML_BYTES and
             not re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml, re.I), "FFICE_XML_UNSAFE_OR_OVERSIZED")
    xml_digest = hashlib.sha256(raw_xml).hexdigest()
    _require(isinstance(payload.get("xmlPayloadSha256"), str) and
             SHA256.fullmatch(payload["xmlPayloadSha256"]) and payload["xmlPayloadSha256"] == xml_digest,
             "FFICE_XML_DIGEST_MISMATCH")
    payload_digest = canonical_digest("besa:request:v1", payload)

    _require(isinstance(intent, dict) and intent.get("version") == 2 and
             intent.get("profileId") == profile.get("profileId") and
             intent.get("profileVersion") == profile.get("profileVersion") and
             intent.get("actionType") == profile.get("actionType") and
             intent.get("entityReference") == payload["operatorReference"] and
             intent.get("jurisdiction") == "GLOBAL" and intent.get("destination") == receiver.get("destination") and
             intent.get("profileDigest") == receiver.get("profileDigest") and
             intent.get("receiverConfigDigest") == receiver.get("receiverConfigDigest") and
             intent.get("payloadDigest") == payload_digest and
             receiver.get("payloadDigest") == payload_digest, "FFICE_INTENT_BINDING_INVALID")
    attrs = intent.get("attributes")
    expected_attrs = {"flightId": payload["flightId"], "operatorReference": payload["operatorReference"],
                      "messageIdentifier": payload["messageIdentifier"], "messageType": payload["messageType"]}
    _require(isinstance(attrs, dict) and set(attrs) == ATTRIBUTE_FIELDS and attrs == expected_attrs,
             "FFICE_ATTRIBUTE_BINDING_INVALID")
    _require(isinstance(request, dict) and isinstance(request.get("action"), dict) and
             request.get("audience") == receiver.get("destination") and
             isinstance(request.get("context"), dict) and
             request["context"].get("tenantId") == receiver.get("tenantId") and
             request["action"].get("tool") == "ffice.flightplan" and
             request["action"].get("operation") == "submit" and
             request["action"].get("resource") == "flight-plan:" + payload["flightId"] and
             receiver.get("entityReference") == payload["operatorReference"] and
             receiver.get("jurisdiction") == "GLOBAL", "FFICE_RECEIVER_OR_ACTION_MISMATCH")
    expected_issuer = receiver.get("filingAuthorityIssuerId")
    _require(isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], dict) and
             set(evidence[0]) == {"kind", "issuerId", "reference", "digest"} and
             evidence[0].get("kind") == "ffice-filing-authority" and
             evidence[0].get("issuerId") == expected_issuer and isinstance(expected_issuer, str) and
             IDENTIFIER.fullmatch(expected_issuer) and isinstance(evidence[0].get("reference"), str) and
             IDENTIFIER.fullmatch(evidence[0]["reference"]) and isinstance(evidence[0].get("digest"), str) and
             SHA256.fullmatch(evidence[0]["digest"]), "FFICE_FILING_AUTHORITY_EVIDENCE_INVALID")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "flightClearanceVerified": False}
