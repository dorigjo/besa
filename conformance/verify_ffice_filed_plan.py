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
             evidence[0].get("reference") == payload["operatorReference"] and
             IDENTIFIER.fullmatch(evidence[0]["reference"]) and isinstance(evidence[0].get("digest"), str) and
             SHA256.fullmatch(evidence[0]["digest"]), "FFICE_FILING_AUTHORITY_EVIDENCE_INVALID")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "flightClearanceVerified": False}


def verify_ffice_lifecycle(profile, payload, intent, request, receiver, evidence, message_type):
    _require(message_type in ("FLIGHT_PLAN_UPDATE", "FLIGHT_CANCELLATION"), "FFICE_MESSAGE_TYPE_UNSUPPORTED")
    action_type = "ffice.flightplan.update" if message_type == "FLIGHT_PLAN_UPDATE" else "ffice.flightplan.cancel"
    schema_id = "FIXM-FFICE-FlightPlanUpdate" if message_type == "FLIGHT_PLAN_UPDATE" else "FIXM-FFICE-FlightCancellation"
    _require(isinstance(profile, dict) and profile.get("actionType") == action_type and
             profile.get("payloadSchema") == {"schemaId": schema_id, "version": "4.3.0",
                                               "sha256": FIXM_TREE_SHA256}, "FFICE_PROFILE_PIN_INVALID")
    fields = {"version", "messageType", "flightId", "operatorReference", "messageIdentifier",
              "activePlanMessageIdentifier", "activePlanVersion", "xmlPayload", "xmlPayloadSha256"}
    if message_type == "FLIGHT_PLAN_UPDATE":
        fields.add("operatorFlightPlanVersion")
    _require(isinstance(payload, dict) and set(payload) == fields and payload.get("version") == 1 and
             payload.get("messageType") == message_type, "FFICE_PAYLOAD_INVALID")
    for key, pattern in (("flightId", GUFI), ("operatorReference", IDENTIFIER), ("messageIdentifier", IDENTIFIER),
                         ("activePlanMessageIdentifier", IDENTIFIER)):
        value = payload.get(key)
        _require(isinstance(value, str) and pattern.fullmatch(value), "FFICE_PAYLOAD_REFERENCE_INVALID")
    active_version = payload.get("activePlanVersion")
    _require(isinstance(active_version, int) and not isinstance(active_version, bool) and
             0 < active_version <= 9_007_199_254_740_991,
             "FFICE_ACTIVE_PLAN_VERSION_INVALID")
    if message_type == "FLIGHT_PLAN_UPDATE":
        next_version = payload.get("operatorFlightPlanVersion")
        _require(isinstance(next_version, int) and not isinstance(next_version, bool) and
                 next_version <= 9_007_199_254_740_991 and
                 next_version == active_version + 1, "FFICE_PLAN_VERSION_SEQUENCE_INVALID")
    _require(payload["messageIdentifier"] != payload["activePlanMessageIdentifier"], "FFICE_MESSAGE_REUSE")
    xml = payload.get("xmlPayload")
    _require(isinstance(xml, str), "FFICE_XML_INVALID")
    try:
        raw_xml = xml.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ValueError("FFICE_XML_ENCODING_INVALID") from error
    _require(bool(raw_xml) and len(raw_xml) <= MAX_XML_BYTES and
             not re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml, re.I), "FFICE_XML_UNSAFE_OR_OVERSIZED")
    _require(isinstance(payload.get("xmlPayloadSha256"), str) and SHA256.fullmatch(payload["xmlPayloadSha256"]) and
             payload["xmlPayloadSha256"] == hashlib.sha256(raw_xml).hexdigest(), "FFICE_XML_DIGEST_MISMATCH")
    payload_digest = canonical_digest("besa:request:v1", payload)
    _require(isinstance(intent, dict) and intent.get("version") == 2 and
             intent.get("profileId") == profile.get("profileId") and
             intent.get("profileVersion") == profile.get("profileVersion") and
             intent.get("actionType") == action_type and intent.get("entityReference") == payload["operatorReference"] and
             intent.get("jurisdiction") == "GLOBAL" and intent.get("destination") == receiver.get("destination") and
             intent.get("profileDigest") == receiver.get("profileDigest") and
             intent.get("receiverConfigDigest") == receiver.get("receiverConfigDigest") and
             intent.get("payloadDigest") == payload_digest and receiver.get("payloadDigest") == payload_digest,
             "FFICE_INTENT_BINDING_INVALID")
    expected_attributes = {key: payload[key] for key in (
        "flightId", "operatorReference", "messageIdentifier", "activePlanMessageIdentifier", "messageType")}
    expected_attributes["activePlanVersion"] = str(active_version)
    if message_type == "FLIGHT_PLAN_UPDATE":
        expected_attributes["operatorFlightPlanVersion"] = str(payload["operatorFlightPlanVersion"])
    _require(message_type == "FLIGHT_CANCELLATION" or
             payload.get("operatorFlightPlanVersion") == active_version + 1, "FFICE_PLAN_VERSION_SEQUENCE_INVALID")
    _require(isinstance(intent.get("attributes"), dict) and intent["attributes"] == expected_attributes,
             "FFICE_ATTRIBUTE_BINDING_INVALID")
    operation = "update" if message_type == "FLIGHT_PLAN_UPDATE" else "cancel"
    _require(isinstance(request, dict) and isinstance(request.get("action"), dict) and
             request.get("audience") == receiver.get("destination") and
             isinstance(request.get("context"), dict) and request["context"].get("tenantId") == receiver.get("tenantId") and
             request["action"].get("tool") == "ffice.flightplan" and request["action"].get("operation") == operation and
             request["action"].get("resource") == "flight-plan:" + payload["flightId"] and
             receiver.get("entityReference") == payload["operatorReference"] and receiver.get("jurisdiction") == "GLOBAL",
             "FFICE_RECEIVER_OR_ACTION_MISMATCH")
    expected_authority = receiver.get("filingAuthorityIssuerId")
    expected_active = receiver.get("activePlanIssuerId")
    _require(isinstance(evidence, list) and len(evidence) == 2 and all(isinstance(item, dict) for item in evidence),
             "FFICE_EVIDENCE_INVALID")
    by_kind = {item.get("kind"): item for item in evidence}
    _require(len(by_kind) == 2 and set(by_kind) == {"ffice-filing-authority", "ffice-active-plan"},
             "FFICE_EVIDENCE_INVALID")
    authority = by_kind["ffice-filing-authority"]
    active = by_kind["ffice-active-plan"]
    for item in (authority, active):
        _require(set(item) == {"kind", "issuerId", "reference", "digest"} and
                 isinstance(item.get("reference"), str) and IDENTIFIER.fullmatch(item["reference"]) and
                 isinstance(item.get("digest"), str) and SHA256.fullmatch(item["digest"]), "FFICE_EVIDENCE_INVALID")
    _require(isinstance(expected_authority, str) and authority.get("issuerId") == expected_authority and
             isinstance(expected_active, str) and active.get("issuerId") == expected_active and
             authority.get("reference") == payload["operatorReference"] and
             active.get("reference") == payload["activePlanMessageIdentifier"], "FFICE_EVIDENCE_UNTRUSTED")
    return {"valid": True, "officialSchemaValidated": False,
            "authorityAcceptanceVerified": False, "flightClearanceVerified": False}
