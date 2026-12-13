"""Independent EudraVigilance submission-envelope checks, not XSD validation."""

import hashlib
import re
import xml.etree.ElementTree as ET

from conformance.verify_regulatory_v2 import digest as canonical_digest

SCHEMA_TREE_SHA256 = "5d0a6bf87530038448cd8c1e8a1a0f015d5c1247802e879f23711713dc7143a6"
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
REPORT_ID = re.compile(r"^[\x20-\x7e]{1,100}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
MAX_XML_BYTES = 5 * 1024 * 1024
NS = "{urn:hl7-org:v3}"
ICSR_MESSAGE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"
ICSR_CASE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"
PAYLOAD_FIELDS = {"version", "messageIdentifier", "caseReference", "xmlPayload", "xmlPayloadSha256"}


def _validate_xml_identifiers(raw, expected_message_id, expected_case_id):
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError, RecursionError) as error:
        raise ValueError("ICSR_XML_STRUCTURE_INVALID") from error
    if root.tag != NS + "MCCI_IN200100UV01":
        raise ValueError("ICSR_XML_STRUCTURE_INVALID")
    messages = root.findall(NS + "PORR_IN049016UV")
    if len(messages) != 1:
        raise ValueError("ICSR_XML_STRUCTURE_INVALID")
    message = messages[0]
    message_ids = [item for item in message.findall(NS + "id")
                   if item.attrib.get("root") == ICSR_MESSAGE_ID_OID]
    if len(message_ids) != 1 or message_ids[0].attrib.get("extension") != expected_message_id:
        raise ValueError("ICSR_MESSAGE_IDENTIFIER_MISMATCH")
    processes = message.findall(NS + "controlActProcess")
    subjects = processes[0].findall(NS + "subject") if len(processes) == 1 else []
    events = subjects[0].findall(NS + "investigationEvent") if len(subjects) == 1 else []
    if len(events) != 1:
        raise ValueError("ICSR_XML_STRUCTURE_INVALID")
    case_ids = [item for item in events[0].findall(NS + "id")
                if item.attrib.get("root") == ICSR_CASE_ID_OID]
    if len(case_ids) != 1 or case_ids[0].attrib.get("extension") != expected_case_id:
        raise ValueError("ICSR_CASE_REFERENCE_MISMATCH")


def verify_eudravigilance_icsr(profile, payload, intent, request, receiver, evidence):
    if not all(isinstance(value, dict) for value in (profile, payload, intent, request, receiver)):
        raise ValueError("ICSR_INPUT_OBJECT_INVALID")
    if not isinstance(profile, dict) or profile.get("actionType") != "eudravigilance.icsr.submit" or \
            profile.get("payloadSchema") != {"schemaId": "ICH-E2B-R3-ICSR", "version": "1.11",
                                                "sha256": SCHEMA_TREE_SHA256}:
        raise ValueError("ICSR_PROFILE_PIN_INVALID")
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS or payload.get("version") != 1:
        raise ValueError("ICSR_PAYLOAD_INVALID")
    if not isinstance(payload.get("messageIdentifier"), str) or not IDENTIFIER.fullmatch(payload["messageIdentifier"]):
        raise ValueError("ICSR_MESSAGE_IDENTIFIER_INVALID")
    if not isinstance(payload.get("caseReference"), str) or not REPORT_ID.fullmatch(payload["caseReference"]):
        raise ValueError("ICSR_CASE_REFERENCE_INVALID")
    xml = payload.get("xmlPayload")
    if not isinstance(xml, str):
        raise ValueError("ICSR_XML_INVALID")
    try:
        raw = xml.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ValueError("ICSR_XML_ENCODING_INVALID") from error
    if not raw or len(raw) > MAX_XML_BYTES or re.search(rb"<!\s*(?:DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("ICSR_XML_UNSAFE_OR_OVERSIZED")
    if not isinstance(payload.get("xmlPayloadSha256"), str) or not SHA256.fullmatch(payload["xmlPayloadSha256"]) or \
            hashlib.sha256(raw).hexdigest() != payload["xmlPayloadSha256"]:
        raise ValueError("ICSR_XML_DIGEST_MISMATCH")
    _validate_xml_identifiers(raw, payload["messageIdentifier"], payload["caseReference"])
    expected_digest = canonical_digest("besa:request:v1", payload)
    sender = receiver.get("entityReference")
    context = request.get("context")
    action = request.get("action")
    if not isinstance(context, dict) or not isinstance(action, dict):
        raise ValueError("ICSR_RECEIVER_OR_ACTION_MISMATCH")
    attrs = {"messageIdentifier": payload["messageIdentifier"], "caseReference": payload["caseReference"],
             "senderOrganization": sender}
    if not isinstance(intent, dict) or intent.get("version") != 2 or \
            intent.get("profileId") != profile.get("profileId") or \
            intent.get("profileVersion") != profile.get("profileVersion") or \
            intent.get("actionType") != profile.get("actionType") or intent.get("entityReference") != sender or \
            intent.get("jurisdiction") != "EEA" or intent.get("destination") != receiver.get("destination") or \
            intent.get("payloadDigest") != expected_digest or receiver.get("payloadDigest") != expected_digest or \
            intent.get("attributes") != attrs or intent.get("profileDigest") != receiver.get("profileDigest") or \
            intent.get("receiverConfigDigest") != receiver.get("receiverConfigDigest"):
        raise ValueError("ICSR_INTENT_BINDING_INVALID")
    if request.get("audience") != receiver.get("destination") or \
            context.get("tenantId") != receiver.get("tenantId") or \
            action.get("tool") != "eudravigilance.icsr" or \
            action.get("operation") != "submit" or \
            action.get("resource") != "icsr:" + payload["caseReference"]:
        raise ValueError("ICSR_RECEIVER_OR_ACTION_MISMATCH")
    issuer = receiver.get("senderAuthorityIssuerId")
    if not isinstance(evidence, list) or len(evidence) != 1 or not isinstance(evidence[0], dict) or \
            set(evidence[0]) != {"kind", "issuerId", "reference", "digest"} or \
            evidence[0].get("kind") != "eudravigilance-sender-authority" or evidence[0].get("issuerId") != issuer or \
            evidence[0].get("reference") != sender or not isinstance(evidence[0].get("digest"), str) or \
            SHA256.fullmatch(evidence[0]["digest"]) is None:
        raise ValueError("ICSR_SENDER_AUTHORITY_EVIDENCE_INVALID")
    return {"valid": True, "xmlMessageIdentifierBound": True, "xmlCaseReferenceBound": True,
            "officialSchemaValidated": False, "emaRegionalRulesVerified": False,
            "authorityAcceptanceVerified": False, "clinicalAccuracyVerified": False}
