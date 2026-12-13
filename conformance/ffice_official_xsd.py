"""Pinned, offline FIXM/FF-ICE XSD validation helpers."""

import hashlib
from pathlib import Path
import re
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import xmlschema
from xmlschema import XMLResource

TREE_SHA256 = "cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21"
ROOT_RELATIVE = Path("applications/fficemessage/fficetemplates/filedflightplan/FiledFlightPlan.xsd")
MESSAGE_SCHEMA_PATHS = {
    "FILED_FLIGHT_PLAN": ROOT_RELATIVE,
    "FLIGHT_PLAN_UPDATE": Path("applications/fficemessage/fficetemplates/flightplanupdate/FlightPlanUpdate.xsd"),
    "FLIGHT_CANCELLATION": Path("applications/fficemessage/fficetemplates/flightcancellation/FlightCancellation.xsd"),
    "SUBMISSION_RESPONSE": Path("applications/fficemessage/fficetemplates/submissionresponse/SubmissionResponse.xsd"),
    "FILING_STATUS": Path("applications/fficemessage/fficetemplates/filingstatus/FilingStatus.xsd"),
}
ROOT_MESSAGE = "http://www.fixm.aero/app/ffice/1.1"
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
MAX_XML_BYTES = 1_048_576
DTD_OR_ENTITY = re.compile(br"<!\s*(?:DOCTYPE|ENTITY)", re.I)


def verify_fixm_tree(directory):
    root = Path(directory).resolve()
    schemas = (root / "schemas").resolve()
    rows = []
    files = sorted(schemas.rglob("*.xsd"), key=lambda path: path.relative_to(schemas).as_posix().casefold())
    if len(files) != 170:
        raise ValueError("FIXM_SCHEMA_TREE_FILE_COUNT_INVALID")
    for path in files:
        resolved = path.resolve()
        if schemas not in resolved.parents:
            raise ValueError("FIXM_SCHEMA_PATH_ESCAPE")
        relative = resolved.relative_to(schemas).as_posix()
        rows.append(f"{relative}\0{hashlib.sha256(resolved.read_bytes()).hexdigest()}")
    tree_hash = hashlib.sha256(("\n".join(rows) + "\n").encode("utf-8")).hexdigest()
    if tree_hash != TREE_SHA256:
        raise ValueError("FIXM_SCHEMA_TREE_DIGEST_MISMATCH")
    for path in files:
        parsed = ET.parse(path)
        for node in parsed.iter():
            location = node.attrib.get("schemaLocation")
            if location is None:
                continue
            uri = urlsplit(location)
            if uri.scheme or uri.netloc or uri.path.startswith(("/", "\\")) or "\\" in uri.path:
                raise ValueError("FIXM_SCHEMA_IMPORT_NOT_LOCAL")
            target = (path.parent / uri.path).resolve()
            if schemas not in target.parents or not target.is_file():
                raise ValueError("FIXM_SCHEMA_IMPORT_OUTSIDE_PINNED_TREE")
    return schemas


def load_filed_plan_schema(directory):
    return load_message_schema(directory, "FILED_FLIGHT_PLAN")


def load_message_schema(directory, message_type):
    if xmlschema.__version__ != "4.3.2":
        raise RuntimeError("qualified xmlschema 4.3.2 is required")
    relative = MESSAGE_SCHEMA_PATHS.get(message_type)
    if relative is None:
        raise ValueError("FFICE_MESSAGE_TYPE_UNSUPPORTED")
    schemas = verify_fixm_tree(directory)
    path = schemas / relative
    return xmlschema.XMLSchema(str(path), allow="local", defuse="always", timeout=2)


def validate_filed_plan_xml(schema, payload):
    return validate_message_xml(schema, payload, "FILED_FLIGHT_PLAN")


def validate_message_xml(schema, payload, expected_message_type):
    relative = MESSAGE_SCHEMA_PATHS.get(expected_message_type)
    if relative is None:
        raise ValueError("FFICE_MESSAGE_TYPE_UNSUPPORTED")
    schema_url = getattr(schema, "url", "")
    if not isinstance(schema_url, str) or not schema_url.endswith("/schemas/" + relative.as_posix()):
        raise ValueError("FFICE_SCHEMA_TYPE_MISMATCH")
    if isinstance(payload, str):
        payload = payload.encode("utf-8", errors="strict")
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_XML_BYTES:
        raise ValueError("FFICE_XML_EMPTY_OVERSIZED_OR_INVALID")
    if DTD_OR_ENTITY.search(payload):
        raise ValueError("FFICE_XML_DTD_OR_ENTITY_FORBIDDEN")
    resource = XMLResource(payload, allow="none", defuse="always", timeout=2)
    schema.validate(resource, use_location_hints=False)
    return {"valid": True, "schema": f"FIXM Core 4.3.0 / FF-ICE Message 1.1.0 {expected_message_type}",
            "schemaTreeSha256": TREE_SHA256, "authorityAcceptanceVerified": False,
            "flightClearanceVerified": False, "legalApplicabilityVerified": False}


def validate_lifecycle_payload(schema, payload, expected_message_type):
    if expected_message_type not in ("FLIGHT_PLAN_UPDATE", "FLIGHT_CANCELLATION"):
        raise ValueError("FFICE_LIFECYCLE_TYPE_UNSUPPORTED")
    if not isinstance(payload, dict) or payload.get("messageType") != expected_message_type:
        raise ValueError("FFICE_LIFECYCLE_ENVELOPE_INVALID")
    xml = payload.get("xmlPayload")
    if not isinstance(xml, str) or not isinstance(payload.get("xmlPayloadSha256"), str):
        raise ValueError("FFICE_LIFECYCLE_ENVELOPE_INVALID")
    raw_xml = xml.encode("utf-8", errors="strict")
    if hashlib.sha256(raw_xml).hexdigest() != payload["xmlPayloadSha256"]:
        raise ValueError("FFICE_XML_DIGEST_MISMATCH")
    result = validate_message_xml(schema, raw_xml, expected_message_type)
    root = ET.fromstring(raw_xml)
    ffice = "{http://www.fixm.aero/app/ffice/1.1}"
    flight_ns = "{http://www.fixm.aero/flight/4.3}"
    declared_types = root.findall(f"{ffice}type")
    flight_identification = f"{ffice}flight/{flight_ns}flightIdentification"
    identifiers = (root.findall(f"{flight_identification}/{flight_ns}gufi") +
                   root.findall(f"{flight_identification}/{flight_ns}gufiLegacy"))
    if len(declared_types) != 1 or declared_types[0].text != expected_message_type or len(identifiers) != 1 or \
            identifiers[0].text != payload.get("flightId"):
        raise ValueError("FFICE_XML_ENVELOPE_BINDING_MISMATCH")
    if expected_message_type == "FLIGHT_PLAN_UPDATE":
        versions = root.findall(f"{ffice}operatorFlightPlanVersion")
        if len(versions) != 1 or versions[0].text != str(payload.get("operatorFlightPlanVersion")):
            raise ValueError("FFICE_XML_VERSION_BINDING_MISMATCH")
    return {**result, "payloadBindingVerified": True}


def load_submission_response_schema(directory):
    return load_message_schema(directory, "SUBMISSION_RESPONSE")


def validate_submission_response_xml(schema, payload, expected_submission_message_id):
    if not isinstance(expected_submission_message_id, str) or not UUID.fullmatch(expected_submission_message_id):
        raise ValueError("FFICE_EXPECTED_MESSAGE_ID_INVALID")
    result = validate_message_xml(schema, payload, "SUBMISSION_RESPONSE")
    raw = payload.encode("utf-8", errors="strict") if isinstance(payload, str) else payload
    root = ET.fromstring(raw)
    ffice = "{http://www.fixm.aero/app/ffice/1.1}"
    declared_types = root.findall(f"{ffice}type")
    referenced = root.findall(f"{ffice}referencedMessageIdentifier")
    identifiers = root.findall(f"{ffice}uniqueMessageIdentifier")
    values = root.findall(f"{ffice}submissionStatus/{ffice}value")
    if len(declared_types) != 1 or declared_types[0].text != "SUBMISSION_RESPONSE" or \
            len(referenced) != 1 or referenced[0].text != expected_submission_message_id or \
            len(identifiers) != 1 or not UUID.fullmatch(identifiers[0].text or "") or \
            len(values) != 1 or values[0].text not in {"ACK", "REJ", "MAN"}:
        raise ValueError("FFICE_SUBMISSION_RESPONSE_CORRELATION_INVALID")
    return {**result, "submissionStatus": values[0].text,
            "responseMessageIdentifier": identifiers[0].text,
            "referencedMessageIdentifier": referenced[0].text,
            "acknowledgedForProcessing": values[0].text == "ACK",
            "transportPeerAuthenticated": False,
            "authorityAcceptanceVerified": False,
            "externalEffectVerified": False}


def load_filing_status_schema(directory):
    return load_message_schema(directory, "FILING_STATUS")


def validate_filing_status_xml(schema, payload, expected_submission_message_id, expected_flight_id,
                               expected_operator_flight_plan_version):
    if not isinstance(expected_submission_message_id, str) or not UUID.fullmatch(expected_submission_message_id) or \
            not isinstance(expected_flight_id, str) or not UUID.fullmatch(expected_flight_id) or \
            isinstance(expected_operator_flight_plan_version, bool) or \
            not isinstance(expected_operator_flight_plan_version, int) or expected_operator_flight_plan_version < 1:
        raise ValueError("FFICE_EXPECTED_FILING_STATUS_BINDING_INVALID")
    result = validate_message_xml(schema, payload, "FILING_STATUS")
    raw = payload.encode("utf-8", errors="strict") if isinstance(payload, str) else payload
    root = ET.fromstring(raw)
    ffice = "{http://www.fixm.aero/app/ffice/1.1}"
    flight_ns = "{http://www.fixm.aero/flight/4.3}"
    declared_types = root.findall(f"{ffice}type")
    referenced = root.findall(f"{ffice}referencedMessageIdentifier")
    identifiers = root.findall(f"{ffice}uniqueMessageIdentifier")
    versions = root.findall(f"{ffice}operatorFlightPlanVersion")
    status_values = root.findall(f"{ffice}filingStatus/{ffice}value")
    flight_identification = f"{ffice}flight/{flight_ns}flightIdentification"
    flight_ids = (root.findall(f"{flight_identification}/{flight_ns}gufi") +
                  root.findall(f"{flight_identification}/{flight_ns}gufiLegacy"))
    if len(declared_types) != 1 or declared_types[0].text != "FILING_STATUS" or \
            len(referenced) != 1 or referenced[0].text != expected_submission_message_id or \
            len(identifiers) != 1 or not UUID.fullmatch(identifiers[0].text or "") or \
            len(versions) != 1 or versions[0].text != str(expected_operator_flight_plan_version) or \
            len(flight_ids) != 1 or flight_ids[0].text != expected_flight_id or \
            len(status_values) != 1 or status_values[0].text not in {"ACCEPTABLE", "NOT_ACCEPTABLE", "PENDING"}:
        raise ValueError("FFICE_FILING_STATUS_CORRELATION_INVALID")
    status = status_values[0].text
    return {**result, "filingStatus": status,
            "responseMessageIdentifier": identifiers[0].text,
            "referencedMessageIdentifier": referenced[0].text,
            "flightId": flight_ids[0].text,
            "operatorFlightPlanVersion": expected_operator_flight_plan_version,
            "routeTrajectoryMarkedAcceptable": status == "ACCEPTABLE",
            "transportPeerAuthenticated": False,
            "authorityAcceptanceVerified": False,
            "flightClearanceVerified": False,
            "externalEffectVerified": False}
