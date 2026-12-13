"""Offline ICH E2B(R3) structural and envelope checks for provisioned schemas."""

import hashlib
from pathlib import Path
import re
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import xmlschema
from xmlschema import XMLResource

SCHEMA_TREE_SHA256 = "5d0a6bf87530038448cd8c1e8a1a0f015d5c1247802e879f23711713dc7143a6"
SCHEMA_FILES = 167
ROOT_RELATIVE = Path("multicacheschemas/MCCI_IN200100UV01.xsd")
ACK_RELATIVE = Path("multicacheschemas/MCCI_IN200101UV01.xsd")
MAX_XML_BYTES = 5 * 1024 * 1024
DTD_OR_ENTITY = re.compile(br"<!\s*(?:DOCTYPE|ENTITY)", re.I)
NS = "{urn:hl7-org:v3}"
ICSR_MESSAGE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"
ICSR_CASE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"


def verify_ich_schema_tree(directory):
    root = Path(directory).resolve()
    files = sorted((root / "coreschemas").rglob("*.xsd"), key=lambda p: p.relative_to(root).as_posix().casefold())
    files += sorted((root / "multicacheschemas").rglob("*.xsd"), key=lambda p: p.relative_to(root).as_posix().casefold())
    files = sorted(files, key=lambda p: p.relative_to(root).as_posix().casefold())
    if len(files) != SCHEMA_FILES:
        raise ValueError("ICH_SCHEMA_TREE_FILE_COUNT_INVALID")
    rows = []
    for path in files:
        resolved = path.resolve()
        if root not in resolved.parents:
            raise ValueError("ICH_SCHEMA_PATH_ESCAPE")
        rel = resolved.relative_to(root).as_posix()
        rows.append(f"{rel}\0{hashlib.sha256(resolved.read_bytes()).hexdigest()}")
    actual = hashlib.sha256(("\n".join(rows) + "\n").encode("utf-8")).hexdigest()
    if actual != SCHEMA_TREE_SHA256:
        raise ValueError("ICH_SCHEMA_TREE_DIGEST_MISMATCH")
    pending = [root / ROOT_RELATIVE, root / ACK_RELATIVE]
    visited = set()
    while pending:
        path = pending.pop().resolve()
        if path in visited:
            continue
        if root not in path.parents or not path.is_file() or len(visited) >= SCHEMA_FILES:
            raise ValueError("ICH_SCHEMA_IMPORT_OUTSIDE_PINNED_TREE")
        visited.add(path)
        for node in ET.parse(path).iter():
            location = node.attrib.get("schemaLocation")
            if location is None:
                continue
            uri = urlsplit(location)
            if uri.scheme or uri.netloc or uri.path.startswith(("/", "\\")) or "\\" in uri.path:
                raise ValueError("ICH_SCHEMA_IMPORT_NOT_LOCAL")
            target = (path.parent / uri.path).resolve()
            if root not in target.parents or not target.is_file():
                raise ValueError("ICH_SCHEMA_IMPORT_OUTSIDE_PINNED_TREE")
            if target.suffix.lower() == ".xsd":
                pending.append(target)
    return root


def load_icsr_schema(directory):
    if xmlschema.__version__ != "4.3.2":
        raise RuntimeError("qualified xmlschema 4.3.2 is required")
    root = verify_ich_schema_tree(directory)
    return xmlschema.XMLSchema(str(root / ROOT_RELATIVE), allow="local", defuse="always", timeout=3)


def _id_value(element):
    if element is None or element.tag != NS + "id":
        raise ValueError("ICSR_ID_STRUCTURE_INVALID")
    root = element.attrib.get("root")
    extension = element.attrib.get("extension")
    if not root or not extension or len(extension) > 100:
        raise ValueError("ICSR_ID_STRUCTURE_INVALID")
    return root, extension


def validate_icsr_submission(schema, payload, expected_sender, expected_receiver, expected_case_id,
                             expected_message_id):
    if isinstance(payload, str):
        payload = payload.encode("utf-8", errors="strict")
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_XML_BYTES:
        raise ValueError("ICSR_XML_EMPTY_OVERSIZED_OR_INVALID")
    if DTD_OR_ENTITY.search(payload):
        raise ValueError("ICSR_XML_DTD_OR_ENTITY_FORBIDDEN")
    resource = XMLResource(payload, allow="none", defuse="always", timeout=3)
    schema.validate(resource, use_location_hints=False)
    root = ET.fromstring(payload)
    if root.tag != NS + "MCCI_IN200100UV01":
        raise ValueError("ICSR_MESSAGE_TYPE_INVALID")
    message = root.find(NS + "PORR_IN049016UV")
    if message is None:
        raise ValueError("ICSR_MESSAGE_WRAPPER_INVALID")
    sender = message.find(NS + "sender/" + NS + "device/" + NS + "id")
    receiver = message.find(NS + "receiver/" + NS + "device/" + NS + "id")
    sender_value = _id_value(sender)
    receiver_value = _id_value(receiver)
    process = message.findall(NS + "controlActProcess")
    if len(process) != 1:
        raise ValueError("ICSR_CASE_CARDINALITY_INVALID")
    message_ids = [item for item in message.findall(NS + "id")
                   if item.attrib.get("root") == ICSR_MESSAGE_ID_OID]
    if len(message_ids) != 1 or _id_value(message_ids[0]) != tuple(expected_message_id):
        raise ValueError("ICSR_MESSAGE_IDENTIFIER_MISMATCH")
    subjects = process[0].findall(NS + "subject")
    if len(subjects) != 1:
        raise ValueError("ICSR_CASE_CARDINALITY_INVALID")
    cases = subjects[0].findall(NS + "investigationEvent")
    if len(cases) != 1:
        raise ValueError("ICSR_CASE_CARDINALITY_INVALID")
    case_ids = cases[0].findall(NS + "id")
    matching_ids = [item for item in case_ids if item.attrib.get("root") == ICSR_CASE_ID_OID]
    if len(matching_ids) != 1 or _id_value(matching_ids[0]) != tuple(expected_case_id):
        raise ValueError("ICSR_CASE_REFERENCE_MISMATCH")
    if sender_value != tuple(expected_sender) or receiver_value != tuple(expected_receiver):
        raise ValueError("ICSR_PARTY_BINDING_MISMATCH")
    return {"valid": True, "schema": "ICH E2B(R3) package 1.11", "officialSchemaValidated": True,
            "senderBound": True, "receiverBound": True, "caseReferenceBound": True, "messageIdentifierBound": True,
            "emaRegionalRulesVerified": False, "authorityAcceptanceVerified": False,
            "clinicalAccuracyVerified": False}
