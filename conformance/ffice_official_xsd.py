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
ROOT_MESSAGE = "http://www.fixm.aero/app/ffice/1.1"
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
    if xmlschema.__version__ != "4.3.2":
        raise RuntimeError("qualified xmlschema 4.3.2 is required")
    schemas = verify_fixm_tree(directory)
    path = schemas / ROOT_RELATIVE
    return xmlschema.XMLSchema(str(path), allow="local", defuse="always", timeout=2)


def validate_filed_plan_xml(schema, payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8", errors="strict")
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_XML_BYTES:
        raise ValueError("FFICE_XML_EMPTY_OVERSIZED_OR_INVALID")
    if DTD_OR_ENTITY.search(payload):
        raise ValueError("FFICE_XML_DTD_OR_ENTITY_FORBIDDEN")
    resource = XMLResource(payload, allow="none", defuse="always", timeout=2)
    schema.validate(resource, use_location_hints=False)
    return {"valid": True, "schema": "FIXM Core 4.3.0 / FF-ICE Message 1.1.0 FiledFlightPlan",
            "schemaTreeSha256": TREE_SHA256, "authorityAcceptanceVerified": False,
            "flightClearanceVerified": False, "legalApplicabilityVerified": False}
