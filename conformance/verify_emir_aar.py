"""Independent, standard-library validator for the pinned ESMA EMIR AAR CSV bundle.

This verifies the local template structure and selected receiver-bound fields. It is not an ESMA/TR business-rule validator.
"""

import hashlib
import json
import re
from datetime import date, datetime, timezone


PIN = {
    "schemaId": "EU_EMIR_ART7B_AAR_CSV_2026_04",
    "version": "2026-04",
    "sha256": "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319",
}
AVAILABLE_FROM = datetime(2026, 2, 26, tzinfo=timezone.utc)
HEADER_HASHES = {
    "counterpartyInformation": "1fe4ab00904347780d310004e516d5d7d9ba9038a66aec036ed838dc6cd987eb",
    "activitiesRiskExposures": "c03d5aff365f2c6a28f00db341d79e8dcb99128cc85b18d42b90bbebe319e764",
    "operationalConditions": "c3a943b8fad251c159b8d02c5a7506e96e64c8034f0838cf6de99a7c09c16d6d",
    "representativeness": "1b4069dd537d7360ae6de7d13f7ede7ba247c4a454edb195ff735a16d35c1e1e",
}
REPRESENTATIVENESS_KEY_HASH = "001bfd3337970f60ee9c102ccbdd3fad8ed3ad04131a3b0340742a87e6820587"
REQUIRED_FILES = {"counterpartyInformation", "activitiesRiskExposures", "operationalConditions"}
MAX_BYTES = 1_048_576
MAX_ROWS = 512
MAX_FIELD_CHARS = 32_768


class _DuplicateJsonKey(ValueError):
    pass


def _object_without_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey(key)
        result[key] = value
    return result


def _digest_json(value):
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _strict_csv(source):
    if not isinstance(source, str) or not source or "\0" in source or re.search(r"\r(?!\n)", source) or \
            re.search(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", source):
        return None
    text = source.removeprefix("\ufeff").replace("\r\n", "\n")
    rows, row, field = [], [], ""
    quoted = quote_closed = False

    def push_field():
        nonlocal field, quote_closed
        row.append(field)
        field, quote_closed = "", False

    def push_row():
        nonlocal row
        push_field()
        if any(cell for cell in row):
            rows.append(row)
            if len(rows) > MAX_ROWS:
                raise ValueError("row limit")
        elif rows:
            raise ValueError("blank row")
        row = []

    try:
        index = 0
        while index < len(text):
            char = text[index]
            if quoted:
                if char == '"':
                    if index + 1 < len(text) and text[index + 1] == '"':
                        field += '"'
                        index += 1
                    else:
                        quoted, quote_closed = False, True
                else:
                    field += char
            elif quote_closed:
                if char == ";":
                    push_field()
                elif char == "\n":
                    push_row()
                else:
                    raise ValueError("characters after quoted field")
            elif char == '"' and not field:
                quoted = True
            elif char == '"':
                raise ValueError("unexpected quote")
            elif char == ";":
                push_field()
            elif char == "\n":
                push_row()
            else:
                field += char
            if len(field.encode("utf-16-le")) // 2 > MAX_FIELD_CHARS:
                raise ValueError("field limit")
            index += 1
        if quoted:
            return None
        if field or row or quote_closed:
            push_row()
        return rows
    except (ValueError, UnicodeError):
        return None


def _valid_lei(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", value):
        return False
    remainder = 0
    for char in value[:18]:
        expanded = str(ord(char) - 55) if "A" <= char <= "Z" else char
        for digit in expanded:
            remainder = (remainder * 10 + int(digit)) % 97
    for digit in value[18:]:
        remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def validate_emir_aar_payload(payload, pin, action_type, at, expected):
    """Return a stable local validation result for an ESMA AAR template bundle."""
    if action_type != "emir.aar.submit":
        return {"valid": False, "reasonCode": "OFFICIAL_SCHEMA_ACTION_MISMATCH"}
    if pin != PIN:
        return {"valid": False, "reasonCode": "OFFICIAL_SCHEMA_PIN_UNSUPPORTED"}
    expected_keys = {"entityReference", "reportingDate", "jurisdiction", "representativenessRequired"}
    if not isinstance(expected, dict) or set(expected) != expected_keys or not _valid_lei(expected.get("entityReference")) or \
            expected.get("jurisdiction") != "EU" or not isinstance(expected.get("representativenessRequired"), bool):
        return {"valid": False, "reasonCode": "EMIR_AAR_RECEIVER_CONTEXT_INVALID"}
    try:
        expected_date = date.fromisoformat(expected["reportingDate"])
    except (TypeError, ValueError):
        return {"valid": False, "reasonCode": "EMIR_AAR_RECEIVER_CONTEXT_INVALID"}
    if expected_date.isoformat() != expected["reportingDate"] or \
            (expected_date.month, expected_date.day) not in {(1, 31), (7, 31)}:
        return {"valid": False, "reasonCode": "EMIR_AAR_RECEIVER_CONTEXT_INVALID"}
    try:
        instant = at if isinstance(at, datetime) else None
        if instant is None or instant.tzinfo is None or instant.utcoffset() is None:
            raise ValueError("a timezone-aware validation instant is required")
        if instant.astimezone(timezone.utc) < AVAILABLE_FROM:
            return {"valid": False, "reasonCode": "OFFICIAL_SCHEMA_NOT_EFFECTIVE"}
        raw = payload.encode("utf-8") if isinstance(payload, str) else b""
        if not raw or len(raw) > MAX_BYTES:
            return {"valid": False, "reasonCode": "OFFICIAL_SCHEMA_PAYLOAD_REJECTED"}
        envelope = json.loads(payload, object_pairs_hook=_object_without_duplicate_keys)
    except (ValueError, TypeError, UnicodeError, RecursionError, _DuplicateJsonKey):
        return {"valid": False, "reasonCode": "EMIR_AAR_BUNDLE_INVALID"}
    if not isinstance(envelope, dict) or set(envelope) != {"files"} or not isinstance(envelope["files"], dict):
        return {"valid": False, "reasonCode": "EMIR_AAR_BUNDLE_INVALID"}
    files = envelope["files"]
    if not REQUIRED_FILES.issubset(files) or not set(files).issubset(REQUIRED_FILES | {"representativeness"}) or \
            not all(isinstance(value, str) for value in files.values()):
        return {"valid": False, "reasonCode": "EMIR_AAR_FILE_SET_INVALID"}
    parsed = {}
    for name, content in files.items():
        rows = _strict_csv(content)
        if not rows or len(rows) < 2 or _digest_json(rows[0]) != HEADER_HASHES[name] or \
                any(len(row) != len(rows[0]) for row in rows[1:]):
            return {"valid": False, "reasonCode": "EMIR_AAR_TEMPLATE_MISMATCH"}
        parsed[name] = rows

    information = parsed["counterpartyInformation"]
    if len(information) != 2 or len(information[1]) != 7:
        return {"valid": False, "reasonCode": "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID"}
    report_date_text, reporting_lei = information[1][0], information[1][1]
    try:
        report_date = date.fromisoformat(report_date_text)
    except (TypeError, ValueError):
        return {"valid": False, "reasonCode": "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID"}
    if report_date.isoformat() != report_date_text or (report_date.month, report_date.day) not in {(1, 31), (7, 31)} or \
            not _valid_lei(reporting_lei) or not information[1][2] or information[1][6] not in {"Y", "N"}:
        return {"valid": False, "reasonCode": "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID"}

    risk = parsed["activitiesRiskExposures"]
    ccp_leis = set()
    for row in risk[1:]:
        if not row or not _valid_lei(row[0]) or row[0] in ccp_leis or \
                any(not re.fullmatch(r"\d+\.\d{2}", value) for value in row[1:]):
            return {"valid": False, "reasonCode": "EMIR_AAR_RISK_EXPOSURE_INVALID"}
        ccp_leis.add(row[0])

    operational = parsed["operationalConditions"]
    if len(operational) != 2 or len(operational[1]) != 9 or operational[1][0] != reporting_lei or \
            any(value not in {"Y", "N"} for value in operational[1][1:]):
        return {"valid": False, "reasonCode": "EMIR_AAR_OPERATIONAL_CONDITIONS_INVALID"}

    if "representativeness" in parsed:
        rows = parsed["representativeness"]
        key_hash = _digest_json([row[:3] for row in rows[1:]])
        if len(rows) != 47 or key_hash != REPRESENTATIVENESS_KEY_HASH or \
                any(not row[3] or any(not re.fullmatch(r"\d+\.\d{2}", value) for value in row[4:])
                    for row in rows[1:]):
            return {"valid": False, "reasonCode": "EMIR_AAR_REPRESENTATIVENESS_INVALID"}

    if reporting_lei != expected["entityReference"]:
        return {"valid": False, "reasonCode": "EMIR_AAR_REPORTING_ENTITY_MISMATCH"}
    if report_date_text != expected["reportingDate"]:
        return {"valid": False, "reasonCode": "EMIR_AAR_REPORTING_DATE_MISMATCH"}
    if ("representativeness" in files) != expected["representativenessRequired"]:
        return {"valid": False, "reasonCode": "EMIR_AAR_APPLICABILITY_CONFIGURATION_MISMATCH"}
    return {"valid": True, "reasonCode": "EMIR_AAR_BUNDLE_VALID",
            "reportingDate": report_date_text, "reportingEntityLei": reporting_lei}
