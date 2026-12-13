"""Offline XSD 1.1 validation for the pinned NCTS P6 CC015C schema graph."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sys


PINNED_XMLSCHEMA = "4.3.2"
MAX_INPUT_BYTES = 1_048_576
MAX_SCHEMA_BYTES = 2_000_000
FILES = {
    "CC015C.xsd": "33e06fb1c9865fbe2d7bcbb5012638fde8af93065c65ee4e7f97e7f35daeeb29",
    "ctypes.xsd": "7ed40925984db34115be1686d3478fdff099219490da0869888cd5d503c4b7d9",
    "htypes.xsd": "1b45c5548b45b6cfeb25d5218fb625620e0330e6be5d9887aae5465eb14b3b9d",
    "doc.xsd": "b467c9d49026c116d62fda89c39a4706f36647e5d2da5cd1f26419ce7f107f12",
    "stypes.xsd": "4d3ec20a6b0c1da478064dbfa3d7341d4b86436882588c2c87f010c4d52c0fc6",
    "tcl.xsd": "e2e38ba5e8e87c69c0b96976818cf4125a3a2a0f97f60eeed37c161f43e51291",
}
BUNDLE_SHA256 = "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083"


def result(valid: bool, reason: str) -> int:
    print(json.dumps({"format": "besa-ncts-p6-xsd-validation-v1", "valid": valid,
                      "reasonCode": reason}, separators=(",", ":")))
    return 0 if valid else 1


def payload_bytes(value: object) -> bytes:
    if not isinstance(value, dict) or set(value) != {"version", "payloadBase64"} or value["version"] != 1:
        raise ValueError("request shape invalid")
    encoded = value["payloadBase64"]
    if not isinstance(encoded, str) or not encoded or len(encoded) > ((MAX_INPUT_BYTES + 2) // 3) * 4:
        raise ValueError("payload size invalid")
    if not re.fullmatch(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", encoded):
        raise ValueError("payload encoding invalid")
    payload = base64.b64decode(encoded, validate=True)
    if len(payload) > MAX_INPUT_BYTES or base64.b64encode(payload).decode("ascii") != encoded:
        raise ValueError("payload encoding invalid")
    if b"<!DOCTYPE" in payload.upper():
        raise ValueError("DOCTYPE is not accepted")
    return payload


def main() -> int:
    try:
        if importlib.metadata.version("xmlschema") != PINNED_XMLSCHEMA:
            return result(False, "OFFICIAL_SCHEMA_VALIDATOR_VERSION_UNSUPPORTED")
        raw = sys.stdin.buffer.read(1_500_001)
        if len(raw) > 1_500_000:
            return result(False, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED")
        request = json.loads(raw.decode("utf-8", errors="strict"))
        payload = payload_bytes(request)
        root_value = os.environ.get("BESA_NCTS_P6_SCHEMA_ROOT", "")
        if not root_value or not Path(root_value).is_absolute():
            return result(False, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE")
        root = Path(root_value)
        total_size = 0
        for name, expected in FILES.items():
            item = root / name
            data = item.read_bytes()
            total_size += len(data)
            if len(data) > MAX_SCHEMA_BYTES or total_size > MAX_SCHEMA_BYTES or hashlib.sha256(data).hexdigest() != expected:
                return result(False, "OFFICIAL_SCHEMA_PIN_MISMATCH")
        bundle = "\n".join(f"{name}\0{digest}" for name, digest in FILES.items()).encode("utf-8")
        if hashlib.sha256(bundle).hexdigest() != BUNDLE_SHA256:
            return result(False, "OFFICIAL_SCHEMA_PIN_MISMATCH")

        import xmlschema

        schema = xmlschema.XMLSchema11(str(root / "CC015C.xsd"), allow="local", defuse="always", timeout=5)
        if schema.target_namespace != "http://ncts.dgtaxud.ec" or "CC015C" not in schema.elements:
            return result(False, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE")
        if not schema.is_valid(payload):
            return result(False, "OFFICIAL_SCHEMA_PAYLOAD_INVALID")
        return result(True, "OFFICIAL_SCHEMA_VALID")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, OSError):
        return result(False, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED")
    except Exception:
        return result(False, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE")


if __name__ == "__main__":
    raise SystemExit(main())
