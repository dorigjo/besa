"""Offline structural validation for pinned FIXM FF-ICE message templates."""

import argparse
import json
from pathlib import Path
import sys

from xmlschema.validators.exceptions import XMLSchemaValidationError

from ffice_official_xsd import MAX_XML_BYTES, MESSAGE_SCHEMA_PATHS, load_message_schema, validate_message_xml


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema-root", required=True, type=Path,
                        help="directory populated by scripts/provision-fixm-ffice-schemas.ps1")
    parser.add_argument("--message-type", choices=sorted(MESSAGE_SCHEMA_PATHS), default="FILED_FLIGHT_PLAN")
    parser.add_argument("xml_file", type=Path)
    args = parser.parse_args()
    try:
        with args.xml_file.open("rb") as stream:
            payload = stream.read(MAX_XML_BYTES + 1)
        schema = load_message_schema(args.schema_root, args.message_type)
        result = validate_message_xml(schema, payload, args.message_type)
    except (OSError, ValueError, UnicodeError, XMLSchemaValidationError) as error:
        print(json.dumps({"valid": False, "reason": type(error).__name__}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
