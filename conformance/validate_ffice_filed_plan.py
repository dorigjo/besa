"""Offline structural validation for a FIXM FF-ICE filed flight-plan XML file."""

import argparse
import json
from pathlib import Path
import sys

from xmlschema.validators.exceptions import XMLSchemaValidationError

from ffice_official_xsd import MAX_XML_BYTES, load_filed_plan_schema, validate_filed_plan_xml


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema-root", required=True, type=Path,
                        help="directory populated by scripts/provision-fixm-ffice-schemas.ps1")
    parser.add_argument("xml_file", type=Path)
    args = parser.parse_args()
    try:
        with args.xml_file.open("rb") as stream:
            payload = stream.read(MAX_XML_BYTES + 1)
        result = validate_filed_plan_xml(load_filed_plan_schema(args.schema_root), payload)
    except (OSError, ValueError, UnicodeError, XMLSchemaValidationError) as error:
        print(json.dumps({"valid": False, "reason": type(error).__name__}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
