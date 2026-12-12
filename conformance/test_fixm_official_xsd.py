"""Offline structural acceptance tests for the pinned official FF-ICE XSDs."""

import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))

from xmlschema.validators.exceptions import XMLSchemaValidationError

from ffice_official_xsd import load_filed_plan_schema, validate_filed_plan_xml, verify_fixm_tree
from test_official_xsd import FIXM_FFICE_XML


SCHEMA_ROOT = Path(os.environ.get("BESA_FIXM_SCHEMA_ROOT", ""))


class TestPinnedFixmFficeSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not str(SCHEMA_ROOT) or not (SCHEMA_ROOT / "schemas").is_dir():
            raise RuntimeError("operator-provisioned FIXM FF-ICE schema directory is required")
        cls.schema = load_filed_plan_schema(SCHEMA_ROOT)

    def test_synthetic_filed_flight_plan_positive(self):
        result = validate_filed_plan_xml(self.schema, FIXM_FFICE_XML)
        self.assertTrue(result["valid"])
        self.assertFalse(result["authorityAcceptanceVerified"])
        self.assertFalse(result["flightClearanceVerified"])

    def test_wrong_template_mutated_enumeration_and_missing_route_point_reject(self):
        cases = (
            FIXM_FFICE_XML.replace(b"ffice:FficeFFP_FficeMessageType", b"ffice:FficeFPU_FficeMessageType"),
            FIXM_FFICE_XML.replace(b"FILED_FLIGHT_PLAN", b"UNKNOWN_MESSAGE"),
            FIXM_FFICE_XML.replace(b"<fx:element/>", b"", 1),
        )
        for payload in cases:
            with self.subTest(payload=payload[-80:]), self.assertRaises(XMLSchemaValidationError):
                validate_filed_plan_xml(self.schema, payload)

    def test_dtd_entities_oversize_and_schema_tree_mutation_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "DTD_OR_ENTITY"):
            validate_filed_plan_xml(self.schema, b'<!DOCTYPE x [<!ENTITY x SYSTEM "file:///secret">]>' + FIXM_FFICE_XML)
        with self.assertRaisesRegex(ValueError, "OVERSIZED"):
            validate_filed_plan_xml(self.schema, b" " * 1_048_577)
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "fixm"
            shutil.copytree(SCHEMA_ROOT, copied)
            schema = next((copied / "schemas").rglob("FiledFlightPlan.xsd"))
            schema.write_bytes(schema.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "TREE_DIGEST_MISMATCH"):
                verify_fixm_tree(copied)


if __name__ == "__main__":
    unittest.main(verbosity=2)
