"""Offline structural acceptance tests for the pinned official FF-ICE XSDs."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))

from xmlschema.validators.exceptions import XMLSchemaValidationError

from ffice_official_xsd import (load_filed_plan_schema, load_message_schema, validate_filed_plan_xml,
                                validate_lifecycle_payload, validate_message_xml, verify_fixm_tree)
from test_official_xsd import FIXM_FFICE_XML


SCHEMA_ROOT = Path(os.environ.get("BESA_FIXM_SCHEMA_ROOT", ""))


class TestPinnedFixmFficeSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not str(SCHEMA_ROOT) or not (SCHEMA_ROOT / "schemas").is_dir():
            raise RuntimeError("operator-provisioned FIXM FF-ICE schema directory is required")
        cls.schema = load_filed_plan_schema(SCHEMA_ROOT)
        cls.update_schema = load_message_schema(SCHEMA_ROOT, "FLIGHT_PLAN_UPDATE")
        cls.cancellation_schema = load_message_schema(SCHEMA_ROOT, "FLIGHT_CANCELLATION")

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

    def test_synthetic_flight_plan_update_uses_its_official_template(self):
        update = FIXM_FFICE_XML.replace(b"FficeFFP_FficeMessageType", b"FficeFPU_FficeMessageType")
        update = update.replace(b"FILED_FLIGHT_PLAN", b"FLIGHT_PLAN_UPDATE")
        result = validate_message_xml(self.update_schema, update, "FLIGHT_PLAN_UPDATE")
        self.assertTrue(result["valid"])
        with self.assertRaisesRegex(ValueError, "SCHEMA_TYPE_MISMATCH"):
            validate_message_xml(self.schema, update, "FLIGHT_PLAN_UPDATE")
        with self.assertRaisesRegex(ValueError, "UNSUPPORTED"):
            load_message_schema(SCHEMA_ROOT, "AUTHORITY_ACCEPTANCE")

    def test_synthetic_flight_cancellation_uses_its_official_template(self):
        cancellation = FIXM_FFICE_XML.replace(b"FficeFFP_FficeMessageType", b"FficeFC_FficeMessageType")
        cancellation = cancellation.replace(b"FILED_FLIGHT_PLAN", b"FLIGHT_CANCELLATION")
        for namespace, tag in ((b"fx", b"aircraft"), (b"fx", b"flightRulesCategory"),
                               (b"fx", b"routeTrajectoryGroup"), (b"ffice", b"operatorFlightPlanVersion")):
            cancellation = re.sub(rb"\s*<" + namespace + rb":" + tag + rb"\b.*?</" + namespace + rb":" + tag + rb">",
                                  b"", cancellation, flags=re.S)
        result = validate_message_xml(self.cancellation_schema, cancellation, "FLIGHT_CANCELLATION")
        self.assertTrue(result["valid"])
        with self.assertRaisesRegex(ValueError, "SCHEMA_TYPE_MISMATCH"):
            validate_message_xml(self.schema, cancellation, "FLIGHT_CANCELLATION")
        with self.assertRaisesRegex(ValueError, "SCHEMA_TYPE_MISMATCH"):
            validate_message_xml(self.update_schema, cancellation, "FLIGHT_CANCELLATION")

    def test_lifecycle_schema_validation_binds_message_type_gufi_and_update_version(self):
        update = FIXM_FFICE_XML.replace(b"FficeFFP_FficeMessageType", b"FficeFPU_FficeMessageType")
        update = update.replace(b"FILED_FLIGHT_PLAN", b"FLIGHT_PLAN_UPDATE")
        update_payload = {"messageType": "FLIGHT_PLAN_UPDATE", "flightId": "123e4567-e89b-42d3-a456-426614174000",
                          "operatorFlightPlanVersion": 1, "xmlPayload": update.decode(),
                          "xmlPayloadSha256": hashlib.sha256(update).hexdigest()}
        self.assertTrue(validate_lifecycle_payload(self.update_schema, update_payload, "FLIGHT_PLAN_UPDATE")["payloadBindingVerified"])
        mismatched = dict(update_payload, flightId="123e4567-e89b-42d3-a456-426614174001")
        with self.assertRaisesRegex(ValueError, "ENVELOPE_BINDING_MISMATCH"):
            validate_lifecycle_payload(self.update_schema, mismatched, "FLIGHT_PLAN_UPDATE")
        mismatched = dict(update_payload, operatorFlightPlanVersion=2)
        with self.assertRaisesRegex(ValueError, "VERSION_BINDING_MISMATCH"):
            validate_lifecycle_payload(self.update_schema, mismatched, "FLIGHT_PLAN_UPDATE")

        cancellation = FIXM_FFICE_XML.replace(b"FficeFFP_FficeMessageType", b"FficeFC_FficeMessageType")
        cancellation = cancellation.replace(b"FILED_FLIGHT_PLAN", b"FLIGHT_CANCELLATION")
        for namespace, tag in ((b"fx", b"aircraft"), (b"fx", b"flightRulesCategory"),
                               (b"fx", b"routeTrajectoryGroup"), (b"ffice", b"operatorFlightPlanVersion")):
            cancellation = re.sub(rb"\s*<" + namespace + rb":" + tag + rb"\b.*?</" + namespace + rb":" + tag + rb">",
                                  b"", cancellation, flags=re.S)
        cancellation_payload = {"messageType": "FLIGHT_CANCELLATION",
                                "flightId": "123e4567-e89b-42d3-a456-426614174000",
                                "xmlPayload": cancellation.decode(),
                                "xmlPayloadSha256": hashlib.sha256(cancellation).hexdigest()}
        self.assertTrue(validate_lifecycle_payload(self.cancellation_schema, cancellation_payload,
                                                    "FLIGHT_CANCELLATION")["payloadBindingVerified"])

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
