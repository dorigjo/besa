"""Tests against the operator-provisioned public ICH reference package."""

import os
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).parent))

import xmlschema
from xmlschema.validators.exceptions import XMLSchemaValidationError

from eudravigilance_official_xsd import (load_icsr_schema, validate_icsr_submission,
                                          verify_ich_schema_tree, ROOT_RELATIVE, ACK_RELATIVE, NS)

SCHEMA_ROOT = Path(os.environ.get("BESA_ICH_E2BR3_SCHEMA_ROOT", ""))
PACKAGE = Path(os.environ.get("BESA_ICH_E2BR3_PACKAGE", ""))
REFERENCE = "5_Reference Instances/00_ICH_ICSR_Reference_Instance_variation_v3_1.xml"
ACK_REFERENCE = "5_Reference Instances/00_ICH_ACK_Reference_Instance_v3_1.xml"
ARCHIVE_SHA256 = "a3e3f4e2fbec61abec6a3166cb96cc8236f496b08554f71ff661e4ae8172ff72"


class TestEudravigilanceOfficialXsd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (SCHEMA_ROOT / ROOT_RELATIVE).is_file() or not PACKAGE.is_file():
            raise RuntimeError("operator-provisioned official ICH E2B(R3) package is required")
        cls.schema = load_icsr_schema(SCHEMA_ROOT)
        cls.ack = xmlschema.XMLSchema(str(SCHEMA_ROOT / ACK_RELATIVE), allow="local", defuse="always", timeout=3)
        if PACKAGE.stat().st_size > 100 * 1024 * 1024 or \
                hashlib.sha256(PACKAGE.read_bytes()).hexdigest() != ARCHIVE_SHA256:
            raise RuntimeError("operator-provisioned ICH package digest mismatch")
        with zipfile.ZipFile(PACKAGE) as archive:
            cls.xml = archive.read(REFERENCE)
            cls.ack_xml = archive.read(ACK_REFERENCE)
        cls.root = ET.fromstring(cls.xml)

    def _expected(self):
        message = self.root.find(NS + "PORR_IN049016UV")
        sender = message.find(NS + "sender/" + NS + "device/" + NS + "id")
        receiver = message.find(NS + "receiver/" + NS + "device/" + NS + "id")
        message_id = next(element for element in message.findall(NS + "id")
                          if element.attrib.get("root") == "2.16.840.1.113883.3.989.2.1.3.1")
        case = next(element for element in self.root.iter(NS + "id")
                    if element.attrib.get("extension") == "C.1.1")
        return (sender.attrib["root"], sender.attrib["extension"]), \
            (receiver.attrib["root"], receiver.attrib["extension"]), (case.attrib["root"], case.attrib["extension"]), \
            (message_id.attrib["root"], message_id.attrib["extension"])

    def test_official_ich_icsr_and_acknowledgement_reference_instances_validate(self):
        self.assertTrue(self.schema.is_valid(self.xml))
        self.assertTrue(self.ack.is_valid(self.ack_xml))
        sender, receiver, case_id, message_id = self._expected()
        self.assertEqual(validate_icsr_submission(self.schema, self.xml, sender, receiver, case_id, message_id)["valid"], True)

    def test_sender_receiver_case_and_mutated_xml_are_rejected(self):
        sender, receiver, case_id, message_id = self._expected()
        with self.assertRaisesRegex(ValueError, "PARTY_BINDING_MISMATCH"):
            validate_icsr_submission(self.schema, self.xml, ("wrong", "sender"), receiver, case_id, message_id)
        with self.assertRaisesRegex(ValueError, "PARTY_BINDING_MISMATCH"):
            validate_icsr_submission(self.schema, self.xml, sender, ("wrong", "receiver"), case_id, message_id)
        with self.assertRaisesRegex(ValueError, "CASE_REFERENCE_MISMATCH"):
            validate_icsr_submission(self.schema, self.xml, sender, receiver, (case_id[0], "wrong-case"), message_id)
        with self.assertRaisesRegex(ValueError, "CASE_REFERENCE_MISMATCH"):
            validate_icsr_submission(self.schema, self.xml, sender, receiver, (case_id[0], "C.1.999"), message_id)
        with self.assertRaisesRegex(ValueError, "MESSAGE_IDENTIFIER_MISMATCH"):
            validate_icsr_submission(self.schema, self.xml, sender, receiver, case_id,
                                     (message_id[0], "transplanted-message-id"))

    def test_dtd_oversize_and_schema_tree_mutation_fail_closed(self):
        sender, receiver, case_id, message_id = self._expected()
        with self.assertRaisesRegex(ValueError, "DTD_OR_ENTITY"):
            validate_icsr_submission(self.schema, b'<!DOCTYPE x [<!ENTITY x SYSTEM "file:///secret">]>' + self.xml,
                                     sender, receiver, case_id, message_id)
        with self.assertRaisesRegex(ValueError, "OVERSIZED"):
            validate_icsr_submission(self.schema, b" " * (5 * 1024 * 1024 + 1), sender, receiver, case_id, message_id)
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "schemas"
            shutil.copytree(SCHEMA_ROOT, copied)
            path = copied / ROOT_RELATIVE
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "TREE_DIGEST_MISMATCH"):
                verify_ich_schema_tree(copied)


if __name__ == "__main__":
    unittest.main(verbosity=2)
