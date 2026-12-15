"""Independent checks of the pinned public NCTS-P6 DDNTA XSD 1.1 bundle."""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
from pathlib import Path
import unittest


FILES = {
    "CC013C.xsd": "584268ae1daac84b238734950aba2cd3a6e44842163fc2c04d4fcb2b84b628ad",
    "CC014C.xsd": "2ff51bb9eee552385f19c999d3dc3fd7351c9de98fbac6d5f3cdb445c27a3ade",
    "CC015C.xsd": "33e06fb1c9865fbe2d7bcbb5012638fde8af93065c65ee4e7f97e7f35daeeb29",
    "ctypes.xsd": "7ed40925984db34115be1686d3478fdff099219490da0869888cd5d503c4b7d9",
    "htypes.xsd": "1b45c5548b45b6cfeb25d5218fb625620e0330e6be5d9887aae5465eb14b3b9d",
    "doc.xsd": "b467c9d49026c116d62fda89c39a4706f36647e5d2da5cd1f26419ce7f107f12",
    "stypes.xsd": "4d3ec20a6b0c1da478064dbfa3d7341d4b86436882588c2c87f010c4d52c0fc6",
    "tcl.xsd": "e2e38ba5e8e87c69c0b96976818cf4125a3a2a0f97f60eeed37c161f43e51291",
}
FIXTURE = Path(__file__).parent / "fixtures" / "ncts-p6-ie015.xml"
LIFECYCLE_BUNDLE_SHA256 = "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3"
LEGACY_BUNDLE_SHA256 = "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083"


class NctsP6OfficialXsdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        value = os.environ.get("BESA_NCTS_P6_SCHEMA_ROOT", "")
        if not value or not Path(value).is_absolute():
            raise unittest.SkipTest("provision the official NCTS P6 DDNTA schema bundle")
        try:
            validator_version = importlib.metadata.version("xmlschema")
        except importlib.metadata.PackageNotFoundError as error:
            raise unittest.SkipTest("install xmlschema 4.3.2 in the Python running this optional conformance test") from error
        if validator_version != "4.3.2":
            raise RuntimeError("xmlschema 4.3.2 required")
        import xmlschema
        from xmlschema.exceptions import XMLResourceForbidden

        cls.root = Path(value)
        cls.xml_resource_forbidden = XMLResourceForbidden
        material: list[str] = []
        total_size = 0
        for name, expected in FILES.items():
            data = (cls.root / name).read_bytes()
            total_size += len(data)
            if hashlib.sha256(data).hexdigest() != expected:
                raise RuntimeError(f"pinned NCTS schema digest mismatch: {name}")
            material.append(f"{name}\0{expected}")
        if total_size > 2_000_000:
            raise RuntimeError("pinned NCTS schema bundle exceeds its byte limit")
        lifecycle_material = "\n".join(material)
        if hashlib.sha256(lifecycle_material.encode("utf-8")).hexdigest() != LIFECYCLE_BUNDLE_SHA256:
            raise RuntimeError("pinned NCTS lifecycle schema bundle digest mismatch")
        legacy_material = "\n".join(f"{name}\0{digest}" for name, digest in FILES.items()
                                     if name not in {"CC013C.xsd", "CC014C.xsd"})
        if hashlib.sha256(legacy_material.encode("utf-8")).hexdigest() != LEGACY_BUNDLE_SHA256:
            raise RuntimeError("frozen NCTS CC015C schema bundle digest mismatch")
        cls.schemas = {name: xmlschema.XMLSchema11(str(cls.root / f"{name}.xsd"), allow="local",
                                                    defuse="always", timeout=5)
                       for name in ("CC013C", "CC014C", "CC015C")}
        if any(schema.target_namespace != "http://ncts.dgtaxud.ec" or name not in schema.elements
               for name, schema in cls.schemas.items()):
            raise RuntimeError("unexpected NCTS schema identity")

    def test_synthetic_ie015_positive_and_official_field_rejection(self) -> None:
        valid = FIXTURE.read_bytes()
        self.assertTrue(self.schemas["CC015C"].is_valid(valid))
        invalid = valid.replace(b"<messageType>CC015C</messageType>", b"<messageType>CC999C</messageType>")
        self.assertFalse(self.schemas["CC015C"].is_valid(invalid))

    def test_synthetic_ie013_and_ie014_lifecycle_messages_validate_against_their_distinct_schemas(self) -> None:
        for name in ("CC013C", "CC014C"):
            with self.subTest(message=name):
                fixture = {"CC013C": "ncts-p6-ie013.xml", "CC014C": "ncts-p6-ie014.xml"}[name]
                valid = (Path(__file__).parent / "fixtures" / fixture).read_bytes()
                self.assertTrue(self.schemas[name].is_valid(valid))
                wrong = valid.replace(f"<messageType>{name}</messageType>".encode(),
                                      b"<messageType>CC999C</messageType>")
                self.assertFalse(self.schemas[name].is_valid(wrong))

    def test_synthetic_ie014_accepts_either_lrn_or_mrn_reference(self) -> None:
        fixtures = Path(__file__).parent / "fixtures"
        for name in ("ncts-p6-ie014.xml", "ncts-p6-ie014-mrn.xml"):
            with self.subTest(reference=name):
                valid = (fixtures / name).read_bytes()
                self.assertTrue(self.schemas["CC014C"].is_valid(valid))
                if name.endswith("-mrn.xml"):
                    self.assertFalse(self.schemas["CC014C"].is_valid(valid.replace(b"J0</MRN>", b"X0</MRN>")))

    def test_dtd_and_invalid_message_fail_closed(self) -> None:
        valid = FIXTURE.read_bytes()
        with self.assertRaises(self.xml_resource_forbidden):
            self.schemas["CC015C"].is_valid(b'<!DOCTYPE CC015C [<!ENTITY x "a">]>' + valid)
        invalid = valid.replace(b"<messageType>CC015C</messageType>", b"<messageType>CC999C</messageType>")
        self.assertFalse(self.schemas["CC015C"].is_valid(invalid))


if __name__ == "__main__":
    unittest.main()
