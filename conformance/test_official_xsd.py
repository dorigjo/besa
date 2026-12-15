"""Independent, offline XSD checks for pinned CARF, DAC7, EUDR, ICS2, UPU and INSTAT profiles.

This verifies structure only. It does not establish legal applicability, factual
accuracy, authority receipt, or acceptance. It intentionally shares no BESA TS code.
"""

import hashlib
import os
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import xmlschema
from xmlschema import XMLResource
from xmlschema.resources import xml_resource
from xmlschema.validators.exceptions import XMLSchemaValidationError
from ffice_official_xsd import load_filed_plan_schema, verify_fixm_tree


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "examples" / "commercial-verifier" / "schemas"
CARF_ROOT = SCHEMAS / "carf-dac8-2025-2263"
EUDR_ROOT = SCHEMAS / "eudr-operator-api-v4"
ICS2_ROOT = Path(os.environ.get("BESA_ICS2_SCHEMA_ROOT", ""))
DAC7_ROOT = Path(os.environ.get("BESA_DAC7_SCHEMA_ROOT", ""))
DAC7_SAMPLE = Path(os.environ.get("BESA_DAC7_SAMPLE_PATH", ""))
UPU_ROOT = Path(os.environ.get("BESA_UPU_SCHEMA_ROOT", ""))
UPU_SAMPLE = Path(os.environ.get("BESA_UPU_SAMPLE_PATH", ""))
INTRASTAT_ROOT = Path(os.environ.get("BESA_INTRASTAT_SCHEMA_ROOT", ""))
FIXM_ROOT = Path(os.environ.get("BESA_FIXM_SCHEMA_ROOT", ""))
MAX_XML_BYTES = 1_048_576

CARF_FILES = {
    "carf.xsd": "3b9557e176c445a690de537045b67a0351b2d0f85038ad9cbccf41347991a8cb",
    "isocarftypes_v1.1.xsd": "d0344203fb94dd7cfba6fd57d2b5f0182b227c29557ed0e50537dbe31543c2b8",
    "oecdcarftypes_v5.0.xsd": "4b12554aa234b439e9c45ba7a23fa27579df82d377a2280ec28454fc7b262e3e",
}
CARF_BUNDLE = "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c"
ICS2_FILES = {
    "IE3F20.xsd": "bc1e0bd411925224b61c0ca001cd9c8059b1510c8e358b896c254b32a540a672",
    "ctypes.xsd": "9d3b685fe47089da7b33c55441dceff6d6576dc1042f46a5bb48803c8b5a68f2",
    "htypes.xsd": "ee4b2d42f701281d2411d093bc05fa7d5d3c0db3e281218a7d8a52a6b6379043",
    "stypes.xsd": "b8828a266edd10459f3e56228f665e85a38d79b2dd68a6884e410810ce6f8f91",
}
ICS2_BUNDLE = "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e"
ICS2_V3_FILES = {
    "IE3N12.xsd": "596c180c412c4829c38da660222183d31bf4f9aab7c2b77e83833a0b66d6a962",
    "ctypes.xsd": "88c6dcd0ae361bec5ad9545c25b963b7ac9345b6e7ffcee3d833715ecefb20bf",
    "htypes.xsd": "8e26629680c8f548bac13a4d091a2b2ba2512a691ad693a3433c92694a440481",
    "stypes.xsd": "7b2c3996f5d48a7f8c2ba61011c63994e3784384d271390979fa6725dbd97d8a",
}
ICS2_V3_BUNDLE = "9b4d05810a700d48bf88c912033ba07cc119cab8e852c004992bd33bf8b937fe"
ICS2_MARITIME_V3_FILES = {
    "IE3F10.xsd": "d1928949e01bf9a3252a9d2ecb1b10fae29c06051fe65723cf66a8bca0518a09",
    "ctypes.xsd": "88c6dcd0ae361bec5ad9545c25b963b7ac9345b6e7ffcee3d833715ecefb20bf",
    "htypes.xsd": "8e26629680c8f548bac13a4d091a2b2ba2512a691ad693a3433c92694a440481",
    "stypes.xsd": "7b2c3996f5d48a7f8c2ba61011c63994e3784384d271390979fa6725dbd97d8a",
}
ICS2_MARITIME_V3_BUNDLE = "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef"
DAC7_FILES = {
    "DPIXML_v1.0.xsd": "b618b5ac35b5fd52da51ee3f3249b4ca0cb97e6e8707165253cbce0b617c8e08",
    "isodpitypes_v1.0.xsd": "188cf3ec0a7ff4e482851424b50802e6260514972e4f9c7fb5875c583f745b21",
    "oecddpitypes_v1.0.xsd": "89a8915792eef3602805c302dff2c042235b6b356b07286441c096c91e1a29c0",
}
DAC7_BUNDLE = "5bff87ee8216923a75c750f54545b20b0921d677fb4833f3081a16476c5df638"
UPU_FILES = {
    "M33_ITMATT_all_in_one_strict_schema.xsd":
        "eef9b5baf256dca4e6a99a6ac468ae7c8b4b88cd774f27ecbe59b3141838f271",
}
UPU_BUNDLE = "95bf584b759c8224e8c296f83666bd2e07287917c4297fbdd674efb23614037f"
INTRASTAT_FILES = {
    "instat6.2.xsd": "77ac585bb748ba3191289a620555e51eddedf4b4e505ab10752deb6aa4a75712",
}
INTRASTAT_BUNDLE = "709140613eb99f727f6503b61b275d39c61baf6002e877eccae7092a06ca75f2"
FIXM_FFICE_BUNDLE = "cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21"
FIXM_FFICE_ROOT = "applications/fficemessage/fficetemplates/filedflightplan/FiledFlightPlan.xsd"
FIXM_FFICE_XML = (ROOT / "conformance/fixtures/ffice-filed-flight-plan-v1.1.0.synthetic.xml").read_bytes()
EUDR_BUNDLES = {
    ("EUDRDueDiligenceStatementServiceV4", "acceptance"): (
        "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888",
        ["657d4cdbac387d760000b280c99bba82e509c5ce8202b3c30cc58e86a11dd2dc",
         "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
         "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
         "824e25664553b38abe888b9d95be2bc3e33d3a4221cdd84210ea1e19d6926da6",
         "c570201924fd221997c92281505b8fd7f4bb6924b3e14e66610558686969088a",
         "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
         "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc"]),
    ("EUDRDueDiligenceStatementServiceV4", "production"): (
        "816af5a0e7d0d129e107059bd0d7d7b40f12a2911dad8b7a457e7b501e49704b",
        ["a1236ecb2081c0b97628622905b076774b668f09c05447288a3e1142952c3486",
         "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
         "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
         "ec8f3fe764377b5a826cd33d55b63128520af16f0e9057845e8ac54cf8129df6",
         "b155c2e43e71092197501895f371c05a439a57be787c8bc2bc43a193540452b5",
         "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
         "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc"]),
    ("EUDRSimplifiedDeclarationServiceV4", "acceptance"): (
        "8f30b1d2d6dbfa3ea3a64d5f9307d1ec91b9a1808f4222f00252708eb3a0a93a",
        ["602f57b7e99277aaccac1f276bbc678cc759dce53f6fe8de2db7822b9d961c1a",
         "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
         "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
         "fb6eb74fda7537dcccc31ec9cfd5490c1c4bac401d8e6d7ab957c9df5d30f010",
         "6fbffcfd981c149a4823b603b39e3269589bbb54c326673ceb1f0b138efc2b02",
         "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
         "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc"]),
    ("EUDRSimplifiedDeclarationServiceV4", "production"): (
        "13469ff1dae054b5240b395540eb9788adfab652c93bdb57cc6e14fe41c30231",
        ["022e767735f10128fab224dfefa62c7c97477bde2a2c46517ae8461951ead108",
         "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
         "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
         "b9cc1580765e7a261668f890aee593fe6a9bca37ba84b1172221ab535f540bea",
         "2a77c860ef28c042952b51ae2c54128a9800856a645e102f1bd1c830a3f16b40",
         "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
         "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc"]),
}

CARF_XML = b'''<carf:CARF_OECD xmlns:carf="urn:oecd:ties:carf:v1" xmlns:stf="urn:oecd:ties:carfstf:v5" version="1.3">
<carf:MessageSpec><carf:TransmittingCountry>DE</carf:TransmittingCountry>
<carf:ReceivingCountry>FR</carf:ReceivingCountry><carf:MessageType>CARF</carf:MessageType>
<carf:MessageRefId>synthetic-reference-1</carf:MessageRefId><carf:MessageTypeIndic>CARF703</carf:MessageTypeIndic>
<carf:ReportingPeriod>2025-12-31</carf:ReportingPeriod><carf:Timestamp>2026-01-01T00:00:00Z</carf:Timestamp>
</carf:MessageSpec><carf:CARFBody><carf:RCASP><carf:RCASP_ID><carf:Entity>
<carf:ResCountryCode>DE</carf:ResCountryCode><carf:TIN issuedBy="DE">SYNTHETIC-TIN-001</carf:TIN>
<carf:Name>Synthetic Reporting Provider</carf:Name><carf:Address><carf:CountryCode>DE</carf:CountryCode>
<carf:AddressFix><carf:City>Berlin</carf:City></carf:AddressFix></carf:Address></carf:Entity></carf:RCASP_ID>
<carf:DocSpec><stf:DocTypeIndic>OECD1</stf:DocTypeIndic><stf:DocRefId>SYNTHETIC-RCASP-001</stf:DocRefId></carf:DocSpec>
</carf:RCASP><carf:CryptoUsers><carf:UserID><carf:Entity><carf:ResCountryCode>FR</carf:ResCountryCode>
<carf:TIN issuedBy="FR">SYNTHETIC-TIN-002</carf:TIN><carf:Name>Synthetic User Entity</carf:Name>
<carf:Address><carf:CountryCode>FR</carf:CountryCode><carf:AddressFix><carf:City>Paris</carf:City></carf:AddressFix></carf:Address>
</carf:Entity></carf:UserID><carf:RelevantTransactions><carf:CryptoAsset>SYNTHETIC-ASSET</carf:CryptoAsset>
<carf:CryptoFiatIn><carf:NumberofTransactions>1</carf:NumberofTransactions>
<carf:Amount currCode="EUR">12.34</carf:Amount><carf:NumberofUnits>0.5</carf:NumberofUnits></carf:CryptoFiatIn>
</carf:RelevantTransactions><carf:DocSpec><stf:DocTypeIndic>OECD1</stf:DocTypeIndic>
<stf:DocRefId>SYNTHETIC-USER-001</stf:DocRefId></carf:DocSpec></carf:CryptoUsers></carf:CARFBody></carf:CARF_OECD>'''
GEOJSON = "eyJ0eXBlIjoiUG9pbnQiLCJjb29yZGluYXRlcyI6WzAsMF19"
DDS_XML = f'''<dds:SubmitDdsRequest xmlns:dds="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4" xmlns:eudrCommon="http://ec.europa.eu/tracesnt/certificate/eudr/common/v4">
<dds:operatorRole>OPERATOR</dds:operatorRole><dds:statement><dds:internalReferenceNumber>SYNTHETIC-DDS-001</dds:internalReferenceNumber>
<dds:activityType>IMPORT</dds:activityType><dds:countryOfActivity>BE</dds:countryOfActivity><dds:borderCrossCountry>BE</dds:borderCrossCountry>
<dds:commodities><dds:position>1</dds:position><dds:descriptors><eudrCommon:descriptionOfGoods>Synthetic wood product</eudrCommon:descriptionOfGoods>
<eudrCommon:goodsMeasure><eudrCommon:netWeight>200</eudrCommon:netWeight></eudrCommon:goodsMeasure></dds:descriptors>
<dds:hsHeading>4410</dds:hsHeading><dds:speciesInfo><dds:scientificName>Synthetic species</dds:scientificName></dds:speciesInfo>
<dds:producers><dds:position>1</dds:position><dds:country>FR</dds:country><dds:name>Synthetic producer</dds:name>
<dds:geometryGeojson>{GEOJSON}</dds:geometryGeojson></dds:producers></dds:commodities>
<dds:geoLocationConfidential>false</dds:geoLocationConfidential></dds:statement></dds:SubmitDdsRequest>'''.encode()
SD_XML = f'''<sd:SubmitSdRequest xmlns:sd="http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4" xmlns:eudrCommon="http://ec.europa.eu/tracesnt/certificate/eudr/common/v4">
<sd:operatorRole>MICRO_OPERATOR</sd:operatorRole><sd:statement><sd:internalReferenceNumber>SYNTHETIC-SD-001</sd:internalReferenceNumber>
<sd:activityType>IMPORT</sd:activityType><sd:countryOfActivity>BE</sd:countryOfActivity><sd:borderCrossCountry>BE</sd:borderCrossCountry>
<sd:commodities><sd:position>1</sd:position><sd:descriptors><eudrCommon:descriptionOfGoods>Synthetic cocoa product</eudrCommon:descriptionOfGoods>
<eudrCommon:goodsMeasure><eudrCommon:netWeight>200</eudrCommon:netWeight></eudrCommon:goodsMeasure></sd:descriptors>
<sd:hsHeading>1801</sd:hsHeading><sd:producers><sd:producerPosition>1</sd:producerPosition><sd:producerCountry>BE</sd:producerCountry>
<sd:producerName>Synthetic producer</sd:producerName><sd:producerLocation><sd:geometryGeojson>{GEOJSON}</sd:geometryGeojson></sd:producerLocation>
</sd:producers></sd:commodities><sd:geoLocationConfidential>false</sd:geoLocationConfidential></sd:statement></sd:SubmitSdRequest>'''.encode()


def _bundle_digest(items):
    material = "\n".join(f"{name}\0{digest}" for name, digest in items.items())
    return hashlib.sha256(material.encode()).hexdigest()


def _verify_files(directory, expected, bundle_hash, bundle_names=None):
    digests = {}
    for offset, (name, expected_hash) in enumerate(expected.items()):
        content = (directory / name).read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if digest != expected_hash:
            raise ValueError(f"pinned schema file hash mismatch: {name}")
        digests[bundle_names[offset] if bundle_names else name] = digest
    if _bundle_digest(digests) != bundle_hash:
        raise ValueError("pinned schema bundle hash mismatch")


def _safe_resource(payload):
    raw = payload.encode() if isinstance(payload, str) else payload
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_XML_BYTES:
        raise ValueError("XML payload is empty, oversized, or not bytes/text")
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("DTD and entity declarations are forbidden")
    return XMLResource(raw, allow="none", defuse="always", timeout=2)


def _load_schema(path, uri_mapper=None):
    resource = XMLResource(str(path), allow="sandbox", defuse="always", timeout=2, uri_mapper=uri_mapper)
    return xmlschema.XMLSchema(resource, use_fallback=False, timeout=2, allow="sandbox",
                               defuse="always", uri_mapper=uri_mapper)


def _validate(schema, payload):
    resource = _safe_resource(payload)
    schema.validate(resource, use_location_hints=False)


def _eudr_schema(service, environment):
    bundle_hash, per_file = EUDR_BUNDLES[(service, environment)]
    directory = EUDR_ROOT / service / environment
    expected = {f"schema{index}.xsd": digest for index, digest in enumerate(per_file, 1)}
    _verify_files(directory, expected, bundle_hash, [str(index) for index in range(1, 8)])
    host = "acceptance.eudr.webcloud.ec.europa.eu" if environment == "acceptance" else "eudr.webcloud.ec.europa.eu"
    return _load_schema(directory / "schema4.xsd", uri_mapper=_eudr_uri_mapper(directory, service, host))


def _eudr_uri_mapper(directory, service, host):
    def map_uri(uri):
        candidate = Path(uri)
        if candidate.is_absolute() and candidate.resolve().parent == directory.resolve() and \
                candidate.name in {f"schema{index}.xsd" for index in range(1, 8)}:
            return uri
        parsed = urlsplit(uri)
        if parsed.scheme != "https" or parsed.hostname != host or parsed.port != 443 or \
                parsed.path != f"/tracesnt/ws/{service}" or parsed.query not in {f"xsd={i}" for i in range(1, 8)}:
            raise ValueError("unapproved EUDR schema import")
        index = parse_qs(parsed.query, strict_parsing=True).get("xsd", [""])[0]
        return str(directory / f"schema{index}.xsd")
    return map_uri


class OfficialXsdIndependentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if xmlschema.__version__ != "4.3.2":
            raise RuntimeError(f"qualified xmlschema 4.3.2 required, got {xmlschema.__version__}")
        original_urlopen = xml_resource.urlopen

        def reject_remote_schema(uri, *args, **kwargs):
            if urlsplit(str(uri)).scheme in {"http", "https", "ftp", "ftps"}:
                raise AssertionError(f"network schema fetch forbidden in offline verifier: {uri}")
            return original_urlopen(uri, *args, **kwargs)

        with patch.object(xml_resource, "urlopen", side_effect=reject_remote_schema):
            _verify_files(CARF_ROOT, CARF_FILES, CARF_BUNDLE)
            cls.carf = _load_schema(CARF_ROOT / "carf.xsd")
            cls.eudr = {key: _eudr_schema(*key) for key in EUDR_BUNDLES}
            if not str(ICS2_ROOT) or not ICS2_ROOT.is_dir():
                raise RuntimeError("operator-provisioned ICS2 schema directory is required")
            _verify_files(ICS2_ROOT, ICS2_FILES, ICS2_BUNDLE)
            cls.ics2 = _load_schema(ICS2_ROOT / "IE3F20.xsd")
            _verify_files(ICS2_ROOT / "V3", ICS2_V3_FILES, ICS2_V3_BUNDLE)
            cls.ics2_v3 = _load_schema(ICS2_ROOT / "V3" / "IE3N12.xsd")
            _verify_files(ICS2_ROOT / "V3", ICS2_MARITIME_V3_FILES, ICS2_MARITIME_V3_BUNDLE)
            cls.ics2_maritime_v3 = _load_schema(ICS2_ROOT / "V3" / "IE3F10.xsd")
            for label, root, files, bundle in (
                ("DAC7", DAC7_ROOT, DAC7_FILES, DAC7_BUNDLE),
                ("UPU", UPU_ROOT, UPU_FILES, UPU_BUNDLE),
                ("INTRASTAT", INTRASTAT_ROOT, INTRASTAT_FILES, INTRASTAT_BUNDLE),
            ):
                if not str(root) or not root.is_dir():
                    raise RuntimeError(f"operator-provisioned {label} schema directory is required")
                _verify_files(root, files, bundle)
            if not DAC7_SAMPLE.is_file() or not UPU_SAMPLE.is_file():
                raise RuntimeError("operator-provisioned DAC7 and UPU sample payloads are required")
            cls.dac7 = _load_schema(DAC7_ROOT / "DPIXML_v1.0.xsd")
            cls.upu = _load_schema(UPU_ROOT / "M33_ITMATT_all_in_one_strict_schema.xsd")
            cls.intrastat = _load_schema(INTRASTAT_ROOT / "instat6.2.xsd")
            if not str(FIXM_ROOT) or not (FIXM_ROOT / "schemas").is_dir():
                raise RuntimeError("operator-provisioned FIXM FF-ICE schema directory is required")
            verify_fixm_tree(FIXM_ROOT)
            ffice_base = FIXM_ROOT / "schemas" / FIXM_FFICE_ROOT
            cls.ffice = load_filed_plan_schema(FIXM_ROOT)
            cls.ffice_update = xmlschema.XMLSchema(str(ffice_base.parents[1] / "flightplanupdate" / "FlightPlanUpdate.xsd"),
                                                   allow="local", defuse="always", timeout=2)
            cls.ffice_cancellation = xmlschema.XMLSchema(str(ffice_base.parents[1] / "flightcancellation" / "FlightCancellation.xsd"),
                                                        allow="local", defuse="always", timeout=2)
            cls.ffice_submission_response = xmlschema.XMLSchema(str(
                FIXM_ROOT / "schemas/applications/fficemessage/fficetemplates/submissionresponse/SubmissionResponse.xsd"),
                allow="local", defuse="always", timeout=2)
            cls.ffice_filing_status = xmlschema.XMLSchema(str(
                FIXM_ROOT / "schemas/applications/fficemessage/fficetemplates/filingstatus/FilingStatus.xsd"),
                allow="local", defuse="always", timeout=2)

    def test_carf_positive_and_schema_mutations(self):
        _validate(self.carf, CARF_XML)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.carf, CARF_XML.replace(b"CARF703", b"CARF999"))
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.carf, CARF_XML.replace(b"urn:oecd:ties:carf:v1", b"urn:attacker:wrong"))
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.carf, CARF_XML.replace(b"<carf:Amount currCode=\"EUR\">12.34",
                                                   b"<carf:Amount currCode=\"EUR\">not-money"))

    def test_all_pinned_eudr_services_and_environments(self):
        for key, schema in self.eudr.items():
            payload = DDS_XML if key[0] == "EUDRDueDiligenceStatementServiceV4" else SD_XML
            with self.subTest(service=key[0], environment=key[1]):
                _validate(schema, payload)
                malformed = payload.replace(b">1</dds:position>", b">bad</dds:position>") if payload is DDS_XML else \
                    payload.replace(b">1</sd:position>", b">bad</sd:position>")
                with self.assertRaises(XMLSchemaValidationError):
                    _validate(schema, malformed)

    def test_ics2_pinned_synthetic_ie3f20(self):
        fixture = (ROOT / "conformance" / "fixtures" / "ics2-air-ie3f20.xml").read_bytes()
        _validate(self.ics2, fixture)
        with self.assertRaises(XMLSchemaValidationError):
            mutated = fixture.replace(b"<IE3F20 ", b"<WrongRoot ").replace(b"</IE3F20>", b"</WrongRoot>")
            _validate(self.ics2, mutated)

    def test_ics2_pinned_synthetic_ie3n12_v3(self):
        fixture = (ROOT / "conformance" / "fixtures" / "ics2-air-ie3n12-v320.xml").read_bytes()
        _validate(self.ics2_v3, fixture)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ics2_v3, fixture.replace(b"urn:wco:datamodel:eu:ics2:3",
                                                     b"urn:wco:datamodel:eu:ics2:2"))

    def test_ics2_maritime_pinned_synthetic_ie3f10_v3(self):
        fixture = (ROOT / "conformance" / "fixtures" / "ics2-maritime-ie3f10-v3.synthetic.xml").read_bytes()
        _validate(self.ics2_maritime_v3, fixture)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ics2_maritime_v3, fixture.replace(b"urn:wco:datamodel:eu:ics2:3",
                                                              b"urn:wco:datamodel:eu:ics2:2"))
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ics2_maritime_v3, fixture.replace(b"<IE3F10", b"<WrongRoot", 1)
                                                   .replace(b"</IE3F10>", b"</WrongRoot>"))

    def test_slovak_dac7_official_sample_and_mutations(self):
        sample = DAC7_SAMPLE.read_bytes()
        _validate(self.dac7, sample)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.dac7, sample.replace(b"<dpi:MessageType>DPI</dpi:MessageType>",
                                                 b"<dpi:MessageType>NOT_DPI</dpi:MessageType>"))
        with self.assertRaises(ValueError):
            _validate(self.dac7, sample.replace(b"<?xml", b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///secret'>]><?xml", 1))

    def test_upu_itmatt_sample_and_mutations(self):
        sample = UPU_SAMPLE.read_bytes()
        self.assertIn(b"<variant/>", sample)
        synthetic = sample.replace(b"<variant/>", b"", 1)
        _validate(self.upu, synthetic)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.upu, synthetic.replace(b"<net_weight>4.8</net_weight>",
                                                    b"<net_weight>not-a-number</net_weight>", 1))

    def test_german_instat_xml_62_shared_synthetic_fixture(self):
        fixture = (ROOT / "conformance" / "fixtures" / "intrastat-de-instat-6.2.xml").read_bytes()
        _validate(self.intrastat, fixture)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.intrastat, fixture.replace(b"<currencyCode>EUR</currencyCode>", b"", 1))

    def test_fixm_ffice_11_filed_flight_plan_schema_positive_and_negative(self):
        _validate(self.ffice, FIXM_FFICE_XML)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ffice, FIXM_FFICE_XML.replace(b"FILED_FLIGHT_PLAN", b"UNSUPPORTED_MESSAGE"))
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ffice, FIXM_FFICE_XML.replace(b"<fx:element/>", b"", 1))
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ffice, FIXM_FFICE_XML.replace(b"xsi:type=\"ffice:FficeFFP_FficeMessageType\"",
                                                          b"xsi:type=\"ffice:FficeFPU_FficeMessageType\""))

    def test_fixm_ffice_update_cancel_and_authority_response_templates_compile(self):
        self.assertIn("http://www.fixm.aero/app/ffice/1.1", self.ffice_update.target_namespace)
        self.assertIn("http://www.fixm.aero/app/ffice/1.1", self.ffice_cancellation.target_namespace)
        self.assertIn("http://www.fixm.aero/app/ffice/1.1", self.ffice_submission_response.target_namespace)
        self.assertIn("http://www.fixm.aero/app/ffice/1.1", self.ffice_filing_status.target_namespace)
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ffice_update, b"<not-a-flight-plan-update/>")
        with self.assertRaises(XMLSchemaValidationError):
            _validate(self.ffice_cancellation, b"<not-a-flight-cancellation/>")

    def test_payload_external_entity_and_schema_hints_never_resolve(self):
        dtd = b'<!DOCTYPE x [<!ENTITY x SYSTEM "file:///not-a-real-secret">]>' + CARF_XML
        with self.assertRaises(ValueError):
            _validate(self.carf, dtd)
        hinted = CARF_XML.replace(b"version=\"1.3\"", b'version="1.3" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:oecd:ties:carf:v1 http://127.0.0.1:9/evil.xsd"')
        _validate(self.carf, hinted)
        with self.assertRaises(ValueError):
            _validate(self.carf, b" " * (MAX_XML_BYTES + 1))
        with self.assertRaises(ValueError):
            _validate(self.ffice, b'<!DOCTYPE x [<!ENTITY x SYSTEM "file:///not-a-real-secret">]>' + FIXM_FFICE_XML)

    def test_eudr_import_mapper_rejects_host_path_and_version_substitution(self):
        directory = EUDR_ROOT / "EUDRDueDiligenceStatementServiceV4" / "acceptance"
        mapper = _eudr_uri_mapper(directory, "EUDRDueDiligenceStatementServiceV4",
                                  "acceptance.eudr.webcloud.ec.europa.eu")
        self.assertEqual(Path(mapper("https://acceptance.eudr.webcloud.ec.europa.eu:443/tracesnt/ws/"
                                     "EUDRDueDiligenceStatementServiceV4?xsd=6")).name, "schema6.xsd")
        for uri in (
            "https://attacker.example/tracesnt/ws/EUDRDueDiligenceStatementServiceV4?xsd=6",
            "http://acceptance.eudr.webcloud.ec.europa.eu:443/tracesnt/ws/"
            "EUDRDueDiligenceStatementServiceV4?xsd=6",
            "https://acceptance.eudr.webcloud.ec.europa.eu:443/tracesnt/ws/Other?xsd=6",
            "https://acceptance.eudr.webcloud.ec.europa.eu:443/tracesnt/ws/"
            "EUDRDueDiligenceStatementServiceV4?xsd=99",
        ):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                mapper(uri)

    def test_bundle_mutation_is_rejected_before_schema_compilation(self):
        original = CARF_FILES["carf.xsd"]
        CARF_FILES["carf.xsd"] = "0" * 64
        try:
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                _verify_files(CARF_ROOT, CARF_FILES, CARF_BUNDLE)
        finally:
            CARF_FILES["carf.xsd"] = original


if __name__ == "__main__":
    unittest.main(verbosity=2)
