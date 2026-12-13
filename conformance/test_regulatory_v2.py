"""Frozen positive and negative tests for the independent regulatory verifier."""

from copy import deepcopy
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import unittest
import json
from datetime import datetime, timezone

from verify_regulatory_v2 import (canonical_json, digest, evaluate, load, matches_privacy_reference_policy,
                                  parse_js_number, utc, valid_privacy_reference_policy,
                                  valid_regulatory_submission_envelope, verify_bundle as verify_external_bundle,
                                  verify_ics2_ie3f20_structure, verify_ics2_ie3n12_v320_structure,
                                  ICS2_IE3N12_V3_PIN)
from verify_emir_aar import PIN as EMIR_AAR_PIN, validate_emir_aar_payload


ROOT = Path(__file__).parent
VECTOR = load(ROOT / "regulatory-v2-approval.json")
FRAMEWORKS = load(ROOT / "regulatory-v2-frameworks.json")
PRIVACY = load(ROOT / "privacy-reference-v2.json")
SUBMISSIONS = load(ROOT / "regulatory-submissions-v2.json")
ICS2_IE3F20 = load(ROOT / "ics2-air-ie3f20.json")
BOUNDARY = json.loads((ROOT / "json-boundary-v1.json").read_text(encoding="utf-8"))
OPENSSL = os.environ.get("BESA_OPENSSL") or shutil.which("openssl") or str(
    Path("C:/Program Files/Git/usr/bin/openssl.exe"))
FIXTURE_CONTEXTS = {
    (case["evidence"]["evidenceId"], case["evidence"]["signature"]): {
        "trustStore": deepcopy(case["trustStore"]),
        "trustedApprovers": deepcopy(case["trustedApprovers"]),
        "expected": deepcopy(case["expected"]),
    }
    for case in [VECTOR, *FRAMEWORKS["cases"]]
}


def verify_bundle(openssl, bundle, receiver_context=None):
    """Use trust and receiver expectations kept outside the submitted bundle."""
    evidence = bundle.get("evidence") or {}
    context = receiver_context or FIXTURE_CONTEXTS.get((evidence.get("evidenceId"), evidence.get("signature")))
    return verify_external_bundle(openssl, bundle, context)


class TestRegulatoryEvidenceV2(unittest.TestCase):
    @staticmethod
    def valid_submission_envelope(value):
        cases = {item["profileId"]: item for item in SUBMISSIONS["cases"]}
        keys = {"version", "profileId", "schemaVersion", "actionType", "entityReference", "destination",
                "reportingPeriod", "payloadDigest", "authorizationReference", "evidenceReferences", "attributes"}
        if not isinstance(value, dict) or set(value) not in (keys, keys | {"payloadValidation"}) or value.get("version") != 2:
            return False
        profile = value.get("profileId")
        if profile not in cases:
            return False
        profile_case = cases[profile]
        required_attributes = profile_case["requiredAttributes"]
        ident = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
        if not all(isinstance(value.get(key), str) and ident.fullmatch(value[key])
                   for key in ("actionType", "entityReference", "destination", "authorizationReference")):
            return False
        if not isinstance(value.get("schemaVersion"), str) or not re.fullmatch(r"v[1-9][0-9]{0,2}", value["schemaVersion"]):
            return False
        if not isinstance(value.get("payloadDigest"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["payloadDigest"]):
            return False
        period = value.get("reportingPeriod")
        if period is not None and (not isinstance(period, str) or not re.fullmatch(r"(?:[0-9]{4}|[0-9]{4}-Q[1-4]|[0-9]{4}-(?:0[1-9]|1[0-2]))", period)):
            return False
        refs = value.get("evidenceReferences")
        if not isinstance(refs, list) or not 1 <= len(refs) <= 32:
            return False
        if not all(isinstance(ref, str) and ident.fullmatch(ref) for ref in refs):
            return False
        if len(set(refs)) != len(refs):
            return False
        attrs = value.get("attributes")
        allowed_attributes = set(required_attributes) | set(profile_case.get("optionalAttributes", []))
        if not isinstance(attrs, dict) or not set(required_attributes).issubset(attrs) or not set(attrs).issubset(allowed_attributes) or not all(
                isinstance(item, str) and (ident.fullmatch(item) or profile_case.get("attributeFormats", {}).get(key) in
                    {"dora-incident-submission-type", "bounded-text"}) for key, item in attrs.items()):
            return False
        if attrs[profile_case["entityAttribute"]] != value["entityReference"]:
            return False
        if profile == "DORA_ROI":
            lei = value["entityReference"]
            if not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", lei) or attrs.get("jurisdiction") != "EU" or value["actionType"] != "dora.roi.submit":
                return False
            remainder = 0
            for char in lei[:18]:
                expanded = str(ord(char) - 55) if "A" <= char <= "Z" else char
                for digit in expanded:
                    remainder = (remainder * 10 + int(digit)) % 97
            for digit in lei[18:]:
                remainder = (remainder * 10 + int(digit)) % 97
            if remainder != 1:
                return False
        if "reportingPeriod" in required_attributes and (
                not isinstance(period, str) or attrs["reportingPeriod"] != period):
            return False
        if profile == "DORA_INCIDENT":
            if value["actionType"] != "dora.incident.report.submit" or period is not None:
                return False
            if attrs.get("submissionType") not in {"initial notification", "intermediate report", "final report",
                    "major incident reclassified as non-major"}:
                return False
            if attrs["submissionType"] == "major incident reclassified as non-major" and not attrs.get("otherInformation"):
                return False
        for key, format_name in profile_case.get("attributeFormats", {}).items():
            candidate = attrs.get(key)
            if candidate is None and key in profile_case.get("optionalAttributes", []):
                continue
            if format_name == "sha256" and not re.fullmatch(r"[a-f0-9]{64}", candidate):
                return False
            if format_name == "iso3166-alpha2" and not re.fullmatch(r"[A-Z]{2}", candidate):
                return False
            if format_name == "utc-iso8601":
                try:
                    if utc(candidate).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" != candidate:
                        return False
                except ValueError:
                    return False
            if format_name == "dora-incident-submission-type" and candidate not in {
                    "initial notification", "intermediate report", "final report",
                    "major incident reclassified as non-major"}:
                return False
            if format_name == "bounded-text" and (not 1 <= len(candidate) <= 4096 or not candidate.strip() or
                    re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", candidate)):
                return False
        return valid_regulatory_submission_envelope(value)

    def test_domain_envelope_positive_negative_vectors_match_independent_python_parser(self):
        for case in SUBMISSIONS["cases"]:
            entity = "BESA0000000000000054" if case["profileId"] == "DORA_ROI" else "holder:synthetic" if case["profileId"] == "NCTS_P6_IE" else "entity:synthetic"
            value = {
                "version": 2,
                "profileId": case["profileId"],
                "schemaVersion": "v1",
                "actionType": ("dora.roi.submit" if case["profileId"] == "DORA_ROI" else
                               "dora.incident.report.submit" if case["profileId"] == "DORA_INCIDENT" else
                               "ncts.transit.submit" if case["profileId"] == "NCTS_P6_IE" else "report.submit"),
                "entityReference": entity,
                "destination": "authority:synthetic",
                "reportingPeriod": "2024" if case["profileId"] == "DORA_ROI" else
                                   "2026" if "reportingPeriod" in case["requiredAttributes"] else None,
                "payloadDigest": "a" * 64,
                "authorizationReference": "authorization:synthetic",
                "evidenceReferences": ["evidence:synthetic"],
                "attributes": {key: (entity if key == case["entityAttribute"] else
                                      "EU" if case["profileId"] == "DORA_ROI" and key == "jurisdiction" else
                                      "IE" if case["profileId"] == "NCTS_P6_IE" and key == "jurisdiction" else
                                      "DE" if case["profileId"] == "DORA_INCIDENT" and key == "jurisdiction" else
                                      "2024" if case["profileId"] == "DORA_ROI" and key == "reportingPeriod" else
                                      "2026" if key == "reportingPeriod" else
                                      "a" * 64 if case.get("attributeFormats", {}).get(key) == "sha256" else
                                      "DE" if case.get("attributeFormats", {}).get(key) == "iso3166-alpha2" else
                                      "AIR" if case.get("attributeFormats", {}).get(key) == "fda-arrival-mode" else
                                      "ACE" if case.get("attributeFormats", {}).get(key) == "fda-submission-method" else
                                      "initial notification" if case.get("attributeFormats", {}).get(key) == "dora-incident-submission-type" else
                                      "2026-10-10T12:00:00.000Z" if case.get("attributeFormats", {}).get(key) == "utc-iso8601" else
                                      "reference:" + key)
                               for index, key in enumerate(case["requiredAttributes"])},
            }
            if case["profileId"] in {"DORA_ROI", "NCTS_P6_IE"}:
                value["payloadValidation"] = {"kind": "schema", "pin": next(
                    item["pin"] for item in SUBMISSIONS["payloadValidationPins"] if item["profileId"] == case["profileId"])}
            self.assertTrue(self.valid_submission_envelope(value), case["profileId"])
            self.assertTrue(valid_regulatory_submission_envelope(value), case["profileId"])
            mutations = []
            changed = deepcopy(value)
            changed["unknown"] = "x"
            mutations.append(changed)
            changed = deepcopy(value)
            changed["attributes"]["extra"] = "x"
            mutations.append(changed)
            changed = deepcopy(value)
            changed["attributes"].pop(case["requiredAttributes"][0])
            mutations.append(changed)
            changed = deepcopy(value)
            changed["payloadDigest"] = "A" * 64
            mutations.append(changed)
            changed = deepcopy(value)
            changed["evidenceReferences"] = ["same", "same"]
            mutations.append(changed)
            changed = deepcopy(value)
            changed["reportingPeriod"] = "2026-13"
            mutations.append(changed)
            for key, format_name in case.get("attributeFormats", {}).items():
                changed = deepcopy(value)
                changed["attributes"][key] = "\x00" if format_name == "bounded-text" else "not-a-valid-format"
                mutations.append(changed)
            for index, changed in enumerate(mutations):
                with self.subTest(profile=case["profileId"], negative=index):
                    self.assertFalse(self.valid_submission_envelope(changed))
                    self.assertFalse(valid_regulatory_submission_envelope(changed))
        self.assertFalse(valid_regulatory_submission_envelope({"profileId": []}))

    def test_dora_incident_reclassification_semantics_match_independent_parsers(self):
        value = {
            "version": 2, "profileId": "DORA_INCIDENT", "schemaVersion": "v1",
            "actionType": "dora.incident.report.submit", "entityReference": "entity:synthetic-de",
            "destination": "authority:synthetic", "reportingPeriod": None,
            "payloadDigest": "a" * 64, "authorizationReference": "authorization:synthetic",
            "evidenceReferences": ["evidence:synthetic"],
            "attributes": {"reportingEntityReference": "entity:synthetic-de", "jurisdiction": "DE",
                "incidentReference": "incident:synthetic", "submissionType": "major incident reclassified as non-major",
                "reportDigest": "b" * 64,
                "otherInformation": "Synthetic reclassification rationale."},
        }
        self.assertTrue(self.valid_submission_envelope(value))
        self.assertTrue(valid_regulatory_submission_envelope(value))
        mutations = []
        changed = deepcopy(value)
        changed["attributes"].pop("otherInformation")
        mutations.append(changed)
        changed = deepcopy(value)
        changed["attributes"]["otherInformation"] = " \t "
        mutations.append(changed)
        changed = deepcopy(value)
        changed["attributes"]["jurisdiction"] = "DEU"
        mutations.append(changed)
        changed = deepcopy(value)
        changed["reportingPeriod"] = "2026"
        mutations.append(changed)
        changed = deepcopy(value)
        changed["actionType"] = "dora.roi.submit"
        mutations.append(changed)
        for mutation in mutations:
            self.assertFalse(self.valid_submission_envelope(mutation))
            self.assertFalse(valid_regulatory_submission_envelope(mutation))

    def test_new_domain_envelope_registry_is_frozen_for_independent_implementations(self):
        expected = ["DORA_ROI", "DORA_INCIDENT", "CRA", "CARF_DAC8", "EU_EMIR", "ICS2_AIR", "ICS2_MARITIME", "EUDR", "CPSC",
                    "DAC7", "INTRASTAT_DE", "NCTS_P6_IE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS"]
        self.assertEqual(SUBMISSIONS["format"], "besa-regulatory-submission-envelope-v2")
        self.assertEqual([case["profileId"] for case in SUBMISSIONS["cases"]], expected)
        self.assertEqual(len(set(expected)), 14)
        self.assertEqual(len(SUBMISSIONS["negativeCases"]), 14)
        for case in SUBMISSIONS["cases"]:
            with self.subTest(profile=case["profileId"]):
                self.assertTrue(all(isinstance(name, str) and name.isidentifier()
                                    for name in case["requiredAttributes"]))
                self.assertEqual(len(set(case["requiredAttributes"])), len(case["requiredAttributes"]))
                optional = case.get("optionalAttributes", [])
                self.assertTrue(all(isinstance(name, str) and name.isidentifier() for name in optional))
                self.assertEqual(len(set(optional)), len(optional))
                self.assertTrue(set(optional).isdisjoint(case["requiredAttributes"]))

    def test_receiver_selected_validator_pins_are_strict_and_profile_bound(self):
        self.assertEqual(len(SUBMISSIONS["payloadValidationPins"]), 17)
        for pin in SUBMISSIONS["payloadValidationPins"]:
            case = next(item for item in SUBMISSIONS["cases"] if item["profileId"] == pin["profileId"])
            action = {
                "DORA_ROI": "dora.roi.submit",
                "CARF_DAC8": "report.submit", "EUDR": {
                    "EUDR_DDS_V4_ACCEPTANCE": "eudr.dds.submit", "EUDR_DDS_V4_PRODUCTION": "eudr.dds.submit",
                    "EUDR_SD_V4_ACCEPTANCE": "eudr.sd.submit", "EUDR_SD_V4_PRODUCTION": "eudr.sd.submit",
                }.get(pin["pin"].get("schemaId"), "report.submit"),
                "ICS2_AIR": "ics2.ens.submit", "ICS2_MARITIME": "ics2.ens.submit",
                "DAC7": "dac7.submit", "POSTAL_CUSTOMS": "postal.itmatt.exchange",
                "INTRASTAT_DE": "intrastat.report.submit",
                "NCTS_P6_IE": {
                    "NCTS_P6_DDNTA_6_4_1_CC015C": "ncts.transit.submit",
                    "NCTS_P6_DDNTA_6_4_1_CC013C": "ncts.transit.amend",
                    "NCTS_P6_DDNTA_6_4_1_CC014C": "ncts.transit.invalidate",
                }.get(pin["pin"].get("schemaId"), "report.submit"),
                "EU_EMIR": "emir.aar.submit" if pin["pin"].get("schemaId") == "EU_EMIR_ART7B_AAR_CSV_2026_04" else "emir.report.submit",
                "CPSC": "cpsc.certificate.submit",
            }[pin["profileId"]]
            aar = action == "emir.aar.submit"
            entity = "BESA0000000000000054" if aar or pin["profileId"] == "DORA_ROI" else "1234567890123456" if pin["profileId"] == "INTRASTAT_DE" else "holder:synthetic" if pin["profileId"] == "NCTS_P6_IE" else "entity:synthetic"
            required_attributes = case.get("actionRequirements", {}).get(action, case["requiredAttributes"])
            period = "2026" if "reportingPeriod" in required_attributes else None
            value = {
                "version": 2, "profileId": pin["profileId"], "schemaVersion": "v1",
                "actionType": action,
                "entityReference": entity,
                "destination": "authority:synthetic", "reportingPeriod": period,
                "payloadDigest": "a" * 64, "authorizationReference": "authorization:synthetic",
                "evidenceReferences": ["evidence:synthetic"], "payloadValidation": {
                    "kind": pin["kind"], "pin": deepcopy(pin["pin"])},
                "attributes": {key: (entity if key == case["entityAttribute"] else
                                      "EU" if pin["profileId"] == "DORA_ROI" and key == "jurisdiction" else
                                      "IE" if pin["profileId"] == "NCTS_P6_IE" and key == "jurisdiction" else
                                      "2026-07-31" if key == "reportingDate" else
                                      period if key == "reportingPeriod" else
                                      "DE" if key in (case.get("attributeFormats", {})) and
                                      case["attributeFormats"][key] == "iso3166-alpha2" else
                                      "AIR" if case.get("attributeFormats", {}).get(key) == "fda-arrival-mode" else
                                      "ACE" if case.get("attributeFormats", {}).get(key) == "fda-submission-method" else
                                      "a" * 64 if case.get("attributeFormats", {}).get(key) == "sha256" else
                                      "A" if pin["profileId"] == "INTRASTAT_DE" and key == "flow" else
                                      "reference:" + key) for key in required_attributes},
            }
            self.assertTrue(valid_regulatory_submission_envelope(value), pin["profileId"])
            changed = deepcopy(value)
            changed["payloadValidation"]["pin"]["sha256"] = "f" * 64
            self.assertFalse(valid_regulatory_submission_envelope(changed), pin["profileId"])
            changed = deepcopy(value)
            changed["payloadValidation"]["pin"]["schemaId"] = "unknown-schema"
            self.assertFalse(valid_regulatory_submission_envelope(changed), pin["profileId"])
            if pin["profileId"] == "EU_EMIR":
                changed = deepcopy(value)
                changed["actionType"] = "emir.report.correct" if not aar else "emir.report.submit"
                self.assertFalse(valid_regulatory_submission_envelope(changed))

    def test_ics2_ie3f20_payload_digest_matches_the_frozen_node_vector(self):
        payload = (ROOT / "fixtures" / "ics2-air-ie3f20.xml").read_text(encoding="utf-8")
        self.assertEqual(digest("besa:request:v1", payload), ICS2_IE3F20["payloadDigest"])
        self.assertFalse(ICS2_IE3F20["externalAcceptanceVerified"])
        self.assertFalse(ICS2_IE3F20["customsClearanceVerified"])
        self.assertNotEqual(digest("besa:request:v1", payload.replace("<totalGrossMass>1", "<totalGrossMass>2", 1)),
                            ICS2_IE3F20["payloadDigest"])

    def test_independent_ics2_parser_enforces_receiver_pin_exact_action_root_fields_and_bounds(self):
        payload = (ROOT / "fixtures" / "ics2-air-ie3f20.xml").read_text(encoding="utf-8")
        expected = {"valid": True, "reasonCode": "ICS2_STRUCTURAL_SUBSET_VALID"}
        pin = {
            "schemaId": ICS2_IE3F20["schemaId"], "version": ICS2_IE3F20["schemaVersion"],
            "sha256": ICS2_IE3F20["schemaBundleSha256"],
        }
        self.assertEqual(verify_ics2_ie3f20_structure(payload, pin, "SYNTHETIC-LRN-20"), expected)
        self.assertEqual(verify_ics2_ie3f20_structure(payload.replace("urn:wco:datamodel:eu:ics2:2", "urn:attacker"),
                         pin, "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_ROOT_MISMATCH")
        self.assertEqual(verify_ics2_ie3f20_structure(payload, {**pin, "version": "V3"},
                         "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_RECEIVER_PIN_INVALID")
        self.assertEqual(verify_ics2_ie3f20_structure(payload, pin,
                         "SYNTHETIC-SUBSTITUTED-LRN")["reasonCode"], "ICS2_LRN_BINDING_MISMATCH")
        self.assertEqual(verify_ics2_ie3f20_structure(payload.replace("<SpecificCircumstanceIndicator>F20",
                         "<SpecificCircumstanceIndicator>F21"), pin,
                         "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_REQUIRED_FIELD_INVALID")
        self.assertEqual(verify_ics2_ie3f20_structure(payload.replace("<totalGrossMass>1", "<totalGrossMass>-1", 1),
                         pin, "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_MASS_INVALID")
        self.assertEqual(verify_ics2_ie3f20_structure("<!DOCTYPE x [<!ENTITY x 'boom'>]>" + payload,
                         pin, "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_XML_REJECTED")
        self.assertEqual(verify_ics2_ie3f20_structure(payload + "\ud800", pin,
                         "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_XML_REJECTED")
        self.assertEqual(verify_ics2_ie3f20_structure(" " * 1_048_577, pin,
                         "SYNTHETIC-LRN-20")["reasonCode"], "ICS2_XML_REJECTED")

    def test_independent_ics2_ie3n12_v320_subset_matches_frozen_synthetic_fixture(self):
        fixture_path = ROOT / "fixtures" / "ics2-air-ie3n12-v320.xml"
        payload = fixture_path.read_text(encoding="utf-8")
        vector = load(ROOT / "ics2-air-ie3n12-v320.json")
        self.assertEqual(vector["vectorId"], "ICS2_IE3N12_V3_20_STRUCTURAL_SUBSET")
        self.assertEqual(hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
                         vector["syntheticFixtureSha256"])
        self.assertEqual(vector["schemaPin"], ICS2_IE3N12_V3_PIN)
        expected = {"valid": True, "reasonCode": "ICS2_RESPONSE_V3_20_RULES_VALID"}
        self.assertEqual(vector["expected"], expected)
        for case in vector["conformanceCases"]:
            case_payload = payload
            case_pin = dict(ICS2_IE3N12_V3_PIN)
            expected_functional_reference = "SYNTH-FUNC-N12"
            if case["mutation"] == "pin-version-v2":
                case_pin["version"] = "V2"
            elif case["mutation"] == "expected-reference-substitution":
                expected_functional_reference = "SUBSTITUTED-FUNCTION"
            elif case["mutation"] == "doctype-prefix":
                case_payload = "<!DOCTYPE IE3N12>" + payload
            elif case["mutation"] != "none":
                self.fail(f"unknown frozen cross-language mutation: {case['mutation']}")
            self.assertEqual(verify_ics2_ie3n12_v320_structure(
                case_payload, case_pin, expected_functional_reference), case["expected"]["python"],
                case["caseId"])
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            payload.replace("urn:wco:datamodel:eu:ics2:3", "urn:wco:datamodel:eu:ics2:2"),
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_MESSAGE_MISMATCH")
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            payload.replace("<code>RFI</code>", "<code>BAD</code>"),
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_CODELIST_INVALID")
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            payload.replace("<type>N740</type>", "<type>N74</type>"),
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_V3_20_FIELD_INVALID")
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            payload.replace("<referralRequestReference>SYNTH-REF</referralRequestReference>",
                            "<referralRequestReference>                 </referralRequestReference>"),
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_V3_20_FIELD_INVALID")
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            payload.replace("2026-12-11T00:00:00Z", "2026-02-31T00:00:00Z"),
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_V3_20_FIELD_INVALID")
        self.assertEqual(verify_ics2_ie3n12_v320_structure(
            "<!DOCTYPE IE3N12 [<!ENTITY x SYSTEM 'file:///not-a-real-secret'>]>" + payload,
            ICS2_IE3N12_V3_PIN, "SYNTH-FUNC-N12")["reasonCode"], "ICS2_RESPONSE_PAYLOAD_REJECTED")

    @unittest.skipUnless(os.environ.get("BESA_EMIR_AAR_TEMPLATE_ROOT"),
                         "Provision the official ESMA AAR templates to run independent Python payload conformance")
    def test_independent_python_emir_aar_validator_matches_positive_and_adversarial_contract(self):
        root = Path(os.environ["BESA_EMIR_AAR_TEMPLATE_ROOT"])
        templates = {}
        source_names = {
            "counterpartyInformation": "3163", "activitiesRiskExposures": "3164",
            "operationalConditions": "3165", "representativeness": "3166",
        }
        source_headers = {}
        for key, token in source_names.items():
            matches = [path for path in root.glob("*.csv") if token in path.name]
            self.assertEqual(len(matches), 1, token)
            with matches[0].open(encoding="utf-8-sig", newline="") as source:
                source_headers[key] = next(csv.reader(source, delimiter=";", strict=True))

        def csv_text(rows):
            output = io.StringIO(newline="")
            writer = csv.writer(output, delimiter=";", lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
            writer.writerows(rows)
            return output.getvalue()

        def lei(seed):
            body = f"BESA{seed:014d}"
            remainder = 0
            for char in body:
                expanded = str(ord(char) - 55) if char.isalpha() else char
                for digit in expanded:
                    remainder = (remainder * 10 + int(digit)) % 97
            for check in range(100):
                if (remainder * 100 + check) % 97 == 1:
                    return body + f"{check:02d}"
            self.fail("failed to create synthetic LEI")

        reporting_lei = lei(54)
        templates["counterpartyInformation"] = csv_text([
            source_headers["counterpartyInformation"],
            ["2026-07-31", reporting_lei, "FC", reporting_lei, reporting_lei, reporting_lei, "Y"],
        ])
        risk_header = source_headers["activitiesRiskExposures"]
        templates["activitiesRiskExposures"] = csv_text([risk_header] + [
            [lei(index)] + ["1.00"] * (len(risk_header) - 1) for index in range(1, 4)
        ])
        templates["operationalConditions"] = csv_text([
            source_headers["operationalConditions"], [reporting_lei] + ["Y"] * 8,
        ])
        repr_header = source_headers["representativeness"]
        representativeness_path = next(path for path in root.glob("*.csv") if "3166" in path.name)
        with representativeness_path.open(encoding="utf-8-sig", newline="") as source:
            original_representativeness = list(csv.reader(source, delimiter=";", strict=True))
        templates["representativeness"] = csv_text([repr_header] + [
            row[:3] + ["2025-06-25 - 2026-06-30", "1.00", "1.00"]
            for row in original_representativeness[1:]
        ])
        self.assertEqual(len(original_representativeness) - 1, 46)

        now = datetime(2026, 7, 31, tzinfo=timezone.utc)
        expected = {"entityReference": reporting_lei, "reportingDate": "2026-07-31",
                    "jurisdiction": "EU", "representativenessRequired": True}

        def bundle(files):
            return json.dumps({"files": files}, ensure_ascii=False, separators=(",", ":"))

        payload = bundle(templates)
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now, expected),
                         {"valid": True, "reasonCode": "EMIR_AAR_BUNDLE_VALID",
                          "reportingDate": "2026-07-31", "reportingEntityLei": reporting_lei})
        three_files = {key: value for key, value in templates.items() if key != "representativeness"}
        self.assertTrue(validate_emir_aar_payload(bundle(three_files), EMIR_AAR_PIN, "emir.aar.submit", now,
                                                  {**expected, "representativenessRequired": False})["valid"])

        self.assertEqual(validate_emir_aar_payload(payload, {**EMIR_AAR_PIN, "sha256": "0" * 64},
                         "emir.aar.submit", now, expected)["reasonCode"], "OFFICIAL_SCHEMA_PIN_UNSUPPORTED")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.report.submit", now, expected)["reasonCode"],
                         "OFFICIAL_SCHEMA_ACTION_MISMATCH")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit",
                         datetime(2026, 2, 25, 23, 59, tzinfo=timezone.utc), expected)["reasonCode"],
                         "OFFICIAL_SCHEMA_NOT_EFFECTIVE")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now,
                         {**expected, "entityReference": lei(4)})["reasonCode"],
                         "EMIR_AAR_REPORTING_ENTITY_MISMATCH")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now,
                         {**expected, "reportingDate": "2027-01-31"})["reasonCode"],
                         "EMIR_AAR_REPORTING_DATE_MISMATCH")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now,
                         {**expected, "jurisdiction": "US"})["reasonCode"],
                         "EMIR_AAR_RECEIVER_CONTEXT_INVALID")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now,
                         {key: value for key, value in expected.items() if key != "reportingDate"})["reasonCode"],
                         "EMIR_AAR_RECEIVER_CONTEXT_INVALID")
        self.assertEqual(validate_emir_aar_payload(payload, EMIR_AAR_PIN, "emir.aar.submit", now,
                         {**expected, "representativenessRequired": False})["reasonCode"],
                         "EMIR_AAR_APPLICABILITY_CONFIGURATION_MISMATCH")

        mutated = deepcopy(templates)
        mutated["activitiesRiskExposures"] = mutated["activitiesRiskExposures"].replace("1.00", "-1.00", 1)
        self.assertEqual(validate_emir_aar_payload(bundle(mutated), EMIR_AAR_PIN, "emir.aar.submit", now, expected)["reasonCode"],
                         "EMIR_AAR_RISK_EXPOSURE_INVALID")
        mutated = deepcopy(templates)
        mutated["counterpartyInformation"] = mutated["counterpartyInformation"].replace("2026-07-31", "2026-06-30", 1)
        self.assertEqual(validate_emir_aar_payload(bundle(mutated), EMIR_AAR_PIN, "emir.aar.submit", now, expected)["reasonCode"],
                         "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID")
        mutated = deepcopy(templates)
        mutated["representativeness"] = mutated["representativeness"].replace("0-5Y", "0-6Y", 1)
        self.assertEqual(validate_emir_aar_payload(bundle(mutated), EMIR_AAR_PIN, "emir.aar.submit", now, expected)["reasonCode"],
                         "EMIR_AAR_REPRESENTATIVENESS_INVALID")
        self.assertEqual(validate_emir_aar_payload('{"files":{},"files":{}}', EMIR_AAR_PIN,
                         "emir.aar.submit", now, expected)["reasonCode"], "EMIR_AAR_BUNDLE_INVALID")

    def test_python_parser_matches_every_frozen_javascript_json_boundary_vector(self):
        def parse(source):
            def object_pairs(pairs):
                if len(dict(pairs)) != len(pairs):
                    raise ValueError("DUPLICATE_FIELD")
                return dict(pairs)

            return json.loads(source, object_pairs_hook=object_pairs,
                              parse_float=parse_js_number, parse_int=parse_js_number,
                              parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("NUMBER_UNSUPPORTED")))

        for vector in BOUNDARY["vectors"]:
            with self.subTest(vector=vector["name"]):
                if vector.get("reject"):
                    with self.assertRaises(ValueError):
                        value = parse(vector["input"])
                        canonical_json(value)
                else:
                    self.assertEqual(canonical_json(parse(vector["input"])),
                                     vector["canonical"].encode("utf-8"))

    def test_ecmascript_binary64_canonical_numbers_match_frozen_boundary_vector(self):
        value = json.loads('[1.00,1e1,-0,0.1,5e-324]',
                           parse_float=parse_js_number, parse_int=parse_js_number)
        self.assertEqual(canonical_json(value), b"[1,10,0,0.1,5e-324]")
        self.assertEqual(canonical_json([1e-6, 1e-7, 1e20, 1e21, -0.0]),
                         b"[0.000001,1e-7,100000000000000000000,1e+21,0]")
        self.assertEqual(canonical_json([float.fromhex("0x1.fffffffffffffp+1023"),
                                         float.fromhex("0x0.0000000000001p-1022")]),
                         b"[1.7976931348623157e+308,5e-324]")

        for token in ("9007199254740993", "1.0000000000000001", "1e309", "1e-999"):
            with self.assertRaises(ValueError):
                parse_js_number(token)

    def test_canonical_key_order_matches_javascript_utf16_order(self):
        self.assertEqual(canonical_json({"\ue000": 1, "\U00010000": 2}),
                         '{"\U00010000":2,"\ue000":1}'.encode("utf-8"))
        self.assertEqual(canonical_json({"4294967295": 3, "01": 2, "4294967294": 1,
                                         "0": 0, "a": 4}),
                         b'{"0":0,"4294967294":1,"01":2,"4294967295":3,"a":4}')

    def test_signed_multi_control_approval_vector_verifies_offline(self):
        with self.assertRaisesRegex(ValueError, "EXTERNAL_RECEIVER_CONTEXT_REQUIRED"):
            verify_external_bundle(OPENSSL, VECTOR, None)
        self.assertEqual(verify_bundle(OPENSSL, VECTOR), {
            "valid": True,
            "scope": "regulatory-evidence-v2",
            "outcome": "REQUIRE_APPROVAL",
            "authorizedNow": False,
            "historicalAuthorizationVerified": True,
            "submissionEnvelopeStatus": "not-present",
            "officialPayloadSchemaStatus": "not-performed-by-independent-verifier",
            "regulatoryApplicabilityStatus": "not-verified",
            "currentTrustStatus": "not-evaluated",
            "authorityAcceptanceStatus": "not-verified",
            "legalComplianceVerified": False,
            "externalEffectVerified": False,
        })

    def test_external_receiver_context_cannot_be_substituted_by_bundle_contents(self):
        changed = deepcopy(VECTOR)
        changed["expected"]["audience"] = "https://attacker.example"
        with self.assertRaisesRegex(ValueError, "RECEIVER_CONTEXT_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["trustStore"]["keys"][0]["status"] = "revoked"
        with self.assertRaisesRegex(ValueError, "RECEIVER_CONTEXT_MISMATCH"):
            verify_bundle(OPENSSL, changed)

    def test_retired_key_verifies_historical_evidence_only_until_retirement(self):
        historical = deepcopy(VECTOR)
        context = deepcopy(FIXTURE_CONTEXTS[(historical["evidence"]["evidenceId"],
                                             historical["evidence"]["signature"])])
        anchor = next(key for key in context["trustStore"]["keys"]
                      if key["publicKeyId"] == historical["evidence"]["issuerPublicKeyId"])
        anchor["status"] = "retired"
        anchor["retiredAt"] = "2026-12-01T12:01:00.000Z"
        historical["trustStore"] = deepcopy(context["trustStore"])
        self.assertTrue(verify_bundle(OPENSSL, historical, context)["valid"])

        anchor["retiredAt"] = "2026-12-01T11:59:59.999Z"
        historical["trustStore"] = deepcopy(context["trustStore"])
        with self.assertRaisesRegex(ValueError, "UNTRUSTED_SIGNER"):
            verify_bundle(OPENSSL, historical, context)

    def test_independent_verifier_rejects_malformed_action_and_request_shapes(self):
        mutations = []
        changed = deepcopy(VECTOR)
        changed["action"]["unknown"] = "extension"
        changed["request"]["action"]["unknown"] = "extension"
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["action"]["scopes"] = ["deployment:write", "deployment:write"]
        changed["request"]["action"] = deepcopy(changed["action"])
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["action"]["nonce"] = "short"
        changed["request"]["action"] = deepcopy(changed["action"])
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["action"]["artifactVersion"] = 2
        changed["request"]["action"] = deepcopy(changed["action"])
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["request"]["unexpected"] = True
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["request"].pop("requestedAt")
        mutations.append(changed)
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index), self.assertRaisesRegex(
                    ValueError, "PRE_EXECUTION_REQUEST_SCHEMA_INVALID|REQUEST_ACTION_MISMATCH"):
                verify_bundle(OPENSSL, changed)

    def test_signed_policy_evidence_vectors_verify_independently_for_all_frameworks(self):
        expected_frameworks = ["DORA", "PSD2", "EU_AI_ACT", "NIS2_BSIG", "GDPR", "CRA",
                              "CARF_DAC8", "EU_EMIR", "ICS2_AIR", "EUDR", "CPSC", "DAC7",
                              "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS", "NCTS_P6_IE"]
        self.assertEqual(FRAMEWORKS["format"], "besa-regulatory-framework-vectors-v1")
        self.assertEqual([case["expected"]["framework"] for case in FRAMEWORKS["cases"]], expected_frameworks)
        self.assertIn("not authority/delegation validation", FRAMEWORKS["scope"])
        for case in FRAMEWORKS["cases"]:
            with self.subTest(framework=case["expected"]["framework"]):
                self.assertEqual(verify_bundle(OPENSSL, case), {
                    "valid": True,
                    "scope": "regulatory-evidence-v2",
                    "outcome": "REQUIRE_APPROVAL",
                    "authorizedNow": False,
                    "historicalAuthorizationVerified": True,
                    "submissionEnvelopeStatus": "validated" if case["expected"]["framework"] in {
                        item["profileId"] for item in SUBMISSIONS["cases"]} else "not-present",
                    "officialPayloadSchemaStatus": "not-performed-by-independent-verifier",
                    "regulatoryApplicabilityStatus": "not-verified",
                    "currentTrustStatus": "not-evaluated",
                    "authorityAcceptanceStatus": "not-verified",
                    "legalComplianceVerified": False,
                    "externalEffectVerified": False,
                })
                if case["expected"]["framework"] in {item["profileId"] for item in SUBMISSIONS["cases"]}:
                    parameters = case["request"]["parameters"]
                    envelope = parameters["besaRegulatorySubmissionV2"]
                    self.assertTrue(self.valid_submission_envelope(envelope))
                    self.assertNotEqual(envelope["entityReference"], case["action"]["principalId"])
                    self.assertEqual(envelope["entityReference"], case["expected"]["entityReference"])
                    self.assertEqual(envelope["payloadDigest"], digest(
                        "besa:request:v1", parameters["submissionPayload"]))

    def test_privacy_reference_vector_matches_independent_semantics(self):
        self.assertEqual(PRIVACY["format"], "besa-privacy-reference-v2")
        self.assertEqual(PRIVACY["policyDigest"], digest("besa:privacy-reference-policy:v2", PRIVACY["policy"]))
        self.assertTrue(valid_privacy_reference_policy(PRIVACY["policy"]))
        self.assertEqual(len(PRIVACY["cases"]), 12)
        for case in PRIVACY["cases"]:
            with self.subTest(case=case["caseId"]):
                policy = case.get("policy", PRIVACY["policy"])
                action = case.get("action", PRIVACY["action"])
                actual = matches_privacy_reference_policy(case["context"], action, policy,
                    PRIVACY["tenantId"], PRIVACY["controlIds"])
                self.assertEqual(actual, case["expected"])

    def test_receiver_owned_applicability_lifecycle_is_recomputed_independently(self):
        source = deepcopy(FRAMEWORKS["cases"][0])
        policy = source["policy"]
        action = source["action"]
        control_id = policy["profiles"][0]["controlIds"][0]
        evaluation_time = utc("2028-06-01T00:00:00.000Z")
        assessment = {
            "determination": "APPLICABLE",
            "assessedAt": "2028-01-01T00:00:00.000Z",
            "validFrom": "2028-01-01T00:00:00.000Z",
            "validUntil": "2029-01-01T00:00:00.000Z",
            "assessmentReference": "legal-review:synthetic",
            "evidenceReferences": ["scope-evidence:synthetic"],
        }
        for profile in policy["profiles"]:
            profile["applicability"] = deepcopy(assessment)

        applicable = evaluate(action, policy, source["catalog"], evaluation_time)
        self.assertEqual(applicable["controls"][0]["outcome"], "REQUIRE_APPROVAL")

        policy["profiles"][0]["applicability"]["determination"] = "NOT_APPLICABLE"
        not_applicable = evaluate(action, policy, source["catalog"], evaluation_time)
        self.assertEqual(not_applicable["controls"][0]["reasonCode"],
                         "REGULATORY_OPERATOR_DETERMINED_NOT_APPLICABLE")

        policy["profiles"][0]["applicability"]["determination"] = "INDETERMINATE"
        indeterminate = evaluate(action, policy, source["catalog"], evaluation_time)
        self.assertEqual(indeterminate["controls"][0]["reasonCode"],
                         "REGULATORY_APPLICABILITY_UNDETERMINED")

        policy["profiles"][0]["applicability"] = {**assessment, "validUntil": "2028-06-01T00:00:00.000Z"}
        expired = evaluate(action, policy, source["catalog"], evaluation_time)
        self.assertEqual(expired["controls"][0]["reasonCode"],
                         "REGULATORY_APPLICABILITY_OUTSIDE_VALIDITY")

        policy["profiles"][0]["applicability"] = {**assessment, "determination": "NOT_APPLICABLE"}
        policy["profiles"].append({**deepcopy(policy["profiles"][0]), "profileId": "conflicting-profile",
                                    "applicability": assessment})
        conflict = evaluate(action, policy, source["catalog"], evaluation_time)
        self.assertEqual(conflict["controls"][0]["reasonCode"],
                         "REGULATORY_APPLICABILITY_CONTEXT_CONFLICT")

        invalid = deepcopy(source["policy"])
        invalid["profiles"][0]["applicability"] = {**assessment, "unrecognized": True}
        with self.assertRaisesRegex(ValueError, "REGULATORY_APPLICABILITY_SCHEMA_INVALID"):
            evaluate(action, invalid, source["catalog"], evaluation_time)
        invalid["profiles"][0]["applicability"] = {**assessment, "evidenceReferences": []}
        with self.assertRaisesRegex(ValueError, "REGULATORY_APPLICABILITY_SCHEMA_INVALID"):
            evaluate(action, invalid, source["catalog"], evaluation_time)

    def test_eudr_lifecycle_and_entity_category_match_typescript_semantics(self):
        source = next(case for case in FRAMEWORKS["cases"] if case["expected"]["framework"] == "EUDR")
        action = source["action"]
        catalog = source["catalog"]
        cases = [
            ("EUDR-2023-1115-ART4", "large-medium-operator",
             "2026-12-29T23:59:59.999Z", "2026-12-30T00:00:00.000Z"),
            ("EUDR-2023-1115-ART38-3", "other-micro-small-operator",
             "2027-06-29T23:59:59.999Z", "2027-06-30T00:00:00.000Z"),
            ("EUDR-2026-2102-ANNEX-I", "operator-added-annex-i-products",
             "2027-12-29T23:59:59.999Z", "2027-12-30T00:00:00.000Z"),
        ]
        for control_id, category, before, effective in cases:
            policy = deepcopy(source["policy"])
            profile = policy["profiles"][0]
            profile["entityCategory"] = category
            profile["controlIds"] = [control_id]
            policy["rules"] = [{**policy["rules"][0], "controlId": control_id, "outcome": "ALLOW",
                                "approvalRoles": [], "minApprovers": 0}]
            with self.subTest(control=control_id, phase="before"):
                self.assertEqual(evaluate(action, policy, catalog, utc(before))["controls"][0]["reasonCode"],
                                 "REGULATORY_CONTROL_LIFECYCLE_UNKNOWN")
            with self.subTest(control=control_id, phase="effective"):
                self.assertEqual(evaluate(action, policy, catalog, utc(effective))["controls"][0]["reasonCode"],
                                 "REGULATORY_ALLOW")
            profile["entityCategory"] = "unclassified-operator"
            with self.subTest(control=control_id, phase="wrong-category"), \
                    self.assertRaisesRegex(ValueError, "REGULATORY_ENTITY_CATEGORY_MISMATCH"):
                evaluate(action, policy, catalog, utc(effective))

    def test_framework_vectors_reject_policy_and_parameter_substitution(self):
        for original in FRAMEWORKS["cases"]:
            framework = original["expected"]["framework"]
            changed = deepcopy(original)
            changed["policy"]["rules"][0]["outcome"] = "ALLOW"
            with self.subTest(framework=framework, mutation="policy"), \
                    self.assertRaisesRegex(ValueError, "POLICY_EVALUATION_MISMATCH|EVIDENCE_SEMANTICS_MISMATCH"):
                verify_bundle(OPENSSL, changed)

            changed = deepcopy(original)
            first = next(iter(changed["request"]["parameters"]))
            changed["request"]["parameters"][first] = "substituted-value"
            with self.subTest(framework=framework, mutation="parameters"), \
                    self.assertRaisesRegex(ValueError, "ACTION_REQUEST_BINDING_MISMATCH"):
                verify_bundle(OPENSSL, changed)

            if framework in {item["profileId"] for item in SUBMISSIONS["cases"]}:
                changed = deepcopy(original)
                payload = changed["request"]["parameters"]["submissionPayload"]
                if isinstance(payload, dict):
                    payload["syntheticFixture"] = "substituted"
                else:
                    changed["request"]["parameters"]["submissionPayload"] = payload + " "
                with self.subTest(framework=framework, mutation="submission-payload"), \
                        self.assertRaisesRegex(ValueError, "ACTION_REQUEST_BINDING_MISMATCH"):
                    verify_bundle(OPENSSL, changed)

                changed = deepcopy(original)
                changed["request"]["parameters"]["besaRegulatorySubmissionV2"]["attributes"][
                    next(iter(changed["request"]["parameters"]["besaRegulatorySubmissionV2"]["attributes"]))
                ] = "substituted-reference"
                with self.subTest(framework=framework, mutation="submission-envelope"), \
                        self.assertRaisesRegex(ValueError, "ACTION_REQUEST_BINDING_MISMATCH"):
                    verify_bundle(OPENSSL, changed)

                changed = deepcopy(original)
                changed["expected"]["entityReference"] = "entity:untrusted"
                with self.subTest(framework=framework, mutation="receiver-entity-expectation"), \
                        self.assertRaisesRegex(ValueError, "RECEIVER_CONTEXT_MISMATCH"):
                    verify_bundle(OPENSSL, changed)

                if "payloadValidation" in changed["request"]["parameters"]["besaRegulatorySubmissionV2"]:
                    changed = deepcopy(original)
                    changed["expected"]["payloadValidation"] = {
                        **changed["expected"]["payloadValidation"],
                        "pin": {**changed["expected"]["payloadValidation"]["pin"], "sha256": "f" * 64},
                    }
                    with self.subTest(framework=framework, mutation="validator-pin-expectation"), \
                            self.assertRaisesRegex(ValueError, "RECEIVER_CONTEXT_MISMATCH"):
                        verify_bundle(OPENSSL, changed)

    def test_tampered_signature_and_cross_tenant_replay_fail_closed(self):
        changed = deepcopy(VECTOR)
        changed["evidence"]["signature"] = "A" * 88
        with self.assertRaisesRegex(ValueError, "INVALID_SIGNATURE"):
            verify_bundle(OPENSSL, changed, FIXTURE_CONTEXTS[(VECTOR["evidence"]["evidenceId"],
                                                              VECTOR["evidence"]["signature"])])

        changed = deepcopy(VECTOR)
        changed["expected"]["tenantId"] = "tenant:other"
        with self.assertRaisesRegex(ValueError, "RECEIVER_CONTEXT_MISMATCH"):
            verify_bundle(OPENSSL, changed)

    def test_action_request_context_and_constraints_are_bound(self):
        for field in ("requestHash", "contextHash"):
            changed = deepcopy(VECTOR)
            changed["action"][field] = "f" * 64
            changed["request"]["action"][field] = "f" * 64
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ACTION_REQUEST_BINDING_MISMATCH"):
                verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["request"]["parameters"]["commit"] = "substituted-commit"
        with self.assertRaisesRegex(ValueError, "ACTION_REQUEST_BINDING_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["action"]["constraints"]["commit"] = "substituted-commit"
        changed["request"]["action"]["constraints"]["commit"] = "substituted-commit"
        with self.assertRaisesRegex(ValueError, "ACTION_CONSTRAINTS_MISMATCH"):
            verify_bundle(OPENSSL, changed)

    def test_action_policy_catalog_approval_and_expiry_substitution_fail(self):
        changed = deepcopy(VECTOR)
        changed["action"]["resource"] = "environment:other"
        changed["request"]["action"]["resource"] = "environment:other"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING_MISMATCH|POLICY_EVALUATION_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["policy"]["rules"][0]["outcome"] = "ALLOW"
        with self.assertRaisesRegex(ValueError, "POLICY_EVALUATION_MISMATCH|EVIDENCE_SEMANTICS_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["catalog"][0]["technicalMapping"] += " altered"
        with self.assertRaisesRegex(ValueError, "POLICY_EVALUATION_MISMATCH|EVIDENCE_SEMANTICS_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["approvals"][0]["role"] = "other-role"
        with self.assertRaisesRegex(ValueError, "SIGNATURE_INVALID"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["verificationTime"] = "2026-12-01T12:11:00.000Z"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_TIME_INVALID"):
            verify_bundle(OPENSSL, changed)


if __name__ == "__main__":
    unittest.main()
