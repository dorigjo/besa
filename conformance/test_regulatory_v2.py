"""Frozen positive and negative tests for the independent regulatory verifier."""

from copy import deepcopy
import os
from pathlib import Path
import re
import shutil
import unittest
import json

from verify_regulatory_v2 import (canonical_json, digest, evaluate, load, matches_privacy_reference_policy,
                                  parse_js_number, utc, valid_privacy_reference_policy,
                                  valid_regulatory_submission_envelope, verify_bundle)


ROOT = Path(__file__).parent
VECTOR = load(ROOT / "regulatory-v2-approval.json")
FRAMEWORKS = load(ROOT / "regulatory-v2-frameworks.json")
PRIVACY = load(ROOT / "privacy-reference-v2.json")
SUBMISSIONS = load(ROOT / "regulatory-submissions-v2.json")
BOUNDARY = json.loads((ROOT / "json-boundary-v1.json").read_text(encoding="utf-8"))
OPENSSL = os.environ.get("BESA_OPENSSL") or shutil.which("openssl") or str(
    Path("C:/Program Files/Git/usr/bin/openssl.exe"))


class TestRegulatoryEvidenceV2(unittest.TestCase):
    @staticmethod
    def valid_submission_envelope(value):
        cases = {item["profileId"]: item for item in SUBMISSIONS["cases"]}
        keys = {"version", "profileId", "schemaVersion", "actionType", "entityReference", "destination",
                "reportingPeriod", "payloadDigest", "authorizationReference", "evidenceReferences", "attributes"}
        if not isinstance(value, dict) or set(value) != keys or value.get("version") != 2:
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
                isinstance(item, str) and ident.fullmatch(item) for item in attrs.values()):
            return False
        if attrs[profile_case["entityAttribute"]] != value["entityReference"]:
            return False
        if "reportingPeriod" in required_attributes and (
                not isinstance(period, str) or attrs["reportingPeriod"] != period):
            return False
        for key, format_name in profile_case.get("attributeFormats", {}).items():
            candidate = attrs[key]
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
        return valid_regulatory_submission_envelope(value)

    def test_domain_envelope_positive_negative_vectors_match_independent_python_parser(self):
        for case in SUBMISSIONS["cases"]:
            value = {
                "version": 2,
                "profileId": case["profileId"],
                "schemaVersion": "v1",
                "actionType": "report.submit",
                "entityReference": "entity:synthetic",
                "destination": "authority:synthetic",
                "reportingPeriod": "2026" if "reportingPeriod" in case["requiredAttributes"] else None,
                "payloadDigest": "a" * 64,
                "authorizationReference": "authorization:synthetic",
                "evidenceReferences": ["evidence:synthetic"],
                "attributes": {key: ("entity:synthetic" if key == case["entityAttribute"] else
                                      "2026" if key == "reportingPeriod" else
                                      "a" * 64 if case.get("attributeFormats", {}).get(key) == "sha256" else
                                      "DE" if case.get("attributeFormats", {}).get(key) == "iso3166-alpha2" else
                                      "2026-10-10T12:00:00.000Z" if case.get("attributeFormats", {}).get(key) == "utc-iso8601" else
                                      "reference:" + key)
                               for index, key in enumerate(case["requiredAttributes"])},
            }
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
                changed["attributes"][key] = "not-a-valid-format"
                mutations.append(changed)
            for index, changed in enumerate(mutations):
                with self.subTest(profile=case["profileId"], negative=index):
                    self.assertFalse(self.valid_submission_envelope(changed))
                    self.assertFalse(valid_regulatory_submission_envelope(changed))
        self.assertFalse(valid_regulatory_submission_envelope({"profileId": []}))

    def test_new_domain_envelope_registry_is_frozen_for_independent_implementations(self):
        expected = ["CRA", "CARF_DAC8", "EU_EMIR", "ICS2_AIR", "EUDR", "CPSC",
                    "DAC7", "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS"]
        self.assertEqual(SUBMISSIONS["format"], "besa-regulatory-submission-envelope-v2")
        self.assertEqual([case["profileId"] for case in SUBMISSIONS["cases"]], expected)
        self.assertEqual(len(set(expected)), 10)
        self.assertEqual(len(SUBMISSIONS["negativeCases"]), 13)
        for case in SUBMISSIONS["cases"]:
            with self.subTest(profile=case["profileId"]):
                self.assertTrue(all(isinstance(name, str) and name.isidentifier()
                                    for name in case["requiredAttributes"]))
                self.assertEqual(len(set(case["requiredAttributes"])), len(case["requiredAttributes"]))
                optional = case.get("optionalAttributes", [])
                self.assertTrue(all(isinstance(name, str) and name.isidentifier() for name in optional))
                self.assertEqual(len(set(optional)), len(optional))
                self.assertTrue(set(optional).isdisjoint(case["requiredAttributes"]))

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
        self.assertEqual(verify_bundle(OPENSSL, VECTOR), {
            "valid": True,
            "scope": "regulatory-evidence-v2",
            "outcome": "REQUIRE_APPROVAL",
            "authorizedNow": False,
            "legalComplianceVerified": False,
            "externalEffectVerified": False,
        })

    def test_signed_policy_evidence_vectors_verify_independently_for_all_frameworks(self):
        expected_frameworks = ["DORA", "PSD2", "EU_AI_ACT", "NIS2_BSIG", "GDPR", "CRA",
                              "CARF_DAC8", "EU_EMIR", "ICS2_AIR", "EUDR", "CPSC", "DAC7",
                              "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS"]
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
                changed["request"]["parameters"]["submissionPayload"]["syntheticFixture"] = "substituted"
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
                        self.assertRaisesRegex(ValueError, "REGULATORY_SUBMISSION_BINDING_MISMATCH"):
                    verify_bundle(OPENSSL, changed)

    def test_tampered_signature_and_cross_tenant_replay_fail_closed(self):
        changed = deepcopy(VECTOR)
        changed["evidence"]["signature"] = "A" * 88
        with self.assertRaisesRegex(ValueError, "INVALID_SIGNATURE"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["expected"]["tenantId"] = "tenant:other"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING_MISMATCH"):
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
