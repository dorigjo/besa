"""Independent synthetic acceptance and mutation tests for the DSA local profile."""

from copy import deepcopy
import hashlib
import unittest

from conformance.verify_dsa_statement_reasons import verify_dsa_statement, verify_dsa_transparency_statement

TEXT = "Synthetic explanation for testing."
VECTOR = {
    "payload": {"version": 1, "platformReference": "platform:synthetic",
        "decisionReference": "decision:synthetic-01", "affectedContentReference": "content:pseudonymous-01",
        "restriction": "content-removal", "contentStatus": "terms-of-service", "factsAndCircumstances": TEXT,
        "basisReference": "terms:section-4", "automatedMeansUsed": False, "territorialScope": ["DE"],
        "duration": None, "redressChannels": ["internal-complaint", "judicial-redress"]},
    "attributes": {"platformReference": "platform:synthetic", "decisionReference": "decision:synthetic-01",
        "affectedContentReference": "content:pseudonymous-01",
        "reasonDigest": hashlib.sha256(TEXT.encode("utf-8")).hexdigest()},
    "evidence": [
        {"kind": "platform-submission-authority", "issuerId": "issuer:platform-authority-test",
         "reference": "platform:synthetic", "digest": "a" * 64},
        {"kind": "moderation-decision-reference", "issuerId": "issuer:decision-record-test",
         "reference": "decision:synthetic-01", "digest": "b" * 64},
    ],
    "request": {"audience": "receiver:dsa-test", "context": {"tenantId": "tenant:platform-test"},
        "action": {"tool": "dsa.statement-reasons", "operation": "submit",
                   "resource": "moderation-decision:decision:synthetic-01"}},
    "receiver": {"tenantId": "tenant:platform-test", "entityReference": "platform:synthetic",
        "audience": "receiver:dsa-test", "jurisdiction": "EU",
        "platformIssuerId": "issuer:platform-authority-test", "decisionIssuerId": "issuer:decision-record-test"},
}
API_STATEMENT = {
    "decision_visibility": ["DECISION_VISIBILITY_CONTENT_REMOVED"],
    "decision_ground": "DECISION_GROUND_INCOMPATIBLE_CONTENT",
    "content_type": ["CONTENT_TYPE_TEXT"], "category": "STATEMENT_CATEGORY_OTHER_VIOLATION_TC",
    "incompatible_content_ground": "terms:section-4",
    "incompatible_content_explanation": "Synthetic explanation for testing.",
    "territorial_scope": ["DE"], "content_date": "2025-01-02", "application_date": "2025-01-03",
    "decision_facts": "Synthetic facts for testing.", "source_type": "SOURCE_VOLUNTARY",
    "automated_detection": "No", "automated_decision": "AUTOMATED_DECISION_NOT_AUTOMATED",
    "puid": "synthetic_0001",
}

class TestDsaStatementReasons(unittest.TestCase):
    def test_commission_documented_api_payload_contract(self):
        result = verify_dsa_transparency_statement(API_STATEMENT)
        self.assertEqual(result, {"valid": True, "documentedContractValidated": True, "officialJsonSchema": False,
                                  "personalDataReviewed": False, "puidUniquenessChecked": False,
                                  "authorityAcceptanceVerified": False})

    def test_commission_api_contract_accepts_optional_other_ground_fields(self):
        candidate = deepcopy(API_STATEMENT)
        candidate["illegal_content_legal_ground"] = "Synthetic legal reference."
        candidate["illegal_content_explanation"] = "Synthetic separate legal explanation."
        self.assertTrue(verify_dsa_transparency_statement(candidate)["valid"])
        candidate["illegal_content_legal_ground"] = ""
        with self.assertRaises(ValueError):
            verify_dsa_transparency_statement(candidate)

    def test_commission_api_contract_rejects_mutations(self):
        mutations = []
        candidate = deepcopy(API_STATEMENT)
        candidate["puid"] = "has spaces"
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["territorial_scope"] = ["US"]
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["application_date"] = "2025-02-30"
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["unknown_policy_override"] = True
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["incompatible_content_explanation"] = ""
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["decision_visibility"] = ["UNSUPPORTED_ENUM"]
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["category"] = []
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["automated_decision"] = []
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["content_language"] = "ZZ"
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["content_id"] = {"EAN-13": "01234567890AB"}
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["content_id"] = {"EAN-13": "٠١٢٣٤٥٦٧٨٩٠١٢"}
        mutations.append(candidate)
        candidate = deepcopy(API_STATEMENT)
        candidate["end_date_visibility_restriction"] = "2025-01-02"
        mutations.append(candidate)
        for candidate in mutations:
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                verify_dsa_transparency_statement(candidate)

    def test_commission_documented_ean_example_uses_thirteen_digit_shape(self):
        candidate = deepcopy(API_STATEMENT)
        candidate["content_id"] = {"EAN-13": "0123456789123"}
        result = verify_dsa_transparency_statement(candidate)
        self.assertTrue(result["valid"])

    def test_synthetic_statement_shape_is_valid_without_external_claims(self):
        result = verify_dsa_statement(VECTOR["payload"], VECTOR["attributes"], VECTOR["evidence"],
                                      VECTOR["request"], VECTOR["receiver"])
        self.assertEqual(result, {"valid": True, "officialSchemaValidated": False,
                                  "authorityDeliveryVerified": False, "legalAdequacyVerified": False})

    def test_mutated_decision_reason_trust_and_receiver_fail_closed(self):
        mutations = []
        candidate = deepcopy(VECTOR)
        candidate["payload"]["automatedMeansUsed"] = "false"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["factsAndCircumstances"] = "substituted"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["redressChannels"] = ["unknown-channel"]
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["request"]["action"]["resource"] = "moderation-decision:other"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["decisionReference"] += "\n"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["receiver"]["entityReference"] = "platform:other"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["evidence"][0]["issuerId"] = "issuer:untrusted"
        mutations.append(candidate)
        for candidate in mutations:
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                verify_dsa_statement(candidate["payload"], candidate["attributes"], candidate["evidence"],
                                     candidate["request"], candidate["receiver"])

    def test_decision_evidence_must_name_the_exact_decision(self):
        candidate = deepcopy(VECTOR)
        candidate["evidence"][1]["reference"] = "decision:other"
        with self.assertRaises(ValueError):
            verify_dsa_statement(candidate["payload"], candidate["attributes"], candidate["evidence"],
                                 candidate["request"], candidate["receiver"])

    def test_platform_authority_evidence_must_name_the_exact_platform(self):
        candidate = deepcopy(VECTOR)
        candidate["evidence"][0]["reference"] = "platform:other"
        with self.assertRaises(ValueError):
            verify_dsa_statement(candidate["payload"], candidate["attributes"], candidate["evidence"],
                                 candidate["request"], candidate["receiver"])

if __name__ == "__main__":
    unittest.main()
