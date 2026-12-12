"""Independent synthetic acceptance and mutation tests for the DSA local profile."""

from copy import deepcopy
import hashlib
import unittest

from conformance.verify_dsa_statement_reasons import verify_dsa_statement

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
         "reference": "authority:synthetic-01", "digest": "a" * 64},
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

class TestDsaStatementReasons(unittest.TestCase):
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

if __name__ == "__main__":
    unittest.main()
