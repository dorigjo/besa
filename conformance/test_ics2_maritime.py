"""Synthetic, independently implemented adversarial tests for ICS2 maritime intent."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from verify_ics2_maritime import verify_ics2_maritime

VECTOR = {
    "payload": {"version": 1, "transportMode": "maritime", "filingMode": "partial", "filingLevel": "house",
        "ensReference": "ens:test-01", "transportContractReference": "contract:test-01",
        "consignmentReference": "consignment:test-01", "carrierEori": "DE123456789012345",
        "filerEori": "DE987654321098765", "nextFilerEori": "FR123456789012345",
        "declarationPayload": {"synthetic": True},
        "declarationPayloadDigest": "9e5fe3f72e8f74d0a8eebc702f41f8da9c9b51ab601b025bc8a7ae11a2b3c2b9"},
    "attributes": {"ensReference": "ens:test-01", "transportContractReference": "contract:test-01",
        "consignmentReference": "consignment:test-01", "carrierEori": "DE123456789012345",
        "filerEori": "DE987654321098765", "filingMode": "partial", "filingLevel": "house",
        "nextFilerEori": "FR123456789012345"},
    "evidence": [{"kind": "ens-filing-authority", "issuerId": "issuer:filing-test",
        "reference": "DE987654321098765", "digest": "a" * 64},
        {"kind": "multiple-filing-arrangement", "issuerId": "issuer:arrangement-test",
         "reference": "contract:test-01", "digest": "b" * 64}],
    "request": {"audience": "receiver:ics2-test", "context": {"tenantId": "tenant:ics2-test"},
        "action": {"tool": "ics2.maritime.ens", "operation": "submit", "resource": "ens:ens:test-01"}},
    "receiver": {"entityReference": "DE987654321098765", "jurisdiction": "EU",
        "audience": "receiver:ics2-test", "tenantId": "tenant:ics2-test",
        "filingAuthorityIssuerId": "issuer:filing-test", "arrangementIssuerId": "issuer:arrangement-test"}}


class TestIcs2Maritime(unittest.TestCase):
    def test_synthetic_partial_filing_is_valid_without_external_claim(self):
        from conformance.verify_regulatory_v2 import digest
        vector = deepcopy(VECTOR)
        vector["payload"]["declarationPayloadDigest"] = digest("besa:request:v1", vector["payload"]["declarationPayload"])
        self.assertEqual(verify_ics2_maritime(vector["payload"], vector["attributes"], vector["evidence"],
            vector["request"], vector["receiver"]), {"valid": True, "officialSchemaValidated": False,
            "customsAcceptanceVerified": False, "legalApplicabilityVerified": False})

    def test_substitution_and_missing_prerequisites_reject(self):
        from conformance.verify_regulatory_v2 import digest
        base = deepcopy(VECTOR)
        base["payload"]["declarationPayloadDigest"] = digest("besa:request:v1", base["payload"]["declarationPayload"])
        mutations = []
        candidate = deepcopy(base); candidate["payload"]["filingMode"] = "single"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["payload"]["filerEori"] = "DE000000000000000"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["payload"]["declarationPayload"]["synthetic"] = False; mutations.append(candidate)
        candidate = deepcopy(base); candidate["request"]["action"]["resource"] = "ens:other"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["receiver"]["tenantId"] = "tenant:other"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["evidence"].pop(); mutations.append(candidate)
        candidate = deepcopy(base); candidate["evidence"][1]["issuerId"] = "issuer:untrusted"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["evidence"][0]["reference"] = "DE000000000000000"; mutations.append(candidate)
        candidate = deepcopy(base); candidate["evidence"][1]["reference"] = "contract:other"; mutations.append(candidate)
        for item in mutations:
            with self.subTest(item=item), self.assertRaises(ValueError):
                verify_ics2_maritime(item["payload"], item["attributes"], item["evidence"], item["request"], item["receiver"])


if __name__ == "__main__":
    unittest.main()
