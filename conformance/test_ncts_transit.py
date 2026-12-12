"""Independent, synthetic adversarial tests for the NCTS BESA intent contract."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
from verify_ncts_transit import verify_ncts_submission


VECTOR = {
    "payload": {
        "messageType": "IE015", "phase": "NCTS-P5", "procedureCode": "T1",
        "declarationReference": "DECLARATION:TEST-001", "holderReference": "EORI:TEST-HOLDER",
        "declarantReference": "EORI:TEST-AGENT", "departureOfficeReference": "DE123456",
        "destinationOfficeReference": "FR123456", "guaranteeReference": "GRN:TEST-001",
        "declarationPayload": {"synthetic": True, "goodsItemCount": 1},
        "declarationPayloadDigest": "29a93d8ef60af506736d06f9aa9d15861dc72a22fd89a45bbb1bea92d7ceaa13",
    },
    "attributes": {
        "declarationReference": "DECLARATION:TEST-001", "procedureCode": "T1",
        "holderReference": "EORI:TEST-HOLDER", "declarantReference": "EORI:TEST-AGENT",
        "departureOfficeReference": "DE123456", "destinationOfficeReference": "FR123456",
        "guaranteeReference": "GRN:TEST-001",
    },
    "evidence": [
        {"kind": "transit-guarantee-coverage", "issuerId": "issuer:guarantee-test",
         "reference": "guarantee:synthetic-01", "digest": "a" * 64},
        {"kind": "transit-filing-authority", "issuerId": "issuer:filing-authority-test",
         "reference": "delegation:synthetic-01", "digest": "b" * 64},
    ],
    "request": {"audience": "receiver:ncts-test", "context": {"tenantId": "tenant:transit-test"},
        "action": {"tool": "ncts.transit", "operation": "submit",
                   "resource": "transit-declaration:DECLARATION:TEST-001"}},
    "receiver": {"tenantId": "tenant:transit-test", "entityReference": "EORI:TEST-HOLDER",
        "audience": "receiver:ncts-test", "jurisdiction": "EU",
        "guaranteeIssuerId": "issuer:guarantee-test", "filingAuthorityIssuerId": "issuer:filing-authority-test"},
}


class TestNctsTransit(unittest.TestCase):
    def test_synthetic_vector_is_valid_but_makes_no_external_claim(self):
        result = verify_ncts_submission(VECTOR["payload"], VECTOR["attributes"], VECTOR["evidence"],
                                        VECTOR["request"], VECTOR["receiver"])
        self.assertEqual(result, {"valid": True, "officialSchemaValidated": False,
                                  "authorityAcceptanceVerified": False, "legalApplicabilityVerified": False})

    def test_adversarial_mutations_fail_closed(self):
        mutations = []
        candidate = deepcopy(VECTOR)
        candidate["payload"]["phase"] = "NCTS-P7"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["procedureCode"] = "T3"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["departureOfficeReference"] = "bad"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["declarationReference"] += "\n"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["declarationPayload"]["goodsItemCount"] = 2
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["attributes"]["declarantReference"] = "EORI:OTHER"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["request"]["action"]["resource"] = "transit-declaration:OTHER"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["request"]["audience"] = "receiver:other"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["receiver"]["tenantId"] = "tenant:other"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["receiver"]["entityReference"] = "EORI:OTHER"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["evidence"][0]["issuerId"] = "issuer:untrusted"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["unexpected"] = True
        mutations.append(candidate)
        for candidate in mutations:
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                verify_ncts_submission(candidate["payload"], candidate["attributes"], candidate["evidence"],
                                       candidate["request"], candidate["receiver"])


if __name__ == "__main__":
    unittest.main()
