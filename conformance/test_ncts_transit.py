"""Independent, synthetic adversarial tests for the NCTS BESA intent contract."""

from copy import deepcopy
from datetime import datetime
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
from verify_ncts_transit import verify_ncts_submission, verify_ncts_lifecycle
from verify_regulatory_v2 import digest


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
         "reference": "GRN:TEST-001", "digest": "a" * 64},
        {"kind": "transit-filing-authority", "issuerId": "issuer:filing-authority-test",
         "reference": "EORI:TEST-AGENT", "digest": "b" * 64},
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
        candidate["evidence"][0]["reference"] = "GRN:OTHER"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["evidence"][1]["reference"] = "EORI:OTHER-AGENT"
        mutations.append(candidate)
        candidate = deepcopy(VECTOR)
        candidate["payload"]["unexpected"] = True
        mutations.append(candidate)
        for candidate in mutations:
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                verify_ncts_submission(candidate["payload"], candidate["attributes"], candidate["evidence"],
                                       candidate["request"], candidate["receiver"])

    def lifecycle_vector(self, action):
        now = datetime(2026, 12, 13, 12, 0, 0)
        message_type, operation = (("IE013", "amend") if action == "amend" else ("IE014", "invalidate"))
        action_type = "ncts.transit." + operation
        state = {"version": 1, "mrn": "MRN:TEST-001", "holderReference": "EORI:TEST-HOLDER",
                 "departureOfficeReference": "IE123456", "status": "ACCEPTED_NOT_RELEASED", "controlNotified": False,
                 "observedAt": "2026-12-13T11:59:30.000Z", "declarationDigest": "d" * 64}
        mutation = {"changedData": {"grossMass": 120}} if action == "amend" else {"reasonReference": "reason:test"}
        mutation_digest = digest("besa:request:v1", mutation)
        payload = {"version": 1, "messageType": message_type, "phase": "NCTS-P6", "mrn": state["mrn"],
                   "holderReference": state["holderReference"], "departureOfficeReference": state["departureOfficeReference"],
                   "declarationDigest": state["declarationDigest"], "mutationPayload": mutation,
                   "mutationPayloadDigest": mutation_digest, "stateAttestation": state}
        state_digest = digest("besa:request:v1", state)
        authorization_digest = digest("besa:request:v1", {"actionType": action_type, "mrn": state["mrn"],
            "holderReference": state["holderReference"], "declarationDigest": state["declarationDigest"],
            "mutationPayloadDigest": mutation_digest})
        attributes = {"messageType": message_type, "mrn": state["mrn"], "holderReference": state["holderReference"],
                      "departureOfficeReference": state["departureOfficeReference"], "declarationDigest": state["declarationDigest"],
                      "mutationPayloadDigest": mutation_digest, "observedAt": state["observedAt"],
                      "stateAttestationDigest": state_digest}
        evidence = [{"kind": "transit-active-declaration-state", "issuerId": "issuer:state", "reference": state["mrn"],
                    "digest": state_digest},
                    {"kind": "transit-lifecycle-authority", "issuerId": "issuer:filing", "reference": state["mrn"],
                     "digest": authorization_digest}]
        request = {"audience": "receiver:ncts", "context": {"tenantId": "tenant:ncts"},
                   "action": {"tool": "ncts.transit", "operation": operation,
                              "resource": "transit-declaration:" + state["mrn"]}}
        receiver = {"tenantId": "tenant:ncts", "entityReference": state["holderReference"],
                    "audience": "receiver:ncts", "jurisdiction": "IE", "stateIssuerId": "issuer:state",
                    "filingAuthorityIssuerId": "issuer:filing"}
        return payload, attributes, evidence, request, receiver, now

    def test_p6_amendment_and_invalidation_require_fresh_trusted_state(self):
        for action in ("amend", "invalidate"):
            vector = self.lifecycle_vector(action)
            self.assertTrue(verify_ncts_lifecycle(*vector)["valid"], action)
            payload, attributes, evidence, request, receiver, now = vector

            stale = deepcopy(vector)
            stale[0]["stateAttestation"]["observedAt"] = "2026-12-13T11:58:59.999Z"
            stale_state_digest = digest("besa:request:v1", stale[0]["stateAttestation"])
            stale[1]["observedAt"] = stale[0]["stateAttestation"]["observedAt"]
            stale[1]["stateAttestationDigest"] = stale_state_digest
            stale[2][0]["digest"] = stale_state_digest
            self.assertRaises(ValueError, verify_ncts_lifecycle, *stale)

            controlled = deepcopy(vector)
            controlled[0]["stateAttestation"]["controlNotified"] = True
            self.assertRaises(ValueError, verify_ncts_lifecycle, *controlled)

            transplanted = deepcopy(vector)
            transplanted[0]["mrn"] = "MRN:OTHER"
            self.assertRaises(ValueError, verify_ncts_lifecycle, *transplanted)

            altered = deepcopy(vector)
            altered[0]["mutationPayload"]["mutated"] = True
            self.assertRaises(ValueError, verify_ncts_lifecycle, *altered)

            wrong_tenant = deepcopy(vector)
            wrong_tenant[4]["tenantId"] = "tenant:other"
            self.assertRaises(ValueError, verify_ncts_lifecycle, *wrong_tenant)


if __name__ == "__main__":
    unittest.main()
