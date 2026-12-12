"""Synthetic, independently implemented adversarial FF-ICE intent checks."""

from copy import deepcopy
import hashlib
import unittest

from verify_ffice_filed_plan import FIXM_TREE_SHA256, verify_ffice_filed_plan
from verify_regulatory_v2 import digest


PROFILE = {"profileId": "urn:operator.test:profiles/ffice-filed-plan", "profileVersion": "1.0.0",
           "actionType": "ffice.flightplan.submit", "payloadSchema": {"schemaId": "FIXM-FFICE-FiledFlightPlan",
           "version": "4.3.0", "sha256": FIXM_TREE_SHA256}}
PAYLOAD = {"version": 1, "messageType": "FILED_FLIGHT_PLAN",
           "flightId": "123e4567-e89b-42d3-a456-426614174000", "operatorReference": "operator:synthetic",
           "messageIdentifier": "message:synthetic-01", "xmlPayload": "<synthetic/>", "xmlPayloadSha256": ""}
PAYLOAD["xmlPayloadSha256"] = hashlib.sha256(PAYLOAD["xmlPayload"].encode()).hexdigest()
RECEIVER = {"tenantId": "tenant:synthetic", "entityReference": "operator:synthetic", "destination": "receiver:ffice",
            "jurisdiction": "GLOBAL", "profileDigest": "a" * 64, "receiverConfigDigest": "b" * 64,
            "filingAuthorityIssuerId": "issuer:ffice", "payloadDigest": digest("besa:request:v1", PAYLOAD)}
ATTRS = {"flightId": PAYLOAD["flightId"], "operatorReference": PAYLOAD["operatorReference"],
         "messageIdentifier": PAYLOAD["messageIdentifier"], "messageType": PAYLOAD["messageType"]}
INTENT = {"version": 2, "profileId": PROFILE["profileId"], "profileVersion": PROFILE["profileVersion"],
          "actionType": PROFILE["actionType"], "entityReference": PAYLOAD["operatorReference"],
          "jurisdiction": "GLOBAL", "destination": RECEIVER["destination"],
          "profileDigest": RECEIVER["profileDigest"], "receiverConfigDigest": RECEIVER["receiverConfigDigest"],
          "payloadDigest": RECEIVER["payloadDigest"], "attributes": ATTRS}
REQUEST = {"audience": RECEIVER["destination"], "context": {"tenantId": RECEIVER["tenantId"]},
           "action": {"tool": "ffice.flightplan", "operation": "submit",
                      "resource": "flight-plan:" + PAYLOAD["flightId"]}}
EVIDENCE = [{"kind": "ffice-filing-authority", "issuerId": RECEIVER["filingAuthorityIssuerId"],
             "reference": "authority:synthetic-01", "digest": "c" * 64}]


class TestFficeFiledPlan(unittest.TestCase):
    def test_pinned_intent_positive_keeps_external_results_unverified(self):
        self.assertEqual(verify_ffice_filed_plan(PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, EVIDENCE),
                         {"valid": True, "officialSchemaValidated": False,
                          "authorityAcceptanceVerified": False, "flightClearanceVerified": False})

    def test_profile_payload_receiver_and_evidence_substitution_reject(self):
        cases = []
        item = deepcopy(PROFILE); item["payloadSchema"]["version"] = "4.2.0"; cases.append((item, PAYLOAD, INTENT, REQUEST, RECEIVER, EVIDENCE))
        item = deepcopy(PAYLOAD); item["flightId"] = "123e4567-e89b-42d3-a456-426614174001"; cases.append((PROFILE, item, INTENT, REQUEST, RECEIVER, EVIDENCE))
        item = deepcopy(PAYLOAD); item["xmlPayload"] = "<mutated/>"; cases.append((PROFILE, item, INTENT, REQUEST, RECEIVER, EVIDENCE))
        item = deepcopy(REQUEST); item["action"]["resource"] = "flight-plan:other"; cases.append((PROFILE, PAYLOAD, INTENT, item, RECEIVER, EVIDENCE))
        item = deepcopy(RECEIVER); item["entityReference"] = "operator:other"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, item, EVIDENCE))
        item = deepcopy(RECEIVER); item["tenantId"] = "tenant:other"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, item, EVIDENCE))
        item = deepcopy(EVIDENCE); item[0]["issuerId"] = "issuer:untrusted"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, item))
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                verify_ffice_filed_plan(*case)

    def test_request_digest_is_recomputed_not_receiver_echoed(self):
        receiver = deepcopy(RECEIVER)
        receiver["payloadDigest"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "FFICE_INTENT_BINDING_INVALID"):
            verify_ffice_filed_plan(PROFILE, PAYLOAD, INTENT, REQUEST, receiver, EVIDENCE)

    def test_unsafe_oversized_and_malformed_xml_reject(self):
        for xml in ('<!DOCTYPE x><x/>', "<x>\ud800</x>", "x" * (1_048_577)):
            payload = deepcopy(PAYLOAD)
            payload["xmlPayload"] = xml
            try:
                payload["xmlPayloadSha256"] = hashlib.sha256(xml.encode("utf-8", errors="strict")).hexdigest()
            except UnicodeError:
                payload["xmlPayloadSha256"] = "0" * 64
            with self.subTest(size=len(xml)), self.assertRaises(ValueError):
                verify_ffice_filed_plan(PROFILE, payload, INTENT, REQUEST, RECEIVER, EVIDENCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
