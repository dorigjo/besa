"""Synthetic, independently implemented adversarial FF-ICE intent checks."""

from copy import deepcopy
import hashlib
import unittest

from verify_ffice_filed_plan import FIXM_TREE_SHA256, verify_ffice_filed_plan, verify_ffice_lifecycle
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
             "reference": PAYLOAD["operatorReference"], "digest": "c" * 64}]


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
        item = deepcopy(EVIDENCE); item[0]["reference"] = "operator:other"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, item))
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                verify_ffice_filed_plan(*case)


class TestFficeLifecycle(unittest.TestCase):
    def candidate(self, message_type):
        update = message_type == "FLIGHT_PLAN_UPDATE"
        action_type = "ffice.flightplan.update" if update else "ffice.flightplan.cancel"
        schema_id = "FIXM-FFICE-FlightPlanUpdate" if update else "FIXM-FFICE-FlightCancellation"
        profile = {"profileId": "urn:operator.test:profiles/ffice-lifecycle", "profileVersion": "1.0.0",
                   "actionType": action_type, "payloadSchema": {"schemaId": schema_id, "version": "4.3.0",
                                                                      "sha256": FIXM_TREE_SHA256}}
        xml = f"<synthetic>{message_type}</synthetic>"
        payload = {"version": 1, "messageType": message_type,
                   "flightId": "123e4567-e89b-42d3-a456-426614174000", "operatorReference": "operator:synthetic",
                   "messageIdentifier": "message:new", "activePlanMessageIdentifier": "message:current",
                   "activePlanVersion": 4, "xmlPayload": xml, "xmlPayloadSha256": hashlib.sha256(xml.encode()).hexdigest()}
        if update:
            payload["operatorFlightPlanVersion"] = 5
        receiver = {"tenantId": "tenant:synthetic", "entityReference": payload["operatorReference"],
                    "destination": "receiver:ffice", "jurisdiction": "GLOBAL", "profileDigest": "a" * 64,
                    "receiverConfigDigest": "b" * 64, "filingAuthorityIssuerId": "issuer:ffice",
                    "activePlanIssuerId": "issuer:plan", "payloadDigest": digest("besa:request:v1", payload)}
        attrs = {key: payload[key] for key in ("flightId", "operatorReference", "messageIdentifier",
                                                 "activePlanMessageIdentifier", "messageType")}
        attrs["activePlanVersion"] = str(payload["activePlanVersion"])
        if update:
            attrs["operatorFlightPlanVersion"] = str(payload["operatorFlightPlanVersion"])
        intent = {"version": 2, "profileId": profile["profileId"], "profileVersion": profile["profileVersion"],
                  "actionType": action_type, "entityReference": payload["operatorReference"], "jurisdiction": "GLOBAL",
                  "destination": receiver["destination"], "profileDigest": receiver["profileDigest"],
                  "receiverConfigDigest": receiver["receiverConfigDigest"], "payloadDigest": receiver["payloadDigest"],
                  "attributes": attrs}
        request = {"audience": receiver["destination"], "context": {"tenantId": receiver["tenantId"]},
                   "action": {"tool": "ffice.flightplan", "operation": "update" if update else "cancel",
                              "resource": "flight-plan:" + payload["flightId"]}}
        evidence = [{"kind": "ffice-filing-authority", "issuerId": "issuer:ffice", "reference": payload["operatorReference"],
                     "digest": "c" * 64},
                    {"kind": "ffice-active-plan", "issuerId": "issuer:plan", "reference": "message:current",
                     "digest": "d" * 64}]
        return profile, payload, intent, request, receiver, evidence, message_type

    def test_update_and_cancellation_accept_exact_receiver_bound_envelopes(self):
        for message_type in ("FLIGHT_PLAN_UPDATE", "FLIGHT_CANCELLATION"):
            with self.subTest(message_type=message_type):
                candidate = self.candidate(message_type)
                self.assertEqual(verify_ffice_lifecycle(*candidate), {
                    "valid": True, "officialSchemaValidated": False,
                    "authorityAcceptanceVerified": False, "flightClearanceVerified": False})

    def test_lifecycle_rejects_mutation_and_trust_substitution(self):
        for message_type in ("FLIGHT_PLAN_UPDATE", "FLIGHT_CANCELLATION"):
            base = self.candidate(message_type)
            mutations = []
            item = deepcopy(base); item[1]["activePlanMessageIdentifier"] = "message:other"; mutations.append(item)
            item = deepcopy(base); item[1]["xmlPayload"] = "<mutated/>"; mutations.append(item)
            item = deepcopy(base); item[4]["filingAuthorityIssuerId"] = "issuer:attacker"; mutations.append(item)
            item = deepcopy(base); item[5][1]["reference"] = "message:other"; mutations.append(item)
            item = deepcopy(base); item[5][0]["reference"] = "operator:other"; mutations.append(item)
            item = deepcopy(base); item[3]["action"]["operation"] = "submit"; mutations.append(item)
            item = deepcopy(base); item[1]["activePlanVersion"] = 9_007_199_254_740_992; mutations.append(item)
            if message_type == "FLIGHT_PLAN_UPDATE":
                item = deepcopy(base); item[1]["operatorFlightPlanVersion"] = 6; mutations.append(item)
            for candidate in mutations:
                with self.subTest(message_type=message_type), self.assertRaises(ValueError):
                    verify_ffice_lifecycle(*candidate)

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
