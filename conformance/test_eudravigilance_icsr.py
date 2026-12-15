"""Synthetic adversarial tests for the independently implemented ICSR envelope."""

from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))

from conformance.verify_eudravigilance_icsr import SCHEMA_TREE_SHA256, verify_eudravigilance_icsr
from conformance.verify_regulatory_v2 import digest

PROFILE = {"profileId": "urn:operator.test:profiles/eudravigilance-icsr", "profileVersion": "1.0.0",
           "actionType": "eudravigilance.icsr.submit", "payloadSchema": {"schemaId": "ICH-E2B-R3-ICSR",
           "version": "1.11", "sha256": SCHEMA_TREE_SHA256}}
MESSAGE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"
CASE_ID_OID = "2.16.840.1.113883.3.989.2.1.3.1"


def xml_payload(message_id="message:synthetic-01", case_id="EU-test-0001"):
    return (f'<MCCI_IN200100UV01 xmlns="urn:hl7-org:v3"><PORR_IN049016UV>'
            f'<id root="{MESSAGE_ID_OID}" extension="{message_id}"/>'
            f'<controlActProcess><subject><investigationEvent>'
            f'<id root="{CASE_ID_OID}" extension="{case_id}"/>'
            f'</investigationEvent></subject></controlActProcess>'
            f'</PORR_IN049016UV></MCCI_IN200100UV01>')


PAYLOAD = {"version": 1, "messageIdentifier": "message:synthetic-01", "caseReference": "EU-test-0001",
           "xmlPayload": xml_payload()}
PAYLOAD["xmlPayloadSha256"] = hashlib.sha256(PAYLOAD["xmlPayload"].encode()).hexdigest()
RECEIVER = {"tenantId": "tenant:synthetic", "entityReference": "sender:synthetic", "destination": "receiver:ev",
            "profileDigest": "a" * 64, "receiverConfigDigest": "b" * 64,
            "senderAuthorityIssuerId": "issuer:ev", "payloadDigest": digest("besa:request:v1", PAYLOAD)}
INTENT = {"version": 2, "profileId": PROFILE["profileId"], "profileVersion": PROFILE["profileVersion"],
          "actionType": PROFILE["actionType"], "entityReference": RECEIVER["entityReference"], "jurisdiction": "EEA",
          "destination": RECEIVER["destination"], "profileDigest": RECEIVER["profileDigest"],
          "receiverConfigDigest": RECEIVER["receiverConfigDigest"], "payloadDigest": RECEIVER["payloadDigest"],
          "attributes": {"messageIdentifier": PAYLOAD["messageIdentifier"],
                         "caseReference": PAYLOAD["caseReference"],
                         "senderOrganization": RECEIVER["entityReference"]}}
REQUEST = {"audience": RECEIVER["destination"], "context": {"tenantId": RECEIVER["tenantId"]},
           "action": {"tool": "eudravigilance.icsr", "operation": "submit", "resource": "icsr:EU-test-0001"}}
EVIDENCE = [{"kind": "eudravigilance-sender-authority", "issuerId": "issuer:ev",
             "reference": "sender:synthetic", "digest": "c" * 64}]


class TestEudravigilanceIcsrEnvelope(unittest.TestCase):
    def test_exact_receiver_pinned_synthetic_request(self):
        result = verify_eudravigilance_icsr(PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, EVIDENCE)
        self.assertTrue(result["valid"])
        self.assertFalse(result["officialSchemaValidated"])
        self.assertFalse(result["authorityAcceptanceVerified"])

    def test_profile_payload_party_tenant_and_issuer_mutations_reject(self):
        cases = []
        profile = deepcopy(PROFILE); profile["payloadSchema"]["version"] = "1.10"; cases.append((profile, PAYLOAD, INTENT, REQUEST, RECEIVER, EVIDENCE))
        payload = deepcopy(PAYLOAD); payload["caseReference"] = "another"; cases.append((PROFILE, payload, INTENT, REQUEST, RECEIVER, EVIDENCE))
        payload = deepcopy(PAYLOAD); payload["xmlPayload"] = "<changed/>"; cases.append((PROFILE, payload, INTENT, REQUEST, RECEIVER, EVIDENCE))
        request = deepcopy(REQUEST); request["action"]["resource"] = "icsr:another"; cases.append((PROFILE, PAYLOAD, INTENT, request, RECEIVER, EVIDENCE))
        receiver = deepcopy(RECEIVER); receiver["tenantId"] = "tenant:other"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, receiver, EVIDENCE))
        evidence = deepcopy(EVIDENCE); evidence[0]["issuerId"] = "issuer:untrusted"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, evidence))
        evidence = deepcopy(EVIDENCE); evidence[0]["reference"] = "sender:other"; cases.append((PROFILE, PAYLOAD, INTENT, REQUEST, RECEIVER, evidence))
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                verify_eudravigilance_icsr(*case)

    def test_xml_message_and_case_identifiers_must_match_bound_envelope(self):
        for xml, reason in ((xml_payload(message_id="message:other"), "ICSR_MESSAGE_IDENTIFIER_MISMATCH"),
                            (xml_payload(case_id="EU-case-other"), "ICSR_CASE_REFERENCE_MISMATCH")):
            payload = deepcopy(PAYLOAD)
            payload["xmlPayload"] = xml
            payload["xmlPayloadSha256"] = hashlib.sha256(xml.encode()).hexdigest()
            receiver = deepcopy(RECEIVER)
            receiver["payloadDigest"] = digest("besa:request:v1", payload)
            intent = deepcopy(INTENT)
            intent["payloadDigest"] = receiver["payloadDigest"]
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                verify_eudravigilance_icsr(PROFILE, payload, intent, REQUEST, receiver, EVIDENCE)

    def test_unsafe_oversized_and_malformed_inputs_reject(self):
        for xml in ('<!DOCTYPE x><x/>', "<x>\ud800</x>", "x" * (5 * 1024 * 1024 + 1)):
            payload = deepcopy(PAYLOAD); payload["xmlPayload"] = xml
            try: payload["xmlPayloadSha256"] = hashlib.sha256(xml.encode("utf-8", errors="strict")).hexdigest()
            except UnicodeError: payload["xmlPayloadSha256"] = "0" * 64
            with self.subTest(length=len(xml)), self.assertRaises(ValueError):
                verify_eudravigilance_icsr(PROFILE, payload, INTENT, REQUEST, RECEIVER, EVIDENCE)

    def test_malformed_nested_context_and_non_object_inputs_fail_closed(self):
        request = deepcopy(REQUEST); request["context"] = []
        with self.assertRaisesRegex(ValueError, "ICSR_RECEIVER_OR_ACTION_MISMATCH"):
            verify_eudravigilance_icsr(PROFILE, PAYLOAD, INTENT, request, RECEIVER, EVIDENCE)
        with self.assertRaisesRegex(ValueError, "ICSR_INPUT_OBJECT_INVALID"):
            verify_eudravigilance_icsr(PROFILE, PAYLOAD, INTENT, REQUEST, [], EVIDENCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
