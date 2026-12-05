"""Reproduce the frozen receiver profile and independently reject altered inputs."""

import argparse
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import unittest

from verify_receiver_audit import load, utc, verify_bundle


ROOT = Path(__file__).parent
BUNDLE = load(ROOT / "receiver-audit-v1.proof.json")
TRUST = load(ROOT / "receiver-audit-v1.trust.json")
RECORDED = utc(BUNDLE["execution"]["evidence"]["recordedAt"])
OPENSSL = "openssl"


class ReceiverProfile(unittest.TestCase):
    def test_historical_success_is_not_current_admission(self):
        result = verify_bundle(OPENSSL, BUNDLE, TRUST, RECORDED + timedelta(days=1))
        self.assertEqual(result, {"valid": True, "scope": "historical-receiver-profile",
                                  "outcome": "succeeded", "authorizedNow": False, "externalEffectVerified": False})

    def test_local_trust_controls_audience_executor_policy_and_signers(self):
        for field, value, reason in [
            ("audience", "https://other.example/tools", "AUDIENCE_MISMATCH"),
            ("executorId", "executor:other", "EXECUTOR_MISMATCH"),
            ("recorderPublicKeyId", "f" * 64, "EVIDENCE_LINK_MISMATCH"),
            ("trustStore", {"version": 1, "keys": []}, "UNTRUSTED_SIGNER"),
        ]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                verify_bundle(OPENSSL, BUNDLE, dict(TRUST, **{field: value}), RECORDED)
        changed = deepcopy(TRUST)
        changed["policy"]["rules"][0]["resources"] = ["artifact:other"]
        with self.assertRaisesRegex(ValueError, "POLICY_DENIED"):
            verify_bundle(OPENSSL, BUNDLE, changed, RECORDED)
        revoked = deepcopy(TRUST)
        revoked["delegationTrustStore"]["keys"][0]["status"] = "revoked"
        with self.assertRaisesRegex(ValueError, "UNTRUSTED_SIGNER"):
            verify_bundle(OPENSSL, BUNDLE, revoked, RECORDED)

    def test_unsigned_mutation_missing_chain_and_signed_field_changes(self):
        for path, value, reason in [
            (("admission", "input", "request", "parameters", "content"), "different", "ARGUMENT_OR_CONTEXT_MISMATCH"),
            (("admission", "input", "delegationChain"), [], "UNSUPPORTED_DELEGATION_CHAIN"),
            (("admission", "input", "authority", "normalizerId"), "normalizer:other", "SIGNATURE_INVALID"),
            (("admission", "receipt", "reasonCode"), "ACTION_DENIED", "SIGNATURE_INVALID"),
            (("execution", "result"), {"stored": False}, "EVIDENCE_LINK_MISMATCH"),
        ]:
            with self.subTest(path=path):
                bundle = deepcopy(BUNDLE)
                item = bundle
                for key in path[:-1]:
                    item = item[key]
                item[path[-1]] = value
                with self.assertRaisesRegex(ValueError, reason):
                    verify_bundle(OPENSSL, bundle, TRUST, RECORDED)

    def test_historical_reference_rejects_future_signatures(self):
        issued = utc(BUNDLE["admission"]["receipt"]["issuedAt"])
        with self.assertRaisesRegex(ValueError, "SIGNER_TIME_INVALID"):
            verify_bundle(OPENSSL, BUNDLE, TRUST, issued - timedelta(seconds=1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", default="openssl")
    OPENSSL = parser.parse_args().openssl
    unittest.main(argv=[__file__])
