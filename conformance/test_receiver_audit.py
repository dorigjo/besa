"""Reproduce the frozen receiver profile and independently reject altered inputs."""

import argparse
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import unittest
from unittest.mock import patch

from verify_receiver_audit import check_authority_window, load, utc, verify_bundle, verify_delegation_chain


ROOT = Path(__file__).parent
BUNDLE = load(ROOT / "receiver-audit-v1.proof.json")
TRUST = load(ROOT / "receiver-audit-v1.trust.json")
RECORDED = utc(BUNDLE["execution"]["evidence"]["recordedAt"])
OPENSSL = "openssl"


class ReceiverProfile(unittest.TestCase):
    def test_delegation_cannot_be_issued_after_admission(self):
        chain = deepcopy(BUNDLE["admission"]["input"]["delegationChain"])
        authority_time = utc(BUNDLE["admission"]["input"]["authority"]["issuedAt"])
        admitted = utc(BUNDLE["admission"]["receipt"]["issuedAt"])
        # Isolate temporal checks; signature verification is exercised by the bundle tests.
        with patch("verify_receiver_audit.signed"):
            verify_delegation_chain(OPENSSL, chain, TRUST["delegationTrustStore"], RECORDED,
                                    authority_time, admitted)
            chain[-1]["issuedAt"] = (admitted + timedelta(milliseconds=1)).isoformat(
                timespec="milliseconds").replace("+00:00", "Z")
            with self.assertRaisesRegex(ValueError, "DELEGATION_TIME_INVALID"):
                verify_delegation_chain(OPENSSL, chain, TRUST["delegationTrustStore"], RECORDED,
                                        authority_time, admitted)

    def test_authority_and_delegation_window_boundaries(self):
        admission = BUNDLE["admission"]
        action = deepcopy(admission["input"]["request"]["action"])
        authority = deepcopy(admission["input"]["authority"])
        leaf = deepcopy(admission["input"]["delegationChain"][-1])
        issued = utc(admission["receipt"]["issuedAt"])
        check_authority_window(action, authority, leaf, issued)
        for field in ("notBefore", "expiresAt", "issuedAt"):
            modified = deepcopy(authority)
            modified[field] = (issued + timedelta(milliseconds=1) if field != "expiresAt" else issued).isoformat(
                timespec="milliseconds").replace("+00:00", "Z")
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "AUTHORITY_TIME_INVALID"):
                check_authority_window(action, modified, leaf, issued)
        for target in (authority, leaf):
            shortened = deepcopy(target)
            shortened["expiresAt"] = admission["receipt"]["issuedAt"]
            with self.subTest(target=target is authority), self.assertRaisesRegex(ValueError, "AUTHORITY_TIME_INVALID"):
                check_authority_window(action, shortened if target is authority else authority,
                                       shortened if target is leaf else leaf, issued)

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
            (("admission", "input", "delegationChain"), [], "INVALID_DELEGATION_CHAIN"),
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
