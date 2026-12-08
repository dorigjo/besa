"""Frozen positive and negative tests for the independent regulatory verifier."""

from copy import deepcopy
import os
from pathlib import Path
import shutil
import unittest

from verify_regulatory_v2 import canonical_json, load, verify_bundle


ROOT = Path(__file__).parent
VECTOR = load(ROOT / "regulatory-v2-approval.json")
OPENSSL = os.environ.get("BESA_OPENSSL") or shutil.which("openssl") or str(
    Path("C:/Program Files/Git/usr/bin/openssl.exe"))


class TestRegulatoryEvidenceV2(unittest.TestCase):
    def test_canonical_key_order_matches_javascript_utf16_order(self):
        self.assertEqual(canonical_json({"\ue000": 1, "\U00010000": 2}),
                         '{"\U00010000":2,"\ue000":1}'.encode("utf-8"))

    def test_signed_multi_control_approval_vector_verifies_offline(self):
        self.assertEqual(verify_bundle(OPENSSL, VECTOR), {
            "valid": True,
            "scope": "regulatory-evidence-v2",
            "outcome": "REQUIRE_APPROVAL",
            "authorizedNow": False,
            "legalComplianceVerified": False,
            "externalEffectVerified": False,
        })

    def test_tampered_signature_and_cross_tenant_replay_fail_closed(self):
        changed = deepcopy(VECTOR)
        changed["evidence"]["signature"] = "A" * 88
        with self.assertRaisesRegex(ValueError, "INVALID_SIGNATURE"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["expected"]["tenantId"] = "tenant:other"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING_MISMATCH"):
            verify_bundle(OPENSSL, changed)

    def test_action_policy_catalog_approval_and_expiry_substitution_fail(self):
        changed = deepcopy(VECTOR)
        changed["action"]["resource"] = "environment:other"
        changed["request"]["action"]["resource"] = "environment:other"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_BINDING_MISMATCH|POLICY_EVALUATION_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["policy"]["rules"][0]["outcome"] = "ALLOW"
        with self.assertRaisesRegex(ValueError, "POLICY_EVALUATION_MISMATCH|EVIDENCE_SEMANTICS_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["catalog"][0]["technicalMapping"] += " altered"
        with self.assertRaisesRegex(ValueError, "POLICY_EVALUATION_MISMATCH|EVIDENCE_SEMANTICS_MISMATCH"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["approvals"][0]["role"] = "other-role"
        with self.assertRaisesRegex(ValueError, "SIGNATURE_INVALID"):
            verify_bundle(OPENSSL, changed)

        changed = deepcopy(VECTOR)
        changed["verificationTime"] = "2026-12-01T12:11:00.000Z"
        with self.assertRaisesRegex(ValueError, "EVIDENCE_TIME_INVALID"):
            verify_bundle(OPENSSL, changed)


if __name__ == "__main__":
    unittest.main()
