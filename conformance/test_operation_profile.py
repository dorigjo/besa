"""Independent OpenSSL verification for portable receiver-pinned profiles."""

from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
import unittest

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
from verify_regulatory_v2 import verify_operation_profile_vector

VECTOR = json.loads((ROOT / "operation-profile-v2.json").read_text(encoding="utf-8"))
OPENSSL = shutil.which("openssl") or str(Path("C:/Program Files/Git/usr/bin/openssl.exe"))


class TestOperationProfileV2(unittest.TestCase):
    def test_independent_profile_and_receiver_pin_verification(self):
        result = verify_operation_profile_vector(OPENSSL, deepcopy(VECTOR))
        self.assertTrue(result["valid"])
        self.assertEqual(result["profileDigest"], VECTOR["profileDigest"])
        self.assertTrue(result["receiverConfigDigest"])
        self.assertFalse(result["legalApplicabilityVerified"])
        self.assertFalse(result["externalEvidenceTruthVerified"])
        self.assertFalse(result["externalExecutionVerified"])

    def test_signature_mutations_and_untrusted_issuer_fail_closed(self):
        for field in ("profileId", "profileVersion", "actionType", "payloadParameter", "requiredAttributes"):
            changed = deepcopy(VECTOR)
            value = changed["profile"][field]
            changed["profile"][field] = value + "-changed" if isinstance(value, str) else value + ["extra"]
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_operation_profile_vector(OPENSSL, changed)
        untrusted = deepcopy(VECTOR)
        untrusted["trustStore"]["keys"] = []
        with self.assertRaises(ValueError):
            verify_operation_profile_vector(OPENSSL, untrusted)

    def test_receiver_pins_payload_and_evidence_bindings(self):
        mutations = []
        changed = deepcopy(VECTOR)
        changed["receiverPin"]["receiverConfigDigest"] = "f" * 64
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["intent"]["profileDigest"] = "f" * 64
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["payload"]["amountMinor"] += 1
        mutations.append(changed)
        changed = deepcopy(VECTOR)
        changed["intent"]["evidence"][0]["issuerId"] = "issuer:untrusted"
        mutations.append(changed)
        for candidate in mutations:
            with self.assertRaises(ValueError):
                verify_operation_profile_vector(OPENSSL, candidate)

    def test_profile_expiration_is_evaluated_at_verification_time(self):
        expired = deepcopy(VECTOR)
        expired["verificationTime"] = expired["profile"]["expiresAt"]
        with self.assertRaises(ValueError):
            verify_operation_profile_vector(OPENSSL, expired)


if __name__ == "__main__":
    unittest.main()
