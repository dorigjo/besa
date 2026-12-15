"""Check the frozen ASCII receipt vectors without importing the BESA SDK."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from canonical_v1 import canonical


def check_ascii(value):
    if isinstance(value, dict):
        for key, child in value.items():
            check_ascii(key)
            check_ascii(child)
    elif isinstance(value, list):
        for child in value:
            check_ascii(child)
    elif isinstance(value, str):
        require(all(32 <= ord(ch) <= 126 for ch in value), "fixture must be printable ASCII")
    elif type(value) is int:
        require(abs(value) <= 2**53 - 1, "fixture integer out of range")
    elif value is not None and type(value) is not bool:
        raise ValueError("fixture value outside the canonical subset")


def canonical_ascii(value):
    # This fixture subset excludes inputs whose encoding could differ in Python.
    check_ascii(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("ascii")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(domain, value):
    return hashlib.sha256(domain.encode("ascii") + b"\0" + canonical(value)).hexdigest()


def verify(openssl, key, message, signature):
    with tempfile.TemporaryDirectory(prefix="besa-conformance-") as directory:
        root = Path(directory)
        for name, value in (("public.der", key), ("message.bin", message), ("signature.bin", signature)):
            (root / name).write_bytes(value)
        result = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
             "-inkey", "public.der", "-in", "message.bin", "-sigfile", "signature.bin"],
            cwd=root, capture_output=True, timeout=5, check=False,
        )
        return result.returncode == 0


def check_receipt(openssl, key, policy_hash, request, receipt, decision, receipt_hash):
    require(receipt["decision"] == decision and receipt["algorithm"] == "ed25519", "unexpected receipt")
    require(base64.b64decode(receipt["issuerPublicKey"], validate=True) == key, "wrong issuer key")
    require(receipt["issuerPublicKeyId"] == hashlib.sha256(key).hexdigest(), "wrong key fingerprint")
    require(receipt["policyHash"] == policy_hash, "wrong policy digest")
    require(receipt["requestDigest"] == digest("besa:pre-execution-request:v1", request), "wrong request digest")
    require(receipt["actionHash"] == digest("besa:action-envelope:v1", request["action"]), "wrong action hash")
    require(receipt_hash == digest("besa:pre-execution-receipt-artifact:v1", receipt), "wrong receipt hash")
    body = dict(receipt)
    signature = base64.b64decode(body.pop("signature"), validate=True)
    domain = b"besa:pre-execution-admission:v1\0"
    require(verify(openssl, key, domain + canonical_ascii(body), signature), "invalid receipt signature")
    body["reasonCode"] += "_CHANGED"
    require(not verify(openssl, key, domain + canonical_ascii(body), signature), "changed body verified")
    changed = dict(request, audience="https://other.example/artifacts")
    require(receipt["requestDigest"] != digest("besa:pre-execution-request:v1", changed), "changed request matched")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.x executable")
    args = parser.parse_args()
    fixture = json.loads(Path(__file__).with_name("pre-execution-v1.json").read_text(encoding="utf-8"))
    require(fixture["vectorVersion"] == 1, "unexpected vector version")
    config = fixture["config"]
    # The checked-in test configuration is trusted fixture input, not a key
    # selected from the receipts under test.
    key = base64.b64decode(config["trustStore"]["keys"][0]["publicKey"], validate=True)
    policy_hash = digest("besa:action-policy:v1", config["policy"])
    require(policy_hash == fixture["expected"]["policyHash"], "policy vector mismatch")
    for decision, request_name, receipt_name, hash_name in (
        ("allow", "input", "receipt", "receiptHash"),
        ("deny", "deniedInput", "deniedReceipt", "deniedReceiptHash"),
    ):
        check_receipt(args.openssl, key, policy_hash, fixture[request_name]["request"],
                      fixture[receipt_name], decision, fixture["expected"][hash_name])
    print(json.dumps({"vectors": 2, "signatureRejections": 2, "requestMismatches": 2, "scope": "receipt-integrity"}))


if __name__ == "__main__":
    main()
