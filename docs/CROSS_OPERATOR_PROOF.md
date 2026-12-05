# Cross-Operator Proof

From a clean checkout, install the locked dependencies and run the receiver
evaluation:

```sh
npm ci --ignore-scripts
npm run demo:receiver
```

To exercise the packaged clean-room path, run `npm pack` from the repository,
create a new consumer directory, and install the resulting tarball there:

```sh
work=$(mktemp -d)
mkdir -p "$work/pack" "$work/consumer"
npm pack --pack-destination "$work/pack"
cd "$work/consumer"
npm init -y
npm install "$work/pack/dorigjo-besa-1.4.0.tgz"
node node_modules/@dorigjo/besa/examples/cross-operator-proof.mjs
```

Replace the tarball path with the exact file emitted by `npm pack` on your
platform. This flow uses the package contents rather than repository-local
imports. To evaluate the published release instead, install
`@dorigjo/besa@1.4.0` and run the same packaged example.

The command starts three separate local Node processes and exchanges bounded
JSON artifacts through a fresh temporary directory:

1. Operator A signs a principal-to-agent delegation limited to publishing a
   staging artifact, normalizes that delegated authority, and issues an ALLOW
   receipt for the exact operation, resource, and content.
2. Operator B uses locally configured trust anchors, policy, audience, and
   executor identity. A receipt from an untrusted key (even with the same issuer
   label), missing authority, changed content, a wrong audience or executor,
   an expired receipt, and a replay cause zero protected handler invocations.
   The permitted action writes one temporary file and produces signed
   execution evidence.
3. Operator C verifies the admission and delegation, pins the expected
   executor and recorder, verifies the linked execution evidence, and emits
   JSON. The verifier does not read the file written by the executor.

The package smoke test runs this example from a fresh installed-package
directory so package exports and example imports are exercised together.

Pass `npm run demo:receiver -- --keep` to retain both paths printed by the
command (`proofBundle` and `verifierTrust`). Verify just those two local files
from a separate process:
```sh
node examples/cross-operator-proof.mjs verify /path/to/proof-bundle.json /path/to/verifier-trust.json
```

In an installed package, use the same path under
`node_modules/@dorigjo/besa/`. Exits 0 only for a verified ALLOW plus linked
execution evidence; denial, invalid input, or untrusted artifacts exit 1.
The verifier reports historical validity, not permission to execute now.
The proof bundle contains neither trust configuration nor private keys.
In a real integration provision the trust configuration independently; never
take it from the evidence sender. The launcher models that exchange with
ephemeral test keys. It does not establish a production trust relationship.

This is a reproducible local reference flow, not three independent customers,
operators, or production services. The launcher models host-authenticated
caller context with fixed test configuration; it does not implement network
authentication. Operator B uses an in-memory replay store, which is atomic only
within that process and does not establish restart-safe or multi-host replay
prevention. The file write is a temporary local effect. Signed execution
evidence binds the recorder-supplied result but does not prove an external
business system performed that effect. No network calls are made.

The example's transport-only proof bundle has a new version because its files
separate trust from artifacts. The signed artifacts and SDK schemas are
unchanged. This still uses the BESA SDK in all three roles. It proves
process and key separation, not conformance between independent
implementations or independence from the recorder's stated result.

## Independent receipt vector check

From a checkout, Python 3 and OpenSSL 3.x can independently check the frozen
ALLOW and DENY receipt vectors without Node.js or the SDK:

```sh
python conformance/check_pre_execution_v1.py
```

Use `--openssl /path/to/openssl` if it is not on PATH. The checker verifies
domain-separated Ed25519 signatures with the pinned fixture key, policy,
request, action and receipt digests, and rejection of changed signed bodies
and request binding. Its canonicalization is restricted to printable ASCII
and safe integers, which covers these fixtures. It does not validate general
schemas, live trust, delegation, execution evidence, or replay; use the full
BESA conformance suite for those checks. This is independent cryptographic
vector coverage, not an independent production implementation.

## Independent receiver audit

After generating a bundle with `--keep`, verify the two retained files
with Python and OpenSSL instead of Node or the SDK:

```sh
python -B conformance/verify_receiver_audit.py /path/to/proof-bundle.json /path/to/verifier-trust.json
```

For a reproducible check, pass the checked-in
`conformance/receiver-audit-v1.proof.json` and
`conformance/receiver-audit-v1.trust.json`. These are public test-only artifacts;
never import their anchors into a live deployment. No signing keys are
needed. Run `python -B conformance/test_receiver_audit.py` for the
positive and negative cases.

The verifier covers one direct principal-to-agent delegation, a single
exact-constraint policy rule, printed ASCII and safe integer JSON, and
separately provisioned active keys. It checks authority, time of
admission and execution, the request and all links through the signed
result. It fails on profiles outside this subset. It does not implement
multi-hop delegation, live revocation lookup, network authentication,
replay consumption or confirmation of an external effect. This historical
tool can never authorize current execution.
