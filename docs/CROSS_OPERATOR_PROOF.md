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
npm install "$work/pack/dorigjo-besa-1.6.0.tgz"
node node_modules/@dorigjo/besa/examples/cross-operator-proof.mjs
```

Replace the tarball path with the exact file emitted by `npm pack` on your
platform. This flow uses the package contents rather than repository-local
imports. To evaluate the published release instead, install
`@dorigjo/besa@1.6.0` and run the same packaged example. The example is
included in the published 1.6.0 package; use the exact tarball filename
reported by `npm pack` if the package version changes.

The command starts three separate local Node processes and exchanges bounded
JSON artifacts through a fresh temporary directory:

1. Operator A signs a principal-to-broker delegation and a broker-to-agent
   delegation. The child grant is bounded by the parent. The normalizer binds
   the complete chain and issues an ALLOW receipt for the exact operation,
   resource, and content.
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
and safe integers, which covers these fixtures. This remains a narrow frozen
receipt-vector check, not a general verifier.

## Independent receiver audit

The receiver audit now verifies the same bounded delegation-chain semantics
as the SDK: an externally trusted root, child signer linkage to the parent's
subject key, scope and constraint attenuation, validity times, supplied key
revocation entries, and the complete ordered chain digest. The cross-operator
example uses two delegation hops. Run the independent Python/OpenSSL positive
and mutation tests with:

```sh
npm run test:receiver-audit
```

The command generates ephemeral test keys, produces a local proof, verifies it
with the Python implementation and OpenSSL, then verifies rejection of a
revoked intermediate, a validly signed widening child, a signed child linked
to the wrong parent, a missing intermediate, a reordered chain, and an
unsigned grant mutation. Python 3 and
OpenSSL 3.x must be available; `BESA_PYTHON` and `BESA_OPENSSL` can select
their executable paths. On Windows, the runner also checks the standard Git
for Windows `usr/bin/openssl.exe` path when OpenSSL is not on `PATH`. It checks
for OpenSSL 3.x before generating the proof and reports a direct setup error
if the executable is missing or incompatible. To inspect a retained proof
manually, run
`npm run demo:receiver -- --keep`, then pass its printed `proofBundle` and
`verifierTrust` paths to `python -B conformance/verify_receiver_audit.py`.
The frozen historical single-hop vector remains checked separately with
`python -B conformance/test_receiver_audit.py`; it has not been rewritten.

The verifier covers up to 64 linked delegations, a single exact-constraint
policy rule, printed ASCII and safe integer JSON, and separately provisioned
trust anchors. Its revocation list is a supplied snapshot, not a live service;
verification cannot establish snapshot freshness. It checks authority, time
of admission and execution, the request and all links through the signed
result. It does not authenticate network callers, consume replay state, or
confirm an external effect. This historical tool can never authorize current
execution. The dynamic proof uses the BESA SDK to issue artifacts and a
separate Python/OpenSSL implementation to verify them; it demonstrates
cross-implementation verification for this profile, not an independent audit
or third-party deployment acceptance.

## Credential-isolation comparison

Run the local synthetic resource comparison:

```sh
npm run demo:credential-isolation
```

The report compares three configurations against a loopback-only mock refund
resource. A broad synthetic agent credential writes directly (the deliberate
negative baseline); a read-only credential can read but receives `403` for a
write; and an agent process with no resource credential receives `401` on a
direct write attempt. In the conditional case, a host-side issuer constructs
the exact `EUR 2.00` action, and the existing `withBesaExecutor` validates the
admission before its handler uses the resource credential. A changed amount
and a replay are rejected before the protected handler; expected call counts
are one authorized handler invocation and zero denied invocations.

The agent is a child process with an explicit environment allowlist. It and the
executor still run under the same OS identity on one machine; this is not a
sandbox, container boundary, network isolation, or proof against a malicious
same-user process inspecting or altering the host. The server and credentials
are synthetic and loopback-only. In deployment, remove broad credentials when
possible; otherwise isolate the resource credential and enforce admission at
the only resource-side write path using OS/network controls appropriate to the
host. BESA alone cannot remove alternate routes. If policy says an agent must
never write, restricted credentials are simpler and preferable. BESA's
incremental case is conditional authorization for an identity that legitimately
needs narrowly bounded writes, with a receiver able to verify the signed
decision.

On a Docker-enabled Linux host, the optional container test runs the
no-credential agent in a read-only container with no network namespace,
capabilities dropped, no-new-privileges, and bounded memory/PIDs. It confirms
that the agent's direct request cannot reach the host's loopback-only mock
resource, then returns its proposal over captured stdout; the host-side BESA
executor alone performs the mock write. Run `npm run
demo:credential-isolation:container` after building the repository's `besa:ci`
image. CI runs this proof as part of the container job. This is a local
container/network-isolation demonstration, not production isolation guidance,
multi-tenant sandbox certification, or proof against host compromise.
