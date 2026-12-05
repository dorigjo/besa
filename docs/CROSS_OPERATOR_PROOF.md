# Cross-Operator Proof

Run from the repository after `npm run build`:

```sh
node examples/cross-operator-proof.mjs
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
imports. The 1.4.0 tarball is a local candidate until its release is approved.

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

Pass `--keep` to retain both paths printed by the command (`proofBundle` and
`verifierTrust`). Verify just those two local files from a separate process:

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
