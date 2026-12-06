# Technical follow-up draft for the original Reddit thread (not published)

**Author disclosure:** I maintain BESA. This draft responds to the actual
[original discussion](https://www.reddit.com/r/mcp/comments/1wr2okk/i_built_an_exactaction_gate_for_consequential_mcp/).
It reports repository tests, not new customer feedback or independent
third-party validation. Do not publish without checking the community's
current rules and reproducing the commands below from the intended commit.

## Draft

Thanks for the concrete objections. Current `main` now has a reproducible
credential-boundary comparison, a bounded receiver-verification proof, and an
isolated commercial-verifier reference. These are local synthetic tests, not
customer deployments. Here is what the implementation does and does not prove:

- **Remove write credentials from the agent:** agreed; that is preferable when
  sufficient. `npm run demo:credential-isolation` compares a broad synthetic
  agent credential (direct write succeeds), a read-only credential (read works,
  direct write gets 403), and a conditional BESA path (agent has no privileged
  credential, valid admission reaches the protected executor once). BESA is
  useful only when the same workflow legitimately needs conditional writes;
  the demo does not claim that BESA is better than removing that authority.
- **A wrapper only sees routed calls:** agreed. The proof rejects missing
  credentials, changed arguments, and replay at the demonstrated resource
  boundary. Its optional container mode uses a Docker network namespace with
  no network, a read-only filesystem, dropped capabilities, and resource
  limits; CI exercises that mode. This is a bounded reference, not a general
  sandbox or host-compromise defense. Operators must close alternate routes
  and protect the real backend and credentials.
- **TTL and one-shot nonce, especially across runtimes:** admission binds
  expiry and nonce; the repository also tests atomic PostgreSQL replay
  enforcement for executors that share that backend. The local receiver demo
  uses process-local replay state, and the commercial verifier is historical
  verification only: it does not consume replay state. Independent executors
  need a common atomic replay store if the desired guarantee spans them. A
  nonce by itself is not global single-use enforcement.
- **Who issues the grant?** A trusted external authority/policy service decides
  whether to issue an ALLOW; BESA binds and verifies its signed decision. The
  signature shows that the configured issuer made the statement. It does not
  prove the issuer's policy was correct or that an upstream identity claim was
  valid unless that issuer verified it.
- **Which actions are consequential, and when should a human be called?** The
  core SDK now provides an additive deterministic operator-configured
  classifier (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`), with unmatched actions
  denied. `REQUIRE_APPROVAL` is not execution permission. The commercial
  verifier reference does not configure that policy or provide an approval
  workflow; those remain in the operator's policy and trusted authority
  systems. V1 admission receipts do not embed the new classification policy.
- **Does a separate protocol add value over IAM or a gateway?** Not where the
  native system already blocks the action and supplies evidence acceptable to
  the receiver. The testable BESA hypothesis is narrower: a different receiver
  can verify portable signed admission and linked execution evidence against
  its own trust anchors, without the issuer's private key or executor logs.
  Whether that reduces assurance cost enough to justify another integration is
  unvalidated.

The current reference includes an independent Python/OpenSSL verifier for a
bounded profile. It checks trust anchors, multi-hop delegation and attenuation,
issuer linkage, audience, executor, exact request/policy binding, time,
revocation snapshot, and linked evidence. The same fixture is checked by the
TypeScript SDK and this Python implementation. That is cross-implementation
verification, not independent organizations, a general-purpose verifier,
production service, or external audit.

The commercial verifier sample adds tenant-selected trust configuration,
hashed API-key lookup, machine-readable historical verification, PostgreSQL
usage idempotency/quota, and optional Stripe test-mode subscription/metering
references. It requires operator-created tenant rows and trust roots. Stripe
calls are mocked in tests; no real sandbox subscription, meter processing,
invoice reconciliation, public endpoint, or customer onboarding has been
verified. It cannot authorize execution or establish a real-world effect.

## Reproduce and evaluate

From a clean checkout of the reviewed commit (the final JSON summary identifies
the commit and explicitly marks external operator/customer verification false):

```sh
npm ci && npm run adoption:evaluate
```

For the commercial evaluation, expect a valid two-hop ALLOW and linked
execution evidence, rejection of modified arguments and a tenant with the wrong
trust anchor, and idempotent duplicate accounting. The report must keep
`authorizedNow` and `externalEffectVerified` false. The receiver audit uses a
separate Python/OpenSSL implementation and checks positive and mutation cases.
Python 3 and OpenSSL 3.x are required for `test:receiver-audit`. The credential
demo uses only synthetic credentials and a local loopback resource. To repeat
the additional network-namespace check, Docker with a working Linux engine is
required:

```sh
npm ci
docker build --tag besa:ci .
npm run demo:credential-isolation:container
```

No payment or customer secret is used by these evaluation commands. A clean
local run is not external reproduction.

Ask an evaluator to compare the native gateway/IAM path with the BESA receiver
path and report: clean setup time; files/configuration changed; runtime
components operated; whether the receiver independently trusts and verifies
the evidence; whether native controls already satisfy that requirement; and
which setup step blocked completion. Track separately: evaluation completed,
interest, willingness to integrate, identified budget owner, and willingness
to pay. A clone/download or successful local run is not a user, integration,
or commercial validation.

The classifier is now in `main` but is not included in published 1.4.0; it
does not change V1 receipts or the commercial verifier's tenant policy. The
hypothesis is falsified for that workflow if native controls produce
equivalent receiver-verifiable evidence with lower total integration/operating
cost, or if the receiver has no requirement/value for independently portable
evidence. This draft is not published; no external evaluation has yet been
recorded.
