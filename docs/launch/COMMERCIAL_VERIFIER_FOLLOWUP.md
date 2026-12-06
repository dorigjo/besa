# Technical follow-up draft (not published)

**Author disclosure:** I maintain BESA. This draft is not based on new
third-party feedback. The repository contains an earlier Reddit launch draft,
but no original discussion URL, comments, or independently attributable
objections were available in the working tree; verify the thread before
claiming to answer specific commenters.

## What changed

The reproducible receiver proof now includes a Python/OpenSSL verifier for a
bounded evidence profile. It validates authority, multi-hop delegation,
attenuation, audience, executor, exact request and policy binding, validity,
trust anchors, revocation snapshot, and evidence links. The released SDK remains
the execution-edge enforcement point; the Python verifier is historical audit
only and cannot authorize execution.

There is also an experimental tenant verification API reference. Its tenant
trust roots are configured by the verifier operator, API tokens are stored as
hashes, PostgreSQL usage claims are idempotent and monthly-limited, and Stripe
webhooks use signed sandbox events. An optional transactional usage outbox
delivers sandbox meter events with bounded retries and stable identifiers. It
still requires operator tenant provisioning and trust configuration; no real
Stripe sandbox, invoice reconciliation, or public service has been verified.

## Comparison worth testing

Native IAM decides whether a principal can call a resource. MCP authorization
and a gateway can authenticate and enforce per-call policy, including tool
arguments when configured. BESA does not replace those controls. Its distinct
testable question is whether a separate receiver can validate a portable
signed decision and linked execution statement against its own trust roots,
without access to the issuer's private key or executor logs.

The receiver proof demonstrates that technical workflow locally. It is not
evidence that a separate company accepts BESA evidence or that BESA is required
when a gateway already meets the receiver's assurance requirements.

## Falsifiable evaluation

Ask an infrastructure engineer to install the public package in a clean
environment, run a native-gateway baseline and the BESA receiver flow, mutate
the action, replay the artifact, and verify offline. Record setup time, code
changes, systems operated, failures, and whether the receiver accepts the
portable evidence. The hypothesis fails if the native path produces equivalent
receiver-verifiable evidence at lower integration and operational cost, or if
the receiver does not value independent verification enough to adopt it.

Do not post this draft until the original thread is identified, community rules
are checked, and every claim is reproduced from the exact published package.
