# Commercial Verification Experiment

This is a product experiment, not evidence of demand, paying customers, a
production hosted verifier, or validated gross margin. The implementation is
an isolated reference package at `examples/commercial-verifier/`; it does not
change the BESA SDK export surface or the already published 1.4.0 tarball.

## What is implemented

The reference API authenticates a bearer key by its SHA-256 digest and selects
the corresponding tenant's operator-configured trust anchors, policy, and
audience. It verifies historical admission evidence using the released SDK's
`verifyPreExecutionAdmission`, with multi-hop delegation and exact request,
authority, executor-context, audience, policy and validity checks. It reports
machine-readable results and never returns `authorizedNow: true`.

PostgreSQL transactions serialize usage under a tenant row lock, enforce a
monthly limit using a transactional per-tenant/month counter, deduplicate a
tenant-scoped idempotency key, and reject a changed request digest under the
same key. The schema backfills monthly counters from the existing usage ledger
and leaves that ledger as the idempotency/audit record. Stripe sandbox Checkout
and customer portal sessions use server-side Price IDs and test-mode credentials. Signed webhook
events are deduplicated and update entitlements only when their event time is
newer; equal-time conflicting states become `indeterminate`, which denies
verification. Cancellation and payment failure revoke the active entitlement.

## Still missing for a commercial service

The sample requires operator-created tenant rows and configured trust roots.
It has no verified public tenant signup or automated trust enrollment. Its
optional Stripe meter-event outbox is written transactionally with usage
reservations and delivered by a bounded, one-shot sandbox-only worker using
stable identifiers. PostgreSQL tests cover transactional enqueue, concurrent
worker leases, and retries; tests do not contact Stripe. No real Stripe sandbox
account has been exercised, and the sample does not reconcile asynchronous
meter-processing errors or prove invoice inclusion. The monthly quota remains
a hard limit. No production service, customer tenant or payment was created.

The API binds only to loopback and has a process-local per-address abuse
limit. That limiter is not distributed. Public deployment would require an
operator's TLS, network protection, durable database, secret management,
monitoring, restore drills, and a distributed rate limit. Tenant configuration
rotation and revocation are deployment responsibilities. This work does not
alter action replay semantics: evidence verification is historical and does
not consume executor replay state.

## Distribution and differentiation

The API is useful only when a verifier wants its own trust configuration,
machine-readable results, a quota, and managed subscription handling. Native
IAM and gateway policy can already block tool calls, including fine-grained
arguments where configured. BESA's incremental value is a portable signed
authorization/execution evidence format that a separate receiver can validate
against its own roots, not an exclusive ability to authorize an action. If the
receiver gets equivalent independent evidence from its existing gateway at
lower operating cost, the hosted-verification feature should be dropped.

An earlier Reddit draft is present, but no original Reddit discussion link or
comments were found in this checkout. `docs/launch/COMMERCIAL_VERIFIER_FOLLOWUP.md`
addresses only documented technical concerns and is not published. Do not
claim to respond to an unidentified thread.

## Unit-economics model

Run the measured SDK benchmark and calculation:

```sh
npm run benchmark
node scripts/commercial-economics.mjs
```

The recorded local run used Node.js 24.22.2, Windows x64, Intel Core i3-1005G1,
250 samples after 100 warmups, with ten operations per sample: full-action
verification p50 1,813.63 microseconds, p95 3,849.89 microseconds, p99
4,376.75 microseconds. Other operations in that run were canonicalization
(6.14/15.11/41.07 microseconds p50/p95/p99), action-envelope hashing
(27.24/68.65/83.97), capability verification (327.13/528.58/724.71), and
admission (60.10/113.94/177.75). A separate warmed sequential run measured
2,000 full verifications in 4,442.99 ms, or 450.15 operations/second. This is
one process on one machine; it is not concurrent HTTP, hosted throughput, or
an SLA. Re-run `npm run benchmark` for an environment-specific measurement.

The calculator defaults to the recorded 1.81363 ms p50, rounds it up to a
millisecond, and applies AWS Lambda request and x86 GB-second list prices. If a
new benchmark run produces a different p50, pass it in `BESA_VERIFY_MS`. The
local synchronous CPU
benchmark does not measure HTTP latency or hosted service costs. Values are
compute-and-request-only. They omit major service costs, including PostgreSQL,
network/API gateway, cold starts, security operations, Stripe fees, and human
support; they cannot establish 95% gross margin. Set
`BESA_VERIFY_MS`, `BESA_LAMBDA_MEMORY_MB`, `BESA_LAMBDA_GB_SECOND_USD`, and
`BESA_LAMBDA_REQUEST_PER_MILLION_USD` to run a different transparent scenario.
The per-request COGS allowances in the output show the maximum cost under a 5%
COGS target at the illustrative $499, $2,499, and $9,999 monthly prices, before
actual fixed and variable service expenses are known.

At the refreshed 1.81363 ms input (2 billed milliseconds), estimated
compute-plus-request cost is $0.000204 per 1,000, $0.020417 per 100,000,
$0.204167 per 1 million, and $20.416667 per 100 million monthly verifications.
These are arithmetic scenario outputs, not measured service COGS; they omit
PostgreSQL, network/API gateway, cold starts, logging, monitoring, billing
fees, support, and taxes.
The 100-million figure is especially not evidence that the reference service
sustains that volume. No hosted throughput, service unit cost, gross margin,
customer revenue, or payment has been measured.

The 2026-12-06 list-price inputs are from [AWS Lambda Pricing](https://aws.amazon.com/lambda/pricing/)
and [AWS Lambda 1ms billing granularity](https://aws.amazon.com/about-aws/whats-new/2020/12/aws-lambda-changes-duration-billing-granularity-from-100ms-to-1ms/).
They are not a quote and vary by region, architecture, discounts and free-tier
eligibility.
