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
It has no verified public tenant signup or automated trust enrollment. It has
not been run against a real Stripe sandbox account; tests use synthetic
Stripe-signed fixture events only. It does not emit usage-based billing meter
events to Stripe, reconcile account state from Stripe, run migrations, provide
availability monitoring/backups, or operate as a BESA-hosted service. The
monthly quota is a hard limit, not a usage invoice. No production service,
customer tenant or payment was created.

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
verification p50 1,989.18 microseconds, p95 3,941.54 microseconds, p99
4,771.10 microseconds. Other operations in the same run were canonicalization
(6.32/19.12/53.65 microseconds p50/p95/p99), action-envelope hashing
(23.53/53.19/101.68), capability verification (320.84/423.33/498.49), and
admission (51.20/80.52/123.60). The script uses a single synchronous process;
these are not concurrent throughput measurements. Re-run `npm run benchmark`
for an environment-specific value.

The calculator rounds the measured p50 up to a millisecond and applies AWS
Lambda request and x86 GB-second list prices. This local synchronous CPU
benchmark is not an HTTP throughput, hosted latency, or service-cost
measurement. Values are compute-and-request-only. They omit major service costs
including PostgreSQL, network/API gateway, cold starts, security operations,
Stripe fees, and human support; they cannot establish 95% gross margin. Set
`BESA_VERIFY_MS`, `BESA_LAMBDA_MEMORY_MB`, `BESA_LAMBDA_GB_SECOND_USD`, and
`BESA_LAMBDA_REQUEST_PER_MILLION_USD` to run a different transparent scenario.
The per-request COGS allowances in the output show the maximum cost under a 5%
COGS target at the illustrative $499, $2,499, and $9,999 monthly prices, before
actual fixed and variable service expenses are known.

At the refreshed 1.98918 ms input, estimated compute-plus-request cost is
$0.000204 per 1,000, $0.020417 per 100,000, $0.204167 per 1 million, and
$20.416667 per 100 million monthly verifications. These are arithmetic
scenario outputs, not measured service COGS; they omit PostgreSQL, network/API
gateway, cold starts, logging, monitoring, billing fees, support, and taxes.
The 100-million figure is especially not evidence that the reference service
sustains that volume. No hosted throughput, service unit cost, gross margin,
customer revenue, or payment has been measured.

The 2026-12-06 list-price inputs are from [AWS Lambda Pricing](https://aws.amazon.com/lambda/pricing/)
and [AWS Lambda 1ms billing granularity](https://aws.amazon.com/about-aws/whats-new/2020/12/aws-lambda-changes-duration-billing-granularity-from-100ms-to-1ms/).
They are not a quote and vary by region, architecture, discounts and free-tier
eligibility.
