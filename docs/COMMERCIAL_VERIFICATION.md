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
and customer portal sessions use server-side Price IDs and test-mode credentials.
Checkout reservations are tenant-atomic and create Stripe sessions with a
22-hour expiry. The database does not release a pending reservation based on
time alone: it stays blocked until a signature-verified `checkout.session.expired`
event matches its tenant, attempt key, and session. A completed session must
match the same binding before it can change an entitlement. Same-key retries
reuse the pinned Stripe request and provider idempotency key; conflicting or
unconfirmed-expiry requests return 409. Terminal attempts require a fresh
client idempotency key before intentional renewal. Checkout URLs are not persisted.
Canceled tenants reuse their existing customer, while active or indeterminate
billing state blocks a new checkout. Subscription status is tracked per Stripe
subscription ID and tenant entitlement is aggregated from those records, so a
cancellation for one subscription cannot revoke another active subscription.
Events are ordered per subscription; equal-time conflicting states become
`indeterminate`, which denies verification. A payment-failure event must bind
to a subscription or is rejected without changing entitlement. Before a new
checkout for a locally canceled customer, the service lists that customer's
Stripe subscriptions with `status=all` in bounded pages, verifies each result's
customer and tenant metadata, and blocks on any nonterminal subscription. An
incomplete, malformed, or unavailable listing fails closed. PostgreSQL
reservation is atomic across application replicas, but Stripe and PostgreSQL
do not share a transaction; provider-side changes outside this integration
remain an external reconciliation boundary.

## Still missing for a commercial service

The sample retains operator-provisioned mode and also contains a self-hosted
OIDC account-management reference path. That path binds workspace ownership to
the verified `(issuer, subject)` pair, provides bounded tenant and API-key
management, and enrolls trust anchors only after owner authorization plus
Ed25519 proof of possession. It does not prove organizational authority or
validate key provenance; operators must verify issuer identity and key purpose
out of band before enrollment. It has no production identity proofing, invites,
multi-member administration, recovery flow, or automated external trust
validation. Stripe sandbox settings are optional in account mode; when absent,
billing routes fail closed as not configured. Its
optional Stripe meter-event outbox is written transactionally with usage
reservations and delivered by a bounded, one-shot sandbox-only worker using
stable identifiers. PostgreSQL tests cover transactional enqueue, concurrent
worker leases, retries, and signed asynchronous meter-error report handling;
tests do not contact Stripe. No real Stripe sandbox account has been exercised,
and sampled error reports do not prove complete invoice inclusion or settlement.
The monthly quota remains a hard limit. No production service, customer tenant
or payment was created.

OIDC account mode uses one-time state, PKCE, nonce, short `max_age`, a
browser-bound Secure/HttpOnly state cookie, same-origin CSRF checks, hashed
sessions/API keys and owner-scoped PostgreSQL transactions. Tests use mocked
OIDC clients and do not establish compatibility with a specific live identity
provider. The workspace-control audit table rejects ordinary update/delete/
truncate statements, but database owners can change triggers or schema; this
is not an externally immutable or cryptographically signed audit log.

The API binds only to loopback. Authenticated verification requests use an
atomic PostgreSQL tenant bucket (120 requests per database-clock UTC minute by
default), shared across replicas and fail-closed on store errors. The
unauthenticated and OIDC account-route source-address limiter remains
process-local; public deployments still need a trusted edge limiter for those
routes, especially behind a proxy. Deployment also requires operator TLS,
network protection, durable database, secret management, monitoring, and
restore drills. OIDC provider trust, organizational verification, root-key
legitimacy, and cross-replica session controls remain deployment
responsibilities. Tenant
configuration rotation and revocation are owner-controlled operations in the
reference account path, and deployment responsibilities in static mode. This
work does not alter action replay semantics: evidence verification is historical and does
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

The original [Reddit discussion](https://www.reddit.com/r/mcp/comments/1wr2okk/i_built_an_exactaction_gate_for_consequential_mcp/)
contains several substantive objections. The unpublished
`docs/launch/COMMERCIAL_VERIFIER_FOLLOWUP.md` answers those comments against
the current implementation. In short: the synthetic credential comparison
shows that removing write credentials is preferable when sufficient, while
the conditional path demonstrates a narrower admitted write when needed. The
container mode demonstrates one bounded no-network agent profile, not a general
sandbox. A nonce is not global replay protection without shared atomic state;
a signature proves the configured issuer signed a decision, not that its
policy was correct. The core SDK now has a deterministic operator-configured
classifier with `ALLOW`, `DENY`, and `REQUIRE_APPROVAL`; unmatched actions deny,
and approval-required classifications never authorize execution. Commercial
tenant configuration may now include a receiver-owned classification policy.
When present, the historical verifier requires its ID and digest in the signed
request context and flags an `ALLOW` receipt that conflicts with `DENY` or
`REQUIRE_APPROVAL`. The V1 receipt does not embed the policy; historical
reproduction requires retaining the corresponding policy. The reference does
not provide human approval. The draft is not published and does not claim
commenter endorsement.

## Independent evaluation protocol

Use a clean checkout and keep the evaluator's trust configuration under the
evaluator's control. One command runs the existing local commercial evaluation,
commercial API tests, separate Python/OpenSSL receiver audit, credential-boundary
demo, and documentation checks in sequence. It stops on the first failure and
prints a machine-readable final summary:

```sh
git clone https://github.com/dorigjo/besa.git
cd besa
npm ci
npm run adoption:evaluate
```

The runner's ordered commands can be inspected without executing them using
`node scripts/external-evaluation.mjs --print-plan`. Requirements are Node.js
20+, npm, Python 3, and OpenSSL 3.x. Docker, Stripe, and cloud credentials are
not needed. The evaluation installs the commercial example's locked
dependencies, so registry access is required during dependency installation.
It requires no network calls to a BESA-hosted service.

The local commercial evaluation generates temporary signing keys and
timestamps; compare the machine-readable assertions, not a byte-for-byte output
transcript. The result remains a local clean-checkout run, not an external
operator, customer, production integration, or third-party security review.

The evaluation builds the local fixture producer, installs the commercial
reference package's locked dependencies, and verifies a legacy V1-format
admission/execution artifact plus a receiver-trusted V2 regulatory-evidence
artifact using the SDK built from the current checkout (the JSON report reads
its version from the root `package.json`). The V2 case uses a synthetic DORA
policy requiring two distinct receiver-trusted approvers and proves a satisfied
historical quorum, insufficient-quorum rejection, cross-tenant evidence
rejection, and forged-signature rejection. Admission and execution remain the V1 fixture;
this does not establish an authority submission, current execution authority,
external effect, or published-package V2 behavior. It needs no Docker, database,
Stripe account, or cloud credentials, and no network connection during
evaluation beyond dependency installation. Record the checked-out commit,
Node/npm versions, setup time, command exit codes, and JSON result. Expected
checks include `validEvidence.valid: true`, two delegation hops,
`modifiedRequest.valid: false`, `tenantIsolation.valid: false`, an idempotent
duplicate request, `regulatoryEvidenceV2.valid: true`, a two-approver quorum,
insufficient-quorum rejection, V2 cross-tenant and signature rejection,
`authorizedNow: false`, and `externalEffectVerified: false`.
The receiver audit additionally uses the separate Python/OpenSSL implementation.
This is a local clean-checkout result, not an external operator, customer,
production integration, or third-party security review.

When Node's test runner emits a summary, the final JSON records its counts in
the corresponding `steps[].testSummary` object. Tests requiring operator-
provisioned or licensed official schemas may be skipped in this no-credential
quickstart; they are counted as skipped, not passed. The local evaluation's
`passed` status means its configured commands exited successfully and does not
mean every optional schema integration or external acceptance gate ran.

The credential demo uses only synthetic credentials and a local resource. It
checks a broad direct-write credential, a restricted read-only credential, and
the conditional BESA executor path. The optional
`npm run demo:credential-isolation:container` requires Docker with a working
Linux engine and a locally built image. Run `docker build --tag besa:ci .`
first; the command then checks the agent proposal inside a no-network,
read-only, capability-dropped container. It does not establish a general host
or process isolation guarantee.

For a falsifiable comparison, run the same proposed operation through the
operator's native IAM/gateway control first, then through the BESA receiver
path. Record whether the native path can already emit portable evidence that
the receiver can verify offline, and compare setup time, changed files,
operated components, denial behavior, replay state, and receiver acceptance.
Treat interest, willingness to integrate, budget-owner confirmation, and
willingness to pay as four separate outcomes. The hypothesis fails if native
controls produce equivalent independently verifiable evidence at lower
integration and operating cost, or if the receiver does not value independent
verification enough to accept it.

## Minimum secure paid-pilot gates

The current example is not ready to accept paid customers. Before a pilot that
handles customer data or payments, the operator must at minimum:

- Provision tenants and public trust anchors through an authenticated,
  reviewed control path; verify issuer/key ownership out of band and support
  rotation/revocation. Evidence senders must not choose tenant trust.
- Put the API behind TLS and network protections; use managed secrets and
  rotate API credentials. The reference already applies an atomic,
  PostgreSQL-shared per-source limit before body parsing on verifier and OIDC
  account routes, and a tenant-scoped PostgreSQL limit on authenticated
  verification. Add an edge/WAF limit as defense in depth against distributed
  or high-cardinality floods that can consume database capacity despite the
  per-source buckets. All replicas must share the same database and the same
  literal `DATABASE_URL` value so the source-address HMAC buckets agree. Test
  tenant isolation under concurrent requests.
- Operate PostgreSQL with least-privilege credentials, encrypted backups,
  restore testing, migration/rollback procedures, retention limits, and
  capacity/availability monitoring. The sample ledger grows with volume.
- Define the pilot's data scope, retention, support/incident process, quota,
  service boundary, and customer acceptance criteria. The verifier performs
  historical evidence verification; it does not authorize current execution,
  consume executor replay state, or confirm external effects.
- Exercise Stripe in test mode end-to-end: create a sandbox customer and
  subscription, validate signed webhook delivery and duplicate/out-of-order
  events, confirm entitlement changes, send meter events, reconcile async meter
  errors and invoice inclusion, then test cancellation/payment failure. Current
  tests use mocks and synthetic signatures; the outbox does not prove invoice
  accuracy. Never use live keys or charges for this validation.
- Exercise idempotency, quota exhaustion, backend outage, restore, alerting,
  and cancellation in the pilot environment before enabling paid verification.

The evidence ledger records a real Stripe test-mode Standard Billing baseline
on PR #101 head `8cbfdaff962cc3874cfa98c0f0ff31f81668c5ad`: sandbox Checkout
creation and expiration, a trial subscription webhook, entitlement provision
and revocation, meter-event acceptance, three persisted provider events, zero
paid charges, and confirmed cleanup. This did not complete a hosted Checkout
payment, qualify invoice inclusion or paid-invoice accuracy, or test Managed
Payments. It is not evidence of live billing or production interoperability.
The other operational controls above remain unqualified unless separately
supported by evidence; unit and PostgreSQL tests alone do not establish them.

## Local HTTP/PostgreSQL Throughput Diagnostics

On 2026-12-12, the bounded full profile ran on Node.js 24.22.2, Windows x64,
Intel Core i3-1005G1 (4 logical CPUs). It completed 56 trials (100 measured
requests plus 20 warm-ups per trial) across same-tenant and 64-tenant workloads,
metered and unmetered, at 1/2/4/8/16/32/64 workers. All 5,600 measured requests
succeeded. Same-tenant serialization was visible in the expected quota-row
lock: at 8 workers median p95 request latency was 229 ms, with a sampled
maximum of six lock waits; tenant-lock phase p95 was 189 ms.

A focused independent-tenant comparison then ran the same 12 trials at
PostgreSQL pool sizes 10 and 32. Each entry is the median of two 100-request
trials. Pool wait and HTTP p95 are milliseconds; throughput is successful
requests per second.

| Pool | Metering | Workers | Throughput | HTTP p95 | Pool-acquire p95 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 10 | off | 16 | 47.61 | 391.511 | 92.564 |
| 10 | off | 32 | 48.62 | 780.285 | 371.642 |
| 10 | off | 64 | 48.13 | 1,415.179 | 774.810 |
| 10 | on | 16 | 49.30 | 400.090 | 102.748 |
| 10 | on | 32 | 46.69 | 762.090 | 371.743 |
| 10 | on | 64 | 46.60 | 1,463.648 | 852.582 |
| 32 | off | 16 | 49.10 | 438.364 | 0.168 |
| 32 | off | 32 | 49.91 | 1,109.600 | 0.179 |
| 32 | off | 64 | 46.53 | 1,552.896 | 396.411 |
| 32 | on | 16 | 50.61 | 393.165 | 0.176 |
| 32 | on | 32 | 48.04 | 899.421 | 0.169 |
| 32 | on | 64 | 45.23 | 1,603.865 | 480.564 |

Pool size 32 reduced pool-acquire waiting but changed throughput by only about
-3% to +3% and generally worsened HTTP p95 at 32/64 workers. The default pool
size 10 is retained: this local comparison does not justify raising customer
database connection budgets. At high concurrency, application event-loop delay
(about 62-170 ms p95 in the pool-32 trials) and overall queueing remain material.
These are local diagnostic results, not production capacity, service-cost,
margin, or SLA evidence.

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
