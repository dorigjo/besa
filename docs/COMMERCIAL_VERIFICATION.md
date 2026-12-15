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
reference package's locked dependencies, then verifies evidence using the exact
published `@dorigjo/besa@1.6.0` dependency. It needs no Docker, database, Stripe
account, or cloud credentials, and no network connection during evaluation
beyond dependency installation. Record the checked-out commit, Node/npm
versions, setup time, command exit codes, and JSON result. Expected checks
include `validEvidence.valid: true`, two delegation hops,
`modifiedRequest.valid: false`, `tenantIsolation.valid: false`, an idempotent
duplicate request, `authorizedNow: false`, and
`externalEffectVerified: false`. The receiver audit additionally uses the
separate Python/OpenSSL implementation. This is a local clean-checkout result,
not an external operator, customer, production integration, or third-party
security review.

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

### Standard evaluation offer (proposal, not available for purchase)

Target: a gateway operator and a separate resource owner who must agree on
the exact refund action and independently verify its evidence. Start with the
local synthetic refund example; no account or payment is required. Compare
against the buyer's actual native gateway policy and signed audit export.
If native controls meet the receiver's requirements at lower cost, stop.

The proposed pilot is one tenant, one protected action, one receiver and a
bounded evaluation period. The operator owns trust anchors, replay storage,
resource credentials and incident response. Measure accepted and denied
mutations, duplicate attempts, independent receipt verification, integration
hours and ongoing operator time against the native baseline. Require zero
protected invocations on denial and an independent receiver's acceptance of
the evidence before considering a commercial agreement. Record failures and
costs, not just successful demonstrations.

Pricing, duration, volume ceiling, retention and cancellation must be agreed
explicitly with the buyer after the technical evaluation; no charge, checkout
or entitlement is activated by this proposal. No bespoke consulting or SLA
is included. If an independent receiver, budget owner or measurable incremental
value is absent, do not advance to paid use. All gates below remain mandatory.

The current example is not ready to accept paid customers. Before a pilot that
handles customer data or payments, the operator must at minimum:

- Provision tenants and public trust anchors through an authenticated,
  reviewed control path; verify issuer/key ownership out of band and support
  rotation/revocation. Evidence senders must not choose tenant trust.
- Put the API behind TLS and network protections; use managed secrets, rotate
  API credentials, add a trusted edge rate limit for unauthenticated and OIDC
  account routes, and test tenant isolation under concurrent requests. The
  reference PostgreSQL tenant limiter applies only to authenticated verifier
  API requests.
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

No live Stripe sandbox account has been tested by this repository, and no
paid-pilot operational controls above are claimed as implemented merely
because the reference code has unit or PostgreSQL tests.

## Unit-economics model

For an illustrative total-cost scenario, run `npm run commercial:total-cost`.
It reports monthly USD scenarios at 1K, 100K, 1M and 100M billable
verifications, with explicit abuse load, fixed infrastructure, payment,
support, security, regulatory maintenance, acquisition, legal and capex inputs.
The default $100 per million is an assumption, not a quoted BESA price.
Gross margin subtracts direct infrastructure; contribution also subtracts
payments, refunds/disputes and support. Pre-tax free cash flow additionally
subtracts modeled operating expenses and capex. Tax, working capital,
incidents and nonlinear capacity limits are excluded. Inputs are illustrative
and are not measurements of hosted cost, customer demand or capacity.
Edit the exported assumptions or pass overrides to `modelTotalCost` to
evaluate a different scenario. The compute-only calculator below remains
separate.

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

## Local PostgreSQL outage drill

Run `npm run test:postgres:outage --prefix examples/commercial-verifier` after
building the SDK and installing the verifier dependencies. Docker must already
have the pinned PostgreSQL image. The drill owns an isolated loopback database
and service, pauses the database, checks HTTP rejection, resumes it, terminates
only that service's database connections and checks recovery and a single
usage reservation. It checks cleanup of the owned container and process.
It also dumps the isolated database and restores it into a second database,
checking that the usage reservation survives the restore. This is not a test of
production backup encryption, point-in-time recovery or off-host durability.
This is a local failure drill, not an uptime guarantee or a measurement of
weekly founder workload. Production operators still need alerting, backups,
credential rotation and an incident owner.

`GET /health` reports process liveness only. `GET /ready` checks that the
database is reachable and the tenant table exists, returning 503 on failure.
It does not certify complete migrations, Stripe availability or authorization.
The outage drill exercises both probes during a database pause and recovery.

HTTP source limits use a shared PostgreSQL counter across replicas. By default
the socket peer is the source; behind a trusted reverse proxy set
`BESA_TRUSTED_PROXY_ADDRESSES` to comma-separated literal proxy IP addresses.
Only configure proxies that sanitize or append the forwarding chain. Do not
trust arbitrary client-supplied forwarding headers. All replicas must share
the same database URL configuration for stable source hashes. A database outage
fails requests closed. Network-edge limits are still required to protect the
database itself from volumetric traffic.

Run `npm run commercial:absence` for an assumption-driven weekly workload
simulation at 10, 100, 1,000 and 10,000 customers. The output separates fixed
maintenance, support, incidents and request escalations. The five-hour target
is evaluated against these assumptions only; actual ticket rates, incident
tails, staffing and request volumes require production measurement. The local
outage drill does not establish those rates.
