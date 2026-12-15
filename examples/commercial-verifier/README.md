# Commercial Verifier Reference

This isolated example explores tenant-scoped verification and usage accounting
using the released `@dorigjo/besa@1.6.0` SDK. It is not a managed BESA service,
production billing system, SLA, or customer onboarding product. The core SDK
and offline verification remain usable without this package.

## Local setup

Requirements: Node.js 20+. PostgreSQL is required to run the service and its
database integration test. Docker is used by the pinned PostgreSQL test. Stripe
sandbox credentials are optional for account/trust enrollment, but required to
enable checkout, portal and snapshot webhook routes. The optional
`STRIPE_METER_WEBHOOK_SECRET` enables the separate thin meter-error route when
complete sandbox billing settings are present. No live Stripe key is accepted.
Tests use synthetic signatures and do not call Stripe or charge a payment method.

For an evaluation that needs no Docker, database, Stripe account, or secrets,
install the repository dependencies once, then run this from the BESA
repository root. The command builds the local proof producer and installs the
commercial example's pinned dependencies:

```sh
npm ci
npm run commercial:evaluate
```

It builds the local proof producer, clean-installs this example's pinned
dependencies, and generates temporary test-only keys. The commercial verifier
then verifies a two-hop delegated admission plus linked execution evidence
using the published BESA 1.6.0 SDK. The JSON report states the delegation-hop
count. The evaluation also checks modified-request rejection,
tenant trust isolation, and usage idempotency. Temporary evidence and keys
are deleted before exit. The result is a local fixture-backed evaluation, not
an external operator or a live service; `authorizedNow` and
`externalEffectVerified` remain false.

```sh
npm run test:commercial-verifier
npm run test:commercial-verifier:postgres
```

For a bounded local HTTP-path measurement, install this example's dependencies,
ensure Docker is available, then run:

```sh
npm ci --prefix examples/commercial-verifier
npm run benchmark:http --prefix examples/commercial-verifier
```

For a CPU-only cost scenario, capture JSON directly from Node (npm adds a banner):

```sh
node examples/commercial-verifier/src/http-benchmark.mjs > benchmark.json
node scripts/benchmark-cpu-cost.mjs benchmark.json 0.05 1000000
```

The last two arguments are assumed USD per vCPU-hour and monthly successful
requests. The estimate uses verifier-process CPU time only; it excludes idle
capacity, PostgreSQL, network, storage, billing, and operating costs. It is not
a hosted cost measurement or a capacity forecast.

The benchmark starts the pinned PostgreSQL image and the real reference HTTP
server on loopback, uses in-memory synthetic proof data and disposable keys,
and removes its temporary database and files. By default it runs 100 requests
per trial with 20 warm-up requests, three repeats, concurrency 1/2/4/8/16/32/64,
same-tenant and 64-independent-tenant workloads, and metered/unmetered paths.
Each measured run uses a fresh loopback child process and still enforces the
normal per-client and per-tenant request caps; benchmark mode cannot raise those
limits. The mode is accepted only with `NODE_ENV=test`, an ephemeral listener
port and a database pinned to IPv4 loopback. The temporary server tenant file
contains allowlisted verification data and API-key hashes only; disposable
bearer keys remain in benchmark-process memory.
Each workload reports p50/p95/p99 latency, throughput, bounded application
CPU/RSS/event-loop and SQL-phase timings, pool wait, sampled PostgreSQL active
and lock-wait counts, and Docker database resource snapshots. Set
`BESA_HTTP_BENCH_SAMPLES` to 50-100 and
`BESA_HTTP_BENCH_REPEATS` to 2-5 to adjust the bounded workload. Set
`BESA_HTTP_BENCH_POOL_SIZE` to 1-64 to compare benchmark-only PostgreSQL pool
sizes; the normal service pool remains fixed at 10. The server
binds an OS-assigned `127.0.0.1` port; the client accepts only canonical
loopback targets and rejects redirects. Process and database benchmark metrics
are exchanged only with the locally spawned child through its stdin/stdout pipes;
there is no benchmark metrics HTTP endpoint. The child gets an allowlisted environment, and
database credentials use a temporary Docker env file created with mode 0600
(the host operating system's ACL semantics still apply).
It does not measure hosted infrastructure cost, production capacity, TLS proxy
overhead, Stripe, external services or service-level objectives; Docker may
need to obtain the pinned image if it is not already present locally. The
database activity sampler is periodic and may miss brief lock waits. The
benchmark is local diagnostic evidence, not an economic, production capacity,
or SLA claim.

For a focused connection-pool comparison, set `BESA_HTTP_BENCH_PROFILE=pool-tuning`;
this measures 16/32/64 workers for independent tenants (metered and unmetered).

The API binds only to `127.0.0.1`. Before starting it, provision a PostgreSQL
database with `schema.sql`, create each tenant row using a migration/admin
credential, and provide a separate JSON config whose `apiKeySha256` values are
SHA-256 digests of 32+ character random API keys. The service never stores or
logs plaintext tenant keys. Tenant verification configuration contains public
trust anchors, policy, authority trust, delegation trust, and audience; it
must be supplied by the verifier operator and not accepted from evidence
senders.

For operator-provisioned tenants, configure `BESA_TENANTS_PATH`. For the
reference account-management path, omit it and configure an OIDC issuer that
you control, a confidential client registered with the exact callback URI, and
the public HTTPS origin. Apply `schema.sql` before startup. The Node process
binds to loopback; a TLS-terminating reverse proxy must expose only the intended
routes and must not inject identity from forwarded headers. OIDC discovery and
all discovered endpoints are restricted to the configured HTTPS issuer origin,
and redirects are rejected by the back-channel HTTP client.

```sh
export DATABASE_URL='postgres://...'
export BESA_OIDC_ISSUER='https://identity.example.test/'
export BESA_OIDC_CLIENT_ID='...'
export BESA_OIDC_CLIENT_SECRET='...'
export BESA_OIDC_REDIRECT_URI='https://verifier.example.test/v1/account/callback'
export BESA_PUBLIC_ORIGIN='https://verifier.example.test'
npm start
```

This reference flow supports `GET /v1/account/login`, the fixed callback,
`GET /v1/account/session`, and same-origin CSRF-protected tenant management.
Tenant workspaces are owned by the verified OIDC `(issuer, subject)` pair;
OIDC subject control does not prove legal company ownership or employment.

For a real local provider qualification, build the SDK and install the
Commercial Verifier dependencies, then run `npm run test:oidc:keycloak`.
This requires Docker and OpenSSL (set `BESA_OPENSSL` if not on PATH).
The test starts digest-pinned Keycloak and Node containers in an isolated
network namespace, validates a TLS certificate generated for the test, performs
an authorization-code/PKCE login and rejects callback reuse. It removes its
containers and temporary files afterward. Test identities are synthetic;
this is not qualification of a hosted provider or organizational authority.
Unsafe management operations require a login no older than five minutes.
Login state is one-time, short-lived, and bound to a Secure/HttpOnly browser
cookie. Sessions and API-key secrets are stored only as SHA-256 digests; an API
key is returned once. Workspaces start with empty trust stores and a 1,000
verification monthly cap, with at most ten workspaces, five active keys per
workspace, ten pending trust challenges, and 128 anchors per trust purpose.

Trust enrollment requires the authenticated owner, a short-lived server
challenge, and an Ed25519 proof of possession over BESA's domain-separated
challenge message. This proves control of the proposed private key, not that
the key belongs to a legitimate issuer or is appropriate for the selected
purpose. The tenant owner must verify issuer identity and key purpose through
an independent channel before enrollment. Revocation is owner-controlled and
takes effect on subsequent database-backed verification requests.

Stripe settings are optional in account mode. If omitted, billing endpoints
return `BILLING_NOT_CONFIGURED`. New self-service tenants start canceled and
cannot verify until a trusted billing event grants access. Operators may
separately provision evaluation tenants under their own policy.
Enable sandbox billing only when all of `STRIPE_SECRET_KEY` (test-mode only),
`STRIPE_WEBHOOK_SECRET`, and `BESA_BILLING_RETURN_ORIGIN` are configured. The
server rejects live-mode keys. Plan prices are selected by server-side
`STRIPE_PRICE_*` configuration, never by the client.

Account route contract:

| Method and path | Purpose | Authorization |
| --- | --- | --- |
| `GET /v1/account/login` | Start OIDC authorization-code + PKCE login | Rate-limited; creates one-time browser-bound state |
| `GET /v1/account/callback` | Complete the fixed OIDC callback | OIDC state cookie, issuer/audience/nonce/signature/expiry validation |
| `GET /v1/account/session` | List the signed-in owner's workspaces | Secure session cookie |
| `POST /v1/account/logout` | Revoke the current session | Session, exact `Origin`, CSRF cookie/header |
| `POST /v1/tenants` | Create a workspace with policy, optional classification policy, and audience | Recent session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/api-keys` | Issue a one-time API secret | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/api-keys/{keyId}` | Atomically revoke and replace a key; empty JSON body, new secret returned once | Recent owner session, exact `Origin`, CSRF |
| `DELETE /v1/tenants/{id}/api-keys/{keyId}` | Revoke an API key | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/trust-challenges` | Create a short-lived issuer-key challenge | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/trust-challenges/{challengeId}/confirm` | Activate a key after signed proof of possession | Recent owner session, exact `Origin`, CSRF |
| `DELETE /v1/tenants/{id}/trust-anchors/{purpose}/{keyId}` | Revoke an enrolled trust anchor | Recent owner session, exact `Origin`, CSRF |
| `GET /v1/tenants/{id}/audit` | Read workspace control events | Owner session |

Unsafe JSON routes require `Content-Type: application/json`. Browser mutations
must send the `__Host-besa_csrf` cookie value as `X-CSRF-Token`; the server compares
the token to its stored hash and requires the exact configured HTTPS `Origin`.
Session, CSRF, and OIDC state cookies use the `__Host-` prefix with `Secure` and
`Path=/` and omit `Domain`, preventing sibling subdomains from setting same-name
cookies in supporting browsers. Existing browser sessions must authenticate
again after upgrading this reference service.
Trust-challenge creation accepts `{ "purpose": "authority",
"publicKey": "<base64 Ed25519 SPKI>" }`. The owner must sign the returned
`signingMessage` bytes (base64url-decoded) with the matching private key, then
POST the base64url signature to the confirmation route. A proof only confirms
key possession; it does not make the key trustworthy. The verifier still
checks each signed artifact against that tenant's independently configured
trust stores and policy. A tenant may also supply a deterministic
`classificationPolicy` when creating its workspace. If configured, each
historical verification must carry the matching policy ID and digest in the
signed request context. The verifier evaluates the action under that
receiver-owned policy; an `ALLOW` admission that conflicts with `DENY` or
`REQUIRE_APPROVAL` is reported invalid. This checks historical consistency
only; it does not collect human approval, authorize current execution, or
change the V1 receipt schema. Policy changes may make old classifications
unverifiable unless the appropriate historical policy is retained.

`POST /v1/verify/pre-execution` requires the tenant bearer key and an
`Idempotency-Key`. Its body is exactly `{ "input": ..., "receipt": ... }`,
optionally extended with `"execution": { "result": ..., "evidence": ... }`.
When execution evidence is supplied, the operator must configure the expected
executor, recorder key ID, and execution trust store; the service verifies the
evidence link against the signed admission. The response verifies a historical
decision using the SDK's full admission verifier. It always reports
`authorizedNow: false`; it never grants execution.
Authenticated verification attempts are metered transactionally, including
invalid signed evidence, while malformed JSON is rejected before usage is
reserved. Reusing an idempotency key with the same body does not double-count;
reusing it with different bytes returns a conflict. The database row's
entitlement status and monthly cap are authoritative and fail closed.

In OIDC account mode, `GET /v1/tenants/{id}/plan-change` accepts the query fields
`subscriptionId`, `itemId`, `fromPrice`, and `plan` and returns the server price
and offer digest. The owner submits those fields plus `requestKey` and
`offerDigest` to the same path with POST, a fresh session and CSRF header.
Only single-item active subscriptions are supported. Changes use no proration;
the signed subscription update must match the reserved item and price before
access changes. Usage consent must be renewed for the new price. A pending
provider failure can be retried with the identical request key. A conflicting
or abandoned pending transition requires operator reconciliation. This path
has local synthetic/provider-contract and PostgreSQL coverage, not live Stripe qualification.

`POST /v1/billing/checkout` accepts only a server-configured plan alias and
returns a Stripe sandbox Checkout URL. `/v1/billing/portal` returns a portal
URL only for an active tenant with a customer association. The webhook
endpoint validates the exact raw body with Stripe's SDK, rejects live-mode
events, deduplicates event IDs in PostgreSQL, ignores older subscription
events, and moves ambiguous equal-time transitions to `indeterminate` (which
blocks verification). Subscription cancellation and payment-failure events
remove the active entitlement. A later trusted subscription update is needed
to restore it.

Stripe-bound verification access also expires at the subscription item's signed
`current_period_end`, using the database clock on both new and duplicate requests.
Missing period evidence fails closed. Existing Stripe-bound rows without a period
must be reconciled with a trusted subscription update after migration; no expiry is
inferred. This boundary does not itself prove invoice payment. Non-Stripe operator
tenants retain their existing policy.

Authenticated verification requests also claim one of 120 requests per tenant
per database-clock UTC minute in PostgreSQL before JSON parsing, metering, or
cryptographic verification. This shared tenant bucket applies across service
replicas and fails closed if PostgreSQL is unavailable. The limit is a
reference default, not a plan entitlement or a substitute for edge DDoS
controls. Unauthenticated requests and account/OIDC routes still use the
process-local source-address limiter; deployments behind a proxy need a
trusted edge limiter because the service does not trust forwarded client-IP
headers.

The OIDC account path is a self-hosted reference implementation, not a
production-ready public signup service. It has no email verification beyond
the configured OIDC provider's claims, organization verification, invite or
multi-member administration, external identity-proofing, automated key
provenance checks, migration runner, hosted deployment, production monitoring,
or account recovery workflow. Its IP-based account and unauthenticated-request
limit is process-local and not effective across replicas. Trust ownership and
legal organization authority remain operator responsibilities. The monthly
quota remains a hard cap. The audit table rejects normal update/delete/truncate
operations, but a database owner or superuser can alter the schema or disable
triggers; it is not cryptographic or externally immutable evidence.

## Optional Stripe metering reference

The PostgreSQL usage reservation can also write one Stripe meter event to a
transactional outbox. Configure the tenant's customer, meter and
`stripe_usage_terms` with version 1, priceId, lowercase currency and integer
unitAmountMinor, matching the actual Stripe price and monthly_limit. The signed
subscription must match the configured price. The operator must verify the
terms against the actual provider price; BESA does not independently fetch it.
In OIDC account mode, the owner can GET
`/v1/tenants/:id/usage-consent` to inspect the offer and digest, POST
`{"offerDigest":"..."}` with a fresh session and CSRF protection to consent,
or DELETE to revoke. Changes to price, meter or cap invalidate consent. The
transaction records an append-only actor audit event. Consent is not proof of
legal contractual authority; operators must establish that separately. The
configured Stripe subscription Price must already be linked to that meter in
the Stripe sandbox. The verifier request cannot choose the customer, meter,
event name, or quantity. Each accepted usage reservation produces quantity
`1`; because reservation precedes cryptographic verification, authenticated,
well-formed requests are billable attempts even when their supplied evidence
is invalid.

The one-shot sender requires a sandbox key and claims at most 20 jobs per run.
It sends jobs concurrently only across separately leased tenants:

```sh
DATABASE_URL='postgres://...' \
STRIPE_SECRET_KEY='sk_test_...' \
BESA_METER_EVENT_BATCH_SIZE=10 \
npm run flush:meter-events --prefix examples/commercial-verifier
```

Run it from the repository root after applying `schema.sql`. Schedule it with
an operator-controlled job runner; this example does not start a background
worker. The database lease serializes delivery per tenant/customer across
workers. Every retry preserves the event identifier and Stripe idempotency
key. Transient errors back off; permanent 4xx responses are rejected, while
conflicts and exhausted/old retries become `ambiguous` and require operator
reconciliation. Automatic retries stop before Stripe's documented minimum
24-hour identifier-deduplication window expires. A sent row means Stripe
accepted the API request, not that asynchronous meter processing included it
on an invoice. To capture later asynchronous meter errors, configure a Stripe
Workbench thin-event destination for `v1.billing.meter.error_report_triggered`
and `v1.billing.meter.no_meter_found`, point it to `POST /v1/stripe/meter-errors`,
and set its endpoint signing secret as `STRIPE_METER_WEBHOOK_SECRET`. This is a
separate endpoint secret from the snapshot webhook secret. The SDK verifies the
notification signature and fetches the full event using the configured
test-mode API key. Reports are deduplicated by Stripe event ID; only sample
request identifiers matching BESA's stable event ID format are correlated to
outbox rows and marked `rejected`. Stripe's report contains samples, not a
complete per-event ledger, so unmatched error counts remain report-level
signals requiring operator review. This does not confirm invoice inclusion or
payment settlement. Operators can review persisted summaries with:

```sql
SELECT event_id, event_type, validation_start, validation_end, error_count,
       error_codes, matched_event_count, received_at
FROM public.besa_stripe_meter_error_reports
ORDER BY received_at DESC
LIMIT 100;
```

See [Stripe meter events](https://docs.stripe.com/api/billing/meter-event/create)
and [usage recording and asynchronous error reports](https://docs.stripe.com/billing/subscriptions/usage-based/recording-usage-api).

The local mock and PostgreSQL tests do not contact Stripe. No Stripe sandbox
account has been exercised, and this outbox does not make the example a
financial ledger, production billing system, or verified invoice pipeline.

`reconcileMeterInvoice` in `src/stripe-invoice-reconciliation.mjs` compares a
normalized paid invoice line with a complete set of local sent events for one
tenant, customer, meter and half-open time window (epoch seconds). Inputs must
be independently authenticated and fully paginated by the operator. A match
checks quantities only, not price amounts, taxes, credits or payment settlement.
For a test-mode provider-backed check, `node src/reconcile-meter-invoice.mjs`
reads `{"invoiceId":"in_...","expected":{"tenantId":"...","customerId":"cus_...","subscriptionId":"sub_...","priceId":"price_...","eventName":"...","start":0,"end":1}}`
from stdin and requires `STRIPE_SECRET_KEY` and `DATABASE_URL` in the process
environment. Never put secrets in arguments or input files. The command retrieves
the paid invoice and paginated lines, rejects live mode and ambiguous lines, and
returns only a redacted quantity result. It is not an automatic settlement job.
No provider request is made by the offline tests.
`meterInvoiceOutboxSnapshot` reads the corresponding tenant-scoped PostgreSQL
window and marks snapshots over 10,000 rows incomplete. Split larger windows
only when the invoice line can be partitioned on the same boundaries.

## Security boundary

API-key authentication is distinct from transport authentication. Put a
production service behind TLS and network controls, use a secret manager, add
database backups/restore tests, and protect the bootstrap/migration credential.
The sample trusts configured public keys and an upstream authority normalizer;
cryptographic signatures alone do not authenticate the original identity
provider. Historical verification uses a supplied revocation snapshot and
cannot promise current revocation freshness. It neither consumes action replay
state nor proves a real-world external effect. The executor must continue to
enforce admission independently.

The Postgres usage ledger is serialized by locking the provisioned tenant row.
It uses a transactionally updated per-tenant/month counter for quota checks,
backfills that counter from historical ledger rows when the schema is applied,
and deduplicates idempotency keys across service instances. The append-only
usage rows still grow with volume and need a reviewed retention/partitioning
policy before high-volume production. The optional outbox described above can
submit usage meter events, but no real Stripe sandbox delivery, invoice
inclusion, or payment settlement has been verified. Configured subscription
Prices and their invoice behavior also require sandbox validation. This is a
technical prototype, not a financial ledger or billing accuracy claim.
