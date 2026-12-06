# Commercial Verifier Reference

This isolated example explores tenant-scoped verification and usage accounting
using the released `@dorigjo/besa@1.4.0` SDK. It is not a managed BESA service,
production billing system, SLA, or customer onboarding product. The core SDK
and offline verification remain usable without this package.

## Local setup

Requirements: Node.js 20+, Docker, PostgreSQL test-mode environment, and a
Stripe sandbox with a webhook endpoint secret and configured sandbox Prices.
No live Stripe key is accepted. Tests use synthetic signatures and a pinned
PostgreSQL container; they do not call Stripe or charge a payment method.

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
using the published BESA 1.4.0 SDK. The JSON report states the delegation-hop
count. The evaluation also checks modified-request rejection,
tenant trust isolation, and usage idempotency. Temporary evidence and keys
are deleted before exit. The result is a local fixture-backed evaluation, not
an external operator or a live service; `authorizedNow` and
`externalEffectVerified` remain false.

```sh
npm run test:commercial-verifier
npm run test:commercial-verifier:postgres
```

The API binds only to `127.0.0.1`. Before starting it, provision a PostgreSQL
database with `schema.sql`, create each tenant row using a migration/admin
credential, and provide a separate JSON config whose `apiKeySha256` values are
SHA-256 digests of 32+ character random API keys. The service never stores or
logs plaintext tenant keys. Tenant verification configuration contains public
trust anchors, policy, authority trust, delegation trust, and audience; it
must be supplied by the verifier operator and not accepted from evidence
senders.

```sh
export DATABASE_URL='postgres://...'
export BESA_TENANTS_PATH='/run/secrets/besa-tenants.json'
export STRIPE_SECRET_KEY='sk_test_...'
export STRIPE_WEBHOOK_SECRET='whsec_...'
export STRIPE_PRICE_PRODUCTION='price_...'
export STRIPE_PRICE_BUSINESS='price_...'
export STRIPE_PRICE_INFRASTRUCTURE='price_...'
export BESA_BILLING_RETURN_ORIGIN='https://your-local-test-app.example'
npm start
```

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

`POST /v1/billing/checkout` accepts only a server-configured plan alias and
returns a Stripe sandbox Checkout URL. `/v1/billing/portal` returns a portal
URL only for an active tenant with a customer association. The webhook
endpoint validates the exact raw body with Stripe's SDK, rejects live-mode
events, deduplicates event IDs in PostgreSQL, ignores older subscription
events, and moves ambiguous equal-time transitions to `indeterminate` (which
blocks verification). Subscription cancellation and payment-failure events
remove the active entitlement. A later trusted subscription update is needed
to restore it.

The operator must bootstrap tenant rows and install/rotate tenant trust config.
There is no unauthenticated public signup, email verification, automated
tenant trust enrollment, automated Stripe usage-event export, production
monitoring, database migration runner, or hosted deployment. Do not describe
these gaps as self-service onboarding or production billing. The current
usage limit is a hard monthly cap; it is not itself a Stripe usage invoice.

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
policy before high-volume production. It does not emit usage-based billing
events to Stripe; account invoices from configured subscription Prices require
sandbox validation. This is a technical prototype, not a financial ledger or
billing accuracy claim.
