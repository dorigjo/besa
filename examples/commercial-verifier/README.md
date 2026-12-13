# Commercial Verifier Reference

## Machine-readable API contract

[`openapi.json`](./openapi.json) describes the current self-hosted reference
routes, including account and trust enrollment, tenant-scoped historical
verification, and optional Stripe test-mode billing. Its contract is tested
by `npm test --prefix examples/commercial-verifier`. It is not a promise of a
managed service, production SLA, legal compliance, current execution authority,
or external-effect verification.

## Official Payload Schema Scope

For `NCTS_P6_IE`, the verifier pins the shared DDNTA `6.4.1-v1.00` / XSD
`60.4.16` `CC015C` schema, phase `NCTS6`, and the receiver-configured Irish
entity and `ncts.transit.submit` destination. Because this official release uses
XSD 1.1, the operator-provisioned schema is validated by an isolated Python
`xmlschema` 4.3.2 process. The six-file dependency closure is digest-pinned,
offline, and not redistributed by this repository. The bounded envelope parser
also binds declaration LRN, holder/declarant, departure/destination offices,
and one guarantee reference to the signed submission. Provision the bundle and
set `BESA_NCTS_P6_SCHEMA_ROOT` and absolute `BESA_NCTS_P6_PYTHON` environment
variables to enable XSD validation. This validates structure only; it does not
implement national business rules, NCTS transport, authority response
verification, customs acceptance, or legal applicability.
See [`NCTS_TRANSIT_PROFILE_V2.md`](../../docs/NCTS_TRANSIT_PROFILE_V2.md) for
the reproducible command and exact scope. This is local structural and
receiver-binding validation only: it does not validate guarantee validity,
full national business rules, NCTS transport, MRN/authority responses,
customs acceptance, legal applicability, or production interoperability.

For `EU_EMIR`, a receiver can pin Article 9 and Article 7b independently under
`officialPayloadSchemas`, keyed by the exact actions `emir.report.submit` and
`emir.aar.submit`. Every configured submit action must have its matching pin;
the signed envelope carries that pin. The AAR path also binds the parsed
template's reporting counterparty, reporting date and reporting period to the
receiver profile and signed submission. The receiver must set
`representativenessRequired` from an independently established applicability
decision. These checks do not determine EMIR applicability or authenticate an
authority response.

For `CARF_DAC8`, a tenant owner may pin `officialPayloadSchema` to
`{ "schemaId": "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3", "version": "1.3", "sha256": "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c" }` in its receiver-owned `submissionProfiles` entry. The commercial verifier checks the exact payload string against the SHA-256-pinned XSD modules in `schemas/carf-dac8-2025-2263/`, rejects DTDs and inputs above 1 MiB, checks the schema effective date, and fails closed on unknown schema pins or invalid XML.

This verifies only the EU Member State automatic-exchange CARF 1.3 format in Implementing Regulation (EU) 2025/2263 Annex XVIII. It does not validate national DAC8 domestic filings, OECD CARF 1.5, tax facts, reporting scope, legal compliance, submission receipt or authority acceptance.

For `DAC7`, the private verifier supports one explicit national technical profile: the Slovak Financial Administration's published DPI OECD XML schema v1.0, receiver-pinned to `DAC7` / `SK` / `dac7.submit`. It does not imply that this is a universal EU domestic-filing schema or validate Slovak business rules. The XSD bundle and its published OECD1 example are provisioned locally from the authority's linked archives; the repository stores only SHA-256 pins, not the source XSDs or sample. To run these two conditional tests:

```powershell
pwsh -File scripts/provision-dac7-sk-dpi-schema.ps1 -Destination "$env:LOCALAPPDATA\Besa\schemas\dac7-sk-dpi"
$env:BESA_DAC7_SCHEMA_ROOT = "$env:LOCALAPPDATA\Besa\schemas\dac7-sk-dpi"
$env:BESA_DAC7_SAMPLE_PATH = "$env:LOCALAPPDATA\Besa\schemas\dac7-sk-dpi\dac7-example-oecd1.xml"
npm run test:commercial-verifier
```

The provisioner has fixed official source URLs, bounded downloads, no redirects, archive/member hash checks, and refuses to overwrite a non-empty destination. Without both environment variables, these two tests are explicitly skipped, not passed. This does not verify reportable-seller scope, tax data, national authority transport, acknowledgement, acceptance, or legal compliance.

For `EUDR`, the tenant owner can pin one of four `officialPayloadSchema` IDs: `EUDR_DDS_V4_ACCEPTANCE`, `EUDR_DDS_V4_PRODUCTION`, `EUDR_SD_V4_ACCEPTANCE` or `EUDR_SD_V4_PRODUCTION`, each with version `V4` and its exact recorded bundle SHA-256. The private verifier validates operation-specific DDS submit/amend/withdraw and SD submit/update/withdraw request bodies against the tenant-pinned XSD bundle, including action-to-root matching and the documented rejection of `groupedDeclarations` on a DDS amendment. It also checks synthetic submit, modification and overview response bodies. This remains local structure/correlation validation: pass the inner operation body, never a SOAP envelope; callers must authenticate and correlate SOAP/TLS/WS-Security themselves. The helper does not establish current `AVAILABLE` status, amendment deadline/extension, absence of competent-authority checks, authority-response authenticity, substantive compliance, customs clearance or downstream effects. Use synthetic data for local tests. Source artifacts, per-file hashes and reuse caveat are in `schemas/eudr-operator-api-v4/NOTICE.md`; fetch verification is available with `node --use-system-ca scripts/extract-eudr-v4-schema-snapshots.mjs` in environments that require Node to use the OS trust store. `--write` materializes absent files without replacing differing existing files.

For `ICS2_AIR`, the implemented official-format slice is synthetic `IE3F20` plus selected response/notification bodies `IE3R01`, `IE3N01`, `IE3N99`, `IE3N03`, `IE3Q01`, `IE3N10`, `IE3R07` and `IE3R08` in namespace release V2, plus `IE3N12` in namespace release V3. Message purpose is checked against the European Commission [ICS2 FAQ](https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2/faq_en); the XSDs come from the pinned BMF archive. These source XSDs are not redistributed because the BMF notice restricts republication for commercial purposes. Provision both sets to the same local root before running the verifier tests:

```powershell
pwsh -File scripts/provision-ics2-ie3f20-xsd.ps1 -Destination "$env:LOCALAPPDATA\Besa\schemas\ics2-ie3f20"
$env:BESA_ICS2_SCHEMA_ROOT = "$env:LOCALAPPDATA\Besa\schemas\ics2-ie3f20"
pwsh -File scripts/provision-ics2-ie3n12-xsd.ps1 -Destination "$env:BESA_ICS2_SCHEMA_ROOT\V3"
npm run test:commercial-verifier
```

Each provisioner verifies the official archive digest and each selected member, follows no redirects, applies size limits, and refuses to overwrite a non-empty folder. The V3 provisioner extracts both `IE3F10` (maritime submission) and `IE3N12` (air response) plus their shared dependencies. Without local schema files, the ICS2 XSD tests are explicitly skipped; they are not reported as passing. The IE3N12 V3 test also checks the receiver-supplied functional-reference correlation and a bounded subset of the BMF v3.20 data dictionary: cardinalities, selected field lengths, exact four-character document type, UTC date-time form, referral reference placement/cardinality, and the six pinned `CL768` values. The workbook hash and source archive are recorded in the readiness ledger. The XSD snapshot itself is described as generated from a baseline release. A reported DNL requests an operator stop, but remains unauthenticated input. The local response interpreter does not authenticate AS4 signatures, sender or authority identity, or transport provenance. An IE3Q01 body is likewise surfaced as a reported Do-Not-Load request, not treated as an authenticated hold decision by itself. This is not complete/current Release 3 CFSS/HTI conformance, official self-conformance, sender/EORI validation, AS4 connectivity, customs clearance, or legal filing authority. See `../../docs/REGULATORY_SCHEMA_SUPPORT_V2.md` for source provenance and boundaries.

For `CPSC`, a receiver may pin the documented Product Registry API V4 `/import` subset using `officialPayloadContract: { "contractId": "CPSC_EFILING_API_V4_IMPORT", "version": "4.0", "sha256": "327d4b2c337427e33287e7bed6fc04fcdbb347be26327c0503e54093fa81fa52" }`. The private validator checks bounded `productList` coreProduct/directives module pairs and selected documented field limits, types, enums, dates, and conditional lab/exemption/update fields. CPSC publishes a PDF contract, not a machine-readable JSON Schema; this local subset is not the CPSC implementation and cannot prove that a certificate, lab, product, or filing is valid. Local response interpreters separately parse the documented `/import`, `/getImportStatus`, and `/getImportLog` shapes; `Complete` is not treated as per-certificate acceptance, and the import log is matched to the submitted product/type/version keys. They do not authenticate the response transport, call the registry, or produce signed CPSC evidence. The official developer page requires a Software Development Account for integration tests; do not use an actual importer business account.

The receiver profile has an additive `officialPayloadContract` pin validated by the SDK. Actual CPSC payload validation runs only in this private commercial-verifier reference; the public SDK does not implement a CPSC API client or validator. The local test command is `npm run test:commercial-verifier`.

For `POSTAL_CUSTOMS`, the private verifier supports only structural validation of the UPU EDI M33 ITMATT 1.6.0 strict XML schema. The tenant-owned receiver pin must use schema ID `UPU_M33_ITMATT_V1_6_STRICT`, version `1.6.0`, SHA-256 `95bf584b759c8224e8c296f83666bd2e07287917c4297fbdd674efb23614037f`, and action `postal.itmatt.exchange`. UPU schema material is operator-provisioned and not redistributed here:

```powershell
pwsh -File scripts/provision-upu-m33-itmatt-schema.ps1 -Destination "$env:LOCALAPPDATA\Besa\schemas\upu-m33-itmatt"
$env:BESA_UPU_SCHEMA_ROOT = "$env:LOCALAPPDATA\Besa\schemas\upu-m33-itmatt"
$env:BESA_UPU_SAMPLE_PATH = Join-Path $env:BESA_UPU_SCHEMA_ROOT "m33-13_itmatt_1_6_0_example.xml"
npm run test:commercial-verifier
```

The official UPU example has an empty optional `<variant/>` that fails the strict XSD's minimum-length restriction. Tests preserve that failure and validate a derived synthetic copy with only that empty optional node removed. This is an M33 ITMATT item-data message shape, not customs filing, destination-specific EAD validation, clearance, hold/release, authority acknowledgement or external interoperability. The provisioner verifies fixed HTTPS archive/member hashes, applies byte limits, follows no redirects and refuses to overwrite a non-empty destination; it does not grant schema redistribution rights.

For `INTRASTAT_DE`, the receiver may pin only Destatis' published INSTAT/XML 6.2 base XSD using schema ID `INTRASTAT_DE_INSTAT_XML_6_2`, version `6.2`, bundle digest `709140613eb99f727f6503b61b275d39c61baf6002e877eccae7092a06ca75f2` and action `intrastat.report.submit`. Provision the exact official XSD into an empty folder:

```powershell
pwsh -File scripts/provision-intrastat-de-instat-xml-schema.ps1 -Destination "$env:LOCALAPPDATA\Besa\schemas\intrastat-de"
$env:BESA_INTRASTAT_SCHEMA_ROOT = "$env:LOCALAPPDATA\Besa\schemas\intrastat-de"
npm run test:commercial-verifier
```

Tests use synthetic declarations. After base-XSD validation, a bounded field check binds every declaration's reporter ID, period and flow to the receiver submission and checks selected guide requirements (`functionCode=O`, currency, per-item CN8/country fields, and dispatch partner IDs). This is only a subset: current code lists, CN8 nomenclature, all conditional national fields, thresholds/reportability, entity scope, .CORE/IDEV submission, official acknowledgement and acceptance remain unimplemented. See `../../docs/REGULATORY_SCHEMA_SUPPORT_V2.md` for source provenance.

This isolated example explores tenant-scoped verification and usage accounting
using the SDK built from this repository checkout. The commercial verifier's
regulatory-evidence path depends on V2 source APIs not present in the published
`@dorigjo/besa@1.6.0` package. This is not a managed BESA service, production
billing system, SLA, or customer onboarding product. Offline verification
remains available without this example.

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
commercial example dependencies, including the local SDK link:

```sh
npm ci
npm run commercial:evaluate
```

It builds the local proof producer, clean-installs this example's dependencies,
and generates temporary test-only keys. The commercial verifier then verifies
a two-hop delegated admission plus linked execution evidence using the checkout
SDK. The JSON report states the delegation-hop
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
routes. Before body parsing, the service applies an atomic PostgreSQL-backed
source-address limit (120 requests per database-clock minute) to exposed
verifier and account routes; replicas sharing the same database share the
counter, and a store failure returns 503. The keyed source hash uses
`DATABASE_URL`, so all replicas must use the same literal value for shared
buckets. This does not replace an edge/WAF limit against high-cardinality or
distributed floods, which can still consume database connections and create
source buckets. Source identity uses the immediate socket peer by default. For
proxy deployments, set `BESA_TRUSTED_PROXY_ADDRESSES` to the comma-separated
literal IPs of every trusted proxy hop. Forwarded addresses are honored only
when the immediate peer is explicitly trusted; the chain is bounded and
malformed chains are rejected. The proxy must safely overwrite or append
`X-Forwarded-For`. Direct deployments should leave this unset. OIDC discovery
and all discovered endpoints are restricted to the configured HTTPS issuer
origin, and redirects are rejected by the back-channel HTTP client.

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
Unsafe management operations require a login no older than five minutes.
Login state is one-time, short-lived, and bound to a Secure/HttpOnly browser
cookie. Sessions and API-key secrets are stored only as SHA-256 digests; an API
key is returned once. Workspaces start with empty trust stores and a 1,000
verification monthly cap, with at most ten workspaces, five active keys per
workspace, ten pending trust challenges, and 128 anchors per trust purpose.
Tenant API keys expire after 90 days by default. Operators may set
`BESA_API_KEY_TTL_SECONDS` from 300 seconds through 31,536,000 seconds (365
days); PostgreSQL establishes issuance and expiry timestamps and checks expiry
against its own clock on every authentication. Existing keys are migrated to expire 90 days
after their recorded creation time. Expiry is independent of tenant entitlement
and trust-anchor lifecycle.

Trust enrollment requires the authenticated owner, a short-lived server
challenge, and an Ed25519 proof of possession over BESA's domain-separated
challenge message. This proves control of the proposed private key, not that
the key belongs to a legitimate issuer or is appropriate for the selected
purpose. The tenant owner must verify issuer identity and key purpose through
an independent channel before enrollment. Revocation is owner-controlled and
takes effect on subsequent database-backed verification requests.

For planned regulatory issuer rollover, first enroll the replacement key with
proof of possession, then call the activation route below. The database
transaction switches the receiver's active issuer key and retires the previous
active key at one timestamp, with an append-only audit event. New admission
accepts only the active issuer key. Historical verification may accept a
retired key only for evidence issued no later than its retirement timestamp;
revoked keys remain rejected. To roll back, activate another still-trusted
active or retired key. This is owner-controlled configuration, not proof of
the issuer's legal identity.

Stripe settings are optional in account mode. If omitted, billing endpoints
return `BILLING_NOT_CONFIGURED`; onboarding does not grant paid entitlement.
Enable sandbox billing only when all of `STRIPE_SECRET_KEY` (test-mode only),
`STRIPE_WEBHOOK_SECRET`, and `BESA_BILLING_RETURN_ORIGIN` are configured. The
server rejects live-mode keys. Plan prices are selected by server-side
`STRIPE_PRICE_*` configuration, never by the client.

Managed Payments Checkout is an optional test-mode setting. It is disabled by
default and enabled only when `STRIPE_MANAGED_PAYMENTS_ENABLED=1` is set along
with the complete sandbox billing configuration; values other than `0` or `1`
are rejected. This adds `managed_payments.enabled=true` to the existing
subscription Checkout Session without changing the existing default flow.
Managed Payments still requires an eligible direct digital product and an
eligible tax code configured in Stripe. The local test verifies request
construction only; it does not establish account eligibility, metered-price
compatibility, tax behavior, authority acceptance, or production readiness.
Do not enable it outside Stripe test mode until the complete sandbox cycle has
passed and the account/product eligibility is confirmed.

### Optional local sandbox qualification (Windows)

From Windows PowerShell 5.1 in this checkout, run
`& '<checkout-root>\scripts\stripe-sandbox-qualification.ps1'`. It accepts
only `sk_test_` or `rk_test_` keys and removes the temporary process key when
the run ends. To avoid repeated entry, it can read a test key from the signed-in
user's Windows Credential Manager entry `BESA/StripeSandboxQualification`.
Persist a newly entered key only when explicitly using `-SaveCredential`; the
stored value is revalidated before use. Remove it with
`scripts/remove-stripe-sandbox-credential.ps1`. The runner invokes Stripe CLI
using its existing OAuth login after removing API-key environment variables
from that child process. Docker, Node, npm and the globally installed Stripe
CLI must be available.

The 2026-12-13 authenticated baseline run verified test-mode account binding,
real Checkout Session creation/expiry, a trial subscription's creation and
cancellation webhooks, entitlement changes, and meter-event API acceptance; it
also observed three persisted provider events, zero paid charges, and confirmed
cleanup. The harness also runs the Commercial Verifier and PostgreSQL suites.
That baseline did **not** enter or complete hosted Checkout: Stripe requires a
customer interaction there. It therefore does not qualify a paid Checkout
conversion, invoice payment, Managed Payments eligibility, tax behavior, or live
billing. The separate Managed Payments mode requires an actual hosted sandbox
payment and is not qualified yet. The harness creates a
clearly marked sandbox customer and may create a marked one-cent monthly test
Price if absent; those non-secret test objects remain in the existing sandbox.
The test subscription is a long trial and is canceled during cleanup. Output
contains only allowlisted result fields. See
[Managed Payments qualification status](./STRIPE_MANAGED_PAYMENTS_QUALIFICATION.md)
for the exact verified scope and open blockers.

Operational probes:

| Method and path | Purpose | Behavior |
| --- | --- | --- |
| `GET /health` | Process liveness | Returns `200` while the HTTP process can serve requests; it does not claim database readiness. |
| `GET /ready` | Dependency readiness | Consumes the shared source-address limit, then performs `SELECT 1`; probe failure returns generic `503 DATABASE_UNAVAILABLE`. If the shared limiter store is unavailable first, its generic `503 RATE_LIMIT_STORE_UNAVAILABLE` is returned instead; excess requests return `429`. |

Configure deployment probes separately: restart on failed liveness, and remove
the instance from service on failed readiness. The readiness result checks only
PostgreSQL connectivity, not Stripe, OIDC, authority schemas, or production
customer configuration. In proxy deployments, trust only proxies that sanitize
forwarded-address headers and apply an upstream request limit as documented
below.

Account route contract:

| Method and path | Purpose | Authorization |
| --- | --- | --- |
| `GET /v1/account/login` | Start OIDC authorization-code + PKCE login | Rate-limited; creates one-time browser-bound state |
| `GET /v1/account/callback` | Complete the fixed OIDC callback | OIDC state cookie, issuer/audience/nonce/signature/expiry validation |
| `GET /v1/account/session` | List the signed-in owner's workspaces | Secure session cookie |
| `POST /v1/account/logout` | Revoke the current session | Session, exact `Origin`, CSRF cookie/header |
| `POST /v1/tenants` | Create a workspace with policy, optional classification and regulatory profiles, and audience | Recent session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/api-keys` | Issue a one-time API secret with configured expiry | Recent owner session, exact `Origin`, CSRF |
| `DELETE /v1/tenants/{id}/api-keys/{keyId}` | Revoke an API key | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/api-keys/{keyId}/rotate` | Atomically revoke one key and issue its one-time replacement with a fresh configured expiry | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/trust-challenges` | Create a short-lived issuer-key challenge | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/trust-challenges/{challengeId}/confirm` | Activate a key after signed proof of possession | Recent owner session, exact `Origin`, CSRF |
| `POST /v1/tenants/{id}/trust-anchors/regulatory/{keyId}/activate` | Atomically activate an enrolled regulatory issuer key and retire the previous one | Recent owner session, exact `Origin`, CSRF |
| `DELETE /v1/tenants/{id}/trust-anchors/{purpose}/{keyId}` | Revoke an enrolled trust anchor | Recent owner session, exact `Origin`, CSRF |
| `GET /v1/tenants/{id}/audit` | Read workspace control events | Owner session |

For planned zero-downtime rotation, issue a replacement, install and verify it
in clients, then revoke the old key; both may be active during that migration
window. For an immediate cutover, `POST .../api-keys/{keyId}/rotate` revokes the
old key and creates its replacement in one PostgreSQL transaction, with one
append-only audit event. The replacement secret is returned once and only its
hash is persisted. The old secret stops authenticating as soon as the
transaction commits, so switch clients as part of the same controlled cutover.
A lost response may leave the committed replacement secret unavailable; the
authenticated owner can issue another key. Revoke a suspected-compromised key
immediately if no replacement is needed. The tenant limit is five active keys.

Audit `eventType` distinguishes `trust_anchor.enrollment_challenge_created` from
`trust_anchor.enrolled`: creating a challenge is not enrollment. The latter is
recorded only after a valid proof of possession atomically consumes the
challenge and activates the receiver-owned key.
`trust_anchor.issuer_rotated` records the new active key and previous key ID.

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

A workspace may also be created with a `regulatory` object containing a
validated `policy` bundle, `issuerId`, `issuerPublicKeyId`, expected
`executorId`, and owner-configured `trustedApprovers`. Its regulatory trust
store starts empty. Enroll the issuer and any approval keys using the
`regulatory` trust-challenge purpose; the public key ID must match the IDs in
the profile. Enrollment proves possession of a key, not corporate identity or
organizational authority. Those identity and role bindings remain the owner's
responsibility. The profile, trust anchors and approver bindings are
tenant-specific and are used as receiver-owned verification inputs.

`POST /v1/verify/pre-execution` requires the tenant bearer key and an
`Idempotency-Key`. Its body is `{ "input": ..., "receipt": ... }`,
optionally extended with `"execution": { "result": ..., "evidence": ... }`
and/or `"regulatory": { "evidence": ..., "approvals": [...] }`.
When execution evidence is supplied, the operator must configure the expected
executor, recorder key ID, and execution trust store; the service verifies the
evidence link against the signed admission. The response verifies a historical
decision using the SDK's full admission verifier. It always reports
`authorizedNow: false`; it never grants execution.
When regulatory evidence is supplied, the verifier uses only the authenticated
tenant's stored policy, issuer, executor, approval bindings and regulatory
trust anchors. It checks the signed policy evaluation, exact action/request,
tenant, audience, issuer, executor, approval quorum, and validity against the
configured historical policy. A request carrying the `besaRegulatoryV2`
context binding is invalid if its regulatory evidence is omitted. Results
include per-control decisions and do not determine legal applicability,
current authorization, regulatory compliance, or external effects.
Authenticated verification attempts are metered transactionally, including
invalid signed evidence, while malformed JSON is rejected before usage is
reserved. Reusing an idempotency key with the same body does not double-count;
reusing it with different bytes returns a conflict. The database row's
entitlement status and monthly cap are authoritative and fail closed.

`POST /v1/billing/checkout` accepts only a server-configured plan alias and
returns a Stripe sandbox Checkout URL. PostgreSQL allows at most one pending
checkout per tenant. Stripe sessions expire after 22 hours, but the reservation
is not released by local time alone: a signature-verified `checkout.session.expired`
event must match the tenant, attempt key and session. The completed-session
webhook is bound to the same tuple before it may change entitlements. Only a
digest of the client idempotency key is stored. Same-key retries reuse the
pinned Stripe request parameters and provider key; conflicting attempts return
`409 CHECKOUT_ALREADY_PENDING`, while an expired session without a confirming
webhook returns `409 CHECKOUT_EXPIRY_UNCONFIRMED`. Terminal attempts cannot
create a new provider session with the same client idempotency key; intentional
renewal requires a new key. Session URLs are returned to the caller but are not
stored. A canceled tenant reuses its existing Stripe customer.
`/v1/billing/portal` returns a portal URL only for an active tenant with a
customer association. The webhook endpoint validates the exact raw body with
Stripe's SDK, rejects live-mode events, deduplicates event IDs in PostgreSQL,
and stores subscription status by subscription ID. Entitlement is aggregated
across the tenant's subscriptions, so canceling one does not cancel another
active subscription. Event ordering is per subscription; ambiguous equal-time
conflicts become `indeterminate` and block verification. An invoice failure
without an exact subscription reference is rejected without changing tenant
entitlement. Before a new checkout for a canceled customer, the service
reconciles `status=all` subscriptions with Stripe using bounded pagination and
validates customer and tenant metadata; any nonterminal subscription blocks
checkout, while an incomplete or unavailable listing fails closed. PostgreSQL
reserves checkout atomically across replicas, but Stripe and PostgreSQL do not
share a transaction, and changes made outside this integration remain an
external reconciliation boundary.

Every HTTP endpoint first claims one of 120 requests per observed source
address per database-clock UTC minute in PostgreSQL. The address is HMACed with
`DATABASE_URL`; raw addresses are not stored. All replicas must use the same
`DATABASE_URL` for source buckets to be shared. Expired source buckets are
removed in bounded batches during subsequent traffic. Deployments must apply
`schema.sql` before running the updated service. Forwarded client-IP headers
are ignored unless the immediate peer is in the operator-configured
`BESA_TRUSTED_PROXY_ADDRESSES` list; in that case, the bounded and validated
forwarded chain is resolved from the nearest untrusted hop. Operators must
configure only proxies that sanitize the header. This shared source limit fails closed on store errors and is separate from
authenticated verification requests' additional atomic per-tenant limit and
the monthly billable usage quota. These limits are reference defaults, not a
plan entitlement or a substitute for upstream DDoS controls.

The OIDC account path is a self-hosted reference implementation, not a
production-ready public signup service. It has no email verification beyond
the configured OIDC provider's claims, organization verification, invite or
multi-member administration, external identity-proofing, automated key
provenance checks, migration runner, hosted deployment, production monitoring,
or account recovery workflow. Its IP-based account and unauthenticated-request
limit is a shared PostgreSQL source bucket, but a proxy deployment can still
aggregate clients under one observed proxy address. Trust ownership and legal
organization authority remain operator responsibilities. The monthly quota
remains a hard cap. The audit table rejects normal update/delete/truncate
operations, but a database owner or superuser can alter the schema or disable
triggers; it is not cryptographic or externally immutable evidence.

## Optional Stripe metering reference

The PostgreSQL usage reservation can also write one Stripe meter event to a
transactional outbox when an operator explicitly sets both
`stripe_customer_id` and `stripe_meter_event_name` on that tenant row. The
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

The local mock and PostgreSQL tests do not contact Stripe. The authenticated
test-mode baseline accepted a real meter-event API request, but did not verify
meter-event invoice inclusion, billing settlement, or Managed Payments. This
outbox does not make the example a financial ledger, production billing system,
or verified invoice pipeline.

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
policy before high-volume production. The optional outbox can submit usage
meter events; the authenticated baseline sandbox accepted a meter-event API
request but did not verify invoice inclusion or payment settlement. Configured
subscription prices and their invoice behavior remain unqualified. Managed
Payments also remains unqualified. This is a technical prototype, not a
financial ledger or billing accuracy claim.

## Reproducing official-schema tests

The structural schema tests use operator-provisioned source artifacts and do
not redistribute them. On Windows PowerShell, provision the currently
supported public snapshots into a fresh temporary directory. Each script pins
the source archive and extracted schema files by SHA-256 and refuses to
overwrite a non-empty destination:

```powershell
$schemaRoot = Join-Path $env:TEMP ("besa-schemas-" + [guid]::NewGuid().ToString("N"))
.\scripts\provision-ics2-ie3f20-xsd.ps1 -Destination (Join-Path $schemaRoot "ics2")
.\scripts\provision-ics2-ie3n12-xsd.ps1 -Destination (Join-Path $schemaRoot "ics2\V3")
.\scripts\provision-dac7-sk-dpi-schema.ps1 -Destination (Join-Path $schemaRoot "dac7")
.\scripts\provision-intrastat-de-instat-xml-schema.ps1 -Destination (Join-Path $schemaRoot "intrastat")
.\scripts\provision-upu-m33-itmatt-schema.ps1 -Destination (Join-Path $schemaRoot "upu")
$env:BESA_ICS2_SCHEMA_ROOT = Join-Path $schemaRoot "ics2"
$env:BESA_DAC7_SCHEMA_ROOT = Join-Path $schemaRoot "dac7"
$env:BESA_DAC7_SAMPLE_PATH = Join-Path $schemaRoot "dac7\dac7-example-oecd1.xml"
$env:BESA_INTRASTAT_SCHEMA_ROOT = Join-Path $schemaRoot "intrastat"
$env:BESA_UPU_SCHEMA_ROOT = Join-Path $schemaRoot "upu"
$env:BESA_UPU_SAMPLE_PATH = Join-Path $schemaRoot "upu\m33-13_itmatt_1_6_0_example.xml"
$aarRoot = Join-Path $env:TEMP ("besa-emir-aar-" + [guid]::NewGuid().ToString("N"))
.\scripts\provision-esma-emir-aar-templates.ps1 -Destination $aarRoot
$env:BESA_EMIR_AAR_TEMPLATE_ROOT = $aarRoot
npm ci --ignore-scripts --prefix examples/commercial-verifier
npm test --prefix examples/commercial-verifier
```

These are local schema-validation tests using the specified snapshots and
synthetic mutations. They do not run regulator self-conformance, contact an
authority, or authenticate any response. EMIR Article 9 validation additionally
requires an operator-held license and the exact XSD at
`BESA_EMIR_SCHEMA_ROOT`; no positive EMIR instance test is claimed without
that material. The Article 7b AAR tests use the separate official four-template
CSV package; the report must set receiver-owned `representativenessRequired`
from an independently established applicability decision. Passing these local
tests is not a filing, reportability decision or competent-authority acceptance.
The temporary directories are retained for inspection and can be removed by
their operator after testing.

### DORA RoI full taxonomy test

The DORA Register of Information validator uses a separate offline Arelle
2.48.1 environment. Download the EBA Reporting Framework 4.0 taxonomy archive
from the official EBA page and the Eurofiling taxonomy package 2.2 through its
official distribution. Place them in a dedicated directory as
`taxonomy-v4.zip` and `eurofiling-2.2.zip`; the validator checks the archive
SHA-256 values and the three nested EBA package digests before each report is
evaluated. The synthetic positive and unknown-header negative report packages
used in the local test are not redistributed.

```powershell
$env:BESA_DORA_SCHEMA_ROOT = "C:\path\to\operator\dora-schemas"
$env:BESA_DORA_ARELLE_PYTHON = "C:\path\to\arelle-2.48.1\Scripts\python.exe"
$env:BESA_DORA_SAMPLE_PATH = "C:\path\to\synthetic-positive-report.zip"
$env:BESA_DORA_INVALID_SAMPLE_PATH = "C:\path\to\synthetic-invalid-report.zip"
node --test examples/commercial-verifier/test/dora-roi.test.mjs
```

The DORA payload wrapper is `BESA_DORA_ROI_ZIP_V1:<base64>`. The adapter
rejects input outside its fixed ZIP bounds, runs one Arelle process per
commercial-verifier process at a time, disables network access and persistent
Arelle configuration, suppresses raw Arelle diagnostics, and fails closed on
incomplete assertion results or a 90-second timeout. Full local validation
took approximately 45 seconds per package. The HTTP API is capped at 1 MiB;
this does not cover larger register uploads. This is a local EBA taxonomy
validation demonstration, not a competent-authority filing or acceptance.
