# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - Unreleased

### Added

* Add an additive V2 execution and regulatory-policy surface for receiver-owned
  profiles, exact-action admission, trusted approvals, replay enforcement and
  portable verification evidence. See `docs/MIGRATION_V2.md` for adoption and
  compatibility guidance.
* Add receiver-pinned regulatory submission contracts and optional
  operator-provisioned validation for selected official schemas. Structural
  validation is not authority acceptance, legal applicability, or regulatory
  compliance; profile maturity and external limits are recorded in
  `docs/REGULATORY_PROFILE_READINESS_V2.json`.
* Add shared execution examples, independent verification vectors, commercial
  verification controls, and integration qualification for PostgreSQL replay,
  MCP, Agentgateway, containers, and n8n.
* Require a receiver-pinned CHED working-calendar policy for protected Part I
  admission; it counts configured local working dates and does not infer legal
  applicability or derogations.
* Enforce the Commercial Verifier's per-source request cap through shared
  PostgreSQL state across replicas; forwarded client addresses are used only
  behind explicitly trusted proxy IPs, and admission fails closed on store or
  proxy-chain errors.

### Compatibility

* Existing V1 artifact formats, canonicalization, signature domains, frozen
  vectors, and verification semantics remain unchanged. V2 APIs are additive;
  existing V1 consumers need not migrate to keep verifying historical
  artifacts. This statement does not promise compatibility for undocumented
  internal APIs or unreleased development-branch interfaces.

### Changed

* Keep launch and channel-planning documents in the repository but exclude them
  from the published npm tarball; retain the V2 migration guide and technical
  integration documentation in the package.

### Qualification limits

* This entry describes an unpublished release candidate. No npm publication,
  authority sandbox acceptance, production interoperability, legal review,
  customer adoption, or commercial validation is implied.

## [1.6.0] - 2026-12-07

### Added

* Allow protected pre-execution runtimes to enforce a snapshotted,
  receiver-configured action classification policy before admission and again
  immediately before the protected callback. When enabled, require its
  domain-separated policy digest in the signed request context. V1 receipt
  schema, signature domain, and historical signed bytes are unchanged; an
  independent verifier still needs the original request and receiver policy.

### Security

* Classification policies configured at the protected receiver are checked
  before requesting admission and rechecked immediately before execution.
  Missing, substituted, or non-allowing policy bindings fail closed without
  invoking the protected callback.

## [1.5.0] - 2026-12-07

### Added

* Additive deterministic action classification for explicit operator rules,
  including `REQUIRE_APPROVAL`; it cannot authorize execution, and the
  existing action policy and pre-execution admission remain mandatory.

### Security

* Unknown classification outcomes fail closed. Classification and execution
  authorization remain separate checks; `REQUIRE_APPROVAL` is not approval
  evidence and cannot invoke a protected handler.

### Documentation

* State the supported release line by reference to the qualified npm release,
  avoiding stale source-version claims and distinguishing tags from publication.

## [1.4.0] - 2026-12-04

### Added

* Self-hosted, loopback-only Dashboard for SDK-backed artifact and pre-execution
  admission verification, exact action inspection, trust boundaries, reports,
  and an in-memory DENY/ALLOW simulator. No hosted service, database or telemetry.
* A three-process local proof that transfers a signed admission artifact to a
  protected executor and verifies linked result evidence in a separate process;
  parameter substitution and replay are rejected without extra handler calls.
* Optional `PostgresReplayStore` and an exported static schema migration for
  atomic replay claims across processes sharing one PostgreSQL primary. The SQL
  driver remains application-supplied; a digest-pinned local integration test
  covers concurrent claims, restart persistence, namespace separation and
  fail-closed database outage behavior. Each claim now commits its explicit
  transaction before reporting success; ambiguous commit failures block the
  executor. This is not exactly-once execution.
* The installed-package smoke runner bounds subprocess execution and reports
  timeout failures instead of waiting indefinitely on dependency installation.

### Changed

* `PostgresReplayStore` now accepts a pool with `connect()` and owns the
  claim transaction. This replaces the callback form present only on the
  unpublished 1.4.0 development branch; published 1.3.0 has no PostgreSQL
  replay adapter. Pass the application `pg.Pool` directly.

### Security

* Dashboard bundles are size-bounded and decoded by the shared strict JSON
  parser. Static serving is allowlisted, the local Host boundary is checked,
  and UI strings are rendered as text.

* Replaced the current Golden test endpoint with `https://golden.example.com/mcp`.
  The v1.4 conformance vector set is newly signed with a dedicated test-only
  Ed25519 key; hashes, key ID and signatures therefore have a new vector
  identity. Artifact version 1, canonicalization, hash domains, signature
  algorithms and verification semantics are unchanged. The immutable v1.3
  vector remains available for historical verification via
  `git show v1.3.0:conformance/golden-v1.json`; prior tags and published
  packages are not rewritten. The endpoint is test data only and is never
  contacted by smoke tests.

## [1.3.0] - 2026-10-04

Security-boundary hardening with one additive SDK decoder. Existing v1.0,
v1.1 and v1.2 signed schemas, canonical bytes, hash/signature domains and
object-based verification APIs remain unchanged. No artifact migration is
required. Custom raw JSON transports must decode before object verification.

### Added

* `parseArtifactJson(textOrUtf8Bytes)`, shared by SDK/offline integrations,
  JSON file loaders, CLI reads and the self-hosted verifier.
* Frozen positive/negative JSON-boundary conformance vectors, deterministic
  parser fuzz cases and actual CLI/HTTP/file/offline regression tests.
* Frozen-admission substitution checks proving zero executor invocations for
  changed identities, authority, action, parameters, policy, context or validity.
* Vendor-neutral trust-contract audit: existing artifacts cover the admission
  primitive; runtime enforcement and signed authorization proof remain separate.

### Security

* Reject duplicate decoded keys at every depth, including escaped spellings
  and identical values, rather than accepting the final member silently.
* Reject malformed UTF-8/JSON, leading BOM, unpaired Unicode surrogates, lossy
  decimal tokens and excessive raw/canonical input limits before verification.
  Arbitrary Unicode is not silently normalized; finite binary64 canonical
  output and existing NFC identity-schema rules remain supported.
* Object APIs cannot recover ambiguity already erased by an external parser.
  No permissive-parser fallback is allowed at a protected execution boundary.

No OpenShell adapter, NVIDIA dependency, new runtime artifact, sandbox,
gateway, credential broker, hosted requirement, database or telemetry is added.
External integration remains an adoption gate, not a claim from local tests.

## [1.2.0] - 2026-10-03

Additive authority, admission-receipt and executor APIs. Existing v1.0/v1.1
artifact bytes and verification remain unchanged. Wrapper inputs are now detached
and frozen; mutating handlers/mappers must create working copies. See
`docs/RUNTIME_ADMISSION.md` for migration and deployment guarantees.

### Added

* Signed External Authority v1 and Pre-execution Admission Receipt v1 with
  exact request/context, policy/version, identity, authority/assertion and
  delegation binding; independent offline and historical verification.
* `withPreExecutionAdmission`: verified receipt storage before the executor,
  enforced atomic replay, final authority/policy checks and linked result evidence.
* `withBesaExecutor`: independent supplied-receipt verification, host-authenticated
  caller matching and executor binding through the signed request context.
* `FileReplayStore`: atomic persisted claims across local processes, fail-closed
  strict file/directory fsync and explicit weaker process-crash mode. Partial
  claims remain spent; no automatic retries, cleanup or exactly-once claim.
* Real content-addressed CI artifact publisher reference with no-replace atomic
  publication, restart replay rejection and operation-specific idempotency.
* Frozen public pre-execution ALLOW/DENY conformance vector and verification tests.
* Provider-neutral adapters for externally verified OAuth/EMA access tokens,
  pinned SPIFFE workloads and Besa delegation chains; no bearer tokens in receipts.
* Executable deny/allow integration reference, adversarial tests, explicit
  protocol/threat documentation and migration guidance. Existing artifact bytes
  and verification paths are preserved.

### Security

* Runtime/MCP/HTTP call snapshots are detached and frozen across asynchronous
  checks; malformed replay responses fail closed.
* Policy/delegation constraints require own data fields, preventing inherited
  property substitution. Future-issued delegations cannot authorize execution.
* Executor verification observes policy and trust-store replacement during
  asynchronous receipt/replay work; a late revocation blocks the callback.
* Package allowlists and checks exclude private traction files and local projects.

## [1.1.1] - 2026-09-23

Adoption and installed-demo patch. No protocol artifact, signature domain, SDK
export, or existing CLI command changes. v1.0 and v1.1 artifacts remain
compatible.

### Added

* `besa demo`, an installed-package exact-action demonstration that proves an
  authenticated production-delete request is denied before its handler, then
  signs and verifies the allowed staging-deploy path and linked evidence.
* Focused generic TypeScript, HTTP-handler, and MCP integration references.
* Factual Besa-vs-IAM, Besa-vs-MCP-Auth, and Besa-vs-observability guides plus a
  compact security-credibility index.
* Discovery audit, integration targets, measured distribution plan, architecture
  SVG, media specification, and channel-specific v1.1 launch drafts.
* `npm run traction`, a local public-API report for npm download windows,
  GitHub stars/forks/issues, external issues, and the latest release. It embeds
  no product telemetry and generates no traffic beyond those API reads.
* A CLI regression test and package-surface assertion for `dist/demo.js`.

### Changed

* README and static site now lead with the precise boundary between IAM/OAuth/
  MCP authentication and exact-action admission, using the protocol-correct
  `DELETE production-db` denial example.
* npm keywords and package contents now expose the current authorization,
  security, integration, and evaluation surfaces without renaming the package.
* Contributor and issue/PR templates now cover v1.1 artifacts, replay, evidence,
  Hosted Verifier failures, feature-freeze rules, and all release gates.
* Measured local benchmark values are visible from the README with methodology
  and non-SLA limitations.

### Fixed

* Oversized Hosted Verifier requests now return the structured `413` response
  without closing the connection while the client is still uploading the body.

### Security

* No independent third-party security audit has been completed.
* Demo authentication is explicitly labeled as upstream input; Besa does not
  claim to authenticate AWS identities or contact AWS.
* Evidence and replay limitations remain unchanged and prominently documented.

## [1.1.0] - 2026-09-22

Consequential Action Admission release. This release is additive: existing v1
signed artifacts, CLI behavior, and SDK exports remain compatible. Migration
for v1.0/v1.0.1 users is **not required**.

### Added

* `ActionEnvelopeV1`: a strict, bounded canonical representation of an exact
  principal/agent/tool/operation/resource/request/constraint/expiry/nonce
  tuple, with deterministic domain-separated identity.
* `ActionPolicyV1`: a small strict YAML/JSON policy format and deterministic
  allow/deny engine for exact principals, agents, tools, operations, resources,
  scopes, risk, exact constraints, and numeric maximums.
* `DelegationV1`: signed root-to-agent delegation chains with enforced
  operation, resource, scope, constraint, and validity-window narrowing.
* `ActionCapabilityV1`: signed ALLOW/DENY contracts bound to the exact Action
  Envelope hash, redundant action fields, constraints, nonce, expiry, policy,
  delegation chain, and issuer identity.
* `ActionEvidenceV1`: signed linkage between an exact action, allow capability,
  optional legacy receipt, supplied execution-result hash, executor, recorder,
  and ordered timestamps.
* Explicit replay architecture: `ReplayStore`, verification-only mode,
  bounded atomic in-process enforcement, replay-key domain separation, and
  fail-closed runtime requirements for customer-provided durable stores.
* `withBesa(config, handler)` and `withBesaMcp(config, handler)`. The wrappers
  verify exact authorization and consume replay state before handler execution,
  then append signed success or failure evidence. MCP calls additionally bind
  the exact tool name and canonical arguments hash.
* `AppendOnlyEvidenceLog`, a bounded canonical JSONL sink with in-process
  serialization, regular-file/symlink checks, no-follow where supported, and
  fsync after each append.
* Four consequence demos (deployment, destructive database action, external
  payment-rail mock, privileged MCP call) through `npm run demo`.
* Published v1.1 positive and negative conformance vectors plus
  `npm run conformance`; deterministic fuzz-style security tests cover parser
  totality and action-identity mutation invariants.
* `npm run benchmark` reports machine, Node/OS, methodology, iterations,
  median, p95, and p99 for canonicalization, hashing, signature verification,
  admission, and full action-chain verification.
* A self-hosted v1.1 Hosted Verifier distribution with action schema,
  capability, delegation, evidence, and signed action-admission endpoints;
  independent `--action-trust` verification does not load a private key.
* Non-root multi-stage Dockerfile, constrained build context, read-only
  container smoke test in CI, strict action-policy and environment examples,
  architecture/audit/contribution documents, and deployment instructions.

### Changed

* Hosted Verifier security defaults now include a 120 requests/minute
  per-address limit, 1 MiB body bound, request/header/keep-alive timeouts,
  bounded headers and requests per socket, JSON media-type enforcement,
  query/expectation rejection, secure response headers, health/readiness,
  aggregate metrics, and structured metadata-only access logs.
* `/v1/admit` and `/v1/actions/admit` require a 32-4096-character
  non-whitespace bearer token whenever signing admission is enabled. Token
  comparison hashes both values and uses timing-safe equality.
* README, specification, security policy, threat model, runtime guide, and
  hosted-verifier guide now describe exact-action admission, trust boundaries,
  deployment modes, and non-guarantees consistently.

### Security

* Canonical array traversal now inspects property descriptors and rejects
  accessor-backed indices without invoking getters, closing an input-side
  effect and ambiguity gap while preserving sparse-array JSON behavior.
* Detailed manifest and admission-attestation verification now converts
  malformed public-key parsing into stable fail-closed verification results
  instead of allowing an exception to escape.
* Trusted v1.1 verification is separated from signing admission, allowing a
  least-privilege verifier to load public trust only.

### Limitations

* No independent third-party security audit has been completed.
* Signatures bind a nonce but global one-time execution requires an external
  atomic replay store. The built-in in-memory store is process-local.
* Signed Action Evidence proves links to supplied result data, not independent
  observation of a real-world side effect.
* The self-hosted server does not provide TLS, identity, managed keys, durable
  evidence retention, multi-tenant authorization, or a Besa-operated public
  instance. Operators own those controls.

## [1.0.1] - 2026-08-12

Positioning patch. No protocol, artifact, or API changes.

### Changed

* Aligned CLI positioning with Besa's cryptographic admission and evidence
  infrastructure category (`besa --help` tagline).
* Removed outdated early-access wording from the CLI security guidance.
  Preserved explicit production security guidance (encrypted-at-rest keys,
  never commit `.besa/`) and added a pointer to review `SECURITY.md` and
  the trust model before production deployment.
* Synced `package-lock.json`'s version field, which had been left at
  `0.1.0` since before the 1.0.0 release.

## [1.0.0] - 2026-08-12

First stable release. The CLI surface, SDK exports, and every signed-
artifact format (`SignedManifest`, `Receipt`, `KeyRotation`,
`AdmissionAttestation`) are now frozen — a future breaking change to any
of them requires a major version bump. No independent third-party
security audit has been performed (see `docs/V1_SECURITY_RELEASE_REVIEW.md`).

### Added

* `SPEC.md` and `conformance/golden-v1.json` now ship inside the published
  npm package. The specification and its frozen test vectors were
  previously repo-only, which meant anyone building an independent
  verifier from the package alone had neither the normative rules nor a
  way to self-check against real signed artifacts. Independent
  implementability is the point of freezing a format, so the spec now
  travels with the code.
* `conformance/golden-v1.json` — publishable v1 conformance vectors
  (canonical-ordering vector, public key, hashes, a signed manifest, and a
  receipt). A test asserts the published file stays identical to the
  frozen in-repo fixtures and that the published bytes themselves verify,
  so the vectors external implementers receive can never drift from the
  implementation.
* `besa keys fingerprint` — prints the local signing key's SHA-256
  fingerprint in colon-grouped hex, without needing to parse `besa keys`'
  JSON output.
* `besa keys export-public` — prints the local public key (base64 DER)
  alone, for scripting and sharing.
* Key passphrases (`sealKeyPair`/`openKeyPair`) now require at least 8
  distinct characters in addition to the existing 16-1024 byte length
  check, rejecting trivially-guessable low-entropy passphrases that
  previously passed length validation alone.
* Windows ACL hardening for `.besa/key.json` and archived rotation keys:
  `icacls` now restricts the file to the current user (POSIX already did
  this via `chmod 0600`; Windows had no equivalent until now).
* `besa export-evidence <manifest> <receipt>` — exports an already-signed
  manifest + receipt as a structured "Evidence Envelope" JSON document for
  external audit / evidence-retention workflows (`docs/EVIDENCE_ENVELOPE.md`).
  Reuses the existing `verify`/`verify-receipt` verification path; issues no
  new signature and makes no new trust decision. Exported from the SDK as
  `createEvidenceEnvelope`.
* `npm run sbom` — generates a CycloneDX software bill of materials via the
  native `npm sbom` command (no new dependency).
* `besa serve` — a stateless hosted verifier over HTTP, wrapping the exact
  signature-verification functions the CLI already uses
  (`docs/HOSTED_VERIFIER.md`).
* `besa serve --trust <file>` — opt-in, non-consuming runtime admission
  endpoint (`POST /v1/admit`) issuing signed `AdmissionAttestation`s
  without ever acquiring the local meter lock, so it cannot block the
  server's event loop or be used to remotely exhaust budget
  (`docs/RUNTIME_ADMISSION.md`).
* `GET /metrics` on the hosted verifier — read-only, in-memory, per-process
  request counters (`requestsTotal`, `requestsByRoute`, `requestsByStatus`,
  `rateLimitedTotal`), reset on restart. Always available, no
  authentication (matches the rest of the server's public-endpoint model).
* `besa serve --rate-limit <n>` — opt-in, fixed-window rate limiting keyed
  by client remote address, off by default. Rejects with `429` and a
  `Retry-After` header before the request body is even read.
* `besa serve --host <addr>` — explicit opt-in for binding beyond loopback
  (see Security, below, for why this exists).
* Structured JSON access logging (method/route/status/duration) to stdout
  for every request the hosted verifier handles — metadata only, never
  headers, bodies, keys, or signatures.
* Graceful shutdown (`SIGINT`/`SIGTERM`) and a `clientError` handler for
  `besa serve`, so malformed low-level HTTP or a signal closes the server
  cleanly instead of dying mid-request.

### Security

* Fixed: `besa serve` bound to every network interface by default despite
  its startup banner saying "listening on http://localhost:<port>" —
  reachable from other machines on the same network without the operator
  realizing it. Now binds to `127.0.0.1` (loopback-only) by default;
  `--host` opts into a wider bind explicitly and prints a visible warning.
* Fixed: `readJsonFile()` labeled every file-read error — including a
  plain missing-file `ENOENT` — as `"invalid JSON at <path>"`, misleading
  anyone who pointed the CLI at a typo'd or missing path into debugging a
  JSON syntax error that didn't exist. A missing/unreadable file now
  surfaces its own real error.

### Documentation

* Corrected several stale "not implemented" / "coming soon" claims in
  `README.md`, `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/CI_GATE.md`,
  `docs/RUNTIME_ADMISSION.md`, and `docs/AGENT_GATEWAY.md` that understated
  what already exists (the hosted verifier, runtime admission, and
  rate limiting shipped in this same release).
* Replaced "early access, may change before a stable release" framing
  with a precise v1.0 stability statement: CLI/SDK/artifact-format surface
  is frozen; independent security audit and production track record are
  separate, still-open items, named as such rather than implied.
* New: `docs/V1_SECURITY_RELEASE_REVIEW.md` (cryptography/trust-model/
  runtime/supply-chain review), `docs/PHASE9_ADOPTION_READINESS_AUDIT.md`,
  `docs/PHASE10_EXTERNAL_VALIDATION_READINESS.md`.
* `SPEC.md`: corrected a contradiction that would have broken any
  independent implementation. The artifact sections stated "field order is
  significant (it is the signed byte order)" while the canonicalization
  section correctly described lexicographic key sorting. Only the latter
  is true — `canonicalize` sorts keys — so an implementer who serialized
  fields in table order and signed the result produced signatures this
  implementation rejects. The tables are now labelled as documentation
  order, with an explicit statement that lexicographic order determines
  the signed bytes. No code or artifact bytes changed; the specification
  was wrong, not the implementation.
* `SPEC.md`: filled the remaining gaps that blocked independent
  implementation — an ordered sign/verify algorithm, exact `publicKeyId`
  derivation (base64-decode → SHA-256 → lowercase hex), the rule that an
  absent request hashes the empty object, the requirement that absent
  optional receipt fields are omitted rather than emitted as `null`, and
  the previously undocumented `AdmissionAttestation` artifact (including
  its `besa:admission-attestation:v1` signature domain) and
  `EvidenceEnvelope` export format. The envelope is documented explicitly
  as unsigned and therefore not evidence on its own.

### Breaking Changes

None. Every addition is opt-in or purely additive; a plain `besa serve`
with no new flags is behaviorally unchanged except for the corrected
default bind address (a security fix, not an API change) and the
always-on `/metrics` route and access-log lines.

### Notes

* No new runtime dependencies. 167 tests pass (was 149 at the start of
  this release cycle); build, smoke, `smoke:server` (extended with
  metrics/performance/rate-limit checks against the real built binary),
  and package checks are green.

## [0.1.0] - 2026-07-08

First public release. Consolidates the beta series (beta.0 → beta.5) into a stable
`0.1.0` early-access developer preview. The signed-artifact formats are unchanged
since beta.2, so existing signed manifests, receipts, trust stores, and rotation
proofs remain verifiable.

### Changed

* Version promoted from `0.1.0-beta.5` to `0.1.0` (first public tagged release).
* Unified version references across `README.md`, `SECURITY.md`,
  `docs/THREAT_MODEL.md`, and `docs/RELEASE_CHECKLIST.md`, and reframed
  "public developer beta" as "first public release (early access)".
* README install guidance pins the exact version (`@dorigjo/besa@0.1.0`) instead
  of the `@beta` dist-tag.

### Notes

* Scope is unchanged: local, single-host tamper-evidence for AI-agent tool calls.
  Not production security infrastructure. See
  [Limitations](README.md#limitations).
* No new dependencies. 56 tests pass; build, smoke, package-smoke, and
  `npm pack --dry-run` are green on Node.js 20, 22, and 24.
* Besa does not guarantee compliance, prevent fines, or replace legal, security,
  risk, or compliance work.

## [0.1.0-beta.5] - 2026-06-23

### Changed

* Published to npm as primary distribution channel (`@dorigjo/besa@beta`).
* Updated README install section: `npm install @dorigjo/besa` is now the primary command; `@beta` pin is listed as secondary.
* Updated README quickstart to use `npx besa` throughout; removed all `node dist/index.js` invocations from public documentation.
* Updated the landing page (`site/` and `docs/`) quickstart to `npm install @dorigjo/besa` and `npx besa`.
* Removed "public release coming soon" badge and the "Early Access" tarball-install section from README.
* Updated beta note from beta.4 to beta.5 and from "local developer beta" to "public developer beta".
* Bumped the version reference in `SECURITY.md` to beta.5.
* "Build from source" is now a distinct `###` subsection under Install.

### Fixed

* Corrected the SHA-256 public-key fingerprint wording in the README security model to describe full 256-bit (64-hex-character) fingerprints.

### Notes

* On publish, the `latest` and `beta` dist-tags both point to this release, so `npm install @dorigjo/besa` resolves to it; the `alpha` dist-tag is unchanged.
* Besa does not guarantee compliance, prevent fines, or replace legal, security, risk, or compliance work.

## [0.1.0-beta.4] - 2026-06-22

### Changed

* Replaced postinstall ASCII-art diamond with a clean terminal wordmark (no shape characters, no mid-line ANSI color switches, PowerShell-safe).
* Updated public site background from parchment (`#FDF0D5`) to near-white (`#fafafa`) in `site/styles.css` and `docs/styles.css`.
* Removed unused `--parchment-50` CSS token from `site/styles.css` and `docs/styles.css`.
* Changed postinstall ANSI color from true-color (`\x1b[38;2;193;18;31m`) to standard 16-color (`\x1b[31m`) for broader terminal compatibility including Windows conhost.
* Added legal disclaimer footer to `site/index.html` and `docs/index.html`: Besa does not guarantee regulatory compliance, prevent fines, or replace legal or compliance counsel.
* Removed marketing-framing language from `README.md`: replaced "Every call is a liability" and "compliance team" copy with factual description; removed regulatory framework table.
* Updated browser theme-color meta tag from `#FDF0D5` to `#fafafa` in both HTML entry points.
* Updated page `<title>` and `<meta name="description">` to reflect current positioning: "Signed Trust for AI-Agent Tools".
* Updated Early Access README to reference the beta.4 tarball URL.

### Notes

* No npm publish for this beta; distribution remains GitHub Release tarball.
* Besa does not guarantee compliance, prevent fines, or replace legal, security, risk, or compliance work.

## [0.1.0-beta.3] - 2026-06-21

### Changed

* Prepared final beta release metadata.
* Clarified public-safe legal messaging boundaries.
* Updated release preparation workflow for GitHub Release tarball distribution.

### Notes

* No npm publish for this beta due to npm account access recovery.
* Distribution remains GitHub Release tarball.
* Besa does not guarantee compliance, prevent fines, or replace legal, security, risk, or compliance work.

## [0.1.0-beta.2] - 2026-06-19

### Added

* AES-256-GCM key encryption at rest with scrypt KDF (N=32768, r=8, p=1);
  `BESA_KEY_PASSPHRASE` is required for all key operations.
* `src/keystore.ts`: `sealKeyPair` / `openKeyPair` with AEAD authentication
  (public key DER used as AAD).
* `src/io.ts`: `readUtf8File` (1 MB limit, strict UTF-8), `readJsonFile`,
  `writeJsonAtomic` (write-temp-then-rename), `writeJsonExclusive`.
* Bounded canonical JSON: node limit (100k), depth (64), bytes (1 MB).
* Full 64-character SHA-256 public key fingerprints (was 16-character truncated).
* Domain-separated Ed25519 signature messages (`besa:<domain>:v1\0<canonical-json>`).
* Timing-safe public key comparison via `crypto.timingSafeEqual` in `validateKeyPair`.
* Symlink protection for key files and trust store paths.
* ASCII-only tool name validation (`^[a-zA-Z0-9._-]{1,256}$`) in both the
  manifest schema and the admission engine.
* Trust store path must end in `.json`; symlink writes are rejected.
* Atomic budget increment: `admitAndConsume` holds a cross-process file lock
  for the full check-and-increment cycle.
* PID-verified stale meter lock detection and recovery.
* S5 Sovereign Diamond logo on `npm install` (TTY only; skipped in CI).
* Installed-package smoke test covering npm tarball installation, SDK import,
  generated CLI binary, and the complete local trust flow.
* Dedicated security test suite covering key fingerprints, domain separation,
  canonical JSON limits, keystore encryption, fail-closed admission, schema
  strictness, trust timestamp validation, and bounded file reads.
* Stale-lock-owned-by-live-process regression test.

### Changed

* Manifest signatures now cover the entire artifact envelope, including
  `signedAt`, key identity, algorithm, and manifest hash — closing the
  `signedAt` injection vector.
* Canonicalization now accepts only finite JSON values and plain JSON objects;
  rejects circular references, accessors, non-JSON types, and non-plain objects.
* `besa admit` is explicitly labeled `[dry-run]`; budget is only consumed by
  `besa receipt`.
* Key rotation pre-computes both scrypt seals before any filesystem write.
* CLI parsing rejects unknown, duplicate, and valueless flags.
* The npm binary path uses npm's canonical package format.

### Security

* Private key material is encrypted at rest; plaintext keys on disk are
  migrated to AES-256-GCM sealed format on first load.
* RSA and other non-Ed25519 DER keys are rejected before signing or trust use.
* Meter lock release verifies lock token ownership before unlinking.
* Unsigned top-level fields are rejected from signed manifest artifacts.
* Trust store is validated and re-validated on every read and before every write.
* `npm audit --omit=dev` added to CI on all Node.js matrix versions.

## [0.1.0-beta.1] - 2026-06-18

### Added

* Explicit, versioned public-key trust stores.
* Signed Ed25519 key-rotation proofs with active, retired, and revoked states.
* `trust add`, `trust apply`, `trust revoke`, `trust list`, and `keys rotate`
  CLI commands.
* Parallel ActionMeter coverage using Node.js worker threads.

### Changed

* Verification, admission, and receipt verification now require a trusted key.
* Signing anchors the local publisher key in `.besa/trust.json`.
* Meter budget checks and increments now run under a cross-process file lock.
* Meter and CLI JSON writes use atomic temporary-file replacement.

### Security

* New admission under retired keys is denied while pre-rotation artifacts remain
  verifiable.
* Revoked keys are rejected for both current and historical artifacts.
* Stale meter locks can be recovered without silently resetting budget state.

## [0.1.0-beta.0] - 2026-06-18

### Added

* `verify-receipt` CLI command for end-to-end receipt trust-chain validation.
* Optional `--request <request.json>` input for receipt request hashing.
* Runtime validators for signed manifests, receipts, and local key pairs.
* Node.js 24 to the CI compatibility matrix.

### Changed

* Receipt signing now requires the local key to match the signed manifest key.
* ActionMeter keys are scoped by manifest hash and tool name.
* The smoke test now runs in an isolated temporary workspace.
* The test runner executes in-process for reliable Windows and sandbox support.
* Release documentation and package metadata now identify the beta consistently.

### Security

* Malformed signed manifests and receipts fail closed with explicit reason codes.
* Corrupt meter state fails closed instead of silently resetting call counts.
* Existing local key files are validated and restricted to mode `0600` where
  the operating system supports POSIX file permissions.

## [0.1.0-alpha.1] - 2026-06-15

Added a minimal grant / permission layer so admission can be scoped per agent.

### Added

* `agentId` support across admission decisions and receipts.
* Grant sets via `grants.yaml` (`examples/grants.yaml`), with `loadGrants` / `validateGrantSet`.
* `checkGrant` with reason codes `GRANT_OK`, `TOOL_NOT_GRANTED`, and `AGENT_NOT_FOUND`.
* Grant-aware admission: `admit` and `receipt` accept `--agent` and `--grants` (opt-in, backward-compatible).
* Receipts now carry `agentId` and `grantReasonCode` (signed; omitted when unused).
* Grant unit tests (`src/tests/grant.test.ts`) and grant-aware smoke steps.

### Changed

* Version bumped to `0.1.0-alpha.1`.
* npm `files` allowlist now includes `examples/grants.yaml`.

## [0.1.0-alpha.0] - 2026-06-14

Initial alpha / developer preview of Besa — signed trust infrastructure for AI-agent tools.

### Added

* Tool manifest loading from YAML and JSON.
* Manifest schema validation for server metadata, tools, capabilities, risks, scopes, input schemas, and budgets.
* Ed25519 key generation.
* Manifest signing.
* Signed manifest verification.
* Stable canonical hashing with SHA-256 `manifestHash`.
* Admission engine with explicit allow / deny decisions.
* Reason codes:

  * `ALLOWED`
  * `TOOL_NOT_FOUND`
  * `RISK_BLOCKED`
  * `BUDGET_EXCEEDED`
* Default policy that denies destructive high-risk tools.
* Mini ActionMeter with local per-tool call counts and budget enforcement.
* Signed, tamper-evident receipts.
* Receipt verification.
* CLI commands:

  * `keys`
  * `load`
  * `sign`
  * `verify`
  * `admit`
  * `receipt`
* TypeScript SDK exports.
* Example manifest at `examples/manifest.yaml`.
* Test suite with 19 tests.
* Cross-platform smoke test via `npm run smoke`.
* GitHub Actions CI workflow for Node.js 20 and 22.
* Security policy in `SECURITY.md`.
* Threat model in `docs/THREAT_MODEL.md`.

### Changed

* Package version set to `0.1.0-alpha.0`.
* Node.js engine set to `>=20`.
* npm package file allowlist tightened to include release-safe files only.

### Security

* `.besa/` is ignored by Git.
* Local private keys are excluded from source control.
* Local meter state and receipts are excluded from source control.
* Generated signed example manifests are excluded from source control.
* Verification fails closed on:

  * manifest hash mismatch
  * invalid signature
  * public key ID mismatch
  * unsupported algorithm

### Known limitations

* Alpha / developer preview only.
* Not production-ready.
* Local unencrypted key storage.
* Local JSON meter only.
* No hosted verifier API yet.
* No hosted receipt API yet.
* No distributed replay protection.
* No key rotation or revocation.
* No formal compliance certification.

[1.4.0]: https://github.com/dorigjo/besa/releases/tag/v1.4.0
[0.1.0]: https://github.com/dorigjo/besa/releases/tag/v0.1.0
