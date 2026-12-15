# V2 Migration Guide

This guide covers the unpublished `2.0.0` release candidate. It is not a notice
that `2.0.0` is available from npm.

## Existing V1 users

No migration is required to continue creating or verifying V1 artifacts.
V1 canonicalization, artifact schemas, signature domains, frozen conformance
vectors, and historical verification behavior remain unchanged. Verify old
artifacts with the V1 verifier contract and retain the trust context required
by that contract.

V2 admission is a separate, additive path. Do not reinterpret a historical V1
receipt as a V2 authorization or use historical evidence to authorize a new
execution.

## Adopting protected execution

1. Upgrade to the qualified V2 package only after it is publicly published.
2. Keep the protected handler behind a receiver-controlled wrapper such as
   `withPreExecutionAdmission` or `withBesaExecutor`.
3. Configure receiver-owned trust anchors, the expected principal/agent,
   audience, action policy, validity limits, and an enforced replay store.
4. Require the exact intended action and parameters to match the admission
   request at the execution boundary. Authentication alone is not authorization.
5. Test denials, substitution, expiry, revocation, replay, and replay-store
   failure with a handler invocation counter. A denied request must invoke the
   protected handler zero times.
6. Preserve execution receipts as evidence, not proof that an external system
   completed or accepted an effect.

See [runtime admission](RUNTIME_ADMISSION.md), [trust contract](TRUST_CONTRACT.md),
and the [protocol specification](../SPEC.md) for deployment requirements.

## Regulatory submissions

Regulatory submission APIs are opt-in receiver profiles, not defaults. Pin the
profile, version, jurisdiction, entity, destination, schema identity and digest
in receiver-owned configuration. Never accept these trust decisions from the
submitting agent. Keep an unavailable schema or authority integration disabled
and fail closed where the configured profile requires it.

The readiness matrix distinguishes local structural validation from official
sandbox interoperability, production interoperability, legal validation, and
customer acceptance. An XML schema pass does not prove substantive correctness
or authority acceptance. Some artifacts must be provisioned by the operator
under their applicable terms; follow
[`REGULATORY_SCHEMA_SUPPORT_V2.md`](REGULATORY_SCHEMA_SUPPORT_V2.md).

The CHED Part I admission wrapper requires receiver-owned `ChedNoticePolicyV2`
configuration. For Article 1(1) of Implementing Regulation (EU) 2019/1013, pin
`rule: "EU_2019_1013_ART1_1"`, a calendar identifier, IANA time zone, working
weekdays, holiday dates, local `submissionCutoffLocalTime`, and
`minimumWorkingDaysBefore`. Counting includes the submission's local date only
when it is a configured workday and the local time is at or before the pinned
cutoff instant (`HH:mm:00`); it excludes the expected-arrival local date.
`workingWeekdays` uses JavaScript weekday numbers: Sunday `0`, Monday `1`,
through Saturday `6`. Convert any ISO weekday calendar before configuring it.
`calendarId` is an operator-owned identifier and does not load or verify an
official holiday calendar. These settings define explicit calendar semantics,
not an applicability determination. The Article
1(2) logistical derogation and Article 1(3) wood rule are not supported by this
policy and must not be treated as accepted exceptions.

## Replay and approvals

Single-process memory replay protection is not a distributed guarantee. Use a
receiver-owned durable shared replay store when multiple processes must share
the boundary. Required approvals are bound to the action and consumed according
to the store's documented atomicity and durability. Neither nonce consumption
nor admission provides exactly-once external side effects; use the downstream
system's idempotency mechanism and reconcile uncertain outcomes.

## Commercial verifier

The Commercial Verifier is optional and is not required by the open protocol.
Its local/sandbox operation does not enable live Stripe billing. Production
deployment, credentials, data-protection review, operational controls and
independent security review are separate qualification gates.

## Version and publication status

The source package metadata may identify the candidate as `2.0.0`; until an
authorized publication is completed and independently verified, consumers
should continue using the currently published version. Do not use a release tag
or this guide to infer npm availability.
