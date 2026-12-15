# Receiver-Pinned Operation Profiles V2

Status: implementation candidate on draft PR #101. These APIs are not in the published npm 1.6.0 package.

## Purpose

A third party can publish a signed, versioned operation definition without registering it with BESA. A receiver decides whether to trust its issuer, pins the definition and supplies its own tenant, entity, destination and jurisdiction bindings. The sender's operation intent carries both the signed profile digest and a digest of those receiver pins. The intent is part of the pre-execution request, so the existing request signature and action digest bind it to the exact invocation.

The profile is descriptive and constraining; it is not an authorization grant. `withOperationProfileAdmissionV2` composes profile checks with `withPreExecutionAdmission`, which still enforces the receiver action policy, external authority, optional required delegation, audience, expiry, admission receipt and enforced replay store. It fails closed if a selected profile, trust anchor, payload validator or required evidence verifier is unavailable.

## Profile Contract

`createOperationProfileV2` signs an immutable definition containing:

* Namespaced profile ID and semantic version.
* Exact `tool.operation` action type and payload parameter name.
* Required machine-readable attributes.
* Required evidence kinds and trusted issuer IDs.
* Optional schema ID, version and SHA-256 pin.
* Publisher identity, public-key fingerprint, issue time and expiry.

The signature uses the domain `besa:operation-profile-v2:v1`. The profile digest is domain-separated and covers the complete signed definition except the signature bytes. Receivers must distribute the issuer public key through their own trust process; a mathematically valid signature from an untrusted key is rejected.

`createOperationProfileIntentV2` binds the profile/version/digests, exact action type, receiver entity, destination, jurisdiction, payload digest, evidence references and required attributes. The receiver configuration independently binds the profile issuer and exact profile digest to its tenant, entity, destination and jurisdiction. The sender cannot provide or replace that pin.

## Receiver Rules

Configure `OperationProfileReceiverConfigV2` on the receiving side. Action types from BESA's named regulatory submission profiles and pinned official payload contracts are reserved automatically; a custom profile cannot shadow them. `strictActionTypes` adds any receiver-specific strict actions beyond that built-in set. The built-in named regulatory profiles remain a separate strict contract; their schema and domain validators are not replaced with custom definitions. Unknown named profiles are still denied.

For every required evidence kind, configure `verifyEvidence` to resolve the evidence reference, check the artifact digest, and verify issuer, tenant, audience, validity, and any relationship to the authenticated principal/delegation in the supplied admission input against receiver-owned trust. The built-in gate checks that exactly the required kinds and trusted issuer identifiers are present; it cannot establish external facts on its own. Configure `validateOperation` for receiver-owned domain rules; it runs before admission and again inside the protected handler boundary. If the profile has a schema pin, `validatePayload` is mandatory and must validate the exact payload against the locally trusted schema identified by that pin. Do not fetch schemas from sender-controlled URLs.

The request context must contain the receiver-selected `tenantId`. The action audience must equal the pinned destination. `entityReference`, `jurisdiction`, payload digest and actual `tool.operation` must match both the profile intent and receiver pin. Any mismatch is rejected before the protected handler. The receiver should keep the side effect inside the wrapper and must not expose an alternate route to the handler.

`strictActionTypes` is receiver configuration, not an automatically discovered global registry. Omitting a named action from that list is a receiver misconfiguration; no central BESA service can correct it. Human approval artifacts are not created or satisfied by a custom profile. Where a workflow requires BESA human approvals, retain the existing regulatory admission path; classification as `REQUIRE_APPROVAL` remains non-authorizing.

## Evidence and Limitations

`conformance/operation-profile-v2.json` is a synthetic positive vector independently checked by Python/OpenSSL. The test verifies the publisher signature, trust anchor, profile digest, receiver pin digest, payload digest and evidence-reference structure. It explicitly reports legal applicability, external evidence truth and external execution as unverified. A receiver's evidence callback is still required to establish trusted evidence semantics for a real operation.

The 250-entry inventory assigns each supplied operation ID a distinct synthetic profile and runs an allow plus adversarial denial through the local protected boundary. Thirteen entries additionally map to existing strict named submission profiles: EMIR Article 9/AAR, DORA RoI, CRA reporting envelope, EUDR DDS, EU ICS2 Air, CARF/DAC8 envelope, Slovak DAC7, German Intrastat, FDA Prior Notice timing, and UPU ITMATT. OP-181 has a separately tested receiver-pinned custom profile for a maritime multiple-filing scenario. Each mapping is bounded in the machine-readable inventory. In particular, ICS2 Air is not maritime ICS2; CARF's EU exchange schema is not asserted to be a domestic filing schema; and FDA timing checks are not ACE/PNSI payload validation or FDA acceptance. The other synthetic schemas and evidence callbacks remain fixtures only. This does not provide 250 official schemas, business-rule implementations, authority adapters, approvals, or external integrations. Operation-specific legal mapping and real receiver interoperability remain separately unverified.

## ICS2 Maritime Multiple-Filing Example

`src/tests/pre-execution.test.ts` exercises a third-party profile at `ics2.maritime.ens.submit`, separate from the named EU ICS2 Air action. The receiver pin fixes the carrier entity, tenant, EU audience and destination. The profile binds the exact consignment payload and requires receiver-verified `filing-authority` and `multiple-filing-arrangement` references. A modified payload or substituted evidence reference is denied before the protected handler. The evidence callback is the receiver's trust boundary; the fixture issuer IDs are synthetic and are not usable authority credentials.

The profile is limited to an illustrative maritime multiple-filing flow. European Commission guidance describes multiple filing as a possible filing model where the carrier lacks complete data, and describes advance exchange of linkage information between the carrier and house-level filer. See the [ICS2 FAQ](https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2/faq_en) and [ICS2 program page](https://taxation-customs.ec.europa.eu/customs/customs-security/import-control-system-2_en). Those sources do not make BESA a legal requirement. This example does not validate the official maritime message schema, connect to ICS2/AS4, authenticate an authority response, interpret risk referrals or hold states, or establish submission acceptance. The profile is a local authorization example, not an ICS2 adapter.

## Local Verification

```bash
npm run build
npm test
npm run conformance
```

No live regulatory service, customer data or production credentials are used.
