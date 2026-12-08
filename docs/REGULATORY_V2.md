# Regulatory V2 Technical Controls

Status: experimental technical primitives, not a compliance product. Reviewed against official source pages on 2026-12-08; no external legal review has been performed. An operator must determine entity scope, jurisdiction, applicable consolidated text, exemptions and effective dates with qualified counsel.

## Boundary

The SDK offers deterministic policy composition, action matching, signed approval/evaluation artifacts and a receiver-side wrapper around the existing pre-execution admission runtime. The wrapper is additive: it does not change V1 canonicalization, signature domains, vectors, receipts or verification. The existing V1 admission, trust/delegation, policy, expiry and enforced replay checks remain independently required. A regulatory outcome other than a satisfied `ALLOW`/approval condition does not grant execution.

The receiver owns the policy bundle, tenant, audience, issuer identity, trust store and trusted-approver bindings. Approval signatures prove key possession only; a receiver-owned binding is required to associate a public key with an approver ID, authority reference and roles. That binding itself requires an independently governed identity/authority enrollment process. No external IdP adapter is included.

For the PSD2-shaped payment reference, `PaymentIntentV2` binds the exact resource action, request-parameter digest, payer/payee reference digests, amount in integer minor units, currency, provider, receiver audience, tenant, authorization reference, expiry and nonce. The action-binding digest intentionally excludes the request/context hash fields to avoid circular hashing; the signed BESA request independently binds those fields and the payment intent/evidence digests. A receiver must configure the provider key in its own trust store and provider allow-list. The provider evidence interface is only an authenticated external attestation contract: it does not prove that the provider performed legally sufficient SCA, that an exemption was lawful, or that settlement occurred. The caller cannot enroll a provider key through the request.

Regulatory evidence signs the V2 evaluation, receiver policy digest, regulatory-control-catalog digest, request digest, tenant, audience, executor identity, issuer and approval digests using Ed25519 and a separate V2 signature domain. V1 artifacts are not rewritten. Offline verification requires public trust material, the historical policy bundle and the verifier build carrying the matching catalog, exact request, expected executor, approvals (when required), and receiver-owned approver bindings. A changed control catalog yields a different digest and cannot silently verify as the same evaluation; long-term historical verification still requires retaining the corresponding verifier/catalog version. Current trust/revocation freshness is limited by the trust material supplied to the verifier. A signature is not proof of legal applicability, good policy, execution, settlement, data deletion or any external effect.

## Evaluation semantics

`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `NOT_APPLICABLE`, and `INDETERMINATE` are deterministic technical outcomes. Multiple selected controls compose by the most restrictive outcome. Unknown control IDs and invalid policy shapes are rejected; expired/not-yet-effective selected controls are indeterminate. A selected control without a matching action rule is `INDETERMINATE`, because absence of a selector match is not itself proof of legal non-applicability. `NOT_APPLICABLE` must be an explicit receiver policy rule; it remains informational and continues only into the independent BESA authorization pipeline. It cannot itself authorize a protected handler. Rules use exact tool, operation and resource selectors; the application's canonical action binds its arguments and constraints.

Each profile accepts only catalog controls from its declared framework; cross-framework controls must be represented by separate selected profiles. The catalog is a source index and technical mapping aid, not a legal applicability engine or universal set of required controls. Do not select profiles by inference from the fact that an agent uses AI or handles a payment.

## Source and coverage register

| Framework / source | Technical control represented | Current status and limitation |
| --- | --- | --- |
| DORA Regulation (EU) 2022/2554, Art. 9(2), [official text](https://eur-lex.europa.eu/eli/reg/2022/2554/oj) | Receiver-owned exact-action security policy | Generic policy primitive implemented; entity applicability and full ICT risk controls are external. |
| Commission Delegated Regulation (EU) 2024/1774, Arts. 12(1)-(2), 17(1)(a)-(h), 20(1)-(2), 21(a)-(h), [official text](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj) | Art. 12: evidence reference for separately governed logs. Art. 17: exact-action approval can bind configured change references/revisions. Art. 20: principal/agent identity is bound under receiver trust. Art. 21: configured least privilege, independent approval roles and replay checks. | Technical primitives are mapped, not complete controls. No logging/retention system, ticket validation, testing/QA, rollback verification, identity lifecycle, periodic access review, strong-authentication control, or emergency-access lifecycle. Every mapping needs scope-specific legal review. |
| PSD2 Directive (EU) 2015/2366, Art. 97(2), and Delegated Regulation (EU) 2018/389, Art. 5, [PSD2](https://eur-lex.europa.eu/eli/dir/2015/2366/oj), [RTS](https://eur-lex.europa.eu/eli/reg_del/2018/389/oj) | For matching receiver rules that would otherwise allow or require approval: a versioned intent binds payer/payee reference digests, minor-unit amount, currency, provider, tenant, receiver, action and parameters; trusted provider-signed evidence is checked before admission | Synthetic provider evidence and an external exemption-attestation status are verified against receiver-owned trust. No PSP/IdP integration, SCA-protocol/legal sufficiency validation, exemption eligibility decision or settlement proof is implemented. A BESA/Ed25519 signature is not SCA. |
| AI Act Regulation (EU) 2024/1689, Arts. 14(4)(d), 26(1), as amended by Regulation (EU) 2026/1744, [amendment](https://eur-lex.europa.eu/eli/reg/2026/1744/oj), [consolidated text dated 2026-07-27](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX%3A02024R1689-20260727) | Configurable action policy and signed approval | Generic primitive only; no AI system classification, provider/deployer roles, stop-control integration or meaningful-oversight evidence. High-risk application dates were amended: 2027-12-02 for Art. 6(2)/Annex III and 2028-08-02 for Art. 6(1)/Annex I. The catalog does not decide which date applies to an operator. |
| NIS2 Directive (EU) 2022/2555, Art. 21(2)(i), and Implementing Regulation (EU) 2024/2690, [NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj), [implementing act](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj) | Configurable privileged-action policy/evidence | Generic primitive only. 2024/2690 applies to specified entity types, not every NIS2 entity. National implementation, scope and organizational measures are not implemented. |
| German BSIG, §§30 and 38, [§30](https://www.gesetze-im-internet.de/bsig_2025/__30.html), [§38](https://www.gesetze-im-internet.de/bsig_2025/__38.html) | Generic least-privilege policy/evidence | Source text checked against the official consolidated statute, last amended 2026-11-30. Generic action controls do not establish covered-entity status, governance, training, incident response, backup, supply-chain or risk-management compliance; legal review required. |
| GDPR Regulation (EU) 2016/679, Arts. 5, 6, 9, 17, 22, 25 and 32, [official text](https://eur-lex.europa.eu/eli/reg/2016/679/oj) | For configured actions under Arts. 5/6/9/17/22/25, require a strict reference-only context bound to the exact tenant, resource digest and operation; Art. 9 rules require a sensitive-data category; Art. 17/22 selectors are constrained to delete/automated-decision operations. | Technical reference validation only. No lawful-basis or exception decision, data-subject request validation, minimisation assessment, actual deletion/retention proof, transfer authorization or meaningful human intervention. Hashes and pseudonymous references may remain personal data. Art. 32 is not a privacy-context requirement. |

PSD3/PSR are not treated as currently applicable controls by this catalog. No future rule is activated by inference. The catalog entries have `REQUIRES_LEGAL_REVIEW`; their inclusion is not a compliance claim.

## Explicit non-goals and remaining implementation

This delivery does not provide complete framework packs or compliance automation. The runnable reference suite executes a synthetic protected-action path for DORA, PSD2, EU AI Act, NIS2+BSIG and GDPR, including exact-parameter denial, missing-approval denial, replay denial and offline verification. The PSD2 case additionally requires synthetic provider-signed authorization evidence; the GDPR case binds a reference-only privacy context. These demonstrate the implemented generic admission primitive and those existing PSD2/GDPR-specific checks, not all framework control semantics. Specifically absent: DORA change-ticket validation, testing/rollback verification and emergency access; live payment-provider integration and independent SCA/exemption legal-sufficiency validation; AI Act system/risk classification, deployer duties and meaningful-oversight controls; NIS2/BSIG sector-specific scope and incident obligations; GDPR lawful-basis or exception decisions, minimisation assessment, erasure completion, retention enforcement and transfer workflows; approval single-use storage independent of admission replay; external identity-provider integration; an independent non-TypeScript implementation of the new V2 evidence; and commercial verifier integration for regulatory profiles. GDPR reference checks only bind caller-supplied identifiers; they do not prove the referenced purpose, legal basis or retention policy is valid.

Legal review, external evidence, organizational controls, production operation and customer acceptance remain separate requirements. Do not use this module as a conformity assessment or represent its outputs as proof of compliance.

## Independent frozen vector

`conformance/regulatory-v2-approval.json` is a synthetic, deterministic vector for a narrow evidence-verification profile. The standalone Python verifier recomputes policy composition and checks the signed evidence, receiver trust anchor, tenant, audience, executor, exact request/action binding, validity interval, catalog and policy digests, and approval signatures/roles/quorum. It reports `authorizedNow: false` by design: offline historical evidence verification is not a live admission decision. Its `legalComplianceVerified` and `externalEffectVerified` fields are also always false. The Python parser/canonicalizer matches every frozen JSON-boundary vector, including ECMAScript binary64 and JavaScript key ordering, and a deterministic 20,000-value differential run against Node.js was performed. This is not a general Python SDK or proof for arbitrary inputs and schemas.

The fixture signing keys are fixed test-only material in `scripts/generate-regulatory-v2-vector.mjs`; that generator is deliberately excluded from the npm package. Never reuse these keys. To verify the vector independently with Python and OpenSSL:

```powershell
npm run conformance
```

The conformance command checks that the fixture has not drifted, runs the existing V1 vectors, then runs the Python/OpenSSL positive and mutation tests. The shipped conformance files include the vector, verifier and its V1 OpenSSL helper; they do not include the test-key generator.

## Local API and tests

The test suite includes a synthetic approval scenario and synthetic PSD2-shaped provider evidence, including tenant, provider, parameter, signature, missing-evidence, explicit non-applicability, invalid BESA admission and replay denials. It exercises receiver-side verification, not legal compliance, real SCA, a live payment provider or an actual transfer.

```powershell
npm ci
npm test
npm run conformance
npm run regulatory:evaluate
npm run regulatory:demo
npm run regulatory:packs
npm run regulatory:benchmark
```

`regulatory:evaluate` emits a machine-readable policy classification only. Exit status is `0` only for `ALLOW`, `2` for `REQUIRE_APPROVAL`, `1` for `DENY`, `NOT_APPLICABLE`, `INDETERMINATE` or invalid input, and `64` for usage errors. `ALLOW` here is only the regulatory-policy sub-decision and never replaces full admission.

`regulatory:demo` exercises synthetic authority normalization, receiver-owned approval trust, policy-bound signed evidence, the existing admission and replay boundary, rejection of missing approval and altered parameters, and offline verification. It uses generated in-memory test keys and a synthetic action; it does not call an identity provider, deploy infrastructure, make an external change or confirm an external effect. The Node test suite asserts the expected one-handler-call result and denial behavior.

`regulatory:packs` runs five synthetic receiver-owned policy cases through the protected admission boundary. Each checks denial for missing approval and altered parameters, replay rejection, one successful handler call, and offline verification. The PSD2 case also rejects missing provider evidence; its provider key is a disposable fixture, not an actual PSP. The GDPR case supplies only synthetic references. Its evaluation clock is fixed to 2028-08-03 to exercise the catalog's future AI Act controls without claiming any operator's applicability. The runner explicitly reports both legal applicability and external-effect verification as false. This is a technical fixture, not legal assessment or compliance evidence.

The benchmark measures only this evaluator on one local process. It excludes signature and approval verification, full admission, replay storage, evidence verification, hosted networking, and production contention. Its results are not capacity or unit-economics claims.
