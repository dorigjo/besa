# BESA Legal Fortress: Internal Readiness Draft

**Assessment date:** 2026-12-14

**Status:** Internal engineering assessment; not legal advice; not approved for publication or use as customer terms.

**Release state:** `V2_LAUNCH_STATUS: FOUNDER_LOCKED`

**Stripe:** No API calls or payment activity performed. Managed Payments remains deferred.

This document records repository-observable facts and conditional legal issues. It is not a legal opinion, a compliance attestation, a final privacy notice, or a substitute for review by qualified counsel. No company identity, address, registration, tax number, service provider, certification, or customer fact is inferred.

## Executive disposition

| Area | Status | Evidence / required action |
|---|---|---|
| Static-site tracking | `VERIFIED` for checked repository assets | Static pages use a restrictive CSP; no analytics, advertising trackers, forms, embeds, browser storage, or remote font references were found. Hosting access logs remain outside this repository's control. |
| German provider information | `FOUNDER_INPUT_REQUIRED` | The site itself says its legal notice is unpublished. If the service falls within DDG section 5, name, establishment address and other applicable particulars must be readily accessible. Founder must supply verified legal identity and contact details; counsel should confirm applicability and wording. |
| Privacy transparency | `FOUNDER_INPUT_REQUIRED` | No final privacy notice is present. Hosting, account/OIDC, database, billing and operational roles and recipients must be confirmed before a notice can accurately identify controllers, purposes, bases, retention and transfers. |
| Commercial terms and privacy contracts | `PARTIAL` | Proposed pricing is founder-locked and not for sale. No final B2B Terms, DPA, TOMs, subprocessor list, retention/deletion schedule, billing/refund terms or customer acceptance record are evidenced in the reviewed surfaces. Do not enable checkout or commercial onboarding until prepared and reviewed. |
| Consumer-specific obligations | `UNVALIDATED / CONDITIONAL` | The product is positioned B2B, but audience, customer contracting and possible consumer use have not been legally established. A B2B label alone does not determine legal status. |
| Trademark and company-name clearance | `LEGAL_REVIEW_REQUIRED` | No register clearance or legal conclusion is made in this assessment. Existing naming conflicts remain unresolved; no filing or outreach was performed. |
| Regulated product claims | `PARTIAL` | Existing pages distinguish local tests from legal applicability, regulator certification and external acceptance. Continue the claims gate below for any new copy. |

## Scope and actual system boundaries

The inspected `site/` and `docs/` pages are static files. `site-check` verifies every configured static route, local assets, CSP, lack of forms/frames/scripts on those pages, and current CSS. The docs page has a local `app.js` for language selection, copy interaction and reveal behavior. In the inspected version it does not call network APIs or use browser storage/cookies. The website references a GitHub Pages canonical URL; provider-side request logs, security processing, retention, and international transfer details are not controlled by this repository and must be checked against the actual hosting account/provider terms before a final notice is published.

The optional Commercial Verifier is a customer-hosted reference implementation, not evidence that BESA currently operates a public hosted verifier. Its schema and store code can retain:

| Record class | Stored fields observed | Purpose / issue |
|---|---|---|
| Tenant and account | Tenant ID/name; OIDC issuer and subject; verification configuration; creation time | Account ownership and tenant configuration. Issuer/subject may identify a natural person; minimize and define deletion. |
| Login transaction | Hash of state; nonce; PKCE code verifier; expiry; creation time | OIDC callback binding. The code verifier is short-lived and consumed atomically; expired rows are opportunistically cleaned on later login activity, not by a guaranteed scheduler. |
| Account session | Hashes of session and CSRF tokens; issuer/subject; auth time; expiry/revocation | Session authentication and revocation. Expired/revoked rows are opportunistically cleaned. |
| API key | Key hash, key ID, tenant, creator issuer/subject, timestamps and expiry/revocation | Credential lifecycle; the secret itself is not stored. Expired/revoked rows do not have a general retention purge in the inspected store. |
| Verification usage | Tenant, month, caller idempotency key, SHA-256 request digest, timestamp, lease, and bounded JSON result | Quota, replay/idempotency and response recovery. Raw request body is not stored in this table; result JSON needs a documented schema and retention boundary. Hashing does not itself anonymize data. |
| Trust enrollment | Tenant, public key and key ID, challenge, digest, creator issuer/subject, expiry | One-time trust enrollment; challenge rows are consumed/deleted or expired rows are opportunistically cleaned. Public key material is not a private key. |
| Control audit | Actor issuer/subject, event/object IDs, selected JSON details and timestamp | Security/accountability history. Append-only trigger prevents update/delete; a retention exception and controller-approved schedule need design before real customer personal data is placed here. |
| Billing state | Stripe customer/subscription/event IDs, status/timestamps, checkout attempt URLs and provider idempotency data; metering error codes | Entitlements, reconciliation and billing integrity. No Stripe activity was performed for this assessment. Define retention and processor/MoR boundaries before activation. |
| Operational controls | Tenant/source hashes and rate-limit counters | Abuse prevention. Source hash remains potentially linkable/pseudonymous data depending on input and context; define short retention and access limits. |

The schema does not store raw private signing keys. The protocol is designed to bind digests and evidence, but customers can submit arbitrary request/evidence structures to their own verifier; deployment operators must decide what payloads, outputs and logs are retained. Receipts/digests can remain personal data when linkable to a person or customer. Do not describe hashing as anonymization.

### Roles and lifecycle

Roles must be assigned per processing activity, not globally. A self-hosting customer may determine purposes and means for its own tenant and may be controller for its business records. BESA would be a processor only for processing carried out on a customer's documented instructions under an Article 28 arrangement; BESA may separately act as controller for its own account, security, fraud prevention, contract and billing records. The actual role depends on whether BESA hosts or accesses data and the purposes it determines. A GitHub-hosted static site provider may independently process visitor request data. These are deployment-dependent assessments, not final role determinations.

No unified deletion schedule is currently evidenced. The short-lived login/session/enrollment records have expiry logic, but cleanup is opportunistic. Usage, monthly counters, Stripe event/subscription records and append-only control audit records have no general expiry visible in the reviewed schema/store. Establish retention by purpose, legal recordkeeping needs, contractual commitments, backup lifecycle and erasure feasibility before launch. Do not promise deletion from backups or immutable evidence unless the implementation can prove it.

## Jurisdiction and applicability register

| Jurisdiction / rule | Trigger and present assessment | Required action / status |
|---|---|---|
| Germany — DDG section 5 | Applies to providers of businesslike digital services generally offered for remuneration; the site has founder-locked proposed prices and commercial product positioning. Exact scope and provider identity require confirmation. | If applicable, publish readily identifiable and directly accessible provider identity/contact details and any applicable register/supervisory particulars. Current site says notice is unpublished. `FOUNDER_INPUT_REQUIRED`, then `LEGAL_REVIEW_REQUIRED`. Source: [DDG section 5](https://www.gesetze-im-internet.de/ddg/__5.html). |
| Germany/EU — GDPR Articles 5, 6, 12-14, 24, 28, 30, 32-35, 44 et seq. | Applies when personal data are processed within territorial scope. Account identifiers, security records, online identifiers and hosting access logs can be personal data. Special-category data are not an intended product input, but arbitrary evidence payloads could contain them. The duties in each cited article have separate conditions. | Map purposes/bases/recipients/transfers and retention; provide required notices when applicable; execute Article 28 terms only for processor activity; assess Article 30's under-250 exception and its conditions rather than assuming either exemption or obligation; apply risk-based TOMs; assess a DPIA only where processing is likely high risk; assess breach duties and transfers per actual deployment. Do not treat the repository as proof of deployment controls. `PARTIAL`. Source: [GDPR consolidated text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/). |
| Germany — TDDDG section 25 | Consent is generally required for storing/accessing information on terminal equipment, except message transmission or strictly necessary service requested by user. No cookies, local/session storage, pixels, analytics or third-party embedded content were found on inspected site surfaces. | No cookie banner is justified by inspected site behavior alone. Reassess on every added SDK, cookie, storage access, embed, fingerprinting technique or externally hosted resource; evaluate logs separately under GDPR. `VERIFIED` for current code. Source: [TDDDG section 25](https://www.gesetze-im-internet.de/ttdsg/__25.html). |
| Germany — UWG section 7 | Applies to promotional communications; email advertising generally requires prior express consent, subject to the narrow existing-customer exception and its conditions. | No external outreach or mailing list is authorized or evidenced. Keep a consent/suppression design out of scope until communications are planned; do not send cold email by default. `NOT_APPLICABLE` to current repository behavior; future process must be reviewed. Source: [UWG section 7](https://www.gesetze-im-internet.de/uwg_2004/__7.html). |
| EU — Consumer Rights Directive / consumer digital contracts | Applies to trader-consumer contracts, not ordinary business-to-business purchases; dual-purpose status depends on the consumer definition and predominant purpose. | Current pricing is explicitly not approved for sale and no checkout is presented in the static site. If consumer sales are enabled, assess pre-contract disclosures, withdrawal, digital-content/service rules and cancellation flows; do not assume B2B wording alone removes consumer rights. `CONDITIONAL`. Source: [Directive 2011/83/EU](https://eur-lex.europa.eu/eli/dir/2011/83/oj/eng). |
| United States — COPPA | Child-directed online services collecting personal information, or general-audience operators with actual knowledge of collection from under-13 children, are in scope. BESA is described and designed for enterprise developers; no child-directed features or age collection were found. | No birth-date collection or age gate justified. Reassess if audience/product/data collection changes or actual knowledge arises. `NOT_APPLICABLE` on current facts, subject to change. Source: [FTC COPPA FAQs](https://www.ftc.gov/business-guidance/resources/complying-coppa-frequently-asked-questions). |
| United States — CAN-SPAM | Commercial email rules have no B2B exemption; classification depends on message purpose. | No email campaign is in scope or was sent. Any future commercial email needs accurate sender/subject, postal address and opt-out handling as applicable; transactional classification is narrow. `CONDITIONAL`. Source: [FTC CAN-SPAM compliance guide](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business). |
| California — CCPA/CPRA | Applies to for-profit businesses doing business in California that determine processing purposes and meet a statutory revenue or data-volume/share threshold; thresholds are indexed and must be checked for the relevant year. | No evidence establishes threshold, consumer-scale processing, sale/share, or BESA-operated service. Do not claim exempt solely because B2B. Inventory thresholds and service-provider/contract roles before California launch. `UNVALIDATED`. Source: [CPPA applicability FAQ](https://cppa.ca.gov/faq). |
| California — automatic renewal law | Relevant if California consumers buy automatically renewing subscriptions; consumer scope differs from ordinary B2B subscriptions, and current statute/effective dates must be checked for the offer date. | No checkout/live subscription offer is active. Before enabling consumer renewals, counsel must review affirmative consent, clear terms, retainable consent evidence, notices, and cancellation method under then-current law. `CONDITIONAL`. |
| US copyright — DMCA 17 USC 512(c) | Designated-agent safe-harbor procedure is relevant to a service provider seeking that limitation for storage at a user's direction. Current inspected static site has no user uploads or BESA-operated user-content hosting. | No user-upload feature or designated-agent registration is warranted by current functionality. Reassess before hosting customer-submitted content. `NOT_APPLICABLE` currently. Source: [17 USC section 512](https://uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title17-section512&num=0&edition=prelim). |
| Other jurisdictions | Customer regions alone do not establish applicability; offering, monitoring, establishment, data-subject location, thresholds and services matter. | Before targeting or serving another market, assess local privacy, consumer, e-commerce, tax, export/sanctions and sector rules. No global legal clearance is claimed. `UNVALIDATED`. |

## Billing, contract and claims controls

- The site pricing catalog is proposed, founder-locked and explicitly `NOT APPROVED FOR SALE`; it is not an offer and does not establish a customer contract.
- No live or sandbox Stripe requests were made. Stripe Billing/Managed Payments compatibility is not established by this legal review. A merchant-of-record arrangement would not by itself resolve product, privacy, security, IP, regulatory-claim or all contractual responsibilities.
- Before commercial checkout: verify server-authoritative price/quantity/currency; disclose recurring interval, usage unit, taxes, renewal, cancellation, refund and trial conversion; capture affirmative acceptance with terms version/time/tenant; provide a usable cancellation route; preserve billing idempotency and webhook signature checks; have counsel classify B2B/consumer scope and payment-provider responsibilities.
- No customer-facing Terms, DPA, TOMs, subprocessor list, retention policy or refund/cancellation terms should be represented as complete until actually approved and operationally supported.
- Current regulatory messaging generally distinguishes local authorization/structural validation from legal compliance and authority acceptance. Keep these distinctions in generated profiles, README and release notes. Do not claim guaranteed compliance, regulator approval, BESA-mandated use, fine prevention, complete coverage, customer adoption or validated profitability.

## Product and intellectual-property boundaries

- The root repository declares MIT; check each package, font, image, schema and fixture's own license/notice before redistribution. Official regulator schema access and redistribution rights remain artifact-specific; retain provenance and hashes and do not bundle restricted material.
- No user-upload functionality was found in the static site. If a hosted service later stores user-directed content, reassess copyright notice/takedown, intermediary and DSA obligations for that actual service.
- Trademark and company-name conflicts are not cleared here. Database searches, if performed separately, cannot provide legal clearance. No name change, application, paid registration or external contact is authorized.

## Prioritized risk register

| Priority | Finding | Status | Existing control | Remaining action / owner |
|---|---|---|---|---|
| P0 before public commercial operation | Provider identity/legal notice absent from inspected public site; required applicability depends on businesslike service scope. | `FOUNDER_INPUT_REQUIRED` | Site explicitly discloses notice not published; no false company details. | Founder supplies verified legal name, legal form, service address, representative, register/tax particulars where required, and legal contact; counsel reviews. |
| P0 before collecting user/customer personal data through BESA-operated service | No complete privacy notice, DPA/TOMs, subprocessors, retention/deletion schedule or transfer map. | `FOUNDER_INPUT_REQUIRED` | Data-minimizing architecture in some paths; no public hosted verifier evidenced. | Decide hosting model and providers; document purposes, lawful bases, roles, data subjects, categories, locations/transfers, retention, rights and security; counsel reviews. |
| P1 before production verifier operation | Audit records are append-only and multiple event/usage tables have no general expiry; arbitrary bounded verification result JSON is retained. | `PARTIAL` | Token hashes, request digests, bounded results, short-lived one-time enrollment; tenant scoping. | Define and implement retention/deletion including backups and audit exceptions; constrain result schema and payload logging; document customer controls. |
| P1 before any marketing email | No consent/suppression process evidenced. | `NOT_APPLICABLE` now | No mailing-list or outreach feature found; no outreach performed. | Do not send campaigns until compliant process and lawful basis/consent exception are reviewed. |
| P1 before any consumer or automatic renewal sale | No live checkout/terms/cancellation/refund journey. | `DEFERRED` | Pricing is founder-locked; checkout absent from public site. | Founder approval plus counsel review, acceptance evidence and end-to-end technical qualification. |
| P2 recurring maintenance | Regulatory pages could become stale or overstate applicability. | `PARTIAL` | Pages label maturity and external limitations; static claim regression exists. | Date-check sources and review copy before each release; material legal changes require domain review. |
| P2 trademark and naming | Existing BESA naming conflicts unresolved. | `LEGAL_REVIEW_REQUIRED` | No legal-clearance claim or filing. | Founder supplies conflict evidence; qualified trademark counsel assesses territories/classes and confusion risk. |

## Founder inputs and counsel decisions required

1. Verify the legal operator identity, legal form, establishment/business address, authorized representative, public contact, register details and VAT/tax particulars (only if applicable).
2. Decide whether the present GitHub Pages surface remains public and whether it is operated as a commercial service; confirm exact hosting and DNS/CDN configuration.
3. Decide whether BESA will operate a hosted verifier or only provide customer-hosted software for V2; list actual cloud, database, email, billing and support vendors if hosted.
4. Approve customer categories and territories; do not rely on B2B labels without contract and product-scope review.
5. Approve retention periods and deletion exceptions for account, API key, verification, billing, audit, backup and security records.
6. Engage qualified German/EU counsel for DDG/GDPR terms and review; obtain US/California advice before those markets are intentionally targeted or consumer renewals are offered.
7. Resolve trademark/name conflict with qualified counsel before treating brand risk as cleared.

## Source register (checked 2026-12-14)

- [DDG section 5, official German legislation](https://www.gesetze-im-internet.de/ddg/__5.html)
- [TDDDG section 25, official German legislation](https://www.gesetze-im-internet.de/ttdsg/__25.html)
- [UWG section 7, official German legislation](https://www.gesetze-im-internet.de/uwg_2004/__7.html)
- [GDPR, Regulation (EU) 2016/679, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/)
- [Consumer Rights Directive 2011/83/EU, EUR-Lex](https://eur-lex.europa.eu/eli/dir/2011/83/oj/eng)
- [FTC COPPA FAQs](https://www.ftc.gov/business-guidance/resources/complying-coppa-frequently-asked-questions)
- [FTC CAN-SPAM business guide](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business)
- [California Privacy Protection Agency FAQ](https://cppa.ca.gov/faq)
- [17 USC section 512, US House Office of Law Revision Counsel](https://uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title17-section512&num=0&edition=prelim)

This is a focused engineering applicability screen, not an exhaustive jurisdiction-by-jurisdiction opinion or case-law search. Recheck primary sources and legal scope at the time and place of actual launch.
