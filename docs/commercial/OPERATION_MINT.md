# Operation Mint: founder-locked monetization review

> Status: research artifact only. No prices are approved, offered, billed, or active. V2_LAUNCH_STATUS: FOUNDER_LOCKED. No Stripe request or payment qualification was performed.

## Executive decision

Do not raise or activate any of the 23 existing profile prices. Keep them only as non-binding price-test anchors. The repository has implementation descriptions and proposed meters, but no verified BESA buyer savings, paid demand, usage mix, customer acquisition cost, support cost, or total cost per operation. Some relevant functionality is partial or unavailable. Higher prices cannot be justified by regulated context alone. All recommendedLaunchPriceEur fields are intentionally null.

The strongest candidate architecture is: preserve the open protocol and local/offline use; sell only genuinely maintained commercial distributions, separately contracted OEM rights/assets, or authenticated, idempotent hosted verification that is measurable and has real operational value. Do not charge for local open-protocol execution. Profiles should be priced only when a buyer and supportable value unit are demonstrated.

## Existing 23-price audit

The catalog below is generated from site/profiles.json; commercial/pricing-catalog.v1.json is the canonical generated, founder-locked research artifact. Each anchor is challenged individually against the buyer, operation boundary, actual alternatives, and the explicit implementation limitation. The evidence scores measure evidence maturity (1 = unverified hypothesis, 10 = repeatable customer-backed evidence), not product attractiveness.

### CLEAR — EMIR Article 9
- Current proposal anchor: EUR 499/month per reporting entity plus EUR 0.02 per admitted lifecycle action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Counterparty operations, regulatory reporting teams, and delegated reporting service operators.
- Protected boundary: Authorize an exact report submission, correction, or cancellation immediately before the receiver sends it to its configured trade repository.
- Relevant alternative: Trade-repository validation, delegated-reporting platforms, and internal reporting controls already address report preparation and transport. BESA's narrower proposed role is to gate the exact outbound action across an operator's own systems.
- Product limitation constraining willingness to pay: No reportability decision, report calculation, reconciliation, licensed XSD validation in this checkout, repository sandbox, authority acceptance, or legal compliance determination.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 486.52 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 1.53/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 543.46, 100: EUR 55.73, 1000: EUR 6.95, 10000: EUR 2.08. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### ROOT — EUDR statement lifecycle
- Current proposal anchor: EUR 349/month per operator plus EUR 0.01 per admitted statement action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Operators and authorized representatives that control software-mediated due-diligence statement submissions.
- Protected boundary: Authorize a receiver-controlled EUDR Operator API V4 submit, amend, update, or withdraw request before its configured transport sends the exact operation body.
- Relevant alternative: TRACES and supply-chain due-diligence software support filing and evidence workflows. BESA is a pre-send authorization boundary, not a due-diligence platform.
- Product limitation constraining willingness to pay: Does not prove deforestation-free status, geolocation truth, legal production, risk assessment, applicability, WS-Security transport, authority acceptance, or lawful compliance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 315.2 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### MANIFEST — ICS2 Maritime
- Current proposal anchor: EUR 399/month per carrier or filer plus EUR 0.01 per admitted filing action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Carriers, house-level filers, and customs software operators coordinating an ENS filing.
- Protected boundary: Authorize a carrier- or house-filer submission before the receiver transmits the specific consignment filing to its configured ICS2 exchange.
- Relevant alternative: Customs filing platforms and carrier systems own message preparation, transport and response handling. BESA can gate authority delegation between those systems when the receiving operator enforces it.
- Product limitation constraining willingness to pay: No full CFSS/HTI business rules, authenticated authority response, referral/hold authenticity, clearance, or real ICS2 filing. A hold or do-not-load instruction must never be overridden.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 364.1 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### TOLL — NCTS Phase 6
- Current proposal anchor: EUR 399/month per holder plus EUR 0.015 per admitted lifecycle action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Transit holders, declarants, and customer-hosted customs software operators.
- Protected boundary: Authorize a transit declaration, amendment, or trader invalidation request before the receiver sends it to a national customs system.
- Relevant alternative: National customs portals and commercial transit software prepare declarations, guarantee references, and responses. BESA only gates the submission action inside an enforcing receiver.
- Product limitation constraining willingness to pay: No guarantee validity decision, national Irish adaptation qualification, customs transport, MRN allocation, authority response authentication, or movement clearance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 376.41 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 14.12/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 556.05, 100: EUR 68.32, 1000: EUR 19.54, 10000: EUR 14.67. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### VERDICT — DSA statements of reasons
- Current proposal anchor: EUR 249/month per platform plus EUR 0.005 per admitted submission. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Hosting-service providers and platform operations teams submitting statements of reasons.
- Protected boundary: Authorize a statement submission after a platform moderation decision and immediately before the platform's documented Transparency Database API call.
- Relevant alternative: Platform moderation systems, legal operations and the Commission Transparency Database API provide decision and submission workflows. BESA gates who may submit a specific already-made decision.
- Product limitation constraining willingness to pay: Does not classify content, decide moderation, assess legal adequacy, prove absence of personal data or PUID uniqueness, establish applicability, or prove Commission acceptance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 205.08 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### AIRLOCK — FF-ICE flight-plan messages
- Current proposal anchor: EUR 499/month per operator plus EUR 0.02 per admitted lifecycle action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Aircraft operators, flight-plan service providers, and customer-hosted eASP integrations.
- Protected boundary: Authorize a flight-plan filing, update, or cancellation before a configured receiver transmits the message to an eASP or ANSP.
- Relevant alternative: Flight-plan systems and eASP/ANSP connections perform filing, lifecycle tracking and operational decisions. BESA is not a flight planning or clearance system.
- Product limitation constraining willingness to pay: No authority response authentication, ANSP/eASP interoperability, flight safety assurance, flight clearance, or aircraft/operator eligibility. Do not insert into safety-critical production without separate approval.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 486.52 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 1.53/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 543.46, 100: EUR 55.73, 1000: EUR 6.95, 10000: EUR 2.08. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### DOSE — EudraVigilance ICSR
- Current proposal anchor: EUR 499/month per reporting organization plus EUR 0.02 per admitted message. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Marketing authorization holders and pharmacovigilance reporting organizations.
- Protected boundary: Authorize an ICSR message submission before a receiver sends the exact report to its configured pharmacovigilance gateway.
- Relevant alternative: Pharmacovigilance case-management systems and gateway providers prepare and transmit ICSRs. BESA does not replace those systems.
- Product limitation constraining willingness to pay: No clinical accuracy, MedDRA/EDQM terminology completeness, all EMA rules, reporter eligibility, deadline assessment, authenticated acknowledgement, QAT qualification, or production acceptance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 486.52 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 1.53/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 543.46, 100: EUR 55.73, 1000: EUR 6.95, 10000: EUR 2.08. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### BORDER — CHED pre-notifications
- Current proposal anchor: EUR 249/month per operator plus EUR 0.01 per admitted notification. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Food/feed import operators, responsible representatives, and systems preparing CHED Part I notifications.
- Protected boundary: Authorize a specific pre-notification before a receiver transmits it to its configured competent-authority system.
- Relevant alternative: TRACES NT and customs/border-management systems handle notification and official controls. BESA can gate an operator's outbound request where the receiver enforces the decision.
- Product limitation constraining willingness to pay: No health/veterinary certification, inspection decision, complete commodity rules, TRACES connection, authority acknowledgement, import clearance or legal applicability decision.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 217.4 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### STAMP — EPREL model lifecycle
- Current proposal anchor: EUR 199/month per supplier plus EUR 0.005 per admitted model action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Product suppliers and authorized representatives controlling model registration and publication updates.
- Protected boundary: Authorize a receiver-controlled product-model creation or update before its configured client sends the registration action.
- Relevant alternative: EPREL and product-information systems manage registration data and publication. BESA controls authorization around the outbound action, not the product database.
- Product limitation constraining willingness to pay: No energy-label generation, product conformity decision, EPREL API connector, authenticated publication response, or regulator acceptance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 156.18 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### GRAVE — DIWASS receipt confirmation
- Current proposal anchor: EUR 249/month per facility plus EUR 0.01 per admitted confirmation. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Receiving waste facilities and delegated operators confirming receipt of controlled shipments.
- Protected boundary: Authorize a receiver's exact receipt-confirmation action against a movement-document reference before transmitting it to DIWASS.
- Relevant alternative: DIWASS and waste-shipment management systems handle movement documents and official reporting. BESA does not track shipments or replace the system of record.
- Product limitation constraining willingness to pay: No DIWASS connector, waste classification, movement tracking, actual receipt truth, authenticated authority response, or legal compliance determination.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 217.4 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### PSD2 / SCA payment intent
- Current proposal anchor: EUR 399/month per tenant plus EUR 0.005 per verified intent. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Payment operations teams, regulated payment providers, and customer-hosted payment orchestration operators.
- Protected boundary: Authorize an exact payment intent immediately before a receiver invokes its configured payment handler.
- Relevant alternative: PSP authorization, issuer authentication, payment orchestration platforms, and internal approval controls. BESA does not replace SCA or payment authorization by the provider.
- Product limitation constraining willingness to pay: No authorized PSP integration, real SCA evidence, settlement confirmation, payment initiation, or legal applicability determination.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 351.78 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### DORA operational resilience actions
- Current proposal anchor: EUR 399/month per entity plus EUR 0.005 per admitted action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Financial-entity technology risk, change-management, incident-response, and register-of-information teams.
- Protected boundary: Authorize a receiver-controlled privileged change or exact reporting action before the configured executor performs or submits it.
- Relevant alternative: ITSM/change systems, GRC platforms, incident tools, and DORA register products. BESA gates a specific consequential action at the receiver rather than managing resilience workflows.
- Product limitation constraining willingness to pay: No change-ticket or incident portal connector, segregation-of-duties operating proof, competent-authority channel, legal applicability assessment, or external reproduction.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 351.78 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### EU AI Act action controls
- Current proposal anchor: EUR 249/month per entity plus EUR 0.002 per admitted action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: AI system providers, deployers, and platform engineering teams controlling high-impact deployment or privileged system changes.
- Protected boundary: Authorize an exact configured deployment, model/system change, or intervention action before the receiver executes it.
- Relevant alternative: MLOps release controls, model governance platforms, change-management systems, and cloud IAM. BESA supplies an independently verifiable exact-action admission boundary where installed.
- Product limitation constraining willingness to pay: No system risk/classification decision, human-oversight product, conformity assessment, legal applicability determination, or AI Act compliance certification.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 197.7 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 46.86/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 588.78, 100: EUR 101.05, 1000: EUR 52.28, 10000: EUR 47.4. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### GDPR data-action authorization
- Current proposal anchor: EUR 199/month per tenant plus EUR 0.002 per admitted action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Privacy engineering, data-protection operations, and platform teams authorizing sensitive data lifecycle actions.
- Protected boundary: Authorize a receiver-controlled data access, transfer, retention, or deletion action before its protected handler runs.
- Relevant alternative: Data governance systems, privacy orchestration, IAM, DLP, and data lifecycle tooling. BESA gates a specific operation but does not decide its legal basis.
- Product limitation constraining willingness to pay: An authorization receipt does not prove lawful processing, successful deletion, retention outcome, transfer legality, or GDPR compliance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 148.8 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 46.86/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 588.78, 100: EUR 101.05, 1000: EUR 52.28, 10000: EUR 47.4. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### NIS2 / BSIG privileged actions
- Current proposal anchor: EUR 249/month per entity plus EUR 0.003 per admitted action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Security and infrastructure teams at potentially in-scope essential or important entities.
- Protected boundary: Authorize a selected privileged network, infrastructure, emergency, or incident-response action before execution.
- Relevant alternative: Privileged-access management, SIEM/SOAR, IAM, change management, and incident-response platforms. BESA is a pre-execution control only when the protected executor enforces it.
- Product limitation constraining willingness to pay: No entity or sector classification, national legal-scope determination, incident-reporting portal connector, supply-chain assurance, or NIS2 compliance claim.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 200.16 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 44.34/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 586.26, 100: EUR 98.53, 1000: EUR 49.76, 10000: EUR 44.88. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### Cyber Resilience Act reporting actions
- Current proposal anchor: EUR 249/month per product portfolio plus EUR 0.005 per protected report action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Product security, PSIRT, vulnerability-management, and incident-response teams at product manufacturers.
- Protected boundary: Authorize a specific vulnerability or actively exploited incident report, correction, or remediation action before submission or execution.
- Relevant alternative: PSIRT/ticketing systems, vulnerability coordination platforms, and regulator reporting channels. BESA adds a locally enforced exact-action approval/evidence boundary only where integrated.
- Product limitation constraining willingness to pay: No vulnerability truth, manufacturer scope decision, reporting platform connection, official acknowledgement, or CRA conformity result.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 205.08 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### CARF / DAC8 reporting action
- Current proposal anchor: EUR 349/month per reporting entity plus EUR 0.01 per report action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Crypto-asset service provider tax-reporting and regulatory operations teams.
- Protected boundary: Authorize an exact report submission or correction for a receiver-configured reporting entity, jurisdiction, and period.
- Relevant alternative: Tax-reporting vendors, in-house reporting pipelines, and national portals. BESA can gate the exact outbound report but does not prepare tax data.
- Product limitation constraining willingness to pay: No reportability decision, tax-data truth, domestic jurisdiction mapping, authority submission/receipt, or legal compliance determination.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 315.2 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### ICS2 Air ENS filing actions
- Current proposal anchor: EUR 399/month per filing entity plus EUR 0.01 per protected filing action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Air carriers, freight forwarders, house-level filers, and customs software operators.
- Protected boundary: Authorize an air Entry Summary Declaration filing or amendment before the configured receiver transmits the selected message.
- Relevant alternative: Carrier systems, customs filing platforms, freight forwarder software, and ICS2 exchange infrastructure already prepare and transmit filings.
- Product limitation constraining willingness to pay: No complete current message-rule set, AS4 exchange, authenticated authority response, referral/hold verification, customs clearance, or real ICS2 filing.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 364.1 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### German Intrastat reporting action
- Current proposal anchor: EUR 149/month per reporting entity plus EUR 0.005 per report action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: German traders, finance operations, and ERP/statistical-reporting teams responsible for intra-EU arrivals or dispatches.
- Protected boundary: Authorize an exact arrivals or dispatches report submission or correction before the receiver sends it to the configured German filing system.
- Relevant alternative: ERP, customs-statistics software, IDEV/.CORE, and manual filing. BESA controls the exact authorized report action, not the underlying statistical calculation.
- Product limitation constraining willingness to pay: No complete national business rules or current code-list/threshold maintenance, reportability decision, IDEV/.CORE submission, or authority receipt integration.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 107.28 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### Postal ITMATT item-data action
- Current proposal anchor: EUR 149/month per postal operator plus EUR 0.003 per message action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Designated postal operators and customer-hosted postal/customs message operators.
- Protected boundary: Authorize an exact postal item-data message before the receiver transmits it to its configured postal exchange peer.
- Relevant alternative: UPU CDS, designated postal operator systems, and destination customs platforms. ITMATT is an item-data exchange format, not a universal customs filing.
- Product limitation constraining willingness to pay: No destination EAD schema, customs filing/clearance, authenticated customs response, hold/release decision, restricted destination specification access, or authority acceptance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 102.36 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 44.34/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 586.26, 100: EUR 98.53, 1000: EUR 49.76, 10000: EUR 44.88. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### DAC7 platform reporting action
- Current proposal anchor: EUR 249/month per reporting entity plus EUR 0.01 per report action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Digital platform operators and tax-reporting teams submitting seller/activity reports.
- Protected boundary: Authorize an exact reporting-period submission or correction for a receiver-configured platform operator before transmission.
- Relevant alternative: Tax-reporting vendors, platform data pipelines, and national portals. BESA can enforce authorization and payload binding at the outbound submission boundary.
- Product limitation constraining willingness to pay: No seller classification, tax-fact verification, other national filing schemas, authority portal receipt/status, or legal compliance determination.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 217.4 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 26.71/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 568.63, 100: EUR 80.9, 1000: EUR 32.13, 10000: EUR 27.25. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### CPSC eFiling certificate action
- Current proposal anchor: EUR 199/month per importer plus EUR 0.005 per certificate action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Consumer-product manufacturers, importers, brokers, and compliance software operators.
- Protected boundary: Authorize a certificate import or amendment action before a receiver submits the exact batch to its configured CPSC/ACE integration.
- Relevant alternative: CBP ACE/PGA filing, broker software, product registry tooling, laboratories, and certificate platforms. BESA does not issue certificates or perform testing.
- Product limitation constraining willingness to pay: No CPSC developer account, sandbox call, authenticated response provenance, certificate authenticity decision, laboratory verification, or import clearance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 156.18 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

### FDA Prior Notice submission action
- Current proposal anchor: EUR 199/month per importer plus EUR 0.005 per notice action. This is copied from the repository profile manifest, not an approved price.
- Buyer/workflow hypothesis: Food importers, brokers, carriers, and filing agents submitting prior-notice information.
- Protected boundary: Authorize an ACE/ITDS or PNSI notice submission when the receiver's configured timing policy and exact shipment binding pass.
- Relevant alternative: FDA PNSI, CBP ACE/ITDS, broker platforms, and importer systems. BESA is an authorization gate, not a filing service or entry-clearance decision.
- Product limitation constraining willingness to pay: No complete route-specific payload validator, PNSI/ACE integration, authenticated FDA acknowledgement/hold, admissibility decision, or entry clearance.
- Assumption-only contribution check: at 2,500 hosted billable actions/customer-month, current proposal contribution is EUR 156.18 per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is EUR 39.3/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is 10: EUR 581.22, 100: EUR 93.49, 1000: EUR 44.72, 10000: EUR 39.84. This is arithmetic under unverified inputs, not a recommended or sustainable price.
- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.
- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.
- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.

## Revenue layers and release state

| Layer | Proposed structure | Decision | Missing proof / constraints |
|---|---|---|---|
| Open protocol | Existing open-source terms; local authorization and offline verification | Preserve; not billable by default | Do not retroactively restrict rights or meter customer-run operations without a valid contract. |
| Regulatory module | Evaluate EUR 299–1,499/month per module only after demand and maintained value are proven | Not offered | Actual schemas/receiver connectors vary; customer value, support, update burden and paid entitlement enforcement are unverified. |
| Enterprise infrastructure | Evaluate EUR 1,499–9,999/month for committed capacity, multi-entity controls, maintained compatibility and defined support | Not offered | Those service obligations/capabilities are not generally qualified; do not imply SLA or support promise. |
| Multi-regulatory | Evaluate EUR 4,999–24,999/month for a defined module set, entity count and volume commitment | Not offered; no unlimited bundle | No measured incremental willingness-to-pay; double-charging shared operations must be prevented. |
| OEM / redistribution | Evaluate EUR 25,000–250,000+ annual contracts for maintained distributions, independent rights or capacity obligations | Not offered | MIT/open rights are not exclusive. Contract value, royalties, downstream reporting and support scope need validation. |
| Usage | Contracted event rate for successful hosted commercial-verifier work only | Inactive | Must be idempotently measured once; retries must not double bill. Local open-source verification remains free of BESA meter dependence. |

An economically better unit may be reporting entity, carrier/filer, operator, product portfolio, facility, platform, or tenant as specified per row in the catalog. A flat base-plus-use design is easy to understand but may misalign with workload; annual minimums should be considered only after observed distribution and capacity data.

## Cost and payment sensitivity

Current Stripe Germany public pricing checked 14 December 2026: standard EEA cards 1.5% + EUR 0.25 per successful charge; Stripe Billing 0.7% of subscription volume; one-time paid Invoicing 0.4%; Managed Payments adds 3.5% per successful transaction, in addition to processing fees. Actual payment mix, contract, international charges and tax treatment change the result. Billing subscription invoices and one-time invoice fees are distinct; they are not added indiscriminately. Sources: [Stripe Germany pricing](https://stripe.com/en-de/pricing), [Managed Payments pricing](https://stripe.com/en-de/managed-payments/pricing).

The included simulation applies 1.5% + EUR 0.25 to modeled monthly card receipts and 0.7% to subscription revenue. It does not include 0.4% one-time invoice fees. A separate 3.5% Managed Payments sensitivity is shown but is not part of base revenue/cost; the calculation excludes tax-on-top and does not qualify Managed Payments. This fee stack is a cost illustration, not a recommendation to use Stripe.

Gross profit is net of modeled refunds and subtracts variable infrastructure and operation costs. Contribution further subtracts card, Billing, FX, dispute, support, and customer-acquisition costs. Fixed operating cost is itemized for shared infrastructure/monitoring, legal/accounting, security maintenance, regulatory schema/profile maintenance, insurance, founder cash compensation, and other costs. Pre-tax FCF subtracts capex. A separate owner-adjusted FCF deducts imputed founder time at the scenario rate; it is an economic view, not a cash expense. Tax/VAT and working-capital timing remain excluded because entity, contract and settlement assumptions are unverified, so after-tax profit is not stated.

## 60-month model

All customer acquisition, conversion, churn, usage, pricing, unit costs and founder-hour values are assumptions, not BESA historical metrics. The conservative case is zero customers/revenue but keeps EUR 2,500/month costs. Base assumes 1,000 monthly developer prospects, 10% activation, 1% paid conversion of activated users (one new customer/month expected), 1.5% churn, one profile module at EUR 349 plus 2,500 billable hosted operations at EUR 0.01. Aggressive requires 5,000 prospects/month, 20% activation, 2% paid conversion (20 new/month expected), 1% churn, two EUR 499 modules and 10,000 hosted operations/customer. Aggressive is a stress case, not a forecast of likely distribution.

| Case | Month | Customers | Subscription MRR | Usage revenue | Refunds | Net monthly revenue (not contracted MRR) | Operating profit | Pre-tax FCF | Owner-adjusted pre-tax FCF | Founder hours |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| conservative | 12 | 0 | EUR 0 | EUR 0 | EUR 0 | EUR 0 | EUR -2,500 | EUR -2,600 | EUR -3,500 | 12 |
| conservative | 24 | 0 | EUR 0 | EUR 0 | EUR 0 | EUR 0 | EUR -2,500 | EUR -2,600 | EUR -3,500 | 12 |
| conservative | 36 | 0 | EUR 0 | EUR 0 | EUR 0 | EUR 0 | EUR -2,500 | EUR -2,600 | EUR -3,500 | 12 |
| conservative | 60 | 0 | EUR 0 | EUR 0 | EUR 0 | EUR 0 | EUR -2,500 | EUR -2,600 | EUR -3,500 | 12 |
| base | 12 | 11.06 | EUR 3,858.84 | EUR 276.42 | EUR 20.68 | EUR 4,114.59 | EUR -1,717.88 | EUR -2,017.88 | EUR -4,309.35 | 30.55 |
| base | 24 | 20.29 | EUR 7,079.92 | EUR 507.16 | EUR 37.94 | EUR 7,549.14 | EUR 1,147 | EUR 847 | EUR -1,479.08 | 31.01 |
| base | 36 | 28 | EUR 9,771.6 | EUR 699.97 | EUR 52.36 | EUR 10,419.21 | EUR 3,541.02 | EUR 3,241.02 | EUR 886.03 | 31.4 |
| base | 60 | 39.77 | EUR 13,879.59 | EUR 994.24 | EUR 74.37 | EUR 14,799.46 | EUR 7,194.74 | EUR 6,894.74 | EUR 4,495.6 | 31.99 |
| aggressive | 12 | 227.23 | EUR 226,772.35 | EUR 22,722.68 | EUR 748.49 | EUR 248,746.54 | EUR 199,530.08 | EUR 198,030.08 | EUR 193,018.82 | 66.82 |
| aggressive | 24 | 428.63 | EUR 427,775.14 | EUR 42,863.24 | EUR 1,411.92 | EUR 469,226.46 | EUR 394,113.59 | EUR 392,613.59 | EUR 387,149.16 | 72.86 |
| aggressive | 36 | 607.15 | EUR 605,934.9 | EUR 60,714.92 | EUR 1,999.95 | EUR 664,649.87 | EUR 566,583.59 | EUR 565,083.59 | EUR 559,217.51 | 78.21 |
| aggressive | 60 | 905.66 | EUR 903,852.57 | EUR 90,566.39 | EUR 2,983.26 | EUR 991,435.71 | EUR 854,986.88 | EUR 853,486.88 | EUR 846,949.14 | 87.17 |

These assumptions do not establish probability, demand or 90% FCF. In the base case month 12 is loss-making; improving average price or operation count is not a substitute for validating conversion and cost. At scale, the model's founder hours grow by the explicitly assumed per-customer amount, but the model does not capture nonlinear support, security or regulatory operations.

### Base unit-economics sensitivity at fixed month-60 customer count

| Paying customers | Monthly revenue | Operating profit | Pre-tax FCF | Founder hours/month |
|---:|---:|---:|---:|---:|
| 10 | EUR 3,721.3 | EUR -1,895.94 | EUR -2,195.94 | 30.5 |
| 100 | EUR 37,213 | EUR 26,040.64 | EUR 25,740.64 | 35 |
| 1,000 | EUR 372,130 | EUR 305,406.45 | EUR 305,106.45 | 80 |
| 10,000 | EUR 3,721,300 | EUR 3,099,064.5 | EUR 3,098,764.5 | 530 |

Scale table holds active customer count constant for a representative month; it is not an acquisition forecast. Revenue is mathematically linear because one-module usage assumptions are fixed. Costs and workload are not proven linear.

Machine-readable assumptions, all 180 scenario-month rows, cost breakdowns, sensitivities and scale cases are in commercial/operation-mint-assumptions.v1.json, commercial/operation-mint-model.v1.json, commercial/operation-mint-monthly.csv, commercial/operation-mint-scale-cases.csv and commercial/operation-mint-sensitivity.csv. Reproduce with npm run commercial:pricing; verify with npm run commercial:pricing:check. All non-observed inputs remain assumptions; pre-tax and owner-adjusted FCF are not forecasts.

## Competitor and alternative evidence

| Workflow | Published alternative evidence (checked 2026-12-14) | Scope caveat for BESA |
|---|---|---|
| EUDR | EUDRplot lists EUR 39/99/199 monthly tiers with filing, supplier/product records, risk assessment and API on upper tier. Clearlane lists EUR 149/workspace/month, with data collection, geodata checks and evidence dossier. | Both provide broader operational EUDR workflow than BESA's pre-send exact-action authorization; their prices show the BESA EUR 349 anchor is not self-evidently cheap or valuable, not a direct apples-to-apples comparator. |
| DORA / CRA | Vendorica publishes EUR 249 Essentials and EUR 899 Professional, including vendor-risk/compliance functions; ReportAct publishes EUR 299/month/location for broader regulatory services and volume tiers. | These are compliance/workflow products, not a direct receiver-side authorization primitive. They constrain broad SaaS price positioning but cannot prove BESA value. |
| EMIR | LSEG's published 2026 standard repository license is EUR 4,300/year including 2,000 UTIs; EMIRate lists EUR 100/month automated upload plus setup/ramp-up fees and repository charges. | Both perform/report or provide infrastructure outside BESA's current scope; comparing their whole workflow cost against BESA would overstate BESA value. |
| Billing rail | Stripe Germany lists 0.7% subscription volume and 1.5% + EUR 0.25 standard EEA card processing; Managed Payments adds 3.5% per successful transaction. | Stripe is a cost provider, not a competitor or proof that MoR is qualified. |

Sources: [EUDRplot pricing](https://eudrplot.com/pricing), [Clearlane pricing](https://www.clearlane.eu/pricing/), [Vendorica pricing](https://vendorica.com/pricing/), [ReportAct pricing](https://reportact.com/pricing), [LSEG 2026 EMIR TR pricing](https://www.lseg.com/en/post-trade/regulatory-reporting/solutions/emir-reporting/emir-trade-repository-pricing), [EMIRate pricing](https://www.emir-ate.com/en/emir-reporting/pricing), [Stripe Germany pricing](https://stripe.com/en-de/pricing), [Stripe Managed Payments pricing](https://stripe.com/en-de/managed-payments/pricing). Vendor pricing is self-published and can change. Direct prices for every one of BESA's 23 narrow profiles were not found; absent evidence is not evidence that a market or competitor does not exist.

## Price validation war room

For each module, the first discovery call should establish: named budget owner; existing tool/build/manual workflow; annual engineering and operations hours; affected action count; exact failure or delay cost attributable to the protected boundary; willingness to pay for BESA specifically; whether buyer can enforce the gateway; required schema/receiver availability; procurement/security review; annual versus monthly preference; and support expectation. No price is live and no customer experiment was run.

Suggested decision rule for later founder-approved testing: raise only when at least three independent qualified buyers accept the same documented paid scope at the tested level and contribution remains positive under a 2x direct-cost stress case; lower or redesign if multiple qualified evaluators confirm price—not product/scope gaps—as the primary barrier and a lower price still covers measured support/security burden. Stop pursuing a module if no receiver can enforce it, no buyer owns the budget, or recurring maintenance exceeds expected contribution. These are proposed validation thresholds, not observed results.

## Standardized paid-pilot specification (internal; not available)

Status: NOT QUOTEABLE. This is a founder-review specification, not an offer, customer commitment, or approved price. No pilot has been sold or run.

Buyer hypothesis: a B2B platform or regulated software provider that owns a protected execution boundary, has a named security/platform budget owner, and can install a receiver-controlled BESA gateway. Validate an existing manual or internal control and its attributable operating cost before proposing a pilot.

Scope hypothesis: one customer-owned, non-production environment; one named integration and operation family; synthetic or customer-authorized test data; a fixed evaluation window and request ceiling to be agreed in writing. Prove an allowed exact action, rejection of a tampered or unauthorized action, replay rejection, and independent receipt verification. No authority filing, production traffic, legal-compliance determination, or third-party acceptance is included.

Acceptance evidence: customer-observable test commands and results; exact configuration and software versions; positive and negative outcomes; an independently verifiable evidence artifact; measured setup effort and operating cost; and a jointly reviewed list of limitations. A test passes only if rejected actions do not invoke the protected handler. External regulatory acceptance is out of scope unless separately provisioned and proven.

Commercial hypothesis: fixed-fee paid evaluation, with amount, currency, taxes, payment terms, cancellation/refund terms, data handling, support boundary, and any production conversion specified only after founder approval and customer validation. No automatic renewal, usage overage, or production entitlement. Do not select or advertise a numeric pilot price from this document.

Operating boundary: standardized self-service instructions and bounded technical support; no bespoke code fork, unlimited integration work, unsupported SLA, customer data retention beyond the agreed evaluation, or live billing activation. Any material support or security obligation must be costed before quoting.

Conversion evidence: record buyer role, existing budget/workflow, measurable time or cost change, technical fit, procurement requirements, explicit willingness-to-pay range, support consumed, and a production decision. Internal tests and expressions of interest are not paid-pilot or adoption evidence. Founder approval is required before external outreach, quotation, contracting, or payment collection.

## Risks and decision

- No launch price is recommended today; founder approval and willingness-to-pay research are missing.
- A hypothetical meter cannot bill locally executed protocol operations. Hosted verifier metering must be contractually clear and duplicate-safe.
- No claim of 90–99% FCF is supported. Small-scale fixed costs dominate; at higher scale founder support and regulatory maintenance can rise nonlinearly.
- OEM economics require careful license review; open-source redistribution cannot be misrepresented as exclusive.
- Managed Payments cost may materially reduce contribution and its suitability/qualification is deferred.
- No live billing, checkout, price activation, account setting change, or customer commitment occurred.
