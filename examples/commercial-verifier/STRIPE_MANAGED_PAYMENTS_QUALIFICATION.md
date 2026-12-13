# Stripe Managed Payments Qualification Plan

Status: NOT QUALIFIED. The stable sandbox harness explicitly sets Managed Payments to `false`. Enabling it in a later controlled sandbox run is a separate qualification; this document does not assert account eligibility or successful Managed Payments transactions.

## Product and account eligibility

Stripe's current eligibility guidance requires an approved eligible business/account, a supported business location, direct sales (not a platform or marketplace), rights to distribute the product, and fully automated digital products. Professional services and products requiring material human intervention are excluded. Each product sold through Managed Payments must have an eligible product tax code. Stripe documents `txcd_10103001` as “Software as a service (SaaS) - business use”: cloud software delivered over the internet, not customized for a specific buyer, and not downloaded.

BESA's hosted API may fit that SaaS description if the actual paid offering remains standardized, hosted, automated software for business use. This is a plausible candidate, not an authoritative tax determination. Before enabling Managed Payments, the account owner must confirm the product description and tax code with Stripe and verify that the exact offer and account have been approved. Do not apply this code to customer-hosted licenses, consulting, custom integration work, or other materially different products without separate classification.

## Qualification sequence

1. Keep the existing baseline harness on explicit `managed_payments.enabled=false`; this validates ordinary Checkout independently of the account-level Managed Payments default.
2. In the existing test-mode account only, confirm Managed Payments test-mode availability and eligibility with Stripe. Do not change account-wide settings as part of this test.
3. Create or select a disposable test product whose description accurately matches the BESA hosted API offer. Assign `txcd_10103001` only after the classification check above. Verify the product tax code and active EUR recurring price by API read-back before creating a session.
4. Run a separate opt-in Checkout qualification using `managed_payments.enabled=true`, the eligible product, a disposable test customer, and a short-lived test subscription. Verify the Checkout session and all returned objects are `livemode=false` and bound to the exact product, price, customer, tenant and attempt.
5. Complete a test subscription payment; verify `checkout.session.completed`, subscription/invoice lifecycle events, entitlement activation and duplicate/out-of-order webhook handling. Verify invoices and customer-facing receipts are generated as documented.
6. Exercise a renewal using Stripe test clocks or another supported test-mode path. Verify recurring invoice/payment events, entitlement continuity, failure/past-due handling and cancellation/revocation.
7. Exercise a partial and full refund in test mode and verify refund state, customer-facing notices where available, and that BESA does not grant or retain entitlements contrary to its configured policy. Do not claim that a refund webhook proves tax remittance.
8. Test usage-based billing as a separate compatibility gate: create the intended metered price/subscription item, submit bounded synthetic meter events, close a billing period using test tooling, and verify the resulting invoice and Managed Payments tax treatment. Stripe's general Managed Payments pages establish Checkout and subscription support, but do not by themselves establish that BESA's exact mixed fixed-plus-metered subscription configuration is supported. Keep that capability PARTIAL until this end-to-end test passes and Stripe confirms any ambiguity.
9. Verify refund, cancellation, renewal, disputes and support responsibilities against the account's agreement and live configuration. Managed Payments handles transaction-level support and disputes, but Stripe may request product-specific input; maintain a monitored support contact. Stripe can issue eligible refunds within 60 days under its policy.
10. Record the exact SDK/API version, test product/price identifiers (never secret keys), run output, webhook event IDs, observed limitations and cleanup results. Remove only harness-owned test customers and sessions; retain or deactivate shared fixtures only when safe and explicitly configured.

## Supported scope and open questions

- **Recurring subscription Checkout:** documented as supported; BESA still needs an authenticated sandbox run with an eligible product.
- **Usage-based API billing:** Stripe Billing meters exist in BESA, but compatibility of the exact metered subscription item under Managed Payments is not established by the general eligibility page. Qualification step 8 is mandatory.
- **Invoices and renewals:** recurring subscription invoices and related emails are documented. Verify BESA's webhook-to-entitlement behavior for renewal and payment failures.
- **Cancellation:** customers can manage subscriptions through Link; BESA may also expose its own supported management path. Verify the actual configured path.
- **Refunds and disputes:** Stripe handles transaction-level support/dispute workflows and may issue certain refunds without prior seller approval. BESA must reconcile resulting events; the business must respond to product-level support escalations.
- **Fees:** Stripe's current pricing page states a 3.5% Managed Payments fee per successful transaction, in addition to payment-method processing, possible international/currency fees, and separately charged products. It lists Billing Pay As You Go at 0.7% of billing volume for subscription payments. Dispute received fees vary by country. Confirm account-specific contracted pricing and the current schedule before commercial use.
- **Geographic/tax scope:** tax handling is not universal; Stripe states it covers transactions in more than 80 countries, and the business remains responsible where Managed Payments does not handle indirect-tax compliance.
- **API requirements:** Stripe's setup guide requires API version `2025-03-31.basil` or later and says `managed_payments[enabled]` explicitly controls a session. BESA pins the setting per checkout attempt so retries with an existing Stripe idempotency key preserve the original parameter set.

## Official sources

- [Managed Payments eligibility and eligible tax codes](https://docs.stripe.com/payments/managed-payments/eligibility)
- [Build a Checkout integration with Managed Payments](https://docs.stripe.com/payments/managed-payments/set-up)
- [How Managed Payments works](https://docs.stripe.com/payments/managed-payments/how-it-works)
- [Managed Payments overview and integration limitations](https://docs.stripe.com/payments/managed-payments)
- [Managed Payments pricing and payment methods](https://support.stripe.com/questions/stripe-managed-payments-pricing-and-payment-methods)
