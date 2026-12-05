import assert from "node:assert/strict";
import Stripe from "stripe";
import { test } from "node:test";
import { createStripeSandbox } from "../src/stripe-billing.mjs";

const secretKey = "sk_test_reference_only_12345678";
const webhookSecret = "whsec_reference_only_test_secret";

function signedEvent(stripe, event) {
  const payload = JSON.stringify(event);
  const timestamp = Math.floor(Date.now() / 1000);
  return { payload: Buffer.from(payload), signature: stripe.webhooks.generateTestHeaderString({
    payload, secret: webhookSecret, timestamp,
  }) };
}

test("sandbox webhooks verify signatures, enforce test mode, and provision/revoke entitlements idempotently", async () => {
  const stripe = new Stripe(secretKey);
  const events = [];
  const nowSeconds = Math.floor(Date.now() / 1000);
  const store = { async applyEntitlementEvent(event) { events.push(event); return "applied"; } };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store,
    clock: () => new Date(nowSeconds * 1000) });
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    data: { object: { metadata: { tenant_id: "tenant-a" }, customer: "cus_testA", status: "active" } },
    livemode: false, pending_webhooks: 1, request: null };
  const created = signedEvent(stripe, { ...base, id: "evt_subscription1", type: "customer.subscription.created" });
  const active = await billing.handleWebhook(created.payload, created.signature);
  assert.deepEqual(active, { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(events[0].status, "active");

  const canceled = signedEvent(stripe, { ...base, id: "evt_subscription2", type: "customer.subscription.deleted" });
  await billing.handleWebhook(canceled.payload, canceled.signature);
  assert.equal(events[1].status, "canceled");
  assert.equal(events.length, 2);

  const invalid = await billing.handleWebhook(created.payload, "t=1,v1=00");
  assert.equal(invalid.status, 400);
  assert.equal(invalid.reasonCode, "STRIPE_SIGNATURE_INVALID");

  const live = signedEvent(stripe, { ...base, id: "evt_live1", type: "customer.subscription.updated", livemode: true });
  const liveResult = await billing.handleWebhook(live.payload, live.signature);
  assert.equal(liveResult.reasonCode, "STRIPE_LIVE_EVENT_REJECTED");
  assert.equal(events.length, 2);
});

test("sandbox constructor refuses a live Stripe API key", () => {
  assert.throws(() => createStripeSandbox({ stripe: new Stripe(secretKey),
    secretKey: "sk_live_reference_only_12345678", webhookSecret, store: {} }), /test-mode/);
});

test("failed invoice maps only by stored Stripe customer and fails closed on store errors", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    data: { object: { customer: "cus_testA" } }, livemode: false, pending_webhooks: 1, request: null };
  const event = signedEvent(stripe, { ...base, id: "evt_invoicefailed1", type: "invoice.payment_failed" });
  const applied = [];
  const store = {
    async tenantForStripeCustomer(customerId) { return customerId === "cus_testA" ? "tenant-a" : undefined; },
    async applyEntitlementEvent(value) { applied.push(value); return "applied"; },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store,
    clock: () => new Date(nowSeconds * 1000) });
  assert.deepEqual(await billing.handleWebhook(event.payload, event.signature),
    { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(applied[0].tenantId, "tenant-a");
  assert.equal(applied[0].status, "past_due");

  const unavailable = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: {
      async tenantForStripeCustomer() { throw new Error("database unavailable"); },
      async applyEntitlementEvent() { throw new Error("unreachable"); },
    },
    clock: () => new Date(nowSeconds * 1000) });
  assert.deepEqual(await unavailable.handleWebhook(event.payload, event.signature),
    { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" });
});

test("checkout uses a server-selected sandbox price and stable provider idempotency", async () => {
  const calls = [];
  const stripe = {
    webhooks: { constructEvent() { throw new Error("not used"); } },
    checkout: { sessions: { async create(body, options) {
      calls.push({ body, options });
      return { url: "https://checkout.stripe.test/session" };
    } } },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: { async applyEntitlementEvent() { return "applied"; } } });
  const result = await billing.createCheckout({
    tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-request-0001",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/billing/success", cancelUrl: "https://app.example/billing/cancelled",
  });
  assert.equal(result.status, 200);
  assert.equal(calls[0].body.line_items[0].price, "price_ServerConfigured");
  assert.equal(calls[0].body.subscription_data.metadata.tenant_id, "tenant-a");
  assert.equal(calls[0].options.idempotencyKey, "besa_checkout_tenant-a_checkout-request-0001");

  const rejected = await billing.createCheckout({
    tenantId: "tenant-a", plan: "unlisted", idempotencyKey: "checkout-request-0002",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
  });
  assert.equal(rejected.reasonCode, "CHECKOUT_CONFIGURATION_INVALID");
  assert.equal(calls.length, 1);
});
