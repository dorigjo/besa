import assert from "node:assert/strict";
import Stripe from "stripe";
import { test } from "node:test";
import { createStripeBilling, createStripeSandbox, stripeBillingMode } from "../src/stripe-billing.mjs";

const secretKey = "sk_test_reference_only_12345678";
const webhookSecret = "whsec_reference_only_test_secret";

test("plan changes bind the customer, item, price and immutable provider idempotency key", async () => {
  const calls = [];
  const input = { tenantId: "tenant-a", issuer: "issuer", subject: "owner", requestKey: "plan-change-request-01",
    subscriptionId: "sub_one", itemId: "si_one", fromPrice: "price_old", toPrice: "price_new", offerDigest: "a".repeat(64) };
  const store = { async applyEntitlementEvent() {}, async reserveStripePlanChange() {
    return { status: "pending", providerKey: "besa_plan_00000000-0000-4000-8000-000000000001", customerId: "cus_one" };
  } };
  const stripe = { webhooks: { constructEvent() {} }, prices: { async retrieve(id) {
    return { id, livemode: false, active: true, type: "recurring", billing_scheme: "per_unit", unit_amount: 100,
      currency: "eur", tax_behavior: "exclusive", recurring: { usage_type: "licensed", interval: "month", interval_count: 1 } };
  } }, subscriptions: {
    async retrieve() { return { livemode: false, status: "active", customer: "cus_one", items: { has_more: false,
      data: [{ id: "si_one", quantity: 1, price: { id: "price_old" } }] } }; },
    async update(...args) { calls.push(args); },
  } };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store });
  assert.equal((await billing.changePlan(input)).status, 202);
  assert.equal((await billing.changePlan(input)).status, 202);
  assert.deepEqual(calls[0], calls[1]);
  assert.deepEqual(calls[0][1], { items: [{ id: "si_one", price: "price_new", quantity: 1 }],
    payment_behavior: "error_if_incomplete", proration_behavior: "none" });
  const retrievePrice = stripe.prices.retrieve;
  stripe.prices.retrieve = async id => {
    const price = await retrievePrice(id);
    if (id === "price_new") price.recurring.interval = "year";
    return price;
  };
  assert.equal((await billing.changePlan(input)).reasonCode, "PLAN_CHANGE_PRICE_INCOMPATIBLE");
  stripe.prices.retrieve = retrievePrice;
  const retrieveSubscription = stripe.subscriptions.retrieve;
  stripe.subscriptions.retrieve = async () => {
    const subscription = await retrieveSubscription();
    subscription.items.data[0].price.id = "price_new";
    return subscription;
  };
  assert.equal((await billing.changePlan(input)).status, 202);
  assert.equal(calls.length, 2, "a lost response must not trigger another provider update");
  stripe.prices.retrieve = async id => ({ ...await retrievePrice(id), currency: id === "price_new" ? "usd" : "eur" });
  assert.equal((await billing.changePlan(input)).reasonCode, "PLAN_CHANGE_PRICE_INCOMPATIBLE");
  stripe.subscriptions.retrieve = async () => ({ livemode: false, status: "active", customer: "cus_other" });
  assert.equal((await billing.changePlan(input)).status, 409);
  assert.equal(calls.length, 2);
});

test("portal creation independently checks the tenant's current customer binding", async () => {
  const calls = [];
  const stripe = { webhooks: { constructEvent() {} }, billingPortal: { sessions: { async create(body) {
    calls.push(body);
    return { url: "https://billing.example.test/session" };
  } } } };
  const store = { async applyEntitlementEvent() {}, async stripeCustomerForTenant(tenant) {
    if (tenant === "offline") throw new Error("offline");
    return tenant === "tenant-a" ? "cus_ownerA" : undefined;
  } };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store });
  const input = { tenantId: "tenant-a", customerId: "cus_ownerA", returnUrl: "https://app.example/billing" };
  assert.equal((await billing.createCustomerPortal({ ...input, customerId: "cus_other" })).reasonCode, "PORTAL_TENANT_MISMATCH");
  assert.equal((await billing.createCustomerPortal({ ...input, tenantId: "tenant-b" })).status, 403);
  assert.equal((await billing.createCustomerPortal({ ...input, tenantId: "offline" })).status, 503);
  assert.equal(calls.length, 0);
  assert.equal((await billing.createCustomerPortal(input)).status, 200);
  assert.deepEqual(calls, [{ customer: "cus_ownerA", return_url: input.returnUrl }]);
});

test("checkout webhooks require the reserved session and retry safely after entitlement failure", async () => {
  const stripe = new Stripe(secretKey);
  const providerKey = "besa_checkout_00000000-0000-4000-8000-000000000001";
  let state = "pending";
  let applied = 0;
  const store = {
    async matchesStripeCheckout({ tenantId, providerKey: key, sessionId }) {
      return tenantId === "tenant-a" && key === providerKey && sessionId === "cs_test_expected";
    },
    async finishStripeCheckout({ state: next }) { state = next; return true; },
    async applyEntitlementEvent() { applied++; return "applied"; },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store });
  const event = { id: "evt_checkout1", type: "checkout.session.completed", created: Math.floor(Date.now() / 1000),
    livemode: false, data: { object: { object: "checkout.session", mode: "subscription", status: "complete",
      payment_status: "paid", id: "cs_test_expected", customer: "cus_testA", subscription: "sub_testA",
      metadata: { tenant_id: "tenant-a", besa_checkout_attempt: providerKey } } } };
  const send = async value => { const signed = signedEvent(stripe, value); return billing.handleWebhook(signed.payload, signed.signature); };
  assert.equal((await send({ ...event, data: { object: { ...event.data.object, id: "cs_test_foreign" } } })).status, 400);
  assert.equal(state, "pending");
  assert.equal((await send({ ...event, data: { object: { ...event.data.object, subscription: null } } })).status, 400);
  assert.equal((await send(event)).status, 200);
  assert.equal(state, "completed");
  assert.equal((await send(event)).status, 200);
  assert.equal(applied, 0, "checkout completion alone cannot grant entitlement");
});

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
  const store = { async matchesStripeSubscriptionAttempt() { return true; },
    async applyEntitlementEvent(event) { events.push(event); return "applied"; } };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store,
    clock: () => new Date(nowSeconds * 1000) });
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    data: { object: { id: "sub_testA", metadata: { tenant_id: "tenant-a", besa_checkout_attempt: "besa_checkout_00000000-0000-4000-8000-000000000001" }, customer: "cus_testA", status: "active",
      items: { has_more: false, data: [{ quantity: 1, current_period_end: nowSeconds + 3600, price: { id: "price_testA" } }] } } },
    livemode: false, pending_webhooks: 1, request: null };
  const created = signedEvent(stripe, { ...base, id: "evt_subscription1", type: "customer.subscription.created" });
  const active = await billing.handleWebhook(created.payload, created.signature);
  assert.deepEqual(active, { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(events[0].status, "active");
  assert.equal(events[0].priceId, "price_testA");
  assert.equal(events[0].entitlementExpiresAt.getTime(), (nowSeconds + 3600) * 1000);
  const missingPrice = signedEvent(stripe, { ...base, id: "evt_missingprice", type: "customer.subscription.updated",
    data: { object: { ...base.data.object, items: { has_more: true, data: [] } } } });
  assert.equal((await billing.handleWebhook(missingPrice.payload, missingPrice.signature)).status, 200);
  assert.equal(events[1].priceId, null, "an incomplete update cannot preserve a trusted price");
  const changedQuantity = signedEvent(stripe, { ...base, id: "evt_changedquantity", type: "customer.subscription.updated",
    data: { object: { ...base.data.object, items: { has_more: false, data: [{ quantity: 2, price: { id: "price_testA" } }] } } } });
  assert.equal((await billing.handleWebhook(changedQuantity.payload, changedQuantity.signature)).status, 200);
  assert.equal(events[2].priceId, null, "a quantity change cannot preserve a trusted contract");

  const canceled = signedEvent(stripe, { ...base, id: "evt_subscription2", type: "customer.subscription.deleted" });
  await billing.handleWebhook(canceled.payload, canceled.signature);
  assert.equal(events[3].status, "canceled");
  assert.equal(events.length, 4);
  const canceledWithoutItems = signedEvent(stripe, { ...base, id: "evt_cancelednoitems", type: "customer.subscription.deleted",
    data: { object: { ...base.data.object, items: undefined } } });
  assert.equal((await billing.handleWebhook(canceledWithoutItems.payload, canceledWithoutItems.signature)).status, 200);
  assert.equal(events[4].status, "canceled");

  const invalid = await billing.handleWebhook(created.payload, "t=1,v1=00");
  assert.equal(invalid.status, 400);
  assert.equal(invalid.reasonCode, "STRIPE_SIGNATURE_INVALID");

  const live = signedEvent(stripe, { ...base, id: "evt_live1", type: "customer.subscription.updated", livemode: true });
  const liveResult = await billing.handleWebhook(live.payload, live.signature);
  assert.equal(liveResult.reasonCode, "STRIPE_LIVE_EVENT_REJECTED");
  assert.equal(events.length, 5);
});

test("sandbox constructor refuses a live Stripe API key", () => {
  assert.throws(() => createStripeSandbox({ stripe: new Stripe(secretKey),
    secretKey: "sk_live_reference_only_12345678", webhookSecret, store: {} }), /test-mode/);
});

test("billing mode requires explicit live authorization and rejects mixed credentials", () => {
  const live = "sk_live_reference_only_12345678";
  assert.equal(stripeBillingMode(secretKey), "test");
  assert.throws(() => stripeBillingMode(live));
  assert.throws(() => stripeBillingMode(live, { mode: "live" }));
  assert.throws(() => stripeBillingMode(secretKey, { mode: "live", liveAuthorized: true }));
  assert.throws(() => stripeBillingMode(live, { mode: "unknown", liveAuthorized: true }));
  assert.equal(stripeBillingMode(live, { mode: "live", liveAuthorized: true }), "live");
});

test("explicit live adapter accepts only live signed events, using a local stub", async () => {
  let applied = 0;
  const stripe = { webhooks: { constructEvent: () => ({ livemode: false, type: "ignored" }) } };
  const billing = createStripeBilling({ stripe, secretKey: "sk_live_reference_only_12345678",
    mode: "live", liveAuthorized: true, webhookSecret: "synthetic", store: {
      async applyEntitlementEvent() { applied++; return "applied"; },
    } });
  assert.equal((await billing.handleWebhook("fixture", "signature")).reasonCode, "STRIPE_MODE_MISMATCH");
  stripe.webhooks.constructEvent = () => ({ livemode: true, type: "ignored" });
  assert.equal((await billing.handleWebhook("fixture", "signature")).reasonCode, "STRIPE_EVENT_IGNORED");
  assert.equal(applied, 0);
});

test("live checkout remains tenant-bound and rejects test-mode provider responses", async () => {
  let sessionId = "cs_test_wrong";
  let recorded = 0;
  const stripe = { webhooks: { constructEvent() {} }, checkout: { sessions: {
    async create(body, options) {
      assert.deepEqual(body.managed_payments, { enabled: false });
      assert.equal(options.idempotencyKey, "besa_checkout_00000000-0000-4000-8000-000000000001");
      return { id: sessionId, url: "https://checkout.example.test/session" };
    },
  } } };
  const billing = createStripeBilling({ stripe, secretKey: "sk_live_reference_only_12345678",
    mode: "live", liveAuthorized: true, webhookSecret, store: {
      async applyEntitlementEvent() { return "applied"; },
      async reserveStripeCheckout({ tenantId }) {
        assert.equal(tenantId, "tenant-a");
        return { status: "reserved", providerKey: "besa_checkout_00000000-0000-4000-8000-000000000001",
          expiresAt: new Date(Date.now() + 3600000) };
      },
      async recordStripeCheckoutSession() { recorded++; return true; },
    } });
  const request = { tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-request-0001",
    priceIds: { production: "price_ServerConfigured" }, successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel" };
  assert.equal((await billing.createCheckout(request)).reasonCode, "CHECKOUT_PROVIDER_RESPONSE_INVALID");
  assert.equal(recorded, 0);
  sessionId = "cs_live_valid";
  assert.equal((await billing.createCheckout(request)).reasonCode, "CHECKOUT_CREATED");
  assert.equal(recorded, 1);
});

test("failed invoice requires a bound subscription and fails closed on store errors", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    data: { object: { customer: "cus_testA", parent: { subscription_details: { subscription: "sub_testA" } } } }, livemode: false, pending_webhooks: 1, request: null };
  const event = signedEvent(stripe, { ...base, id: "evt_invoicefailed1", type: "invoice.payment_failed" });
  const applied = [];
  const store = {
    async stripeAttemptForSubscription({ customerId, subscriptionId }) { return customerId === "cus_testA" && subscriptionId === "sub_testA" ?
      { tenantId: "tenant-a", providerKey: "besa_checkout_00000000-0000-4000-8000-000000000001" } : undefined; },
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
      async stripeAttemptForSubscription() { throw new Error("database unavailable"); },
      async applyEntitlementEvent() { throw new Error("unreachable"); },
    },
    clock: () => new Date(nowSeconds * 1000) });
  assert.deepEqual(await unavailable.handleWebhook(event.payload, event.signature),
    { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" });
});

test("thin asynchronous meter error notifications are verified, deduplicated and correlated only by stable identifiers", async () => {
  const stripe = new Stripe(secretKey);
  const reports = [];
  const identifier = "a".repeat(64);
  let validSignature = true;
  stripe.parseEventNotification = (_payload, signature, secret) => {
    assert.equal(secret, "whsec_meter_test_only");
    if (!validSignature || signature !== "valid-test-signature") throw new Error("invalid signature");
    return {
      id: "evt_meter_error1",
      type: "v1.billing.meter.error_report_triggered",
      async fetchEvent() {
        return {
          id: "evt_meter_error1",
          object: "v2.core.event",
          livemode: false,
          type: "v1.billing.meter.error_report_triggered",
          data: {
            validation_start: "2026-12-06T11:00:00.000Z",
            validation_end: "2026-12-06T11:01:00.000Z",
            reason: { error_count: 7, error_types: [{
              code: "meter_event_invalid_value", error_count: 7,
              sample_errors: [{ request: { identifier: `besa_meter_${identifier}` }, error_message: "not persisted" },
                { request: { identifier: "attacker-controlled" }, error_message: "not persisted" }],
            }] },
          },
        };
      },
    };
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, meterWebhookSecret: "whsec_meter_test_only",
    store: { async applyEntitlementEvent() { return "applied"; }, async recordStripeMeterErrorReport(report) {
      reports.push(report);
      return reports.length === 1 ? "recorded" : "duplicate";
    } } });

  assert.deepEqual(await billing.handleMeterErrorWebhook(Buffer.from("synthetic"), "valid-test-signature"),
    { status: 200, reasonCode: "STRIPE_METER_REPORT_RECORDED" });
  assert.equal(reports[0].eventId, "evt_meter_error1");
  assert.deepEqual(reports[0].eventIdentifiers, [identifier]);
  assert.deepEqual(reports[0].errorCodes, ["meter_event_invalid_value"]);
  assert.equal(reports[0].errorCount, 7);
  assert.equal(JSON.stringify(reports[0]).includes("not persisted"), false);
  assert.deepEqual(await billing.handleMeterErrorWebhook(Buffer.from("synthetic"), "valid-test-signature"),
    { status: 200, reasonCode: "STRIPE_METER_REPORT_DUPLICATE" });
  assert.equal(reports.length, 2);

  validSignature = false;
  assert.deepEqual(await billing.handleMeterErrorWebhook(Buffer.from("synthetic"), "invalid-signature"),
    { status: 400, reasonCode: "STRIPE_METER_SIGNATURE_INVALID" });
});

test("Stripe SDK verifies thin event signatures before event details are fetched", () => {
  const stripe = new Stripe(secretKey);
  const payload = JSON.stringify({
    id: "evt_meter_signature1", object: "v2.core.event",
    type: "v1.billing.meter.error_report_triggered", created: new Date().toISOString(),
    related_object: { id: "mtr_test1", type: "billing.meter", url: "/v1/billing/meters/mtr_test1" },
  });
  const signature = stripe.webhooks.generateTestHeaderString({ payload, secret: "whsec_meter_test_only" });
  const notification = stripe.parseEventNotification(payload, signature, "whsec_meter_test_only");
  assert.equal(notification.id, "evt_meter_signature1");
  assert.equal(notification.type, "v1.billing.meter.error_report_triggered");
  assert.throws(() => stripe.parseEventNotification(payload, "t=1,v1=00", "whsec_meter_test_only"));
});

test("thin meter reports accept SDK-verified test events and reject malformed semantics or unavailable fetches", async () => {
  const stripe = new Stripe(secretKey);
  let event;
  stripe.parseEventNotification = () => ({ id: "evt_meter_live1", type: "v1.billing.meter.no_meter_found",
    async fetchEvent() { return event; } });
  let stored = 0;
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, meterWebhookSecret: "whsec_meter_test_only",
    store: { async applyEntitlementEvent() { return "applied"; }, async recordStripeMeterErrorReport() { stored++; return "recorded"; } } });
  event = { id: "evt_meter_live1", object: "v2.core.event", livemode: false, type: "v1.billing.meter.no_meter_found",
    data: { validation_start: "2026-12-06T11:00:00Z", validation_end: "2026-12-06T11:01:00Z",
      reason: { error_count: 1, error_types: [] } } };
  assert.equal((await billing.handleMeterErrorWebhook(Buffer.from("fixture"), "sig")).reasonCode,
    "STRIPE_METER_REPORT_RECORDED");
  event = { ...event, id: "evt_meter_other1" };
  assert.equal((await billing.handleMeterErrorWebhook(Buffer.from("fixture"), "sig")).reasonCode,
    "STRIPE_METER_EVENT_INVALID", "fetched event must match the signed notification ID");
  event = { ...event, id: "evt_meter_live1", object: "invalid.event",
    data: { ...event.data, validation_end: "2026-12-06T10:00:00Z" } };
  assert.equal((await billing.handleMeterErrorWebhook(Buffer.from("fixture"), "sig")).reasonCode,
    "STRIPE_METER_EVENT_INVALID");
  assert.equal(stored, 1);

  stripe.parseEventNotification = () => ({ id: "evt_meter_unavailable1", type: "v1.billing.meter.no_meter_found",
    async fetchEvent() { throw new Error("offline"); } });
  assert.deepEqual(await billing.handleMeterErrorWebhook(Buffer.from("fixture"), "sig"),
    { status: 503, reasonCode: "STRIPE_METER_EVENT_FETCH_UNAVAILABLE" });
});

test("checkout uses a server-selected sandbox price and stable provider idempotency", async () => {
  const calls = [];
  const stripe = {
    webhooks: { constructEvent() { throw new Error("not used"); } },
    checkout: { sessions: { async create(body, options) {
      calls.push({ body, options });
      return { id: "cs_test_session1", url: "https://checkout.stripe.test/session" };
    } } },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: { async applyEntitlementEvent() { return "applied"; },
      async reserveStripeCheckout() { return { status: "reserved", providerKey: "besa_checkout_00000000-0000-4000-8000-000000000001", expiresAt: new Date(Date.now() + 3600000) }; },
      async recordStripeCheckoutSession() { return true; } } });
  const result = await billing.createCheckout({
    tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-request-0001",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/billing/success", cancelUrl: "https://app.example/billing/cancelled",
  });
  assert.equal(result.status, 200);
  assert.equal(calls[0].body.line_items[0].price, "price_ServerConfigured");
  assert.equal(calls[0].body.subscription_data.metadata.tenant_id, "tenant-a");
  assert.equal(calls[0].options.idempotencyKey, "besa_checkout_00000000-0000-4000-8000-000000000001");

  const rejected = await billing.createCheckout({
    tenantId: "tenant-a", plan: "unlisted", idempotencyKey: "checkout-request-0002",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
  });
  assert.equal(rejected.reasonCode, "CHECKOUT_CONFIGURATION_INVALID");
  assert.equal(calls.length, 1);
});
