import assert from "node:assert/strict";
import Stripe from "stripe";
import { test } from "node:test";
import { createStripeSandbox, stripeCheckoutFailureDetails } from "../src/stripe-billing.mjs";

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
    data: { object: { id: "sub_testA", metadata: { tenant_id: "tenant-a" }, customer: "cus_testA", status: "active" } },
    livemode: false, pending_webhooks: 1, request: null };
  const created = signedEvent(stripe, { ...base, id: "evt_subscription1", type: "customer.subscription.created" });
  const active = await billing.handleWebhook(created.payload, created.signature);
  assert.deepEqual(active, { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(events[0].status, "active");
  assert.equal(events[0].subscriptionId, "sub_testA");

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

test("subscription events preserve tenant entitlement while any independently tracked subscription remains active", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const received = [];
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: { async applyEntitlementEvent(event) { received.push(event); return "applied"; } },
    clock: () => new Date(nowSeconds * 1000) });
  const makeEvent = (id, type, subscriptionId, status, created) => signedEvent(stripe, {
    object: "event", api_version: "2025-09-30.clover", created, id, type, livemode: false,
    data: { object: { object: "subscription", id: subscriptionId, customer: "cus_multiSub", status,
      metadata: { tenant_id: "tenant-a" } } },
  });

  for (const [id, type, sub, status, created] of [
    ["evt_multiA1", "customer.subscription.created", "sub_multiA", "active", nowSeconds - 30],
    ["evt_multiB1", "customer.subscription.created", "sub_multiB", "active", nowSeconds - 20],
    ["evt_multiB2", "customer.subscription.deleted", "sub_multiB", "canceled", nowSeconds - 10],
    ["evt_multiAold", "customer.subscription.updated", "sub_multiA", "active", nowSeconds - 25],
    ["evt_multiCcancel", "customer.subscription.updated", "sub_multiC", "canceled", nowSeconds - 5],
  ]) {
    const event = makeEvent(id, type, sub, status, created);
    assert.equal((await billing.handleWebhook(event.payload, event.signature)).status, 200);
  }
  assert.equal(received.length, 5);
  assert.deepEqual(received.map(({ subscriptionId }) => subscriptionId),
    ["sub_multiA", "sub_multiB", "sub_multiB", "sub_multiA", "sub_multiC"]);
  assert.equal(received[3].created, nowSeconds - 25, "out-of-order event remains scoped to its own subscription");
  assert.equal(received[4].status, "canceled", "canceled status cannot remain an active billing entitlement");
});

test("refund events do not change subscription entitlements without a subscription status transition", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const applied = [];
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: { async applyEntitlementEvent(event) { applied.push(event); return "applied"; } },
    clock: () => new Date(nowSeconds * 1000) });
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    livemode: false, pending_webhooks: 1, request: null };

  for (const [id, amountRefunded] of [["evt_refundPartial", 400], ["evt_refundFull", 1_000]]) {
    const refunded = signedEvent(stripe, { ...base, id, type: "charge.refunded",
      data: { object: { object: "charge", id: "ch_refundTest", customer: "cus_refundTest",
        payment_intent: "pi_refundTest", amount: 1_000, amount_refunded: amountRefunded,
        currency: "eur", refunded: amountRefunded === 1_000 } } });
    assert.deepEqual(await billing.handleWebhook(refunded.payload, refunded.signature),
      { status: 200, reasonCode: "STRIPE_EVENT_IGNORED" });
  }
  assert.equal(applied.length, 0, "refund alone must not grant or revoke subscription access");

  const canceled = signedEvent(stripe, { ...base, id: "evt_refundSubscriptionCanceled",
    type: "customer.subscription.deleted",
    data: { object: { object: "subscription", id: "sub_refundTest", customer: "cus_refundTest",
      status: "canceled", metadata: { tenant_id: "tenant-a" } } } });
  assert.deepEqual(await billing.handleWebhook(canceled.payload, canceled.signature),
    { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(applied.length, 1);
  assert.equal(applied[0].status, "canceled");
  assert.equal(applied[0].subscriptionId, "sub_refundTest");
});

test("sandbox constructor refuses a live Stripe API key", () => {
  assert.throws(() => createStripeSandbox({ stripe: new Stripe(secretKey),
    secretKey: "sk_live_reference_only_12345678", webhookSecret, store: {} }), /test-mode/);
});

test("sandbox constructor accepts secret and restricted test-key prefixes but never live prefixes", () => {
  const stripe = { webhooks: { constructEvent() {} } };
  const store = { applyEntitlementEvent() {} };
  for (const key of ["sk_test_reference_only_12345678", "rk_test_reference_only_12345678"]) {
    assert.doesNotThrow(() => createStripeSandbox({ stripe, secretKey: key, webhookSecret, store }));
  }
  for (const key of ["sk_live_reference_only_12345678", "rk_live_reference_only_12345678"]) {
    assert.throws(() => createStripeSandbox({ stripe, secretKey: key, webhookSecret, store }), /test-mode/u);
  }
});

test("failed invoice maps only by stored Stripe customer and fails closed on store errors", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    data: { object: { customer: "cus_testA", subscription: "sub_testInvoiceA" } }, livemode: false, pending_webhooks: 1, request: null };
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
  assert.equal(applied[0].subscriptionId, "sub_testInvoiceA");

  const unavailable = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: {
      async tenantForStripeCustomer() { throw new Error("database unavailable"); },
      async applyEntitlementEvent() { throw new Error("unreachable"); },
    },
    clock: () => new Date(nowSeconds * 1000) });
  assert.deepEqual(await unavailable.handleWebhook(event.payload, event.signature),
    { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" });

  let unboundApplied = false;
  const unbound = signedEvent(stripe, { ...base, id: "evt_invoiceunbound1",
    type: "invoice.payment_failed",
    data: { object: { customer: "cus_testA" } } });
  const unboundBilling = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: { async tenantForStripeCustomer() { return "tenant-a"; },
      async applyEntitlementEvent() { unboundApplied = true; return "applied"; } },
    clock: () => new Date(nowSeconds * 1000) });
  assert.deepEqual(await unboundBilling.handleWebhook(unbound.payload, unbound.signature),
    { status: 400, reasonCode: "STRIPE_EVENT_SCHEMA_INVALID" });
  assert.equal(unboundApplied, false, "an unbound invoice failure cannot mutate tenant-wide subscription entitlement");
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
  event = { id: "evt_meter_live1", object: "v2.core.event", type: "v1.billing.meter.no_meter_found",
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
  const recorded = [];
  const providerIdempotencyKey = "besa_checkout_00000000-0000-4000-8000-000000000001";
  const expiresAt = new Date(Date.now() + 22 * 60 * 60 * 1000);
  const stripe = {
    webhooks: { constructEvent() { throw new Error("not used"); } },
    checkout: { sessions: { async create(body, options) {
      calls.push({ body, options });
      return { id: "cs_test_checkout0001", url: "https://checkout.stripe.test/session" };
    } } },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret,
    store: {
      async applyEntitlementEvent() { return "applied"; },
      async reserveStripeCheckout(input) {
        assert.equal(input.plan, "production");
        assert.equal(input.priceId, "price_ServerConfigured");
        assert.equal(input.managedPaymentsEnabled, false);
        assert.ok(input.expiresAt instanceof Date);
        return { status: "reserved", providerIdempotencyKey, expiresAt,
          priceId: input.priceId, successUrl: input.successUrl, cancelUrl: input.cancelUrl,
          managedPaymentsEnabled: input.managedPaymentsEnabled };
      },
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
      async recordStripeCheckoutSession(input) { recorded.push(input); return true; },
    } });
  const result = await billing.createCheckout({
    tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-request-0001",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/billing/success", cancelUrl: "https://app.example/billing/cancelled",
  });
  assert.equal(result.status, 200);
  assert.equal(calls[0].body.line_items[0].price, "price_ServerConfigured");
  assert.deepEqual(calls[0].body.managed_payments, { enabled: false },
    "baseline Checkout explicitly disables an account-level Managed Payments default");
  assert.equal(calls[0].body.subscription_data.metadata.tenant_id, "tenant-a");
  assert.equal(calls[0].body.metadata.besa_checkout_attempt, providerIdempotencyKey);
  assert.equal(calls[0].options.idempotencyKey, providerIdempotencyKey);
  assert.equal(calls[0].body.expires_at, Math.floor(expiresAt.getTime() / 1000));
  assert.deepEqual(recorded, [{ tenantId: "tenant-a", idempotencyKey: "checkout-request-0001",
    providerIdempotencyKey, sessionId: "cs_test_checkout0001" }]);

  const rejected = await billing.createCheckout({
    tenantId: "tenant-a", plan: "unlisted", idempotencyKey: "checkout-request-0002",
    priceIds: { production: "price_ServerConfigured" },
    successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
  });
  assert.equal(rejected.reasonCode, "CHECKOUT_CONFIGURATION_INVALID");
  assert.equal(calls.length, 1);
});

test("managed payments is an explicit opt-in on test-mode subscription Checkout sessions", async () => {
  let sessionBody;
  const billing = createStripeSandbox({ secretKey, webhookSecret, managedPayments: true,
    stripe: { webhooks: { constructEvent() { throw new Error("not used"); } },
      checkout: { sessions: { async create(body) {
        sessionBody = body;
        return { id: "cs_test_managed01", url: "https://checkout.stripe.test/session" };
      } } } },
    store: {
      async applyEntitlementEvent() { return "applied"; },
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
      async reserveStripeCheckout(input) { return { status: "reserved",
        providerIdempotencyKey: "besa_checkout_00000000-0000-4000-8000-000000000011",
        expiresAt: new Date(Date.now() + 60_000), priceId: input.priceId,
        successUrl: input.successUrl, cancelUrl: input.cancelUrl, managedPaymentsEnabled: true }; },
      async recordStripeCheckoutSession() { return true; },
    } });
  const result = await billing.createCheckout({ tenantId: "tenant-a", plan: "business",
    idempotencyKey: "managed-checkout-request-01", priceIds: { business: "price_ManagedTest" },
    successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel" });
  assert.equal(result.status, 200);
  assert.deepEqual(sessionBody.managed_payments, { enabled: true });
  assert.equal(sessionBody.mode, "subscription");
  assert.equal(sessionBody.subscription_data.metadata.tenant_id, "tenant-a");
});

test("checkout retry preserves the snapshotted Managed Payments setting and exact provider request", async () => {
  const calls = [];
  const attempt = { status: "reserved", providerIdempotencyKey: "besa_checkout_00000000-0000-4000-8000-000000000012",
    expiresAt: new Date(Date.now() + 60_000), priceId: "price_Stable", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", managedPaymentsEnabled: false };
  const store = {
    async applyEntitlementEvent() { return "applied"; },
    async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
    async reserveStripeCheckout() { return { ...attempt }; },
    async recordStripeCheckoutSession() { return true; },
  };
  const stripe = { webhooks: { constructEvent() { throw new Error("not used"); } },
    checkout: { sessions: { async create(body, options) {
      calls.push({ body, options });
      if (calls.length === 1) throw new Error("ambiguous timeout");
      return { id: "cs_test_snapshot01", url: "https://checkout.stripe.test/snapshot" };
    } } } };
  const request = { tenantId: "tenant-a", plan: "business", idempotencyKey: "snapshot-checkout-request-01",
    priceIds: { business: "price_Stable" }, successUrl: attempt.successUrl, cancelUrl: attempt.cancelUrl };
  const baseline = createStripeSandbox({ stripe, secretKey, webhookSecret, managedPayments: false, store });
  const changedProcessConfig = createStripeSandbox({ stripe, secretKey, webhookSecret, managedPayments: true, store });
  assert.equal((await baseline.createCheckout(request)).reasonCode, "CHECKOUT_PROVIDER_UNAVAILABLE");
  assert.equal((await changedProcessConfig.createCheckout(request)).status, 200);
  assert.deepEqual(calls[0], calls[1], "same provider idempotency key is never sent with changed parameters");
  assert.deepEqual(calls[0].body.managed_payments, { enabled: false });
});

test("legacy pending checkout reservation preserves the historical omitted Managed Payments parameter", async () => {
  let sessionBody;
  const billing = createStripeSandbox({ stripe: { webhooks: { constructEvent() { throw new Error("not used"); } },
    checkout: { sessions: { async create(body) {
      sessionBody = body;
      return { id: "cs_test_legacy01", url: "https://checkout.stripe.test/legacy" };
    } } } }, secretKey, webhookSecret,
  store: {
    async applyEntitlementEvent() { return "applied"; },
    async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
    async reserveStripeCheckout() { return { status: "reserved",
      providerIdempotencyKey: "besa_checkout_00000000-0000-4000-8000-000000000013",
      expiresAt: new Date(Date.now() + 60_000), priceId: "price_Stable",
      successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
      managedPaymentsEnabled: null }; },
    async recordStripeCheckoutSession() { return true; },
  } });
  assert.equal((await billing.createCheckout({ tenantId: "tenant-a", plan: "business",
    idempotencyKey: "legacy-checkout-request-01", priceIds: { business: "price_Stable" },
    successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel" })).status, 200);
  assert.equal(Object.hasOwn(sessionBody, "managed_payments"), false,
    "pre-migration pending attempts must retry their original parameter set");
});

test("managed payments option rejects non-boolean configuration", () => {
  assert.throws(() => createStripeSandbox({ stripe: new Stripe(secretKey), secretKey, webhookSecret,
    managedPayments: "1", store: {} }), /managed payments setting/u);
});

test("checkout reconciles a canceled local entitlement with Stripe before allowing a new subscription", async () => {
  let reservations = 0;
  let sessions = 0;
  const baseStore = {
    async stripeCheckoutState() { return { customerId: "cus_reconcile", entitlementStatus: "canceled" }; },
    async reserveStripeCheckout() {
      reservations += 1;
      return { status: "reserved", providerIdempotencyKey: "besa_checkout_00000000-0000-4000-8000-000000000099",
        expiresAt: new Date(Date.now() + 60_000), priceId: "price_Stable",
        successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
        managedPaymentsEnabled: false };
    },
    async recordStripeCheckoutSession() { return true; },
    async applyEntitlementEvent() { return "applied"; },
  };
  const request = { tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-reconcile-0001",
    priceIds: { production: "price_Stable" }, successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel" };
  const listedSubscription = (id, status, tenantId = "tenant-a") => ({ object: "subscription", id,
    customer: "cus_reconcile", status, metadata: { tenant_id: tenantId } });
  const makeBilling = (list) => createStripeSandbox({ secretKey, webhookSecret, store: baseStore,
    stripe: { webhooks: { constructEvent() { throw new Error("not used"); } },
      subscriptions: { list }, checkout: { sessions: { async create() {
        sessions += 1;
        return { id: "cs_test_reconcile01", url: "https://checkout.stripe.test/session" };
      } } } } });

  const active = makeBilling(async () => ({ data: [listedSubscription("sub_stillActive", "active")], has_more: false }));
  assert.deepEqual(await active.createCheckout(request), { status: 409, reasonCode: "SUBSCRIPTION_ALREADY_EXISTS" });
  assert.equal(reservations, 0);
  assert.equal(sessions, 0);

  const wrongTenant = makeBilling(async () => ({ data: [listedSubscription("sub_otherTenant", "active", "tenant-b")], has_more: false }));
  assert.deepEqual(await wrongTenant.createCheckout(request),
    { status: 503, reasonCode: "CHECKOUT_SUBSCRIPTION_STATE_UNAVAILABLE" });
  assert.equal(reservations, 0);

  const unavailable = makeBilling(async () => { throw new Error("Stripe unavailable"); });
  assert.deepEqual(await unavailable.createCheckout(request),
    { status: 503, reasonCode: "CHECKOUT_SUBSCRIPTION_STATE_UNAVAILABLE" });
  assert.equal(reservations, 0);

  let page = 0;
  const unbounded = makeBilling(async () => {
    page += 1;
    return { data: [listedSubscription(`sub_page${page}`, "canceled")], has_more: true };
  });
  assert.deepEqual(await unbounded.createCheckout(request),
    { status: 503, reasonCode: "CHECKOUT_SUBSCRIPTION_STATE_UNAVAILABLE" });
  assert.equal(page, 10, "provider reconciliation has a fixed upper bound");
  assert.equal(reservations, 0);
  assert.equal(sessions, 0);

  const noActiveSubscriptions = makeBilling(async () => ({ data: [listedSubscription("sub_ended", "canceled")], has_more: false }));
  assert.equal((await noActiveSubscriptions.createCheckout(request)).status, 200);
  assert.equal(reservations, 1);
  assert.equal(sessions, 1);
});

test("checkout retries an ambiguous provider failure with the identical request and provider key", async () => {
  const calls = [];
  const recorded = [];
  const fixedNow = new Date("2026-12-12T12:00:00.000Z");
  const expiry = new Date("2026-12-13T10:00:00.000Z");
  const providerIdempotencyKey = "besa_checkout_00000000-0000-4000-8000-000000000002";
  let first = true;
  const billing = createStripeSandbox({ secretKey, webhookSecret, clock: () => fixedNow,
    stripe: { webhooks: { constructEvent() { throw new Error("not used"); } }, checkout: { sessions: { async create(body, options) {
      calls.push({ body, options });
      if (first) { first = false; throw new Error("ambiguous network timeout"); }
      return { id: "cs_test_retry0001", url: "https://checkout.stripe.test/retry" };
    } } } },
    store: {
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
      async reserveStripeCheckout() { return { status: "reserved", providerIdempotencyKey, expiresAt: expiry,
        priceId: "price_Stable", successUrl: "https://old.example/success", cancelUrl: "https://old.example/cancel",
        managedPaymentsEnabled: false }; },
      async recordStripeCheckoutSession(input) { recorded.push(input); return true; },
      async applyEntitlementEvent() { return "applied"; },
    } });
  const request = { tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-retry-request-01",
    priceIds: { production: "price_ChangedAfterReservation" },
    successUrl: "https://new.example/success", cancelUrl: "https://new.example/cancel" };
  const failed = await billing.createCheckout(request);
  assert.deepEqual(failed, { status: 503, reasonCode: "CHECKOUT_PROVIDER_UNAVAILABLE", provider: { name: "stripe" } });
  const retried = await billing.createCheckout(request);
  assert.equal(retried.status, 200);
  assert.deepEqual(calls[1], calls[0]);
  assert.equal(calls[1].options.idempotencyKey, providerIdempotencyKey);
  assert.equal(calls[1].body.line_items[0].price, "price_Stable");
  assert.equal(calls[1].body.success_url, "https://old.example/success");
  assert.equal(calls[1].body.cancel_url, "https://old.example/cancel");
  assert.equal(recorded.length, 1);
});

test("Stripe checkout failure diagnostics preserve only allowlisted category, HTTP status and request ID", () => {
  const details = stripeCheckoutFailureDetails({
    type: "StripePermissionError",
    statusCode: 403,
    requestId: "req_ABC123",
    message: "secret-bearing provider error text",
    raw: { requestId: "req_raw456", message: "must not escape", headers: { authorization: "Bearer secret" } },
  });
  assert.deepEqual(details, { name: "stripe", category: "permission", httpStatus: 403, requestId: "req_ABC123" });
  assert.doesNotMatch(JSON.stringify(details), /secret|Bearer|must not escape/u);
  assert.deepEqual(stripeCheckoutFailureDetails({ type: "unknown", statusCode: 503,
    requestId: "not-a-stripe-request-id", message: "private" }), { name: "stripe", httpStatus: 503 });
  assert.deepEqual(stripeCheckoutFailureDetails({ type: "StripeConnectionError",
    raw: { cause: { code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE" } }, message: "certificate details stay private" }), {
    name: "stripe", category: "connection", networkFailure: "tls_certificate_untrusted",
  });
});

test("checkout conflicts and indeterminate billing state fail before calling Stripe", async () => {
  const attempts = ["checkout-pending", "checkout-expiry-unconfirmed", "checkout-terminal",
    "subscription-exists", "indeterminate", "tenant-not-found"];
  const expected = [
    { status: 409, reasonCode: "CHECKOUT_ALREADY_PENDING" },
    { status: 409, reasonCode: "CHECKOUT_EXPIRY_UNCONFIRMED" },
    { status: 409, reasonCode: "CHECKOUT_IDEMPOTENCY_KEY_TERMINAL" },
    { status: 409, reasonCode: "SUBSCRIPTION_ALREADY_EXISTS" },
    { status: 503, reasonCode: "BILLING_STATE_INDETERMINATE" },
    { status: 404, reasonCode: "TENANT_NOT_FOUND" },
  ];
  let calls = 0;
  for (let index = 0; index < attempts.length; index += 1) {
    const billing = createStripeSandbox({ secretKey, webhookSecret,
      stripe: { webhooks: { constructEvent() { throw new Error("not used"); } }, checkout: { sessions: { async create() { calls += 1; } } } },
      store: { async applyEntitlementEvent() { return "applied"; },
        async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
        async reserveStripeCheckout() { return { status: attempts[index] }; },
        async recordStripeCheckoutSession() { return true; } } });
    const result = await billing.createCheckout({ tenantId: "tenant-a", plan: "production",
      idempotencyKey: `checkout-request-${String(index).padStart(4, "0")}`,
      priceIds: { production: "price_Stable" }, successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel" });
    assert.deepEqual(result, expected[index]);
  }
  assert.equal(calls, 0);
});

test("signed Stripe checkout terminal events bind exact tenant, attempt and session before changing state", async () => {
  const stripe = new Stripe(secretKey);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const providerIdempotencyKey = "besa_checkout_00000000-0000-4000-8000-000000000021";
  const sessionId = "cs_test_checkout00021";
  let state = "pending";
  const finished = [];
  const entitlements = [];
  const entitlementEventIds = new Set();
  const store = {
    async matchesStripeCheckout(input) {
      return input.tenantId === "tenant-a" && input.providerIdempotencyKey === providerIdempotencyKey &&
        input.sessionId === sessionId;
    },
    async finishStripeCheckout(input) {
      finished.push(input);
      if (state !== "pending" && state !== input.state) return false;
      state = input.state;
      return true;
    },
    async applyEntitlementEvent(input) {
      if (entitlementEventIds.has(input.eventId)) return "duplicate";
      entitlementEventIds.add(input.eventId);
      entitlements.push(input);
      return "applied";
    },
  };
  const billing = createStripeSandbox({ stripe, secretKey, webhookSecret, store,
    clock: () => new Date(nowSeconds * 1000) });
  const base = { object: "event", api_version: "2025-09-30.clover", created: nowSeconds,
    livemode: false, pending_webhooks: 1, request: null };
  const checkout = { object: "checkout.session", id: sessionId, subscription: "sub_checkout21", mode: "subscription",
    metadata: { tenant_id: "tenant-a", besa_checkout_attempt: providerIdempotencyKey } };
  const unpaid = signedEvent(stripe, { ...base, id: "evt_checkoutunpaid1", type: "checkout.session.completed",
    data: { object: { ...checkout, status: "complete", payment_status: "unpaid", customer: "cus_checkout21" } } });
  assert.deepEqual(await billing.handleWebhook(unpaid.payload, unpaid.signature),
    { status: 202, reasonCode: "CHECKOUT_NOT_PAID" });
  assert.equal(state, "pending");
  assert.equal(finished.length, 0);

  const expired = signedEvent(stripe, { ...base, id: "evt_checkoutexpired1", type: "checkout.session.expired",
    data: { object: { ...checkout, status: "expired", payment_status: "unpaid" } } });
  assert.deepEqual(await billing.handleWebhook(expired.payload, expired.signature),
    { status: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" });
  assert.equal(state, "expired");
  assert.equal(entitlements.length, 0);

  const lateCompletion = signedEvent(stripe, { ...base, id: "evt_checkoutlate1", type: "checkout.session.completed",
    data: { object: { ...checkout, status: "complete", payment_status: "paid", customer: "cus_checkout21" } } });
  assert.deepEqual(await billing.handleWebhook(lateCompletion.payload, lateCompletion.signature),
    { status: 200, reasonCode: "STRIPE_CHECKOUT_STATE_CONFLICT" });
  assert.equal(entitlements.length, 0, "an expired attempt cannot later grant an entitlement");

  state = "pending";
  const wrongTenant = signedEvent(stripe, { ...base, id: "evt_checkoutwrongtenant1", type: "checkout.session.completed",
    data: { object: { ...checkout, metadata: { ...checkout.metadata, tenant_id: "tenant-b" },
      status: "complete", payment_status: "paid", customer: "cus_checkout21" } } });
  assert.deepEqual(await billing.handleWebhook(wrongTenant.payload, wrongTenant.signature),
    { status: 200, reasonCode: "STRIPE_CHECKOUT_EVENT_UNMATCHED" });
  assert.equal(state, "pending");
  assert.equal(entitlements.length, 0, "tenant substitution cannot change checkout or entitlement state");

  const completed = signedEvent(stripe, { ...base, id: "evt_checkoutcomplete1", type: "checkout.session.completed",
    data: { object: { ...checkout, status: "complete", payment_status: "paid", customer: "cus_checkout21" } } });
  assert.deepEqual(await billing.handleWebhook(completed.payload, completed.signature),
    { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" });
  assert.equal(state, "completed");
  assert.equal(entitlements.length, 1);
  assert.equal(entitlements[0].tenantId, "tenant-a");
  assert.equal(entitlements[0].customerId, "cus_checkout21");
  assert.deepEqual(await billing.handleWebhook(completed.payload, completed.signature),
    { status: 200, reasonCode: "STRIPE_EVENT_DUPLICATE" });
  assert.equal(entitlements.length, 1, "Stripe webhook retries cannot apply the entitlement twice");
  assert.deepEqual(finished.map((item) => item.state), ["expired", "completed", "completed", "completed"]);
});

test("checkout store failures and invalid provider responses fail closed; persistence retries keep the provider key", async () => {
  const input = { tenantId: "tenant-a", plan: "production", idempotencyKey: "checkout-store-test-01",
    priceIds: { production: "price_Stable" }, successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel" };
  const providerIdempotencyKey = "besa_checkout_00000000-0000-4000-8000-000000000003";
  const calls = [];
  const stripeFor = (session) => ({ webhooks: { constructEvent() { throw new Error("not used"); } }, checkout: { sessions: { async create(body, options) {
    calls.push({ body, options });
    return session;
  } } } });
  const reservation = { status: "reserved", providerIdempotencyKey, expiresAt: new Date(Date.now() + 60_000),
    priceId: "price_Stable", successUrl: input.successUrl, cancelUrl: input.cancelUrl,
    managedPaymentsEnabled: false };
  const unavailable = createStripeSandbox({ secretKey, webhookSecret,
    stripe: stripeFor({ id: "cs_test_unreachable1", url: "https://checkout.stripe.test/session" }),
    store: { async applyEntitlementEvent() { return "applied"; },
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; },
      async reserveStripeCheckout() { throw new Error("db down"); } } });
  assert.deepEqual(await unavailable.createCheckout(input), { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" });
  assert.equal(calls.length, 0);

  const malformed = createStripeSandbox({ secretKey, webhookSecret, stripe: stripeFor({ id: "cs_test_bad1", url: "http://attacker.example" }),
    store: { async applyEntitlementEvent() { return "applied"; },
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; }, async reserveStripeCheckout() { return reservation; },
      async recordStripeCheckoutSession() { throw new Error("must not persist"); } } });
  assert.deepEqual(await malformed.createCheckout(input), { status: 502, reasonCode: "CHECKOUT_PROVIDER_RESPONSE_INVALID" });

  let persist = false;
  const persistenceFailure = createStripeSandbox({ secretKey, webhookSecret,
    stripe: stripeFor({ id: "cs_test_dbfailure1", url: "https://checkout.stripe.test/session" }),
    store: { async applyEntitlementEvent() { return "applied"; },
      async stripeCheckoutState() { return { entitlementStatus: "canceled" }; }, async reserveStripeCheckout() { return reservation; },
      async recordStripeCheckoutSession() {
        if (!persist) { persist = true; throw new Error("db down after provider create"); }
        return true;
      } } });
  assert.deepEqual(await persistenceFailure.createCheckout(input), { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" });
  const retried = await persistenceFailure.createCheckout(input);
  assert.equal(retried.status, 200);
  assert.equal(calls.length, 3);
  assert.equal(calls[1].options.idempotencyKey, calls[2].options.idempotencyKey,
    "a DB failure after provider creation retries the original Stripe operation");
  assert.deepEqual(calls[1].body, calls[2].body);
});
