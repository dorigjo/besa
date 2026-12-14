import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { createServer } from "node:http";
import { PassThrough } from "node:stream";
import test from "node:test";
import { isStripeSandboxKey, sanitizedStripeFailure, safeStripeProviderDetails, resolveQualificationOutcome, cleanupStaleQualificationCustomers, verifyPinnedSandboxObjects,
  cleanupManagedSetup, countQualificationCharges,
  stopChild, waitForReady, STRIPE_QUALIFICATION_FIXTURES, startWebhookForwarder, stopWebhookForwarder, summarizeWebhookCoverage } from "../scripts/stripe-sandbox-e2e.mjs";
import { validateManagedCheckoutUrl, invoiceSubscriptionId, dockerCleanup } from "../scripts/stripe-sandbox-e2e.mjs";

test("subscription invoice lookup supports legacy and current Stripe invoice API shapes", () => {
  assert.equal(invoiceSubscriptionId({ subscription: "sub_legacy" }), "sub_legacy");
  assert.equal(invoiceSubscriptionId({ parent: { subscription_details: { subscription: "sub_current" } } }), "sub_current");
  assert.equal(invoiceSubscriptionId({ parent: { type: "quote_details" } }), undefined);
});

test("Docker cleanup resolves short IDs and removes only the exact current qualification container", () => {
  const canonicalId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const listedId = canonicalId.slice(0, 12);
  const runId = "12345678-1234-4234-9234-123456789abc";
  const name = `besa-stripe-qual-${process.pid}-0123456789`;
  const calls = [];
  const execute = (_command, args) => {
    calls.push(args);
    if (args[0] === "ps") return listedId;
    if (args[0] === "inspect") return `${canonicalId}|/${name}|stripe-sandbox-qualification|${process.pid}|${runId}`;
    if (args[0] === "rm") return canonicalId;
    throw new Error("unexpected Docker command");
  };

  assert.equal(dockerCleanup(name, runId, execute), true);
  assert.deepEqual(calls.map((args) => args[0]), ["ps", "inspect", "rm"]);
  assert.equal(calls[2].at(-1), canonicalId);
});

test("Docker cleanup fails closed on ID or ownership mismatch", () => {
  const canonicalId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const listedId = canonicalId.slice(0, 12);
  const runId = "12345678-1234-4234-9234-123456789abc";
  const name = `besa-stripe-qual-${process.pid}-0123456789`;
  for (const inspected of [
    `ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|/${name}|stripe-sandbox-qualification|${process.pid}|${runId}`,
    `${canonicalId}|/other-container|stripe-sandbox-qualification|${process.pid}|${runId}`,
    `${canonicalId}|/${name}|other|${process.pid}|${runId}`,
    `${canonicalId}|/${name}|stripe-sandbox-qualification|${process.pid}|00000000-0000-4000-8000-000000000000`,
  ]) {
    const calls = [];
    const execute = (_command, args) => {
      calls.push(args);
      if (args[0] === "ps") return listedId;
      if (args[0] === "inspect") return inspected;
      return canonicalId;
    };
    assert.equal(dockerCleanup(name, runId, execute), false);
    assert.equal(calls.some((args) => args[0] === "rm"), false);
  }
  assert.equal(dockerCleanup(name, runId, () => "not-a-container-id"), false);
  assert.equal(dockerCleanup(name, runId, () => ""), true);
});

test("sandbox harness accepts only secret and restricted test-key prefixes", () => {
  assert.equal(isStripeSandboxKey("sk_test_reference_only_12345678"), true);
  assert.equal(isStripeSandboxKey("rk_test_reference_only_12345678"), true);
  for (const key of ["sk_live_reference_only_12345678", "rk_live_reference_only_12345678", "pk_test_public_only",
    "sk_test_short", "sk_test_reference only 12345678", undefined]) {
    assert.equal(isStripeSandboxKey(key), false);
  }
});

test("Managed Payments checkout opener only accepts Stripe's HTTPS Checkout host", () => {
  assert.equal(validateManagedCheckoutUrl("https://checkout.stripe.com/c/pay/cs_test_example").hostname,
    "checkout.stripe.com");
  for (const url of ["http://checkout.stripe.com/c/pay/x", "https://checkout.stripe.com.evil.example/c/pay/x",
    "https://evil.example/checkout.stripe.com", "https://user@checkout.stripe.com/c/pay/x", "not-a-url"]) {
    assert.throws(() => validateManagedCheckoutUrl(url), { qualificationCode: "CHECKOUT_URL_INVALID" });
  }
});

test("Managed Payments setup cleanup cancels only sandbox subscriptions owned by its customer and removes its clock", async () => {
  const calls = [];
  const stripe = {
    subscriptions: {
      list: async () => ({ data: [{ id: "sub_owned", status: "active", livemode: false }] }),
      cancel: async (id) => { calls.push(["cancel", id]); return { id, status: "canceled", livemode: false }; },
    },
    customers: {
      retrieve: async () => ({ id: "cus_owned", livemode: false, metadata: { besa_sandbox_qualification: "run-1" } }),
      del: async (id) => { calls.push(["customer-delete", id]); return { id, deleted: true }; },
    },
    testHelpers: { testClocks: {
      retrieve: async () => ({ id: "clock-1", status: "ready" }),
      del: async (id) => { calls.push(["clock-delete", id]); return { id, deleted: true }; },
    } },
  };
  await cleanupManagedSetup(stripe, {
    customer: { id: "cus_owned", metadata: { besa_sandbox_qualification: "run-1" } },
    testClock: { id: "clock-1" },
  });
  assert.deepEqual(calls, [["cancel", "sub_owned"], ["customer-delete", "cus_owned"], ["clock-delete", "clock-1"]]);
});

test("Managed Payments paid-charge count comes from complete sandbox provider results", async () => {
  const stripe = { charges: { list: async (params) => {
    assert.deepEqual(params, { customer: "cus_test", created: { gte: 100 }, limit: 100 });
    return { has_more: false, data: [
      { livemode: false, paid: true, refunded: true },
      { livemode: false, paid: true, refunded: false },
      { livemode: false, paid: false, refunded: false },
    ] };
  } } };
  assert.equal(await countQualificationCharges(stripe, "cus_test", 100), 2);
  await assert.rejects(() => countQualificationCharges({ charges: { list: async () => ({ has_more: true, data: [] }) } },
    "cus_test", 100), { qualificationCode: "QUALIFICATION_CHARGE_SCAN_INCOMPLETE" });
});

test("sandbox failure preserves the exact failed step when cleanup also fails", () => {
  const original = Object.assign(new Error("internal detail must not be emitted"), {
    qualificationCode: "SUBSCRIPTION_WEBHOOK_NOT_APPLIED",
  });
  const outcome = resolveQualificationOutcome({ error: original, completed: false, cleanupOk: false });
  assert.equal(outcome.error, original);
  assert.equal(outcome.error.qualificationCode, "SUBSCRIPTION_WEBHOOK_NOT_APPLIED");
  assert.equal(outcome.error.cleanupOk, false);
  assert.doesNotMatch(JSON.stringify({ reasonCode: outcome.error.qualificationCode }), /internal detail/u);
});

test("sandbox cleanup failure is reported when qualification itself succeeded", () => {
  const outcome = resolveQualificationOutcome({ completed: true, cleanupOk: false, result: { status: "PASS" } });
  assert.equal(outcome.error.qualificationCode, "STRIPE_SANDBOX_CLEANUP_INCOMPLETE");
  assert.equal(outcome.error.cleanupOk, false);
});

test("Stripe API diagnostics classify auth, permission and transient failures without messages", () => {
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 401, message: "secret-bearing provider text" }),
    { reasonCode: "STRIPE_API_KEY_REJECTED", httpStatus: 401 });
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 403 }),
    { reasonCode: "STRIPE_SANDBOX_PERMISSION_DENIED", httpStatus: 403 });
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 429 }),
    { reasonCode: "STRIPE_API_RATE_LIMITED", httpStatus: 429 });
});

test("sandbox distinguishes BESA 503 from allowlisted Stripe upstream diagnostics", () => {
  assert.deepEqual(safeStripeProviderDetails({ name: "stripe", category: "permission", httpStatus: 403,
    requestId: "req_ABC123", networkFailure: "tls_hostname_mismatch", message: "do not emit" }), {
    name: "stripe", category: "permission", httpStatus: 403, requestId: "req_ABC123",
    networkFailure: "tls_hostname_mismatch",
  });
  assert.deepEqual(safeStripeProviderDetails({ name: "stripe", category: "permission", httpStatus: 403,
    requestId: "sk_test_private", authorization: "Bearer private" }), {
    name: "stripe", category: "permission", httpStatus: 403,
  });
  assert.equal(safeStripeProviderDetails({ name: "other", message: "private" }), undefined);
});

test("sandbox harness requires the exact known account and test-mode fixture bindings", () => {
  const fixtures = {
    account: { id: STRIPE_QUALIFICATION_FIXTURES.accountId },
    product: { id: STRIPE_QUALIFICATION_FIXTURES.productId, livemode: false,
      metadata: { purpose: "sandbox_qualification" } },
    meter: { id: STRIPE_QUALIFICATION_FIXTURES.meterId,
      event_name: STRIPE_QUALIFICATION_FIXTURES.meterEventName, livemode: false },
    meteredPrice: { id: STRIPE_QUALIFICATION_FIXTURES.meteredPriceId,
      product: STRIPE_QUALIFICATION_FIXTURES.productId, livemode: false, currency: "eur",
      recurring: { meter: STRIPE_QUALIFICATION_FIXTURES.meterId } },
  };
  assert.equal(verifyPinnedSandboxObjects(fixtures), true);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    product: { ...fixtures.product, livemode: true } }), false);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    account: { id: "acct_wrong_test_account" } }), false);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    meteredPrice: { ...fixtures.meteredPrice, recurring: { meter: "mtr_wrong" } } }), false);
});

test("sandbox failure output never contains provider message or request credentials", () => {
  const error = Object.assign(new Error("request used sk_test_do_not_print"), {
    type: "StripePermissionError", code: "sk_test_code_must_not_escape_12345678", statusCode: 403,
    headers: { authorization: "Bearer rk_test_do_not_print" },
  });
  const safe = JSON.stringify(sanitizedStripeFailure(error));
  assert.match(safe, /STRIPE_SANDBOX_PERMISSION_DENIED/u);
  assert.match(safe, /httpStatus/u);
  assert.doesNotMatch(safe, /providerErrorCode|providerErrorType/u);
  assert.doesNotMatch(safe, /do_not_print|Bearer|request used/u);
  assert.doesNotMatch(safe, /sk_test_code_must_not_escape/u);
});

test("stale cleanup removes only aged harness-owned sandbox customers", async () => {
  const oldRunId = "12345678-1234-4234-9234-123456789abc";
  const oldCustomer = { id: "cus_test_harness_only", name: "BESA sandbox qualification (not a customer)",
    livemode: false, created: Math.floor(Date.now() / 1000) - 7200,
    metadata: { besa_sandbox_qualification: oldRunId, not_for_sale: "true" } };
  const lookalike = { ...oldCustomer, id: "cus_not_harness_owned", metadata: { ...oldCustomer.metadata, not_for_sale: "false" } };
  const deleted = [];
  const stripe = {
    customers: {
      async list() { return { data: [oldCustomer, lookalike], has_more: false }; },
      async del(id) { deleted.push(id); return { id, deleted: true }; },
    },
    subscriptions: { async list() { return { data: [] }; } },
    checkout: { sessions: { async list() { return { data: [] }; } } },
    testHelpers: { testClocks: { async list() { return { data: [], has_more: false }; } } },
  };
  const result = await cleanupStaleQualificationCustomers(stripe);
  assert.deepEqual(result, { inspected: 2, deleted: 1, clocksInspected: 0, clocksDeleted: 0 });
  assert.deepEqual(deleted, [oldCustomer.id]);
});

test("stale recovery removes an orphaned BESA test clock only after exact sandbox and age checks", async () => {
  const runId = "12345678-1234-4234-9234-123456789abc";
  const staleClock = { id: "clock_besa_stale", name: `BESA Managed Payments qualification ${runId}`,
    livemode: false, status: "ready", created: Math.floor(Date.now() / 1000) - 7200 };
  const recentClock = { ...staleClock, id: "clock_besa_recent", created: Math.floor(Date.now() / 1000) - 30 };
  const liveClock = { ...staleClock, id: "clock_besa_live", livemode: true };
  const lookalikeClock = { ...staleClock, id: "clock_lookalike", name: `BESA qualification ${runId}` };
  const deletedClocks = [];
  const stripe = {
    customers: {
      async list(params = {}) { return { data: [], has_more: false }; },
      async del() { throw new Error("no customer should be deleted"); },
    },
    subscriptions: { async list() { return { data: [] }; } },
    checkout: { sessions: { async list() { return { data: [] }; } } },
    testHelpers: { testClocks: {
      async list() { return { data: [staleClock, recentClock, liveClock, lookalikeClock], has_more: false }; },
      async del(id) { deletedClocks.push(id); return { id, deleted: true }; },
    } },
  };
  const result = await cleanupStaleQualificationCustomers(stripe);
  assert.deepEqual(result, { inspected: 0, deleted: 0, clocksInspected: 4, clocksDeleted: 1 });
  assert.deepEqual(deletedClocks, [staleClock.id]);
});

test("stale test-clock recovery fails closed for advancing clocks and unbound customers", async () => {
  const runId = "12345678-1234-4234-9234-123456789abc";
  const advancingClock = { id: "clock_besa_advancing", name: `BESA Managed Payments qualification ${runId}`,
    livemode: false, status: "advancing", created: Math.floor(Date.now() / 1000) - 7200 };
  const foreignCustomer = { id: "cus_other", livemode: false, name: "Customer",
    metadata: {}, created: Math.floor(Date.now() / 1000) - 7200, test_clock: advancingClock.id };
  const deleted = [];
  const makeStripe = (clock, attached) => ({
    customers: { async list(params = {}) { return { data: params.test_clock ? attached : [], has_more: false }; },
      async del(id) { deleted.push(id); return { id, deleted: true }; } },
    subscriptions: { async list() { return { data: [] }; } },
    checkout: { sessions: { async list() { return { data: [] }; } } },
    testHelpers: { testClocks: { async list() { return { data: [clock], has_more: false }; },
      async del(id) { deleted.push(id); return { id, deleted: true }; } } },
  });
  await assert.rejects(() => cleanupStaleQualificationCustomers(makeStripe(advancingClock, [])),
    (error) => error.qualificationCode === "STALE_TEST_CLOCK_NOT_READY");
  const readyClock = { ...advancingClock, status: "ready" };
  await assert.rejects(() => cleanupStaleQualificationCustomers(makeStripe(readyClock, [foreignCustomer])),
    (error) => error.qualificationCode === "STALE_TEST_CLOCK_CUSTOMER_BINDING_MISMATCH");
  assert.deepEqual(deleted, []);
});

test("stale recovery removes an abandoned clock's exact customer only after subscription reconciliation", async () => {
  const runId = "12345678-1234-4234-9234-123456789abc";
  const clock = { id: "clock_besa_customer", name: `BESA Managed Payments qualification ${runId}`,
    livemode: false, status: "ready", created: Math.floor(Date.now() / 1000) - 7200 };
  const customer = { id: "cus_besa_customer", livemode: false, name: "BESA sandbox qualification (not a customer)",
    created: Math.floor(Date.now() / 1000) - 7200, test_clock: clock.id,
    metadata: { besa_sandbox_qualification: runId, not_for_sale: "true" } };
  const actions = [];
  const stripe = {
    customers: {
      async list(params = {}) { return { data: params.test_clock === clock.id ? [customer] : [], has_more: false }; },
      async del(id) { actions.push(`customer:${id}`); return { id, deleted: true }; },
    },
    subscriptions: { async list(params) {
      assert.equal(params.customer, customer.id);
      actions.push("subscriptions-inspected");
      return { data: [], has_more: false };
    } },
    checkout: { sessions: { async list() { return { data: [], has_more: false }; } } },
    testHelpers: { testClocks: {
      async list() { return { data: [clock], has_more: false }; },
      async del(id) { actions.push(`clock:${id}`); return { id, deleted: true }; },
    } },
  };
  const result = await cleanupStaleQualificationCustomers(stripe);
  assert.deepEqual(result, { inspected: 0, deleted: 0, clocksInspected: 1, clocksDeleted: 1 });
  assert.deepEqual(actions, ["subscriptions-inspected", `customer:${customer.id}`, `clock:${clock.id}`]);
});

test("sandbox cleanup waits until a credential-bearing child process has exited", async () => {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  await new Promise((resolve, reject) => {
    child.once("spawn", resolve);
    child.once("error", reject);
  });
  assert.equal(await stopChild(child), true);
  assert.ok(child.exitCode !== null || child.signalCode !== null);
});

test("Stripe CLI webhook readiness is detected on stderr without forwarding the signing secret", async () => {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  const ready = waitForReady(child, (line) => /webhook signing secret is (whsec_[A-Za-z0-9_]+)/u.exec(line)?.[1],
    1_000, "STRIPE_WEBHOOK_LISTENER_NOT_READY");
  child.stderr.write("Ready! Your webhook signing secret is whsec_redaction_test_12345\n");
  assert.equal(await ready, "whsec_redaction_test_12345");
  assert.equal(child.stdout.listenerCount("data"), 0);
  assert.equal(child.stderr.listenerCount("data"), 0);
  child.stdout.destroy();
  child.stderr.destroy();
});

test("webhook coverage uses the persisted record for each event rather than an arbitrary total count", () => {
  const forwardedEvents = new Map([
    ["evt_expired", { type: "checkout.session.expired", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" }] }],
    ["evt_created", { type: "customer.subscription.created", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
    ["evt_deleted", { type: "customer.subscription.deleted", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
  ]);
  const result = summarizeWebhookCoverage({
    generatedEvents: [{ id: "evt_expired", type: "checkout.session.expired" },
      { id: "evt_created", type: "customer.subscription.created" }, { id: "evt_deleted", type: "customer.subscription.deleted" }],
    forwardedEvents,
    persistedEvents: [{ event_id: "evt_created", event_type: "customer.subscription.created", status_applied: "active" },
      { event_id: "evt_deleted", event_type: "customer.subscription.deleted", status_applied: "canceled" }],
    checkoutAttemptState: "expired",
  });
  assert.equal(result.complete, true);
  assert.equal(result.byType.reduce((sum, entry) => sum + entry.persistedCount, 0), 3);
  assert.equal(result.byType[0].processingRecord, "checkout_attempt_state");
  assert.equal(result.byType[0].signatureVerifiedByBesa, true);
  assert.equal(result.byType[1].processingRecord, "stripe_entitlement_event");
});

test("Managed Payments coverage requires exact paid Checkout and subscription event correlation", () => {
  const requiredEventTypes = ["checkout.session.completed", "customer.subscription.created", "customer.subscription.deleted"];
  const generatedEvents = [
    { id: "evt_paid_checkout_1", type: "checkout.session.completed" },
    { id: "evt_mp_created_1", type: "customer.subscription.created" },
    { id: "evt_mp_deleted_1", type: "customer.subscription.deleted" },
  ];
  const forwardedEvents = new Map(generatedEvents.map((event) => [event.id, { ...event, received: true,
    responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }]));
  const persistedEvents = generatedEvents.map((event) => ({ event_id: event.id, event_type: event.type }));
  const complete = summarizeWebhookCoverage({ generatedEvents, forwardedEvents, persistedEvents,
    checkoutAttemptState: "completed", requiredEventTypes });
  assert.equal(complete.complete, true);
  assert.deepEqual(complete.byType.map((entry) => entry.signatureVerifiedByBesa), [true, true, true]);

  const transplanted = summarizeWebhookCoverage({ generatedEvents,
    forwardedEvents: new Map([...forwardedEvents].filter(([id]) => id !== "evt_paid_checkout_1")),
    persistedEvents, checkoutAttemptState: "completed", requiredEventTypes });
  assert.equal(transplanted.complete, false);
  assert.equal(transplanted.reasonCode, "STRIPE_FORWARDER_OBSERVATION_INCONSISTENT");
  assert.equal(transplanted.byType[0].cliReceived, 0);
});

test("webhook coverage identifies generated-but-not-forwarded and rejected event types", () => {
  const common = {
    generatedEvents: [{ id: "evt_expired", type: "checkout.session.expired" },
      { id: "evt_created", type: "customer.subscription.created" }, { id: "evt_deleted", type: "customer.subscription.deleted" }],
    persistedEvents: [{ event_id: "evt_created", event_type: "customer.subscription.created" },
      { event_id: "evt_deleted", event_type: "customer.subscription.deleted" }],
    checkoutAttemptState: "expired",
  };
  const notForwarded = summarizeWebhookCoverage({ ...common,
    persistedEvents: [],
    forwardedEvents: new Map([["evt_expired", { type: "checkout.session.expired", received: true,
      responses: [{ httpStatus: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" }] }]]) });
  assert.equal(notForwarded.reasonCode, "STRIPE_EVENT_NOT_FORWARDED");
  assert.equal(notForwarded.byType[1].cliReceived, 0);
  const rejected = summarizeWebhookCoverage({ ...common,
    forwardedEvents: new Map([
      ["evt_expired", { type: "checkout.session.expired", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" }] }],
      ["evt_created", { type: "customer.subscription.created", received: true, responses: [{ httpStatus: 400, reasonCode: "STRIPE_SIGNATURE_INVALID" }] }],
      ["evt_deleted", { type: "customer.subscription.deleted", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
    ]) });
  assert.equal(rejected.reasonCode, "STRIPE_WEBHOOK_REJECTED");
  assert.equal(rejected.byType[1].cliRejected, true);
});

test("webhook coverage distinguishes an event absent at Stripe from delivery and persistence failures", () => {
  const forwardedEvents = new Map([
    ["evt_expired", { type: "checkout.session.expired", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" }] }],
    ["evt_created", { type: "customer.subscription.created", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
    ["evt_deleted", { type: "customer.subscription.deleted", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
  ]);
  const base = { forwardedEvents, persistedEvents: [{ event_id: "evt_created", event_type: "customer.subscription.created" }], checkoutAttemptState: "expired" };
  assert.equal(summarizeWebhookCoverage({ ...base,
    generatedEvents: [{ id: "evt_expired", type: "checkout.session.expired" },
      { id: "evt_created", type: "customer.subscription.created" }] }).reasonCode,
  "STRIPE_EVENT_NOT_OBSERVED_AT_PROVIDER");
  assert.equal(summarizeWebhookCoverage({ ...base,
    generatedEvents: [{ id: "evt_expired", type: "checkout.session.expired" },
      { id: "evt_created", type: "customer.subscription.created" }, { id: "evt_deleted", type: "customer.subscription.deleted" }] }).reasonCode,
  "STRIPE_WEBHOOK_NOT_PERSISTED");
});

test("webhook qualification correlates Stripe delivery and BESA persistence by exact event ID", () => {
  const result = summarizeWebhookCoverage({
    generatedEvents: [{ id: "evt_expired", type: "checkout.session.expired" },
      { id: "evt_real_created_123", type: "customer.subscription.created" }, { id: "evt_deleted", type: "customer.subscription.deleted" }],
    forwardedEvents: new Map([
      ["evt_expired", { type: "checkout.session.expired", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" }] }],
      ["evt_other_created_123", { type: "customer.subscription.created", received: true,
        responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
      ["evt_deleted", { type: "customer.subscription.deleted", received: true, responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }] }],
    ]),
    persistedEvents: [{ event_id: "evt_real_created_123", event_type: "customer.subscription.created" },
      { event_id: "evt_deleted", event_type: "customer.subscription.deleted" }],
    checkoutAttemptState: "expired",
  });
  const entry = result.byType.find((value) => value.type === "customer.subscription.created");
  assert.equal(result.reasonCode, "STRIPE_FORWARDER_OBSERVATION_INCONSISTENT");
  assert.equal(entry.cliReceived, 0);
  assert.equal(entry.signatureVerifiedByBesa, false);
  assert.equal(entry.processed, false);
  assert.equal(entry.forwarderObservationInconsistent, true);
});

test("local webhook relay forwards the exact body and signature but stores only redacted metadata", async () => {
  let receivedBody;
  let receivedSignature;
  const target = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    receivedBody = Buffer.concat(chunks).toString("utf8");
    receivedSignature = request.headers["stripe-signature"];
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ received: true, reasonCode: "STRIPE_EVENT_APPLIED" }));
  });
  await new Promise((resolve) => target.listen(0, "127.0.0.1", resolve));
  const targetPort = target.address().port;
  const forwarder = await startWebhookForwarder(targetPort);
  const body = JSON.stringify({ id: "evt_diagnostic_only_123", type: "customer.subscription.created", livemode: false });
  try {
    const result = await fetch(`http://127.0.0.1:${forwarder.port}/v1/stripe/webhook`, {
      method: "POST", headers: { "content-type": "application/json", "stripe-signature": "synthetic-test-signature" }, body,
    });
    assert.equal(result.status, 200);
    assert.equal(receivedBody, body);
    assert.equal(receivedSignature, "synthetic-test-signature");
    assert.deepEqual(forwarder.events.get("evt_diagnostic_only_123"), {
      id: "evt_diagnostic_only_123", type: "customer.subscription.created", received: true,
      responses: [{ httpStatus: 200, reasonCode: "STRIPE_EVENT_APPLIED" }],
    });
    assert.doesNotMatch(JSON.stringify([...forwarder.events.values()]), /synthetic-test-signature|"livemode"/u);
  } finally {
    await stopWebhookForwarder(forwarder);
    await new Promise((resolve, reject) => target.close((error) => error ? reject(error) : resolve()));
  }
});
