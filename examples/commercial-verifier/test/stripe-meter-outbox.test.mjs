import assert from "node:assert/strict";
import { test } from "node:test";
import { flushStripeMeterOutbox } from "../src/stripe-meter-outbox.mjs";

const secretKey = "sk_test_reference_only_12345678";
const fixedNow = new Date("2026-12-06T12:00:00.000Z");
const event = {
  event_identifier: "a".repeat(64),
  tenant_id: "tenant-a",
  stripe_customer_id: "cus_testA",
  event_name: "besa_verification",
  occurred_at: new Date("2026-12-06T11:59:00.000Z"),
  first_attempt_at: fixedNow,
  attempts: 1,
  lease_token: "lease-a",
};

test("meter outbox sends stable identifiers and marks accepted rows", async () => {
  const calls = [];
  let completed = 0;
  const result = await flushStripeMeterOutbox({
    secretKey,
    store: {
      async claimStripeMeterEvents() { return { events: [event], ambiguous: 0, rejected: 0 }; },
      async completeStripeMeterEvent(input) { completed++; assert.equal(input.leaseToken, event.lease_token); return true; },
      async failStripeMeterEvent() { assert.fail("accepted event must not enter failure path"); },
    },
    stripe: { billing: { meterEvents: { async create(params, options) {
      calls.push({ params, options });
      return { object: "billing.meter_event", livemode: false };
    } } } },
  });
  assert.deepEqual(result, { claimed: 1, sent: 1, retryScheduled: 0, rejected: 0, ambiguous: 0, leaseLost: 0 });
  assert.equal(completed, 1);
  assert.deepEqual(calls[0].params, {
    event_name: "besa_verification",
    payload: { stripe_customer_id: "cus_testA", value: "1" },
    identifier: event.event_identifier,
    timestamp: Math.floor(event.occurred_at.getTime() / 1000),
  });
  assert.equal(calls[0].options.idempotencyKey, `besa_meter_${event.event_identifier}`);
});

test("transient provider failures schedule bounded retry without logging provider messages", async () => {
  let failure;
  const result = await flushStripeMeterOutbox({
    secretKey,
    store: {
      async claimStripeMeterEvents() { return { events: [event], ambiguous: 0, rejected: 0 }; },
      async completeStripeMeterEvent() { assert.fail("failed provider call must not complete"); },
      async failStripeMeterEvent(input) { failure = input; return "pending"; },
    },
    stripe: { billing: { meterEvents: { async create() {
      throw Object.assign(new Error("sensitive response text"), { statusCode: 429, code: "rate_limit" });
    } } } },
  });
  assert.equal(result.retryScheduled, 1);
  assert.equal(failure.disposition, "retry");
  assert.equal(failure.errorCode, "STRIPE_RATE_LIMIT");
  assert.equal(failure.retryDelayMs, 5_000);
  assert.equal(JSON.stringify(result).includes("sensitive response text"), false);
});

test("accepted provider event remains safely retryable after local completion failure", async () => {
  const calls = [];
  let attempt = 0;
  const store = {
    async claimStripeMeterEvents() {
      attempt += 1;
      return { events: [{ ...event, attempts: attempt, lease_token: `lease-${attempt}` }], ambiguous: 0, rejected: 0 };
    },
    async completeStripeMeterEvent() {
      if (attempt === 1) throw new Error("database acknowledgement unavailable");
      return true;
    },
    async failStripeMeterEvent(input) {
      assert.equal(input.disposition, "retry");
      return "pending";
    },
  };
  const stripe = { billing: { meterEvents: { async create(params, options) {
    calls.push({ params, options });
    return { livemode: false };
  } } } };
  const first = await flushStripeMeterOutbox({ store, stripe, secretKey });
  const second = await flushStripeMeterOutbox({ store, stripe, secretKey });
  assert.equal(first.retryScheduled, 1);
  assert.equal(second.sent, 1);
  assert.equal(calls[0].params.identifier, calls[1].params.identifier);
  assert.equal(calls[0].options.idempotencyKey, calls[1].options.idempotencyKey);
});

test("ambiguous conflicts stop automatic retries and live keys are refused", async () => {
  let failure;
  const result = await flushStripeMeterOutbox({
    secretKey,
    store: {
      async claimStripeMeterEvents() { return { events: [event], ambiguous: 0, rejected: 0 }; },
      async completeStripeMeterEvent() { return false; },
      async failStripeMeterEvent(input) { failure = input; return "ambiguous"; },
    },
    stripe: { billing: { meterEvents: { async create() {
      throw Object.assign(new Error("conflict"), { statusCode: 409, code: "idempotency_error" });
    } } } },
  });
  assert.equal(result.ambiguous, 1);
  assert.equal(failure.disposition, "ambiguous");
  const restricted = await flushStripeMeterOutbox({
    store: { async claimStripeMeterEvents() { return { events: [], ambiguous: 0, rejected: 0 }; },
      async completeStripeMeterEvent() {}, async failStripeMeterEvent() {} },
    stripe: { billing: { meterEvents: { async create() {} } } },
    secretKey: "rk_test_reference_only_12345678",
  });
  assert.equal(restricted.claimed, 0);
  await assert.rejects(() => flushStripeMeterOutbox({
    store: {}, stripe: {}, secretKey: "sk_live_reference_only_12345678",
  }), /test-mode/);
  await assert.rejects(() => flushStripeMeterOutbox({
    store: {}, stripe: {}, secretKey: "rk_live_reference_only_12345678",
  }), /test-mode/);
  await assert.rejects(() => flushStripeMeterOutbox({
    store: { async claimStripeMeterEvents() { return { events: [], ambiguous: 0, rejected: 0 }; },
      async completeStripeMeterEvent() {}, async failStripeMeterEvent() {} },
    stripe: { billing: { meterEvents: { async create() {} } } }, secretKey, limit: 21,
  }), /between 1 and 20/);
});
