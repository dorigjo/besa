import assert from "node:assert/strict";
import test from "node:test";
import { reconcileMeterInvoice } from "../src/stripe-invoice-reconciliation.mjs";

const expected = { tenantId: "tenant:a", customerId: "cus_a", subscriptionId: "sub_a", priceId: "price_a",
  eventName: "verification", start: 100, end: 200 };
const invoice = { id: "in_a", customerId: "cus_a", subscriptionId: "sub_a", priceId: "price_a",
  start: 100, end: 200, complete: true, status: "paid", quantity: 1 };
const event = { identifier: "a".repeat(64), tenantId: "tenant:a", customerId: "cus_a", eventName: "verification",
  occurredAt: 100, status: "sent" };
const outbox = { complete: true, events: [event] };

test("reconciliation requires complete bound invoice and settled unique events", () => {
  assert.deepEqual(reconcileMeterInvoice({ expected, invoice, outbox }), { status: "MATCH", delivered: 1, invoiced: 1 });
  assert.equal(reconcileMeterInvoice({ expected, invoice: { ...invoice, quantity: 2 }, outbox }).status, "MISMATCH");
  for (const change of [{ customerId: "cus_b" }, { priceId: "price_b" }, { complete: false }, { status: "open" }, { end: 201 }]) {
    assert.equal(reconcileMeterInvoice({ expected, invoice: { ...invoice, ...change }, outbox }).status, "INDETERMINATE");
  }
  for (const events of [[event, event], [{ ...event, tenantId: "tenant:b" }], [{ ...event, occurredAt: 200 }],
    [{ ...event, status: "ambiguous" }]]) {
    assert.equal(reconcileMeterInvoice({ expected, invoice, outbox: { complete: true, events } }).status, "INDETERMINATE");
  }
  assert.equal(reconcileMeterInvoice({ expected, invoice, outbox: { ...outbox, complete: false } }).status, "INDETERMINATE");
});
