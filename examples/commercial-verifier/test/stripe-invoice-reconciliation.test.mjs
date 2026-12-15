import assert from "node:assert/strict";
import test from "node:test";
import { readMeterInvoice, reconcileMeterInvoice } from "../src/stripe-invoice-reconciliation.mjs";

const expected = { tenantId: "tenant:a", customerId: "cus_a", subscriptionId: "sub_a", priceId: "price_a",
  eventName: "verification", start: 100, end: 200 };
const invoice = { id: "in_a", customerId: "cus_a", subscriptionId: "sub_a", priceId: "price_a",
  start: 100, end: 200, complete: true, status: "paid", quantity: 1 };
const event = { identifier: "a".repeat(64), tenantId: "tenant:a", customerId: "cus_a", eventName: "verification",
  occurredAt: 100, status: "sent" };
const outbox = { complete: true, events: [event] };

test("provider invoice extraction requires complete bound non-prorated line items", async () => {
  const raw = { id: "il_a", parent: { type: "subscription_item_details", subscription_item_details: {
    subscription: "sub_a", proration: false } }, pricing: { type: "price_details", price_details: { price: "price_a" } },
  period: { start: 100, end: 200 }, quantity: 1 };
  let pages = 0;
  const stripe = { invoices: { async retrieve() { return { id: "in_a", livemode: false, status: "paid",
    customer: "cus_a", parent: { subscription_details: { subscription: "sub_a" } } }; },
  async listLineItems(_id, args) { pages++; return args.starting_after
    ? { data: [raw], has_more: false } : { data: [{ id: "il_other" }], has_more: true }; } } };
  assert.deepEqual(await readMeterInvoice({ stripe, invoiceId: "in_a", expected }), invoice);
  assert.equal(pages, 2);
  for (const change of [{ quantity: -1 }, { period: { start: 101, end: 200 } },
    { parent: { type: "subscription_item_details", subscription_item_details: { subscription: "sub_b", proration: false } } }]) {
    const invalid = { invoices: { ...stripe.invoices, async listLineItems() { return { data: [{ ...raw, ...change }], has_more: false }; } } };
    assert.equal(await readMeterInvoice({ stripe: invalid, invoiceId: "in_a", expected }), undefined);
  }
  const truncated = { invoices: { ...stripe.invoices, async listLineItems() { return { data: [raw], has_more: true }; } } };
  assert.equal(await readMeterInvoice({ stripe: truncated, invoiceId: "in_a", expected }), undefined);
  await assert.rejects(readMeterInvoice({ stripe, invoiceId: "in_a", expected, mode: "live" }), /not authorized/);
  assert.equal(await readMeterInvoice({ stripe, invoiceId: "in_a", expected, mode: "live", liveAuthorized: true }), undefined);
  const live = { invoices: { ...stripe.invoices, async retrieve() {
    return { id: "in_a", livemode: true, status: "paid", customer: "cus_a",
      parent: { subscription_details: { subscription: "sub_a" } } };
  } } };
  assert.deepEqual(await readMeterInvoice({ stripe: live, invoiceId: "in_a", expected,
    mode: "live", liveAuthorized: true }), invoice);
  assert.equal(await readMeterInvoice({ stripe: live, invoiceId: "in_a", expected }), undefined);
});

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
