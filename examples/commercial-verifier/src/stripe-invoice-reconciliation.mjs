// Reconcile a complete, operator-supplied metered invoice line against local delivery records.
export function reconcileMeterInvoice({ expected, invoice, outbox }) {
  const identifier = (value, prefix) => typeof value === "string" && new RegExp(`^${prefix}_[A-Za-z0-9]+$`).test(value);
  const instant = value => Number.isSafeInteger(value) && value >= 0;
  if (!expected || !invoice || !outbox || !identifier(expected.customerId, "cus") ||
      !identifier(expected.priceId, "price") || !identifier(expected.subscriptionId, "sub") ||
      !/^[A-Za-z0-9_]{1,100}$/.test(expected.eventName ?? "") ||
      !/^[A-Za-z0-9._:-]{1,128}$/.test(expected.tenantId ?? "") ||
      !instant(expected.start) || !instant(expected.end) || expected.end <= expected.start ||
      !identifier(invoice.id, "in") || invoice.complete !== true || invoice.status !== "paid" ||
      invoice.customerId !== expected.customerId || invoice.subscriptionId !== expected.subscriptionId ||
      invoice.priceId !== expected.priceId || invoice.start !== expected.start || invoice.end !== expected.end ||
      !Number.isSafeInteger(invoice.quantity) || invoice.quantity < 0 || outbox.complete !== true ||
      !Array.isArray(outbox.events)) return { status: "INDETERMINATE", reason: "INVALID_OR_INCOMPLETE_INPUT" };
  const seen = new Set();
  let delivered = 0;
  for (const event of outbox.events) {
    if (!event || !/^[a-f0-9]{64}$/.test(event.identifier ?? "") || seen.has(event.identifier) ||
        event.tenantId !== expected.tenantId || event.customerId !== expected.customerId ||
        event.eventName !== expected.eventName || !instant(event.occurredAt) ||
        event.occurredAt < expected.start || event.occurredAt >= expected.end) {
      return { status: "INDETERMINATE", reason: "OUTBOX_BINDING_INVALID" };
    }
    seen.add(event.identifier);
    if (event.status !== "sent") return { status: "INDETERMINATE", reason: "OUTBOX_NOT_SETTLED" };
    delivered++;
  }
  return delivered === invoice.quantity
    ? { status: "MATCH", delivered, invoiced: invoice.quantity }
    : { status: "MISMATCH", delivered, invoiced: invoice.quantity };
}
