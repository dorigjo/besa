// Reconcile a complete, operator-supplied metered invoice line against local delivery records.
// Fetch every line through the authenticated Stripe client; never trust a truncated embedded list.
export async function readMeterInvoice({ stripe, invoiceId, expected, maxLines = 1000, mode = "test", liveAuthorized = false }) {
  if (!["test", "live"].includes(mode) || (mode === "live" && liveAuthorized !== true)) {
    throw new TypeError("invoice mode not authorized");
  }
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceId ?? "") || !/^cus_[A-Za-z0-9]+$/.test(expected?.customerId ?? "") ||
      !/^sub_[A-Za-z0-9]+$/.test(expected?.subscriptionId ?? "") || !/^price_[A-Za-z0-9]+$/.test(expected?.priceId ?? "") ||
      !/^[A-Za-z0-9._:-]{1,128}$/.test(expected?.tenantId ?? "") || !/^[A-Za-z0-9_]{1,100}$/.test(expected?.eventName ?? "") ||
      !Number.isSafeInteger(expected?.start) || expected.start < 0 || !Number.isSafeInteger(expected.end) || expected.end <= expected.start ||
      !Number.isSafeInteger(maxLines) || maxLines < 1 || maxLines > 10000) {
    throw new TypeError("invalid invoice lookup");
  }
  const invoice = await stripe.invoices.retrieve(invoiceId);
  const id = value => typeof value === "string" ? value : value?.id;
  const subscriptionId = id(invoice?.parent?.subscription_details?.subscription) ?? id(invoice?.subscription);
  if (invoice?.id !== invoiceId || invoice.livemode !== (mode === "live") || invoice.status !== "paid" ||
      id(invoice.customer) !== expected.customerId || subscriptionId !== expected.subscriptionId) return undefined;
  let cursor;
  const seen = new Set();
  const matches = [];
  do {
    const page = await stripe.invoices.listLineItems(invoiceId, { limit: 100, ...(cursor ? { starting_after: cursor } : {}) });
    if (!Array.isArray(page?.data) || typeof page.has_more !== "boolean" || (!page.data.length && page.has_more)) return undefined;
    for (const line of page.data) {
      if (!/^il_[A-Za-z0-9_]+$/.test(line?.id ?? "") || seen.has(line.id) || seen.size >= maxLines) return undefined;
      seen.add(line.id);
      const parent = line.parent?.subscription_item_details;
      const price = line.pricing?.type === "price_details" ? id(line.pricing.price_details?.price) : id(line.price);
      if (price !== expected.priceId) continue;
      if (line.parent?.type !== "subscription_item_details" || id(parent?.subscription) !== expected.subscriptionId ||
          parent.proration !== false || line.period?.start !== expected.start || line.period?.end !== expected.end ||
          !Number.isSafeInteger(line.quantity) || line.quantity < 0) return undefined;
      matches.push(line);
    }
    if (!page.has_more) break;
    cursor = page.data.at(-1)?.id;
  } while (cursor);
  if (matches.length !== 1) return undefined;
  return { id: invoiceId, customerId: expected.customerId, subscriptionId, priceId: expected.priceId,
    start: expected.start, end: expected.end, quantity: matches[0].quantity, complete: true, status: "paid" };
}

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
