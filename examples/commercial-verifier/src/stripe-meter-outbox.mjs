const STRIPE_TEST_KEY = /^(?:sk|rk)_test_[A-Za-z0-9_]{8,}$/;
const MAX_BATCH = 20;

function safeErrorCode(error) {
  const code = typeof error?.code === "string" && /^[A-Za-z0-9_]{1,48}$/.test(error.code)
    ? error.code.toUpperCase()
    : "PROVIDER_ERROR";
  return `STRIPE_${code}`;
}

function retryDelay(attempt) {
  return Math.min(15 * 60_000, 5_000 * (2 ** Math.min(attempt - 1, 8)));
}

export async function flushStripeMeterOutbox({ store, stripe, secretKey, limit = 20 }) {
  if (!STRIPE_TEST_KEY.test(secretKey ?? "")) throw new TypeError("Stripe test-mode secret key required");
  if (typeof stripe?.billing?.meterEvents?.create !== "function" ||
      typeof store?.claimStripeMeterEvents !== "function" ||
      typeof store?.completeStripeMeterEvent !== "function" ||
      typeof store?.failStripeMeterEvent !== "function") {
    throw new TypeError("Stripe meter API and transactional outbox store are required");
  }
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_BATCH) {
    throw new TypeError(`batch limit must be between 1 and ${MAX_BATCH}`);
  }
  const claim = await store.claimStripeMeterEvents({ limit, leaseMs: 300_000 });
  const events = claim.events;
  if (!Array.isArray(events) || !Number.isSafeInteger(claim.ambiguous) || !Number.isSafeInteger(claim.rejected)) {
    throw new TypeError("meter outbox claim result is invalid");
  }
  const result = { claimed: events.length, sent: 0, retryScheduled: 0,
    rejected: claim.rejected, ambiguous: claim.ambiguous, leaseLost: 0 };

  await Promise.all(events.map(async (event) => {
    try {
      const timestamp = Math.floor(new Date(event.occurred_at).getTime() / 1000);
      await stripe.billing.meterEvents.create({
        event_name: event.event_name,
        payload: { stripe_customer_id: event.stripe_customer_id, value: "1" },
        identifier: event.event_identifier,
        timestamp,
      }, { idempotencyKey: `besa_meter_${event.event_identifier}` });
      const completed = await store.completeStripeMeterEvent({
        eventIdentifier: event.event_identifier,
        leaseToken: event.lease_token,
      });
      result[completed ? "sent" : "leaseLost"] += 1;
    } catch (error) {
      const status = Number.isInteger(error?.statusCode) ? error.statusCode : undefined;
      const disposition = status === 409
        ? "ambiguous"
        : status === undefined || status === 408 || status === 429 || status >= 500
          ? "retry"
          : "reject";
      const state = await store.failStripeMeterEvent({
        eventIdentifier: event.event_identifier,
        leaseToken: event.lease_token,
        retryDelayMs: disposition === "retry" ? retryDelay(event.attempts) : undefined,
        errorCode: safeErrorCode(error),
        disposition,
      });
      if (state === "pending") result.retryScheduled += 1;
      else if (state === "rejected") result.rejected += 1;
      else if (state === "ambiguous") result.ambiguous += 1;
      else result.leaseLost += 1;
    }
  }));
  return result;
}
