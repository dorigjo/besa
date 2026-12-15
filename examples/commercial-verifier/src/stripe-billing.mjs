const STRIPE_TEST_KEY = /^sk_test_[A-Za-z0-9_]{8,}$/;
const STRIPE_LIVE_KEY = /^sk_live_[A-Za-z0-9_]{8,}$/;

export function stripeBillingMode(secretKey, { mode = "test", liveAuthorized = false } = {}) {
  if (mode === "test" && STRIPE_TEST_KEY.test(secretKey ?? "")) return mode;
  if (mode === "live" && liveAuthorized === true && STRIPE_LIVE_KEY.test(secretKey ?? "")) return mode;
  throw new TypeError("Stripe test-mode or explicitly authorized live-mode credential required");
}

const METER_ERROR_TYPES = new Set([
  "v1.billing.meter.error_report_triggered",
  "v1.billing.meter.no_meter_found",
]);

function parseMeterErrorReport(event) {
  if (!event || event.object !== "v2.core.event" || !METER_ERROR_TYPES.has(event.type) ||
      !/^evt_[A-Za-z0-9_]+$/.test(event.id ?? "")) return undefined;
  const data = event.data;
  const start = Date.parse(data?.validation_start);
  const end = Date.parse(data?.validation_end);
  const errors = data?.reason;
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start ||
      !Number.isSafeInteger(errors?.error_count) || errors.error_count < 0 ||
      !Array.isArray(errors.error_types) || errors.error_types.length > 100) return undefined;
  const identifiers = new Set();
  const codes = [];
  for (const error of errors.error_types) {
    if (typeof error?.code !== "string" || !/^[a-z0-9_]{1,80}$/.test(error.code) ||
        !Number.isSafeInteger(error.error_count) || error.error_count < 0 ||
        !Array.isArray(error.sample_errors) || error.sample_errors.length > 100) return undefined;
    codes.push(error.code);
    for (const sample of error.sample_errors) {
      const requestIdentifier = sample?.request?.identifier;
      if (typeof requestIdentifier !== "string") continue;
      const identifier = /^besa_meter_([a-f0-9]{64})$/.exec(requestIdentifier)?.[1] ??
        (/^[a-f0-9]{64}$/.test(requestIdentifier) ? requestIdentifier : undefined);
      if (identifier) identifiers.add(identifier);
    }
  }
  return {
    eventId: event.id,
    eventType: event.type,
    validationStart: new Date(start),
    validationEnd: new Date(end),
    errorCount: errors.error_count,
    errorCodes: [...new Set(codes)].sort(),
    eventIdentifiers: [...identifiers].sort(),
  };
}

export function createStripeBilling({ stripe, secretKey, webhookSecret, meterWebhookSecret, store, mode = "test", liveAuthorized = false, clock = () => new Date() }) {
  stripeBillingMode(secretKey, { mode, liveAuthorized });
  if (!stripe || typeof stripe.webhooks?.constructEvent !== "function" ||
      typeof store?.applyEntitlementEvent !== "function") {
    throw new TypeError("Stripe SDK and entitlement store are required");
  }

  return Object.freeze({
    async changePlan({ tenantId, issuer, subject, requestKey, subscriptionId, itemId, fromPrice, toPrice, offerDigest }) {
      if (![tenantId, issuer, subject].every(v => typeof v === "string" && v.length > 0) ||
          !/^[A-Za-z0-9._:-]{16,128}$/.test(requestKey ?? "") || !/^sub_[A-Za-z0-9]+$/.test(subscriptionId ?? "") ||
          !/^si_[A-Za-z0-9]+$/.test(itemId ?? "") || !/^price_[A-Za-z0-9]+$/.test(fromPrice ?? "") ||
          !/^price_[A-Za-z0-9]+$/.test(toPrice ?? "") || fromPrice === toPrice || !/^[a-f0-9]{64}$/.test(offerDigest ?? "")) {
        return { status: 400, reasonCode: "PLAN_CHANGE_INVALID" };
      }
      let reservation;
      try { reservation = await store.reserveStripePlanChange({ tenantId, issuer, subject, requestKey,
        subscriptionId, itemId, fromPrice, toPrice, offerDigest }); }
      catch { return { status: 503, reasonCode: "PLAN_CHANGE_STORE_UNAVAILABLE" }; }
      if (reservation?.status === "not-found") return { status: 404, reasonCode: "PLAN_CHANGE_NOT_FOUND" };
      if (reservation?.status === "applied") return { status: 200, reasonCode: "PLAN_CHANGE_APPLIED" };
      if (reservation?.status !== "pending" || !/^besa_plan_[0-9a-f-]{36}$/.test(reservation.providerKey ?? "")) {
        return { status: 409, reasonCode: "PLAN_CHANGE_CONFLICT" };
      }
      try {
        const [oldPrice, newPrice] = await Promise.all([
          stripe.prices.retrieve(fromPrice), stripe.prices.retrieve(toPrice),
        ]);
        const compatible = price => price?.livemode === (mode === "live") && price.active === true &&
          price.type === "recurring" && price.billing_scheme === "per_unit" &&
          Number.isSafeInteger(price.unit_amount) && price.unit_amount > 0 &&
          price.recurring?.usage_type === "licensed" && price.recurring.interval_count === 1 &&
          ["month", "year"].includes(price.recurring.interval) && /^[a-z]{3}$/.test(price.currency ?? "");
        if (!compatible(oldPrice) || !compatible(newPrice) || oldPrice.id !== fromPrice || newPrice.id !== toPrice ||
            oldPrice.currency !== newPrice.currency || oldPrice.recurring.interval !== newPrice.recurring.interval ||
            oldPrice.tax_behavior !== newPrice.tax_behavior) {
          return { status: 409, reasonCode: "PLAN_CHANGE_PRICE_INCOMPATIBLE" };
        }
        const subscription = await stripe.subscriptions.retrieve(subscriptionId);
        const items = subscription.items;
        const item = items?.data?.[0];
        const customer = typeof subscription.customer === "string" ? subscription.customer : subscription.customer?.id;
        if (!reservation.customerId || customer !== reservation.customerId || subscription.livemode !== (mode === "live") || subscription.status !== "active" || items?.has_more !== false ||
            items.data.length !== 1 || item?.id !== itemId || item.quantity !== 1 ||
            ![fromPrice, toPrice].includes(item.price?.id ?? item.price)) {
          return { status: 409, reasonCode: "PLAN_CHANGE_PROVIDER_MISMATCH" };
        }
        if ((item.price?.id ?? item.price) === toPrice) {
          return { status: 202, reasonCode: "PLAN_CHANGE_AWAITING_WEBHOOK" };
        }
        // The same provider key is always paired with the same immutable parameters.
        await stripe.subscriptions.update(subscriptionId, { items: [{ id: itemId, price: toPrice, quantity: 1 }],
          payment_behavior: "error_if_incomplete", proration_behavior: "none" }, { idempotencyKey: reservation.providerKey });
        return { status: 202, reasonCode: "PLAN_CHANGE_AWAITING_WEBHOOK" };
      } catch { return { status: 503, reasonCode: "PLAN_CHANGE_PROVIDER_UNAVAILABLE" }; }
    },
    async createCheckout({ tenantId, plan, idempotencyKey, priceIds, successUrl, cancelUrl }) {
      const price = priceIds?.[plan];
      if (typeof tenantId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId) ||
          typeof price !== "string" || !/^price_[A-Za-z0-9]+$/.test(price) ||
          typeof successUrl !== "string" || typeof cancelUrl !== "string" ||
          !/^https:\/\//.test(successUrl) || !/^https:\/\//.test(cancelUrl) ||
          typeof idempotencyKey !== "string" || !/^[A-Za-z0-9._:-]{16,128}$/.test(idempotencyKey)) {
        return { status: 400, reasonCode: "CHECKOUT_CONFIGURATION_INVALID" };
      }
      if (typeof store.reserveStripeCheckout !== "function" || typeof store.recordStripeCheckoutSession !== "function") {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      let reservation;
      try {
        reservation = await store.reserveStripeCheckout({ tenantId, idempotencyKey, priceId: price,
          successUrl, cancelUrl, expiresAt: new Date(Math.floor((clock().getTime() + 22 * 3600000) / 1000) * 1000) });
      } catch { return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" }; }
      if (reservation?.status !== "reserved") {
        return { status: reservation?.status === "tenant-not-found" ? 404 : 409, reasonCode: "CHECKOUT_NOT_AVAILABLE" };
      }
      if (!/^besa_checkout_[0-9a-f-]{36}$/.test(reservation.providerKey ?? "") ||
          !Number.isFinite(new Date(reservation.expiresAt).getTime()) ||
          (reservation.customerId && !/^cus_[A-Za-z0-9]+$/.test(reservation.customerId))) {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      try {
        const session = await stripe.checkout.sessions.create({
          mode: "subscription",
          managed_payments: { enabled: false },
          line_items: [{ price, quantity: 1 }],
          success_url: successUrl,
          cancel_url: cancelUrl,
          client_reference_id: tenantId,
          metadata: { tenant_id: tenantId, besa_checkout_attempt: reservation.providerKey },
          subscription_data: { metadata: { tenant_id: tenantId, besa_checkout_attempt: reservation.providerKey } },
          expires_at: Math.floor(new Date(reservation.expiresAt).getTime() / 1000),
          ...(reservation.customerId ? { customer: reservation.customerId } : {}),
        }, { idempotencyKey: reservation.providerKey });
        if (!new RegExp(`^cs_${mode}_[A-Za-z0-9]+$`).test(session?.id ?? "") || !session.url?.startsWith("https://")) {
          return { status: 502, reasonCode: "CHECKOUT_PROVIDER_RESPONSE_INVALID" };
        }
        if (!await store.recordStripeCheckoutSession({ tenantId, providerKey: reservation.providerKey, sessionId: session.id })) {
          return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
        }
        return { status: 200, reasonCode: "CHECKOUT_CREATED", url: session.url };
      } catch {
        return { status: 503, reasonCode: "CHECKOUT_PROVIDER_UNAVAILABLE" };
      }
    },

    async createCustomerPortal({ tenantId, customerId, returnUrl }) {
      if (typeof tenantId !== "string" || !tenantId || typeof customerId !== "string" ||
          !/^cus_[A-Za-z0-9]+$/.test(customerId) || typeof returnUrl !== "string" ||
          !/^https:\/\//.test(returnUrl)) {
        return { status: 400, reasonCode: "PORTAL_CONFIGURATION_INVALID" };
      }
      if (typeof store.stripeCustomerForTenant !== "function") {
        return { status: 503, reasonCode: "PORTAL_STORE_UNAVAILABLE" };
      }
      try {
        if (await store.stripeCustomerForTenant(tenantId) !== customerId) {
          return { status: 403, reasonCode: "PORTAL_TENANT_MISMATCH" };
        }
      } catch { return { status: 503, reasonCode: "PORTAL_STORE_UNAVAILABLE" }; }
      try {
        const session = await stripe.billingPortal.sessions.create({ customer: customerId, return_url: returnUrl });
        return { status: 200, reasonCode: "PORTAL_CREATED", url: session.url };
      } catch {
        return { status: 503, reasonCode: "PORTAL_PROVIDER_UNAVAILABLE" };
      }
    },

    async handleWebhook(rawBody, signature) {
      let event;
      try {
        event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
      } catch {
        return { status: 400, reasonCode: "STRIPE_SIGNATURE_INVALID" };
      }
      if (event.livemode !== (mode === "live")) return { status: 400, reasonCode: mode === "test" ? "STRIPE_LIVE_EVENT_REJECTED" : "STRIPE_MODE_MISMATCH" };

      const object = event.data?.object;
      if (event.type === "checkout.session.expired" || event.type === "checkout.session.completed") {
        const tenantId = object?.metadata?.tenant_id;
        const providerKey = object?.metadata?.besa_checkout_attempt;
        const sessionId = object?.id;
        const expired = event.type === "checkout.session.expired";
        const customerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        const subscriptionId = typeof object?.subscription === "string" ? object.subscription : object?.subscription?.id;
        if (object?.object !== "checkout.session" || object.mode !== "subscription" ||
            !new RegExp(`^cs_${mode}_[A-Za-z0-9]+$`).test(sessionId ?? "") || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId ?? "") ||
            !/^besa_checkout_[0-9a-f-]{36}$/.test(providerKey ?? "") || !Number.isSafeInteger(event.created) ||
            event.created < 0 || event.created > Math.floor(clock().getTime() / 1000) + 300 ||
            !/^evt_[A-Za-z0-9]+$/.test(event.id ?? "") ||
            (expired ? object.status !== "expired" : object.status !== "complete" || object.payment_status !== "paid" ||
              !/^cus_[A-Za-z0-9]+$/.test(customerId ?? "") || !/^sub_[A-Za-z0-9]+$/.test(subscriptionId ?? ""))) {
          return { status: 400, reasonCode: "STRIPE_CHECKOUT_EVENT_INVALID" };
        }
        try {
          if (!await store.matchesStripeCheckout({ tenantId, providerKey, sessionId })) return { status: 400, reasonCode: "STRIPE_CHECKOUT_UNMATCHED" };
          if (!await store.finishStripeCheckout({ tenantId, providerKey, sessionId, state: expired ? "expired" : "completed" })) {
            return { status: 409, reasonCode: "STRIPE_CHECKOUT_STATE_CONFLICT" };
          }
          if (expired) return { status: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" };
          return { status: 200, reasonCode: "STRIPE_CHECKOUT_COMPLETED" };
        } catch { return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" }; }
      }
      let tenantId;
      let customerId;
      let status;
      let providerKey;
      let subscriptionId;
      let priceId;
      let itemId;
      let entitlementExpiresAt;
      if (event.type === "customer.subscription.created" ||
          event.type === "customer.subscription.updated" ||
          event.type === "customer.subscription.deleted") {
        providerKey = object?.metadata?.besa_checkout_attempt;
        subscriptionId = object?.id;
        const items = object?.items;
        const itemPrice = items?.data?.[0]?.price;
        itemId = items?.data?.[0]?.id;
        const periodEnd = items?.data?.[0]?.current_period_end;
        if (Number.isSafeInteger(periodEnd) && periodEnd > 0 && periodEnd <= 253402300799) {
          entitlementExpiresAt = new Date(periodEnd * 1000);
        }
        priceId = typeof itemPrice === "string" ? itemPrice : itemPrice?.id;
        if (items?.has_more !== false || !Array.isArray(items.data) || items.data.length !== 1 || items.data[0]?.quantity !== 1 ||
            !/^price_[A-Za-z0-9]+$/.test(priceId ?? "")) {
          if (event.type === "customer.subscription.created") {
            return { status: 400, reasonCode: "STRIPE_SUBSCRIPTION_PRICE_INVALID" };
          } else {
            priceId = event.type === "customer.subscription.deleted" ? undefined : null;
          }
        }
        const boundCustomer = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        if (!/^sub_[A-Za-z0-9]+$/.test(object?.id ?? "") || !/^cus_[A-Za-z0-9]+$/.test(boundCustomer ?? "") ||
            !/^besa_checkout_[0-9a-f-]{36}$/.test(providerKey ?? "")) {
          return { status: 400, reasonCode: "STRIPE_SUBSCRIPTION_UNBOUND" };
        }
        try {
          if (!await store.matchesStripeSubscriptionAttempt({ tenantId: object.metadata.tenant_id, providerKey, customerId: boundCustomer })) {
            return { status: 400, reasonCode: "STRIPE_SUBSCRIPTION_UNBOUND" };
          }
        } catch { return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" }; }
        tenantId = object?.metadata?.tenant_id;
        customerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        status = event.type === "customer.subscription.deleted"
          ? "canceled"
          : object?.status === "active" || object?.status === "trialing"
            ? "active"
            : object?.status === "past_due" || object?.status === "unpaid"
              ? "past_due"
              : "indeterminate";
      } else if (event.type === "invoice.payment_failed") {
        customerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        const reference = object?.parent?.subscription_details?.subscription ?? object?.subscription;
        subscriptionId = typeof reference === "string" ? reference : reference?.id;
        if (!/^cus_[A-Za-z0-9]+$/.test(customerId ?? "") || !/^sub_[A-Za-z0-9]+$/.test(subscriptionId ?? "")) {
          return { status: 400, reasonCode: "STRIPE_EVENT_SCHEMA_INVALID" };
        }
        try {
          const binding = await store.stripeAttemptForSubscription({ subscriptionId, customerId });
          if (!binding) return { status: 503, reasonCode: "STRIPE_SUBSCRIPTION_NOT_BOUND" };
          tenantId = binding?.tenantId;
          providerKey = binding?.providerKey;
        }
        catch { return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" }; }
        status = "past_due";
      } else {
        return { status: 200, reasonCode: "STRIPE_EVENT_IGNORED" };
      }

      if (typeof tenantId !== "string" || !tenantId || typeof customerId !== "string" ||
          !customerId || !/^cus_[A-Za-z0-9]+$/.test(customerId) ||
          !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId) || !Number.isSafeInteger(event.created) ||
          event.created < 0 || event.created > Math.floor(clock().getTime() / 1000) + 300 ||
          typeof event.id !== "string" || !/^evt_[A-Za-z0-9]+$/.test(event.id)) {
        return { status: 400, reasonCode: "STRIPE_EVENT_SCHEMA_INVALID" };
      }
      try {
        const applied = await store.applyEntitlementEvent({
          eventId: event.id,
          eventType: event.type,
          tenantId,
          customerId,
          created: event.created,
          status,
          at: clock(),
          providerKey,
          subscriptionId,
          priceId,
          itemId,
          entitlementExpiresAt,
        });
        if (applied === "tenant-mismatch") return { status: 400, reasonCode: "STRIPE_TENANT_MISMATCH" };
        return { status: 200, reasonCode: `STRIPE_EVENT_${applied.toUpperCase().replaceAll("-", "_")}` };
      } catch {
        return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" };
      }
    },

    async handleMeterErrorWebhook(rawBody, signature) {
      if (typeof meterWebhookSecret !== "string" ||
          typeof stripe.parseEventNotification !== "function" ||
          typeof store?.recordStripeMeterErrorReport !== "function") {
        return { status: 503, reasonCode: "METER_ERROR_WEBHOOK_NOT_CONFIGURED" };
      }
      let notification;
      try {
        notification = stripe.parseEventNotification(rawBody, signature, meterWebhookSecret);
      } catch {
        return { status: 400, reasonCode: "STRIPE_METER_SIGNATURE_INVALID" };
      }
      if (!METER_ERROR_TYPES.has(notification?.type) || typeof notification.fetchEvent !== "function") {
        return { status: 200, reasonCode: "STRIPE_METER_EVENT_IGNORED" };
      }
      let event;
      try { event = await notification.fetchEvent(); }
      catch { return { status: 503, reasonCode: "STRIPE_METER_EVENT_FETCH_UNAVAILABLE" }; }
      if (event?.livemode !== (mode === "live")) return { status: 400, reasonCode: "STRIPE_MODE_MISMATCH" };
      const report = parseMeterErrorReport(event);
      if (!report || report.eventId !== notification.id || report.eventType !== notification.type ||
          !Number.isFinite(clock().getTime())) {
        return { status: 400, reasonCode: "STRIPE_METER_EVENT_INVALID" };
      }
      try {
        const result = await store.recordStripeMeterErrorReport({ ...report, receivedAt: clock() });
        return { status: 200, reasonCode: result === "duplicate"
          ? "STRIPE_METER_REPORT_DUPLICATE"
          : "STRIPE_METER_REPORT_RECORDED" };
      } catch {
        return { status: 503, reasonCode: "STRIPE_METER_REPORT_STORE_UNAVAILABLE" };
      }
    },
  });
}

export function createStripeSandbox(options) {
  return createStripeBilling({ ...options, mode: "test", liveAuthorized: false });
}
