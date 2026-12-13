const STRIPE_TEST_KEY = /^(?:sk|rk)_test_[A-Za-z0-9_]{8,}$/;
const CHECKOUT_SESSION_TTL_MS = 22 * 60 * 60 * 1000;
const MAX_SUBSCRIPTION_PAGES = 10;
const TERMINAL_SUBSCRIPTION_STATUSES = new Set(["canceled", "incomplete_expired"]);
const SUBSCRIPTION_STATUSES = new Set([
  "active", "canceled", "incomplete", "incomplete_expired", "past_due", "paused", "trialing", "unpaid",
]);

const STRIPE_ERROR_CATEGORIES = new Map([
  ["StripeAPIError", "api"],
  ["StripeAuthenticationError", "authentication"],
  ["StripePermissionError", "permission"],
  ["StripeInvalidRequestError", "invalid_request"],
  ["StripeRateLimitError", "rate_limit"],
  ["StripeConnectionError", "connection"],
  ["StripeIdempotencyError", "idempotency"],
  ["StripeCardError", "card"],
]);
const STRIPE_NETWORK_FAILURES = new Map([
  ["ETIMEDOUT", "timeout"], ["ECONNRESET", "connection_reset"], ["ENOTFOUND", "dns"],
  ["EAI_AGAIN", "dns_temporary_failure"], ["ECONNREFUSED", "connection_refused"],
  ["CERT_HAS_EXPIRED", "tls_certificate_expired"], ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "tls_certificate_untrusted"],
  ["SELF_SIGNED_CERT_IN_CHAIN", "tls_certificate_untrusted"], ["ERR_TLS_CERT_ALTNAME_INVALID", "tls_hostname_mismatch"],
]);

export function stripeCheckoutFailureDetails(error) {
  const raw = error?.raw;
  const type = typeof error?.type === "string" ? error.type :
    typeof raw?.type === "string" ? raw.type : undefined;
  const category = STRIPE_ERROR_CATEGORIES.get(type);
  const status = Number.isInteger(error?.statusCode) ? error.statusCode :
    Number.isInteger(raw?.statusCode) ? raw.statusCode : undefined;
  const requestId = typeof error?.requestId === "string" ? error.requestId :
    typeof raw?.requestId === "string" ? raw.requestId : undefined;
  const codes = [error?.code, error?.cause?.code, raw?.code, raw?.cause?.code];
  const networkFailure = codes.map((code) => typeof code === "string" ? STRIPE_NETWORK_FAILURES.get(code) : undefined)
    .find((value) => value !== undefined);
  return {
    name: "stripe",
    ...(category ? { category } : {}),
    ...(status && status >= 400 && status <= 599 ? { httpStatus: status } : {}),
    ...(requestId && /^req_[A-Za-z0-9]+$/.test(requestId) ? { requestId } : {}),
    ...(networkFailure ? { networkFailure } : {}),
  };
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

function stripeObjectId(value) {
  return typeof value === "string" ? value : value?.id;
}

function normalizedSubscriptionStatus(eventType, status) {
  if (eventType === "customer.subscription.deleted" || status === "canceled" || status === "incomplete_expired") {
    return "canceled";
  }
  if (status === "active" || status === "trialing") return "active";
  if (["past_due", "unpaid", "incomplete", "paused"].includes(status)) return "past_due";
  return "indeterminate";
}

async function customerHasBlockingSubscription(stripe, { customerId, tenantId }) {
  if (typeof stripe.subscriptions?.list !== "function") throw new Error("subscription listing unavailable");
  let startingAfter;
  for (let pageIndex = 0; pageIndex < MAX_SUBSCRIPTION_PAGES; pageIndex++) {
    const page = await stripe.subscriptions.list({
      customer: customerId,
      status: "all",
      limit: 100,
      ...(startingAfter ? { starting_after: startingAfter } : {}),
    });
    if (!page || !Array.isArray(page.data) || page.data.length > 100 || typeof page.has_more !== "boolean") {
      throw new Error("invalid subscription listing response");
    }
    for (const subscription of page.data) {
      const subscriptionCustomer = stripeObjectId(subscription?.customer);
      if (subscription?.object !== "subscription" || !/^sub_[A-Za-z0-9]+$/.test(subscription.id ?? "") ||
          subscriptionCustomer !== customerId || !SUBSCRIPTION_STATUSES.has(subscription.status) ||
          subscription.metadata?.tenant_id !== tenantId) {
        throw new Error("subscription listing could not be bound to the tenant");
      }
      if (!TERMINAL_SUBSCRIPTION_STATUSES.has(subscription.status)) return true;
    }
    if (!page.has_more) return false;
    const lastId = page.data.at(-1)?.id;
    if (typeof lastId !== "string" || lastId === startingAfter) throw new Error("invalid subscription listing cursor");
    startingAfter = lastId;
  }
  throw new Error("subscription listing exceeded the bounded reconciliation page count");
}

export function createStripeSandbox({ stripe, secretKey, webhookSecret, meterWebhookSecret, managedPayments = false,
  store, clock = () => new Date() }) {
  if (!STRIPE_TEST_KEY.test(secretKey ?? "")) throw new TypeError("Stripe test-mode secret key required");
  if (typeof managedPayments !== "boolean") throw new TypeError("managed payments setting must be boolean");
  if (!stripe || typeof stripe.webhooks?.constructEvent !== "function" ||
      typeof store?.applyEntitlementEvent !== "function") {
    throw new TypeError("Stripe SDK and entitlement store are required");
  }

  return Object.freeze({
    async createCheckout({ tenantId, plan, idempotencyKey, priceIds, successUrl, cancelUrl }) {
      const price = priceIds?.[plan];
      if (typeof tenantId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId) ||
          typeof price !== "string" || !/^price_[A-Za-z0-9]+$/.test(price) ||
          typeof successUrl !== "string" || typeof cancelUrl !== "string" ||
          !/^https:\/\//.test(successUrl) || !/^https:\/\//.test(cancelUrl) ||
          typeof idempotencyKey !== "string" || !/^[A-Za-z0-9._:-]{16,128}$/.test(idempotencyKey)) {
        return { status: 400, reasonCode: "CHECKOUT_CONFIGURATION_INVALID" };
      }
      if (typeof store.reserveStripeCheckout !== "function" ||
          typeof store.recordStripeCheckoutSession !== "function" ||
          typeof store.stripeCheckoutState !== "function") {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      const now = clock();
      if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      const expiresAt = new Date(Math.floor((now.getTime() + CHECKOUT_SESSION_TTL_MS) / 1000) * 1000);
      let billingState;
      try { billingState = await store.stripeCheckoutState(tenantId); }
      catch { return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" }; }
      if (!billingState) return { status: 404, reasonCode: "TENANT_NOT_FOUND" };
      if (billingState.customerId && billingState.entitlementStatus === "canceled") {
        try {
          if (await customerHasBlockingSubscription(stripe, {
            customerId: billingState.customerId, tenantId,
          })) return { status: 409, reasonCode: "SUBSCRIPTION_ALREADY_EXISTS" };
        } catch {
          return { status: 503, reasonCode: "CHECKOUT_SUBSCRIPTION_STATE_UNAVAILABLE" };
        }
      }
      let reservation;
      try {
        reservation = await store.reserveStripeCheckout({ tenantId, plan, priceId: price,
          managedPaymentsEnabled: managedPayments,
          successUrl, cancelUrl, idempotencyKey, expiresAt });
      } catch {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      if (reservation?.status === "checkout-pending") {
        return { status: 409, reasonCode: "CHECKOUT_ALREADY_PENDING" };
      }
      if (reservation?.status === "checkout-expiry-unconfirmed") {
        return { status: 409, reasonCode: "CHECKOUT_EXPIRY_UNCONFIRMED" };
      }
      if (reservation?.status === "checkout-terminal") {
        return { status: 409, reasonCode: "CHECKOUT_IDEMPOTENCY_KEY_TERMINAL" };
      }
      if (reservation?.status === "subscription-exists") {
        return { status: 409, reasonCode: "SUBSCRIPTION_ALREADY_EXISTS" };
      }
      if (reservation?.status === "indeterminate") {
        return { status: 503, reasonCode: "BILLING_STATE_INDETERMINATE" };
      }
      if (reservation?.status === "tenant-not-found") {
        return { status: 404, reasonCode: "TENANT_NOT_FOUND" };
      }
      if (reservation?.status !== "reserved" ||
          typeof reservation.providerIdempotencyKey !== "string" ||
          !/^besa_checkout_[0-9a-f-]{36}$/.test(reservation.providerIdempotencyKey) ||
          typeof reservation.priceId !== "string" || !/^price_[A-Za-z0-9]+$/.test(reservation.priceId) ||
          !(reservation.managedPaymentsEnabled === null || typeof reservation.managedPaymentsEnabled === "boolean") ||
          typeof reservation.successUrl !== "string" || !reservation.successUrl.startsWith("https://") ||
          typeof reservation.cancelUrl !== "string" || !reservation.cancelUrl.startsWith("https://") ||
          (reservation.customerId !== undefined && !/^cus_[A-Za-z0-9]+$/.test(reservation.customerId))) {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      const reservedExpiry = new Date(reservation.expiresAt);
      if (!Number.isFinite(reservedExpiry.getTime()) || reservedExpiry.getTime() <= now.getTime() ||
          reservedExpiry.getTime() > now.getTime() + CHECKOUT_SESSION_TTL_MS + 5_000) {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      const checkout = {
        mode: "subscription",
        line_items: [{ price: reservation.priceId, quantity: 1 }],
        success_url: reservation.successUrl,
        cancel_url: reservation.cancelUrl,
        client_reference_id: tenantId,
        metadata: { tenant_id: tenantId, besa_checkout_attempt: reservation.providerIdempotencyKey },
        subscription_data: { metadata: { tenant_id: tenantId } },
        expires_at: Math.floor(reservedExpiry.getTime() / 1000),
        ...(reservation.managedPaymentsEnabled === null ? {} : {
          managed_payments: { enabled: reservation.managedPaymentsEnabled },
        }),
        ...(reservation.customerId ? { customer: reservation.customerId } : {}),
      };
      let session;
      try {
        session = await stripe.checkout.sessions.create(checkout,
          { idempotencyKey: reservation.providerIdempotencyKey });
      } catch (error) {
        return { status: 503, reasonCode: "CHECKOUT_PROVIDER_UNAVAILABLE",
          provider: stripeCheckoutFailureDetails(error) };
      }
      if (typeof session?.url !== "string" || !session.url.startsWith("https://") ||
          typeof session.id !== "string" || !/^cs_test_[A-Za-z0-9]+$/.test(session.id)) {
        return { status: 502, reasonCode: "CHECKOUT_PROVIDER_RESPONSE_INVALID" };
      }
      try {
        const recorded = await store.recordStripeCheckoutSession({ tenantId, idempotencyKey,
          providerIdempotencyKey: reservation.providerIdempotencyKey, sessionId: session.id });
        if (!recorded) return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      } catch {
        return { status: 503, reasonCode: "CHECKOUT_STORE_UNAVAILABLE" };
      }
      return { status: 200, reasonCode: "CHECKOUT_CREATED", url: session.url };
    },

    async createCustomerPortal({ tenantId, customerId, returnUrl }) {
      if (typeof tenantId !== "string" || !tenantId || typeof customerId !== "string" ||
          !/^cus_[A-Za-z0-9]+$/.test(customerId) || typeof returnUrl !== "string" ||
          !/^https:\/\//.test(returnUrl)) {
        return { status: 400, reasonCode: "PORTAL_CONFIGURATION_INVALID" };
      }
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
      if (event.livemode !== false) return { status: 400, reasonCode: "STRIPE_LIVE_EVENT_REJECTED" };

      const object = event.data?.object;
      if (event.type === "checkout.session.expired" || event.type === "checkout.session.completed") {
        const tenantId = object?.metadata?.tenant_id;
        const providerIdempotencyKey = object?.metadata?.besa_checkout_attempt;
        const sessionId = object?.id;
        const subscriptionId = stripeObjectId(object?.subscription);
        const isExpired = event.type === "checkout.session.expired";
        if (!isExpired && object?.mode === "subscription" && object.payment_status !== "paid") {
          return { status: 202, reasonCode: "CHECKOUT_NOT_PAID" };
        }
        const validEvent = object?.object === "checkout.session" && object.mode === "subscription" &&
          /^cs_test_[A-Za-z0-9]+$/.test(sessionId ?? "") &&
          typeof tenantId === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(tenantId) &&
          /^besa_checkout_[0-9a-f-]{36}$/.test(providerIdempotencyKey ?? "") &&
          Number.isSafeInteger(event.created) && event.created >= 0 &&
          event.created <= Math.floor(clock().getTime() / 1000) + 300 &&
          typeof event.id === "string" && /^evt_[A-Za-z0-9]+$/.test(event.id) &&
          (isExpired ? object.status === "expired" && object.payment_status !== "paid"
            : object.status === "complete" && object.payment_status === "paid" &&
              /^sub_[A-Za-z0-9]+$/.test(subscriptionId ?? "") &&
              /^cus_[A-Za-z0-9]+$/.test(typeof object.customer === "string" ? object.customer : object.customer?.id ?? ""));
        if (!validEvent) return { status: 400, reasonCode: "STRIPE_CHECKOUT_EVENT_INVALID" };
        if (typeof store.matchesStripeCheckout !== "function" ||
            typeof store.finishStripeCheckout !== "function") {
          return { status: 503, reasonCode: "STRIPE_CHECKOUT_STORE_UNAVAILABLE" };
        }
        try {
          const matches = await store.matchesStripeCheckout({ tenantId, providerIdempotencyKey, sessionId });
          if (!matches) return { status: 200, reasonCode: "STRIPE_CHECKOUT_EVENT_UNMATCHED" };
          const state = isExpired ? "expired" : "completed";
          const finished = await store.finishStripeCheckout({ tenantId, providerIdempotencyKey, sessionId, state });
          if (!finished) return { status: 200, reasonCode: "STRIPE_CHECKOUT_STATE_CONFLICT" };
          if (isExpired) return { status: 200, reasonCode: "STRIPE_CHECKOUT_EXPIRED" };

          const customerId = typeof object.customer === "string" ? object.customer : object.customer.id;
          const applied = await store.applyEntitlementEvent({ eventId: event.id, eventType: event.type,
            tenantId, customerId, subscriptionId, created: event.created, status: "active", at: clock() });
          if (applied === "tenant-mismatch") return { status: 400, reasonCode: "STRIPE_TENANT_MISMATCH" };
          return { status: 200, reasonCode: `STRIPE_EVENT_${applied.toUpperCase().replaceAll("-", "_")}` };
        } catch {
          return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" };
        }
      }
      let tenantId;
      let customerId;
      let subscriptionId;
      let status;
      if (event.type === "checkout.session.completed") {
        if (object?.mode !== "subscription" || object?.payment_status !== "paid") {
          return { status: 202, reasonCode: "CHECKOUT_NOT_PAID" };
        }
        tenantId = object.metadata?.tenant_id;
        customerId = typeof object.customer === "string" ? object.customer : object.customer?.id;
        subscriptionId = stripeObjectId(object.subscription);
        status = "active";
      } else if (event.type === "customer.subscription.created" ||
          event.type === "customer.subscription.updated" ||
          event.type === "customer.subscription.deleted") {
        tenantId = object?.metadata?.tenant_id;
        customerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        subscriptionId = object?.id;
        status = normalizedSubscriptionStatus(event.type, object?.status);
      } else if (event.type === "invoice.payment_failed") {
        customerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
        subscriptionId = stripeObjectId(object?.subscription ?? object?.parent?.subscription_details?.subscription);
        if (typeof customerId !== "string" || typeof subscriptionId !== "string") {
          return { status: 400, reasonCode: "STRIPE_EVENT_SCHEMA_INVALID" };
        }
        try { tenantId = await store.tenantForStripeCustomer(customerId); }
        catch { return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" }; }
        status = "past_due";
      } else {
        return { status: 200, reasonCode: "STRIPE_EVENT_IGNORED" };
      }

      if (typeof tenantId !== "string" || !tenantId || typeof customerId !== "string" ||
          !customerId || !/^cus_[A-Za-z0-9]+$/.test(customerId) ||
          (subscriptionId !== undefined && !/^sub_[A-Za-z0-9]+$/.test(subscriptionId)) ||
          (event.type.startsWith("customer.subscription.") && typeof subscriptionId !== "string") ||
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
          ...(subscriptionId === undefined ? {} : { subscriptionId }),
          created: event.created,
          status,
          at: clock(),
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
