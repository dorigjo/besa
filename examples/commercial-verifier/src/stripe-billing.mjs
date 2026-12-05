const STRIPE_TEST_KEY = /^sk_test_[A-Za-z0-9_]{8,}$/;

export function createStripeSandbox({ stripe, secretKey, webhookSecret, store, clock = () => new Date() }) {
  if (!STRIPE_TEST_KEY.test(secretKey ?? "")) throw new TypeError("Stripe test-mode secret key required");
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
      try {
        const session = await stripe.checkout.sessions.create({
          mode: "subscription",
          line_items: [{ price, quantity: 1 }],
          success_url: successUrl,
          cancel_url: cancelUrl,
          client_reference_id: tenantId,
          metadata: { tenant_id: tenantId },
          subscription_data: { metadata: { tenant_id: tenantId } },
        }, { idempotencyKey: `besa_checkout_${tenantId}_${idempotencyKey}` });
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
      let tenantId;
      let customerId;
      let status;
      if (event.type === "checkout.session.completed") {
        if (object?.mode !== "subscription" || object?.payment_status !== "paid") {
          return { status: 202, reasonCode: "CHECKOUT_NOT_PAID" };
        }
        tenantId = object.metadata?.tenant_id;
        customerId = typeof object.customer === "string" ? object.customer : object.customer?.id;
        status = "active";
      } else if (event.type === "customer.subscription.created" ||
          event.type === "customer.subscription.updated" ||
          event.type === "customer.subscription.deleted") {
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
        if (typeof customerId !== "string") return { status: 400, reasonCode: "STRIPE_EVENT_SCHEMA_INVALID" };
        try { tenantId = await store.tenantForStripeCustomer(customerId); }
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
        });
        if (applied === "tenant-mismatch") return { status: 400, reasonCode: "STRIPE_TENANT_MISMATCH" };
        return { status: 200, reasonCode: `STRIPE_EVENT_${applied.toUpperCase().replaceAll("-", "_")}` };
      } catch {
        return { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" };
      }
    },
  });
}
