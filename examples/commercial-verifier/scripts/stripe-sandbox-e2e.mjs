import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createServer } from "node:net";
import { createServer as createHttpServer } from "node:http";
import dns from "node:dns/promises";
import tls from "node:tls";
import { Pool } from "pg";
import Stripe from "stripe";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "../src/postgres-usage-store.mjs";
import { tenantApiKeyHash } from "../src/engine.mjs";
import { flushStripeMeterOutbox } from "../src/stripe-meter-outbox.mjs";

const STRIPE_PROVIDER_CATEGORIES = new Set(["api", "authentication", "permission", "invalid_request", "rate_limit",
  "connection", "idempotency", "card"]);

export function safeStripeProviderDetails(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.name !== "stripe") return undefined;
  const result = { name: "stripe" };
  if (STRIPE_PROVIDER_CATEGORIES.has(value.category)) result.category = value.category;
  if (Number.isInteger(value.httpStatus) && value.httpStatus >= 400 && value.httpStatus <= 599) result.httpStatus = value.httpStatus;
  if (typeof value.requestId === "string" && /^req_[A-Za-z0-9]+$/.test(value.requestId)) result.requestId = value.requestId;
  if (["timeout", "connection_reset", "dns", "dns_temporary_failure", "connection_refused",
    "tls_certificate_expired", "tls_certificate_untrusted", "tls_hostname_mismatch"].includes(value.networkFailure)) {
    result.networkFailure = value.networkFailure;
  }
  return result;
}

export const STRIPE_QUALIFICATION_FIXTURES = Object.freeze({
  accountId: "acct_1Um9pxD4ithqihv2",
  productId: "prod_VnrJRnjeIdrtjq",
  meterId: "mtr_test_61VvdYQxhEFlyox8141D4ithqihv2Puy",
  meterEventName: "besa_sandbox_qualification_usage",
  meteredPriceId: "price_1UmFbCD4ithqihv2z5IqVUNZ",
});

const POSTGRES_IMAGE = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const TEST_KEY = /^(?:sk|rk)_test_[A-Za-z0-9_]{8,}$/;
const VERIFIER_ROOT = path.dirname(fileURLToPath(import.meta.url)).replace(/[\\/]scripts$/u, "");
const FIXTURES_PATH = path.join(VERIFIER_ROOT, "tenants.example.json");
const MAX_CAPTURE_BYTES = 16_384;
const REQUIRED_SANDBOX_WEBHOOK_EVENTS = Object.freeze([
  "checkout.session.expired",
  "customer.subscription.created",
  "customer.subscription.deleted",
]);
const MANAGED_PAYMENTS_WEBHOOK_EVENTS = Object.freeze([
  "checkout.session.completed",
  "customer.subscription.created",
  "customer.subscription.deleted",
]);
const MAX_WEBHOOK_BODY_BYTES = 1_000_000;
const stripeObjectId = (value) => typeof value === "string" ? value : value?.id;

export function invoiceSubscriptionId(invoice) {
  return stripeObjectId(invoice?.subscription) ??
    stripeObjectId(invoice?.parent?.subscription_details?.subscription);
}

const STRIPE_NETWORK_FAILURES = new Map([
  ["ETIMEDOUT", "timeout"], ["ECONNRESET", "connection_reset"], ["ENOTFOUND", "dns"],
  ["EAI_AGAIN", "dns_temporary_failure"], ["ECONNREFUSED", "connection_refused"],
  ["CERT_HAS_EXPIRED", "tls_certificate_expired"], ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "tls_certificate_untrusted"],
  ["SELF_SIGNED_CERT_IN_CHAIN", "tls_certificate_untrusted"], ["ERR_TLS_CERT_ALTNAME_INVALID", "tls_hostname_mismatch"],
]);

export function isStripeSandboxKey(value) {
  return typeof value === "string" && TEST_KEY.test(value);
}

export function sanitizedStripeFailure(error) {
  const statusCode = Number.isInteger(error?.statusCode) ? error.statusCode : undefined;
  const reasonCode = statusCode === 401 ? "STRIPE_API_KEY_REJECTED" :
    statusCode === 403 ? "STRIPE_SANDBOX_PERMISSION_DENIED" :
      statusCode === 429 ? "STRIPE_API_RATE_LIMITED" :
        statusCode >= 500 ? "STRIPE_API_UNAVAILABLE" :
          error?.code === "ETIMEDOUT" ? "STRIPE_API_TIMEOUT" : "STRIPE_SANDBOX_API_FAILED";
  return { reasonCode, ...(statusCode ? { httpStatus: statusCode } : {}) };
}

export async function verifyStripeNetworkPath() {
  const addresses = await runStep("stripe-dns-resolution", async () => {
    try { return await dns.lookup("api.stripe.com", { all: true, verbatim: true }); }
    catch (error) {
      const networkFailure = STRIPE_NETWORK_FAILURES.get(error?.code);
      throw Object.assign(new Error("STRIPE_DNS_LOOKUP_FAILED"), {
        qualificationCode: networkFailure === "dns_temporary_failure" ? "STRIPE_DNS_TEMPORARY_FAILURE" : "STRIPE_DNS_LOOKUP_FAILED",
        networkFailure: networkFailure ?? "dns_error",
      });
    }
  });
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw Object.assign(new Error("STRIPE_DNS_NO_ADDRESSES"), { qualificationCode: "STRIPE_DNS_NO_ADDRESSES" });
  }
  await runStep("stripe-tls-trust", async () => new Promise((resolve, reject) => {
    const socket = tls.connect({ host: "api.stripe.com", port: 443, servername: "api.stripe.com",
      rejectUnauthorized: true, timeout: 10_000 });
    const finish = (error) => {
      socket.removeAllListeners();
      socket.destroy();
      if (error) {
        const networkFailure = STRIPE_NETWORK_FAILURES.get(error?.code);
        reject(Object.assign(new Error("STRIPE_TLS_CONNECTION_FAILED"), {
          qualificationCode: networkFailure === "tls_certificate_untrusted" || networkFailure === "tls_certificate_expired" ||
            networkFailure === "tls_hostname_mismatch" ? "STRIPE_TLS_CERTIFICATE_VALIDATION_FAILED" : "STRIPE_TLS_CONNECTION_FAILED",
          networkFailure: networkFailure ?? "tls_error",
        }));
      } else resolve();
    };
    socket.once("secureConnect", () => finish(socket.authorized ? undefined : new Error("TLS_NOT_AUTHORIZED")));
    socket.once("timeout", () => finish(Object.assign(new Error("TLS_TIMEOUT"), { code: "ETIMEDOUT" })));
    socket.once("error", finish);
  }));
  return { dnsResolved: true, tlsAuthorized: true, certificateVerification: "ENABLED", httpRequestSent: false };
}

export function resolveQualificationOutcome({ error, completed, cleanupOk, result }) {
  if (error) {
    if (error && (typeof error === "object" || typeof error === "function")) error.cleanupOk = cleanupOk;
    return { error };
  }
  if (!completed || !cleanupOk) {
    return { error: Object.assign(new Error("STRIPE_SANDBOX_CLEANUP_INCOMPLETE"), {
      qualificationCode: "STRIPE_SANDBOX_CLEANUP_INCOMPLETE", cleanupOk,
    }) };
  }
  return { result };
}

export function verifyPinnedSandboxObjects({ account, product, meter, meteredPrice }, pins = STRIPE_QUALIFICATION_FIXTURES) {
  return account?.id === pins.accountId && product?.id === pins.productId && product?.livemode === false &&
    product?.metadata?.purpose === "sandbox_qualification" &&
    meter?.id === pins.meterId && meter?.event_name === pins.meterEventName && meter?.livemode === false &&
    meteredPrice?.id === pins.meteredPriceId && meteredPrice?.product === pins.productId &&
    meteredPrice?.livemode === false && meteredPrice?.currency === "eur" &&
    meteredPrice?.recurring?.meter === pins.meterId;
}

async function ensureManagedPaymentsFixtures(stripe) {
  const products = await stripe.products.list({ active: true, limit: 100 });
  let product = products.data.find((entry) => entry.metadata?.besa_sandbox_qualification === "managed_payments_product");
  if (!product) {
    product = await stripe.products.create({ name: "BESA Managed Payments qualification (test only)",
      description: "Synthetic standardized hosted B2B software for sandbox qualification only; not for sale.",
      tax_code: "txcd_10103001", metadata: { besa_sandbox_qualification: "managed_payments_product", not_for_sale: "true" } },
    { idempotencyKey: "besa-managed-payments-qualification-product-v1" });
  }
  if (product.livemode !== false || product.active !== true || product.tax_code !== "txcd_10103001" ||
      product.metadata?.not_for_sale !== "true") {
    throw Object.assign(new Error("MANAGED_PAYMENTS_PRODUCT_BINDING_INVALID"), { qualificationCode: "MANAGED_PAYMENTS_PRODUCT_BINDING_INVALID" });
  }
  const prices = await stripe.prices.list({ product: product.id, active: true, limit: 100 });
  let price = prices.data.find((entry) => entry.metadata?.besa_sandbox_qualification === "managed_payments_price");
  if (!price) {
    price = await stripe.prices.create({ product: product.id, currency: "eur", unit_amount: 100,
      tax_behavior: "exclusive", recurring: { interval: "month" },
      metadata: { besa_sandbox_qualification: "managed_payments_price", not_for_sale: "true" } },
    { idempotencyKey: "besa-managed-payments-qualification-price-v1" });
  }
  if (price.livemode !== false || price.active !== true || price.product !== product.id || price.currency !== "eur" ||
      price.unit_amount !== 100 || price.recurring?.interval !== "month" || price.recurring?.meter ||
      price.tax_behavior !== "exclusive" || price.metadata?.not_for_sale !== "true") {
    throw Object.assign(new Error("MANAGED_PAYMENTS_PRICE_BINDING_INVALID"), { qualificationCode: "MANAGED_PAYMENTS_PRICE_BINDING_INVALID" });
  }
  return { product, price };
}

export async function cleanupManagedSetup(stripe, { customer, testClock }) {
  if (customer?.id) {
    const subscriptions = await stripe.subscriptions.list({ customer: customer.id, status: "all", limit: 100 });
    for (const subscription of subscriptions.data.filter((entry) => entry.status !== "canceled" && entry.livemode === false)) {
      const canceled = await stripe.subscriptions.cancel(subscription.id);
      if (canceled.status !== "canceled" || canceled.livemode !== false) {
        throw Object.assign(new Error("SUBSCRIPTION_CLEANUP_UNCONFIRMED"), { qualificationCode: "SUBSCRIPTION_CLEANUP_UNCONFIRMED" });
      }
    }
    const current = await stripe.customers.retrieve(customer.id);
    if (current?.deleted !== true) {
      if (current?.livemode !== false || current?.metadata?.besa_sandbox_qualification !== customer.metadata?.besa_sandbox_qualification) {
        throw Object.assign(new Error("TEST_CUSTOMER_CLEANUP_BINDING_MISMATCH"), { qualificationCode: "TEST_CUSTOMER_CLEANUP_BINDING_MISMATCH" });
      }
      const deleted = await stripe.customers.del(customer.id);
      if (deleted?.deleted !== true) throw Object.assign(new Error("TEST_CUSTOMER_CLEANUP_UNCONFIRMED"), { qualificationCode: "TEST_CUSTOMER_CLEANUP_UNCONFIRMED" });
    }
  }
  if (testClock?.id) {
    const current = await stripe.testHelpers.testClocks.retrieve(testClock.id);
    if (current.status !== "ready") throw Object.assign(new Error("TEST_CLOCK_CLEANUP_NOT_READY"), { qualificationCode: "TEST_CLOCK_CLEANUP_NOT_READY" });
    const deleted = await stripe.testHelpers.testClocks.del(testClock.id);
    if (deleted?.deleted !== true) throw Object.assign(new Error("TEST_CLOCK_CLEANUP_UNCONFIRMED"), { qualificationCode: "TEST_CLOCK_CLEANUP_UNCONFIRMED" });
  }
}

export async function countQualificationCharges(stripe, customerId, createdAfter) {
  const charges = await stripe.charges.list({ customer: customerId, created: { gte: createdAfter }, limit: 100 });
  if (charges.has_more || charges.data.some((charge) => charge.livemode !== false)) {
    throw Object.assign(new Error("QUALIFICATION_CHARGE_SCAN_INCOMPLETE"), { qualificationCode: "QUALIFICATION_CHARGE_SCAN_INCOMPLETE" });
  }
  return charges.data.filter((charge) => charge.paid).length;
}

function parsedEventIdentity(rawBody, allowedTypes = REQUIRED_SANDBOX_WEBHOOK_EVENTS) {
  try {
    const event = JSON.parse(rawBody.toString("utf8"));
    if (typeof event?.id !== "string" || !/^evt_[A-Za-z0-9_]+$/.test(event.id) ||
        !allowedTypes.includes(event.type)) return undefined;
    return { id: event.id, type: event.type };
  } catch { return undefined; }
}

export function summarizeWebhookCoverage({ generatedEvents, forwardedEvents, persistedEvents, checkoutAttemptState,
  requiredEventTypes = REQUIRED_SANDBOX_WEBHOOK_EVENTS }) {
  const forwardedById = forwardedEvents;
  const persistedById = new Map(persistedEvents.map((row) => [row.event_id, row]));
  const byType = requiredEventTypes.map((type) => {
    const generated = generatedEvents.filter((entry) => entry.type === type);
    const correlated = generated.map((event) => ({ event,
      delivery: forwardedById.get(event.id), persisted: persistedById.get(event.id) }));
    const delivered = correlated.filter(({ delivery }) => delivery?.type === type && delivery.received);
    const responded = delivered.filter(({ delivery }) => delivery.responses.some((response) => response.httpStatus >= 200 && response.httpStatus < 500));
    const accepted = delivered.filter(({ delivery }) => delivery.responses.some((response) => response.httpStatus >= 200 && response.httpStatus < 300));
    const rejected = delivered.some(({ delivery }) => delivery.responses.some((response) => response.httpStatus >= 400 && response.httpStatus < 500));
    const handlerFailed = delivered.some(({ delivery }) => delivery.responses.some((response) => response.httpStatus >= 500));
    const acceptedCheckout = accepted.some(({ delivery }) => delivery.responses.some((response) =>
      type === "checkout.session.expired" ? response.reasonCode === "STRIPE_CHECKOUT_EXPIRED" :
        response.reasonCode?.startsWith("STRIPE_EVENT_") === true));
    const persistedMatches = correlated.filter(({ persisted }) => persisted?.event_type === type);
    const signatureVerified = type === "checkout.session.expired"
      ? checkoutAttemptState === "expired" && acceptedCheckout
      : persistedMatches.length > 0 && accepted.length > 0;
    const processed = signatureVerified;
    return {
      type,
      stripeGenerated: generated.length > 0,
      generatedCount: generated.length,
      cliReceived: delivered.length,
      cliForwardedSuccessfully: responded.length > 0,
      cliRejected: rejected,
      besaHttpStatus: responded[0]?.delivery.responses.at(-1)?.httpStatus ??
        delivered[0]?.delivery.responses.at(-1)?.httpStatus ?? null,
      besaReasonCode: responded[0]?.delivery.responses.at(-1)?.reasonCode ??
        delivered[0]?.delivery.responses.at(-1)?.reasonCode ?? null,
      persistedCount: type === "checkout.session.expired" ? (checkoutAttemptState === "expired" ? 1 : 0) : persistedMatches.length,
      processingRecord: type === "checkout.session.expired" ? "checkout_attempt_state" : "stripe_entitlement_event",
      signatureVerifiedByBesa: processed,
      processed,
      ...(persistedMatches.length > 0 && correlated.some(({ delivery, event }) =>
        persistedById.has(event.id) && (delivery?.type !== type || !delivery.received))
        ? { forwarderObservationInconsistent: true } : {}),
      ...(handlerFailed ? { handlerFailed: true } : {}),
    };
  });
  const missing = byType.filter((entry) => !entry.stripeGenerated || entry.cliReceived === 0 ||
    !entry.cliForwardedSuccessfully || entry.cliRejected || !entry.processed);
  const reasonCode = missing.length === 0 ? undefined : missing.some((entry) => !entry.stripeGenerated)
    ? "STRIPE_EVENT_NOT_OBSERVED_AT_PROVIDER"
    : missing.some((entry) => entry.forwarderObservationInconsistent) ? "STRIPE_FORWARDER_OBSERVATION_INCONSISTENT"
      : missing.some((entry) => entry.cliReceived === 0) ? "STRIPE_EVENT_NOT_FORWARDED"
      : missing.some((entry) => entry.cliRejected) ? "STRIPE_WEBHOOK_REJECTED"
        : missing.some((entry) => entry.handlerFailed) ? "STRIPE_WEBHOOK_HANDLER_FAILED"
          : "STRIPE_WEBHOOK_NOT_PERSISTED";
  return { complete: missing.length === 0, ...(reasonCode ? { reasonCode } : {}), byType };
}

export async function startWebhookForwarder(servicePort, { allowedTypes = REQUIRED_SANDBOX_WEBHOOK_EVENTS } = {}) {
  if (!Number.isInteger(servicePort) || servicePort < 1 || servicePort > 65_535) {
    throw Object.assign(new Error("WEBHOOK_FORWARD_TARGET_INVALID"), { qualificationCode: "WEBHOOK_FORWARD_TARGET_INVALID" });
  }
  const events = new Map();
  const server = createHttpServer((request, response) => {
    if (request.method !== "POST" || request.url !== "/v1/stripe/webhook") {
      response.writeHead(404, { "content-type": "application/json" });
      response.end(JSON.stringify({ received: false, reasonCode: "WEBHOOK_FORWARD_ROUTE_NOT_FOUND" }));
      return;
    }
    const chunks = [];
    let bytes = 0;
    let oversized = false;
    request.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_WEBHOOK_BODY_BYTES) { oversized = true; return; }
      chunks.push(chunk);
    });
    request.on("end", async () => {
      if (oversized) {
        response.writeHead(413, { "content-type": "application/json" });
        response.end(JSON.stringify({ received: false, reasonCode: "WEBHOOK_BODY_TOO_LARGE" }));
        return;
      }
      const body = Buffer.concat(chunks);
      const identity = parsedEventIdentity(body, allowedTypes);
      const recordResponse = (httpStatus, reasonCode) => {
        if (!identity) return;
        const record = events.get(identity.id) ?? { id: identity.id, type: identity.type, received: true, responses: [] };
        if (record.type === identity.type) {
          record.responses.push({ httpStatus, reasonCode });
          events.set(identity.id, record);
        }
      };
      let httpStatus;
      let reasonCode;
      try {
        const forwarded = await fetch(`http://127.0.0.1:${servicePort}/v1/stripe/webhook`, {
          method: "POST",
          headers: { "content-type": request.headers["content-type"] ?? "application/json",
            ...(typeof request.headers["stripe-signature"] === "string" ? { "stripe-signature": request.headers["stripe-signature"] } : {}) },
          body,
          signal: AbortSignal.timeout(20_000),
        });
        httpStatus = forwarded.status;
        let payload;
        try { payload = await forwarded.json(); } catch { payload = undefined; }
        reasonCode = typeof payload?.reasonCode === "string" && /^[A-Z0-9_]{1,64}$/.test(payload.reasonCode)
          ? payload.reasonCode : "BESA_WEBHOOK_RESPONSE_UNCLASSIFIED";
        const output = JSON.stringify(payload && reasonCode !== "BESA_WEBHOOK_RESPONSE_UNCLASSIFIED"
          ? payload : { received: forwarded.status < 400, reasonCode });
        recordResponse(httpStatus, reasonCode);
        response.writeHead(forwarded.status, { "content-type": "application/json" });
        response.end(output);
      } catch {
        httpStatus = 502;
        reasonCode = "WEBHOOK_FORWARD_TO_BESA_FAILED";
        recordResponse(httpStatus, reasonCode);
        response.writeHead(httpStatus, { "content-type": "application/json" });
        response.end(JSON.stringify({ received: false, reasonCode }));
      }
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    await new Promise((resolve) => server.close(resolve));
    throw Object.assign(new Error("WEBHOOK_FORWARD_LISTENER_BIND_FAILED"), { qualificationCode: "WEBHOOK_FORWARD_LISTENER_BIND_FAILED" });
  }
  return { server, port: address.port, events };
}

export async function stopWebhookForwarder(forwarder) {
  if (!forwarder?.server?.listening) return true;
  await new Promise((resolve, reject) => forwarder.server.close((error) => error ? reject(error) : resolve()));
  return true;
}

async function listQualificationEvents(stripe, { since, customerId, sessionId, subscriptionId,
  requiredEventTypes = REQUIRED_SANDBOX_WEBHOOK_EVENTS }) {
  const events = [];
  for (const type of requiredEventTypes) {
    const page = await stripe.events.list({ type, created: { gte: since }, limit: 100 });
    if (!Array.isArray(page?.data) || page.data.length > 100) {
      throw Object.assign(new Error("STRIPE_EVENT_LIST_RESPONSE_INVALID"), { qualificationCode: "STRIPE_EVENT_LIST_RESPONSE_INVALID" });
    }
    for (const event of page.data) {
      const object = event?.data?.object;
      const eventCustomerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
      const matches = type === "checkout.session.expired" || type === "checkout.session.completed"
        ? object?.id === sessionId && eventCustomerId === customerId
        : object?.id === subscriptionId && eventCustomerId === customerId;
      if (matches && event?.type === type && event?.livemode === false &&
          typeof event?.id === "string" && /^evt_[A-Za-z0-9]+$/.test(event.id)) events.push({ id: event.id, type });
    }
  }
  return events;
}

async function readPersistedQualificationEvents(pool, tenantId) {
  const result = await pool.query("SELECT event_id,event_type,status_applied FROM public.besa_stripe_events WHERE tenant_id=$1", [tenantId]);
  return Array.isArray(result.rows) ? result.rows : [];
}

function runBounded(command, args, { timeout = 180_000, env = process.env } = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout, maxBuffer: 8 * 1024 * 1024, env, windowsHide: true });
  if (result.error || result.status !== 0) {
    const error = result.error?.code === "ETIMEDOUT" ? "COMMAND_TIMEOUT" : "COMMAND_FAILED";
    throw Object.assign(new Error(error), { qualificationCode: error });
  }
  return result.stdout.trim();
}

function availablePort() {
  return new Promise((resolve, reject) => {
    const listener = createServer();
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", () => {
      const { port } = listener.address();
      listener.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

function spawnQuiet(command, args, options = {}) {
  const child = spawn(command, args, { ...options, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  let captured = 0;
  const consume = (chunk) => { captured = Math.min(MAX_CAPTURE_BYTES, captured + chunk.length); };
  child.stdout.on("data", consume);
  child.stderr.on("data", consume);
  return child;
}

export function validateManagedCheckoutUrl(checkoutUrl) {
  let url;
  try { url = new URL(checkoutUrl); } catch { throw Object.assign(new Error("CHECKOUT_URL_INVALID"), { qualificationCode: "CHECKOUT_URL_INVALID" }); }
  if (url.protocol !== "https:" || url.hostname !== "checkout.stripe.com" || url.username || url.password) {
    throw Object.assign(new Error("CHECKOUT_URL_INVALID"), { qualificationCode: "CHECKOUT_URL_INVALID" });
  }
  return url;
}

async function openCheckoutInDefaultBrowser(checkoutUrl) {
  const url = validateManagedCheckoutUrl(checkoutUrl);
  const childEnv = { ...process.env };
  delete childEnv.STRIPE_SECRET_KEY;
  delete childEnv.STRIPE_API_KEY;
  const child = spawn("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
    "$url = [Console]::In.ReadLine(); if ($url -notmatch '^https://checkout\\.stripe\\.com/') { exit 2 }; Start-Process -FilePath $url"],
  { env: childEnv, windowsHide: true, stdio: ["pipe", "ignore", "ignore"] });
  const exit = new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(Object.assign(new Error("CHECKOUT_BROWSER_OPEN_TIMEOUT"), { qualificationCode: "CHECKOUT_BROWSER_OPEN_TIMEOUT" })); }, 15_000);
    child.once("error", (error) => { clearTimeout(timer); reject(Object.assign(new Error("CHECKOUT_BROWSER_OPEN_FAILED"), { qualificationCode: "CHECKOUT_BROWSER_OPEN_FAILED", cause: error })); });
    child.once("exit", (code) => { clearTimeout(timer); resolve(code); });
  });
  child.stdin.end(`${url.toString()}\n`);
  if (await exit !== 0) throw Object.assign(new Error("CHECKOUT_BROWSER_OPEN_FAILED"), { qualificationCode: "CHECKOUT_BROWSER_OPEN_FAILED" });
}

function progress(step, status, extra = {}) {
  process.stdout.write(`${JSON.stringify({ format: "besa-stripe-sandbox-progress-v1", step, status, ...extra })}\n`);
}

async function cleanupStep(step, action) {
  progress(step, "START");
  try {
    const result = await action();
    if (result === false) throw Object.assign(new Error("CLEANUP_INCOMPLETE"), { qualificationCode: "CLEANUP_INCOMPLETE" });
    progress(step, "PASS");
    return true;
  } catch (error) {
    const reasonCode = typeof error?.qualificationCode === "string" && /^[A-Z0-9_]{1,64}$/u.test(error.qualificationCode)
      ? error.qualificationCode : "CLEANUP_STEP_FAILED";
    progress(step, "FAIL", { reasonCode });
    return false;
  }
}

async function runStep(step, action) {
  progress(step, "START");
  try {
    const result = await action();
    progress(step, "PASS", Array.isArray(result?.eventCoverage) ? { eventCoverage: result.eventCoverage } : {});
    return result;
  } catch (error) {
    const safeFailure = sanitizedStripeFailure(error);
    const reasonCode = typeof error?.qualificationCode === "string" && /^[A-Z0-9_]{1,64}$/u.test(error.qualificationCode)
      ? error.qualificationCode : `${step.replaceAll("-", "_").toUpperCase()}_FAILED`;
    const httpStatus = Number.isInteger(error?.statusCode) ? error.statusCode : safeFailure.httpStatus;
    const provider = safeStripeProviderDetails(error?.provider);
    progress(step, "FAIL", { reasonCode, ...(httpStatus ? { httpStatus } : {}),
      ...(error?.source === "besa-service" ? { statusSource: "besa-service" } : httpStatus ? { statusSource: "stripe-api" } : {}),
      ...(STRIPE_NETWORK_FAILURES.has(error?.networkFailure) ? { networkFailure: error.networkFailure } : {}),
      ...(provider ? { provider } : {}),
      ...(Array.isArray(error?.eventCoverage) ? { eventCoverage: error.eventCoverage } : {}),
      ...(error?.source !== "besa-service" && safeFailure.reasonCode !== "STRIPE_SANDBOX_API_FAILED"
        ? { providerReasonCode: safeFailure.reasonCode } : {}) });
    if (!error?.qualificationCode) error.qualificationCode = reasonCode;
    throw error;
  }
}

export async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return true;
  const waitForExit = (timeoutMs) => new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve(true);
    const timer = setTimeout(() => resolve(false), timeoutMs);
    child.once("exit", () => { clearTimeout(timer); resolve(true); });
  });
  try { child.kill(); } catch { /* Escalate below and report an unconfirmed exit. */ }
  if (await waitForExit(2_000)) return true;
  try { child.kill("SIGKILL"); } catch { /* Confirmed exit is checked below. */ }
  return await waitForExit(3_000);
}

export function waitForReady(child, onLine, timeoutMs, failureCode) {
  return new Promise((resolve, reject) => {
    let remaining = "";
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.removeListener("exit", onExit);
      child.stdout.removeListener("data", onData);
      child.stderr.removeListener("data", onData);
      if (error) reject(error); else resolve(value);
    };
    const onData = (chunk) => {
      remaining += chunk.toString("utf8");
      if (remaining.length > MAX_CAPTURE_BYTES) remaining = remaining.slice(-MAX_CAPTURE_BYTES);
      const lines = remaining.split(/\r?\n/u);
      remaining = lines.pop() ?? "";
      for (const line of lines) {
        const value = onLine(line);
        if (value) finish(undefined, value);
      }
    };
    const onExit = () => finish(Object.assign(new Error(failureCode), { qualificationCode: failureCode }));
    const timer = setTimeout(() => finish(Object.assign(new Error(failureCode), { qualificationCode: failureCode })), timeoutMs);
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.once("exit", onExit);
  });
}

async function waitUntil(check, { timeoutMs = 30_000, intervalMs = 250, failureCode }) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (await check()) return true; } catch { /* Retry only bounded readiness checks. */ }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw Object.assign(new Error(failureCode), { qualificationCode: failureCode });
}

async function startStripeListener(cliPath, port, { managedPayments = false } = {}) {
  if (typeof cliPath !== "string" || !path.isAbsolute(cliPath)) {
    throw Object.assign(new Error("STRIPE_CLI_NOT_CONFIGURED"), { qualificationCode: "STRIPE_CLI_NOT_CONFIGURED" });
  }
  const cliEnv = { ...process.env };
  delete cliEnv.STRIPE_SECRET_KEY;
  delete cliEnv.STRIPE_API_KEY;
  const eventList = managedPayments
    ? "checkout.session.completed,customer.subscription.created,customer.subscription.deleted"
    : "checkout.session.expired,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted";
  const child = spawnQuiet(cliPath, ["listen", "--events", eventList,
    "--forward-to", `http://127.0.0.1:${port}/v1/stripe/webhook`], { env: cliEnv });
  try {
    const secret = await waitForReady(child, (line) => /webhook signing secret is (whsec_[A-Za-z0-9_]+)/u.exec(line)?.[1],
      60_000, "STRIPE_WEBHOOK_LISTENER_NOT_READY");
    return { child, secret };
  } catch (error) {
    await stopChild(child);
    throw error;
  }
}

async function startService(port, { databaseUrl, tenantsPath, webhookSecret, key, priceId, managedPayments = false }) {
  const serviceEnv = { ...process.env, PORT: String(port), DATABASE_URL: databaseUrl, BESA_TENANTS_PATH: tenantsPath,
    STRIPE_SECRET_KEY: key, STRIPE_WEBHOOK_SECRET: webhookSecret, BESA_BILLING_RETURN_ORIGIN: "https://example.test",
    STRIPE_PRICE_BUSINESS: priceId, STRIPE_MANAGED_PAYMENTS_ENABLED: managedPayments ? "1" : "0" };
  for (const name of ["BESA_OIDC_ISSUER", "BESA_OIDC_CLIENT_ID", "BESA_OIDC_CLIENT_SECRET", "BESA_OIDC_REDIRECT_URI", "BESA_PUBLIC_ORIGIN"]) {
    delete serviceEnv[name];
  }
  const child = spawnQuiet(process.execPath, [path.join(VERIFIER_ROOT, "src/server.mjs")],
    { cwd: VERIFIER_ROOT, env: serviceEnv });
  try {
    await waitUntil(async () => {
      const response = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(1_000) });
      return response.ok;
    }, { timeoutMs: 20_000, failureCode: "VERIFIER_SERVICE_NOT_READY" });
    return child;
  } catch (error) {
    await stopChild(child);
    throw error;
  }
}

export function dockerCleanup(name, runId, execute = runBounded) {
  try {
    const nameMatch = /^besa-stripe-qual-(\d+)-[a-f0-9]{10}$/u.exec(name);
    if (!nameMatch || nameMatch[1] !== String(process.pid) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(runId ?? "")) return false;
    const ids = execute("docker", ["ps", "--all", "--quiet", "--filter", `name=^/${name}$`], { timeout: 10_000 });
    if (!ids) return true;
    const listedIds = ids.split(/\s+/u).filter(Boolean);
    if (listedIds.some((id) => !/^[a-f0-9]{12,64}$/iu.test(id))) return false;
    const format = '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.dorigjo.besa.purpose"}}|' +
      '{{index .Config.Labels "com.dorigjo.besa.owner-pid"}}|{{index .Config.Labels "com.dorigjo.besa.run-id"}}';
    for (const listedId of listedIds) {
      const details = execute("docker", ["inspect", listedId, "--format", format], { timeout: 10_000 });
      const [canonicalId, inspectedName, purpose, ownerPid, inspectedRunId, ...extra] = details.split("|");
      if (extra.length !== 0 || !/^[a-f0-9]{64}$/iu.test(canonicalId ?? "") ||
          !canonicalId.startsWith(listedId) || inspectedName !== `/${name}` ||
          purpose !== "stripe-sandbox-qualification" || ownerPid !== String(process.pid) || inspectedRunId !== runId) return false;
      execute("docker", ["rm", "--force", "--volumes", canonicalId], { timeout: 20_000 });
    }
    return true;
  }
  catch { return false; }
}

export async function cleanupStaleQualificationCustomers(stripe) {
  const cutoff = Math.floor(Date.now() / 1000) - 60 * 60;
  let startingAfter;
  let inspected = 0;
  let deleted = 0;
  for (let pageIndex = 0; pageIndex < 10; pageIndex++) {
    const page = await stripe.customers.list({ limit: 100, ...(startingAfter ? { starting_after: startingAfter } : {}) });
    if (!Array.isArray(page?.data) || page.data.length > 100 || typeof page.has_more !== "boolean") {
      throw Object.assign(new Error("STRIPE_CUSTOMER_LIST_RESPONSE_INVALID"), { qualificationCode: "STRIPE_CUSTOMER_LIST_RESPONSE_INVALID" });
    }
    for (const customer of page.data) {
      inspected++;
      const runId = customer?.metadata?.besa_sandbox_qualification;
      if (customer?.livemode !== false || customer?.name !== "BESA sandbox qualification (not a customer)" ||
          customer?.metadata?.not_for_sale !== "true" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(runId ?? "") ||
          !Number.isSafeInteger(customer.created) || customer.created > cutoff) continue;

      const tenantId = `besaSandbox${runId.replaceAll("-", "")}`;
      const subscriptions = await stripe.subscriptions.list({ customer: customer.id, status: "all", limit: 100 });
      if (!Array.isArray(subscriptions?.data) || subscriptions.data.length > 100) {
        throw Object.assign(new Error("STALE_SUBSCRIPTION_LIST_INVALID"), { qualificationCode: "STALE_SUBSCRIPTION_LIST_INVALID" });
      }
      for (const subscription of subscriptions.data) {
        if (subscription?.metadata?.besa_sandbox_qualification !== runId || subscription?.metadata?.tenant_id !== tenantId) continue;
        if (subscription.status !== "canceled" && subscription.status !== "incomplete_expired") {
          const canceled = await stripe.subscriptions.cancel(subscription.id);
          if (canceled?.livemode !== false || canceled?.status !== "canceled") {
            throw Object.assign(new Error("STALE_SUBSCRIPTION_CLEANUP_UNCONFIRMED"), { qualificationCode: "STALE_SUBSCRIPTION_CLEANUP_UNCONFIRMED" });
          }
        }
      }

      const sessions = await stripe.checkout.sessions.list({ customer: customer.id, limit: 100 });
      if (!Array.isArray(sessions?.data) || sessions.data.length > 100) {
        throw Object.assign(new Error("STALE_CHECKOUT_LIST_INVALID"), { qualificationCode: "STALE_CHECKOUT_LIST_INVALID" });
      }
      for (const session of sessions.data) {
        if (session?.metadata?.tenant_id === tenantId && session.status === "open") {
          const expired = await stripe.checkout.sessions.expire(session.id);
          if (expired?.livemode !== false || expired?.status !== "expired") {
            throw Object.assign(new Error("STALE_CHECKOUT_CLEANUP_UNCONFIRMED"), { qualificationCode: "STALE_CHECKOUT_CLEANUP_UNCONFIRMED" });
          }
        }
      }
      const removed = await stripe.customers.del(customer.id);
      if (removed?.deleted !== true) {
        throw Object.assign(new Error("STALE_CUSTOMER_CLEANUP_UNCONFIRMED"), { qualificationCode: "STALE_CUSTOMER_CLEANUP_UNCONFIRMED" });
      }
      deleted++;
    }
    if (!page.has_more) break;
    const next = page.data.at(-1)?.id;
    if (typeof next !== "string" || next === startingAfter) {
      throw Object.assign(new Error("STRIPE_CUSTOMER_LIST_CURSOR_INVALID"), { qualificationCode: "STRIPE_CUSTOMER_LIST_CURSOR_INVALID" });
    }
    startingAfter = next;
    if (pageIndex === 9) {
      throw Object.assign(new Error("STRIPE_CUSTOMER_SCAN_BOUND_REACHED"), { qualificationCode: "STRIPE_CUSTOMER_SCAN_BOUND_REACHED" });
    }
  }

  let clocksInspected = 0;
  let clocksDeleted = 0;
  startingAfter = undefined;
  for (let pageIndex = 0; pageIndex < 10; pageIndex++) {
    const page = await stripe.testHelpers.testClocks.list({ limit: 100, ...(startingAfter ? { starting_after: startingAfter } : {}) });
    if (!Array.isArray(page?.data) || page.data.length > 100 || typeof page.has_more !== "boolean") {
      throw Object.assign(new Error("STALE_TEST_CLOCK_LIST_INVALID"), { qualificationCode: "STALE_TEST_CLOCK_LIST_INVALID" });
    }
    for (const clock of page.data) {
      clocksInspected++;
      const match = /^BESA Managed Payments qualification ([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/iu.exec(clock?.name ?? "");
      if (!match || clock?.livemode !== false || !Number.isSafeInteger(clock.created) || clock.created > cutoff) continue;
      if (clock.status !== "ready") {
        throw Object.assign(new Error("STALE_TEST_CLOCK_NOT_READY"), { qualificationCode: "STALE_TEST_CLOCK_NOT_READY" });
      }
      const attached = await stripe.customers.list({ test_clock: clock.id, limit: 100 });
      if (!Array.isArray(attached?.data) || attached.data.length > 100 || typeof attached.has_more !== "boolean" || attached.has_more) {
        throw Object.assign(new Error("STALE_TEST_CLOCK_CUSTOMER_SCAN_INCOMPLETE"), {
          qualificationCode: "STALE_TEST_CLOCK_CUSTOMER_SCAN_INCOMPLETE",
        });
      }
      const runId = match[1];
      const tenantId = `besaSandbox${runId.replaceAll("-", "")}`;
      if (attached.data.some((customer) => customer?.livemode !== false ||
          customer?.name !== "BESA sandbox qualification (not a customer)" ||
          customer?.metadata?.besa_sandbox_qualification !== runId || customer?.metadata?.not_for_sale !== "true" ||
          stripeObjectId(customer?.test_clock) !== clock.id || !Number.isSafeInteger(customer.created) ||
          customer.created > cutoff)) {
        throw Object.assign(new Error("STALE_TEST_CLOCK_CUSTOMER_BINDING_MISMATCH"), {
          qualificationCode: "STALE_TEST_CLOCK_CUSTOMER_BINDING_MISMATCH",
        });
      }
      if (attached.data.length !== 0) {
        const subscriptions = await stripe.subscriptions.list({ customer: attached.data[0].id, status: "all", limit: 100 });
        if (!Array.isArray(subscriptions?.data) || subscriptions.data.length > 100 ||
            typeof subscriptions.has_more !== "boolean" || subscriptions.has_more ||
            subscriptions.data.some((subscription) => subscription?.metadata?.besa_sandbox_qualification !== runId ||
              subscription?.metadata?.tenant_id !== tenantId)) {
          throw Object.assign(new Error("STALE_TEST_CLOCK_SUBSCRIPTION_BINDING_MISMATCH"), {
            qualificationCode: "STALE_TEST_CLOCK_SUBSCRIPTION_BINDING_MISMATCH",
          });
        }
        for (const subscription of subscriptions.data) {
          if (subscription.status !== "canceled" && subscription.status !== "incomplete_expired") {
            const canceled = await stripe.subscriptions.cancel(subscription.id);
            if (canceled?.livemode !== false || canceled?.status !== "canceled") {
              throw Object.assign(new Error("STALE_TEST_CLOCK_SUBSCRIPTION_CLEANUP_UNCONFIRMED"), {
                qualificationCode: "STALE_TEST_CLOCK_SUBSCRIPTION_CLEANUP_UNCONFIRMED",
              });
            }
          }
        }
        const removed = await stripe.customers.del(attached.data[0].id);
        if (removed?.deleted !== true) {
          throw Object.assign(new Error("STALE_TEST_CLOCK_CUSTOMER_CLEANUP_UNCONFIRMED"), {
            qualificationCode: "STALE_TEST_CLOCK_CUSTOMER_CLEANUP_UNCONFIRMED",
          });
        }
      }
      const removedClock = await stripe.testHelpers.testClocks.del(clock.id);
      if (removedClock?.deleted !== true || removedClock.id !== clock.id) {
        throw Object.assign(new Error("STALE_TEST_CLOCK_CLEANUP_UNCONFIRMED"), {
          qualificationCode: "STALE_TEST_CLOCK_CLEANUP_UNCONFIRMED",
        });
      }
      clocksDeleted++;
    }
    if (!page.has_more) break;
    const next = page.data.at(-1)?.id;
    if (typeof next !== "string" || next === startingAfter) {
      throw Object.assign(new Error("STALE_TEST_CLOCK_CURSOR_INVALID"), { qualificationCode: "STALE_TEST_CLOCK_CURSOR_INVALID" });
    }
    startingAfter = next;
    if (pageIndex === 9) {
      throw Object.assign(new Error("STALE_TEST_CLOCK_SCAN_BOUND_REACHED"), { qualificationCode: "STALE_TEST_CLOCK_SCAN_BOUND_REACHED" });
    }
  }
  return { inspected, deleted, clocksInspected, clocksDeleted };
}

export async function runStripeSandboxQualification({ stripeCliPath = process.env.BESA_STRIPE_CLI_EXE,
  key = process.env.STRIPE_SECRET_KEY, managedPayments = false } = {}) {
  if (!isStripeSandboxKey(key)) throw Object.assign(new Error("TEST_KEY_NOT_ACCEPTED"), { qualificationCode: "TEST_KEY_NOT_ACCEPTED" });
  if (typeof managedPayments !== "boolean") throw Object.assign(new Error("QUALIFICATION_MODE_INVALID"), { qualificationCode: "QUALIFICATION_MODE_INVALID" });
  const stripe = new Stripe(key, { maxNetworkRetries: 0, timeout: 20_000 });
  const runStartedAt = Math.floor(Date.now() / 1000) - 2;
  const runId = randomUUID();
  const tenantId = `besaSandbox${runId.replaceAll("-", "")}`;
  let account; let product; let meter; let meteredPrice;
  account = await runStep("stripe-account-api-read", async () => {
    try { return await stripe.accounts.retrieveCurrent(); }
    catch (error) { throw Object.assign(new Error("STRIPE_ACCOUNT_READ_FAILED"), { qualificationCode: "STRIPE_ACCOUNT_READ_FAILED", statusCode: error?.statusCode }); }
  });
  product = await runStep("qualification-product-read", async () => {
    try { return await stripe.products.retrieve(STRIPE_QUALIFICATION_FIXTURES.productId); }
    catch (error) { throw Object.assign(new Error("STRIPE_PRODUCT_READ_FAILED"), { qualificationCode: "STRIPE_PRODUCT_READ_FAILED", statusCode: error?.statusCode }); }
  });
  meter = await runStep("qualification-meter-read", async () => {
    try { return await stripe.billing.meters.retrieve(STRIPE_QUALIFICATION_FIXTURES.meterId); }
    catch (error) { throw Object.assign(new Error("STRIPE_METER_READ_FAILED"), { qualificationCode: "STRIPE_METER_READ_FAILED", statusCode: error?.statusCode }); }
  });
  meteredPrice = await runStep("qualification-metered-price-read", async () => {
    try { return await stripe.prices.retrieve(STRIPE_QUALIFICATION_FIXTURES.meteredPriceId); }
    catch (error) { throw Object.assign(new Error("STRIPE_METERED_PRICE_READ_FAILED"), { qualificationCode: "STRIPE_METERED_PRICE_READ_FAILED", statusCode: error?.statusCode }); }
  });
  await runStep("sandbox-account-and-fixture-binding", async () => {
    if (!verifyPinnedSandboxObjects({ account, product, meter, meteredPrice })) {
      throw Object.assign(new Error("SANDBOX_ACCOUNT_OR_FIXTURE_MISMATCH"), { qualificationCode: "SANDBOX_ACCOUNT_OR_FIXTURE_MISMATCH" });
    }
  });

  await runStep("cleanup-prior-run-test-artifacts", async () => cleanupStaleQualificationCustomers(stripe));

  const managedFixtures = managedPayments
    ? await runStep("managed-payments-product-and-price", async () => ensureManagedPaymentsFixtures(stripe))
    : undefined;
  const checkoutProduct = managedFixtures?.product ?? product;
  const checkoutPrice = await runStep("checkout-test-price", async () => {
    try {
      const pricePage = managedFixtures ? undefined : await stripe.prices.list({ product: checkoutProduct.id, active: true, limit: 100 });
      let price = managedFixtures?.price ?? pricePage.data.find((entry) => entry.metadata?.besa_sandbox_qualification === "checkout" &&
        entry.currency === "eur" && entry.unit_amount === 1 && entry.recurring?.interval === "month" && !entry.recurring.meter);
      if (!managedFixtures && !price) {
        price = await stripe.prices.create({ product: checkoutProduct.id, currency: "eur", unit_amount: 1,
          recurring: { interval: "month" }, metadata: { besa_sandbox_qualification: "checkout", not_for_sale: "true" } },
        { idempotencyKey: "besa-sandbox-qualification-checkout-price-v1" });
      }
      const expectedAmount = managedFixtures ? 100 : 1;
      if (price.livemode !== false || price.active !== true || price.product !== checkoutProduct.id ||
          price.currency !== "eur" || price.unit_amount !== expectedAmount || price.recurring?.interval !== "month" || price.recurring?.meter) {
        throw Object.assign(new Error("CHECKOUT_PRICE_NOT_SANDBOX"), { qualificationCode: "CHECKOUT_PRICE_NOT_SANDBOX" });
      }
      return price;
    } catch (error) {
      if (error?.qualificationCode) throw error;
      throw Object.assign(new Error("CHECKOUT_TEST_PRICE_SETUP_FAILED"), {
        qualificationCode: "CHECKOUT_TEST_PRICE_SETUP_FAILED", statusCode: error?.statusCode,
      });
    }
  });

  const apiKey = randomBytes(32).toString("base64url");
  let testClock;
  if (managedPayments) {
    testClock = await runStep("managed-payments-test-clock-create", async () => {
      const created = await stripe.testHelpers.testClocks.create({ frozen_time: Math.floor(Date.now() / 1000) - 30,
        name: `BESA Managed Payments qualification ${runId}` },
      { idempotencyKey: `besa-managed-payments-test-clock-${runId}` });
      if (created.livemode !== false || created.status !== "ready") {
        throw Object.assign(new Error("TEST_CLOCK_BINDING_INVALID"), { qualificationCode: "TEST_CLOCK_BINDING_INVALID" });
      }
      return created;
    });
  }
  let customer;
  try {
    customer = await runStep("test-customer-create", async () => {
      try {
        return await stripe.customers.create({ name: "BESA sandbox qualification (not a customer)",
          ...(managedPayments ? { email: "besa-managed-payments-qualification@example.com",
            address: { line1: "Teststrasse 1", city: "Berlin", postal_code: "10115", country: "DE" } } : {}),
          metadata: { besa_sandbox_qualification: runId, not_for_sale: "true" }, ...(testClock ? { test_clock: testClock.id } : {}) },
        { idempotencyKey: `besa-sandbox-qualification-customer-${runId}` });
      } catch (error) {
        throw Object.assign(new Error("TEST_CUSTOMER_CREATE_FAILED"), {
          qualificationCode: "TEST_CUSTOMER_CREATE_FAILED", statusCode: error?.statusCode,
        });
      }
    });
  } catch (error) {
    if (testClock) await stripe.testHelpers.testClocks.del(testClock.id).catch(() => undefined);
    throw error;
  }
  if (customer.livemode !== false) throw Object.assign(new Error("CUSTOMER_NOT_SANDBOX"), { qualificationCode: "CUSTOMER_NOT_SANDBOX" });

  let tempRoot;
  try {
    tempRoot = await mkdtemp(path.join(tmpdir(), `besa-stripe-qualification-${process.pid}-`));
  } catch (error) {
    await cleanupManagedSetup(stripe, { customer, testClock });
    throw Object.assign(new Error("TEMP_DIRECTORY_CREATE_FAILED"), { qualificationCode: "TEMP_DIRECTORY_CREATE_FAILED", cause: error });
  }
  const normalizedTemp = path.resolve(tempRoot);
  if (!normalizedTemp.toLowerCase().startsWith(path.resolve(tmpdir()).toLowerCase() + path.sep)) {
    await rm(normalizedTemp, { recursive: true, force: true }).catch(() => undefined);
    await cleanupManagedSetup(stripe, { customer, testClock });
    throw Object.assign(new Error("TEMP_PATH_INVALID"), { qualificationCode: "TEMP_PATH_INVALID" });
  }
  const containerName = `besa-stripe-qual-${process.pid}-${randomBytes(5).toString("hex")}`;
  let pool; let listener; let forwarder; let service; let subscription; let subscriptionCancelled = false; let sessionId;
  let initialInvoice;
  let containerCreateAttempted = false; let cleanupOk = true;
  let completed = false;
  let qualificationError;
  let qualificationResult;
  try {
    await runStep("postgres-image-pull", async () => runBounded("docker", ["pull", "--quiet", POSTGRES_IMAGE], { timeout: 180_000 }));
    const dbPassword = randomBytes(24).toString("base64url");
    const dockerEnv = { ...process.env, POSTGRES_PASSWORD: dbPassword };
    containerCreateAttempted = true;
    const containerId = await runStep("postgres-container-start", async () => runBounded("docker", ["run", "--detach", "--rm", "--name", containerName,
      "--label", "com.dorigjo.besa.purpose=stripe-sandbox-qualification",
      "--label", `com.dorigjo.besa.owner-pid=${process.pid}`,
      "--label", `com.dorigjo.besa.run-id=${runId}`,
      "--env", "POSTGRES_USER=besa",
      "--env", "POSTGRES_PASSWORD", "--env", "POSTGRES_DB=besa_commercial", "--publish", "127.0.0.1::5432",
      "--pull=never", POSTGRES_IMAGE], { timeout: 30_000, env: dockerEnv }));
    if (!/^[a-f0-9]{64}$/u.test(containerId)) throw Object.assign(new Error("POSTGRES_CONTAINER_CREATE_FAILED"), { qualificationCode: "POSTGRES_CONTAINER_CREATE_FAILED" });
    const portText = await runStep("postgres-container-port-binding", async () => runBounded("docker", ["port", containerName, "5432/tcp"], { timeout: 10_000 }));
    const dbPort = Number(portText.split(":").at(-1));
    if (!Number.isInteger(dbPort) || dbPort < 1 || dbPort > 65_535) throw Object.assign(new Error("POSTGRES_PORT_INVALID"), { qualificationCode: "POSTGRES_PORT_INVALID" });
    const databaseUrl = `postgres://besa:${dbPassword}@127.0.0.1:${dbPort}/besa_commercial`;
    pool = new Pool({ connectionString: databaseUrl, max: 10, connectionTimeoutMillis: 1_000, statement_timeout: 5_000 });
    await runStep("postgres-connect-and-schema", async () => {
      await waitUntil(async () => { await pool.query("SELECT 1"); return true; },
        { timeoutMs: 30_000, failureCode: "POSTGRES_NOT_READY" });
      await pool.query(COMMERCIAL_SCHEMA_SQL);
    });
    const tenantsPath = await runStep("tenant-test-fixture-provisioning", async () => {
      await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit,stripe_customer_id,stripe_meter_event_name) VALUES ($1,'canceled',1000,$2,$3)",
        [tenantId, customer.id, meter.event_name]);
      const tenantConfig = JSON.parse(await readFile(FIXTURES_PATH, "utf8"));
      tenantConfig[0].id = tenantId;
      tenantConfig[0].apiKeySha256 = tenantApiKeyHash(apiKey);
      tenantConfig[0].monthlyLimit = 1000;
      const tenantsFile = path.join(normalizedTemp, "tenants.json");
      await writeFile(tenantsFile, JSON.stringify(tenantConfig), { flag: "wx", mode: 0o600 });
      return tenantsFile;
    });

    const servicePort = await availablePort();
    const requiredEventTypes = managedPayments ? MANAGED_PAYMENTS_WEBHOOK_EVENTS : REQUIRED_SANDBOX_WEBHOOK_EVENTS;
    forwarder = await runStep("stripe-webhook-forwarder-start", async () => startWebhookForwarder(servicePort,
      { allowedTypes: requiredEventTypes }));
    listener = await runStep("stripe-cli-webhook-listener", async () => startStripeListener(stripeCliPath, forwarder.port,
      { managedPayments }));
    service = await runStep("commercial-verifier-service-start", async () => startService(servicePort, { databaseUrl, tenantsPath,
      webhookSecret: listener.secret, key, priceId: checkoutPrice.id, managedPayments }));

    const checkoutBody = await runStep("checkout-session-create", async () => {
      let response;
      try {
        response = await fetch(`http://127.0.0.1:${servicePort}/v1/billing/checkout`, {
          method: "POST", headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json",
            "idempotency-key": `sandbox-checkout-${runId}` }, body: JSON.stringify({ plan: "business" }),
          signal: AbortSignal.timeout(25_000),
        });
      } catch {
        throw Object.assign(new Error("CHECKOUT_SERVICE_REQUEST_FAILED"), { qualificationCode: "CHECKOUT_SERVICE_REQUEST_FAILED" });
      }
      let body;
      try { body = await response.json(); }
      catch { throw Object.assign(new Error("CHECKOUT_RESPONSE_INVALID"), {
        qualificationCode: "CHECKOUT_RESPONSE_INVALID", statusCode: response.status, source: "besa-service",
      }); }
      if (response.status !== 200 || body.reasonCode !== "CHECKOUT_CREATED" || typeof body.url !== "string") {
        const provider = safeStripeProviderDetails(body.provider);
        throw Object.assign(new Error("CHECKOUT_SESSION_CREATION_FAILED"), {
          qualificationCode: typeof body.reasonCode === "string" && /^[A-Z0-9_]{1,64}$/.test(body.reasonCode)
            ? body.reasonCode : "CHECKOUT_SESSION_CREATION_FAILED",
          statusCode: response.status,
          ...(provider ? { provider } : {}),
          source: "besa-service",
        });
      }
      return body;
    });
    sessionId = await runStep("checkout-attempt-binding-read", async () => {
      const attempt = (await pool.query("SELECT stripe_session_id FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1", [tenantId])).rows[0];
      return attempt?.stripe_session_id;
    });
    const session = await runStep("checkout-session-binding-read", async () => {
      if (!/^cs_test_[A-Za-z0-9]+$/u.test(sessionId ?? "")) {
        throw Object.assign(new Error("CHECKOUT_SESSION_NOT_RECORDED"), { qualificationCode: "CHECKOUT_SESSION_NOT_RECORDED" });
      }
      let value;
      try { value = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["line_items"] }); }
      catch (error) { throw Object.assign(new Error("CHECKOUT_SESSION_READ_FAILED"), { qualificationCode: "CHECKOUT_SESSION_READ_FAILED", statusCode: error?.statusCode }); }
      if (value.livemode !== false || value.mode !== "subscription" || value.customer !== customer.id ||
          value.line_items?.data?.[0]?.price?.id !== checkoutPrice.id ||
          (managedPayments && value.managed_payments?.enabled !== true)) {
        throw Object.assign(new Error("CHECKOUT_SESSION_BINDING_MISMATCH"), { qualificationCode: "CHECKOUT_SESSION_BINDING_MISMATCH" });
      }
      return value;
    });
    if (managedPayments) {
      await runStep("managed-payments-checkout-open", async () => openCheckoutInDefaultBrowser(checkoutBody.url));
      progress("managed-payments-checkout-ready", "WAITING_FOR_TEST_PAYMENT", { browserOpened: true });
      await runStep("managed-payments-hosted-test-payment", async () => waitUntil(async () => {
        const current = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["invoice"] });
        return current.status === "complete" && current.payment_status === "paid";
      }, { timeoutMs: 10 * 60_000, intervalMs: 2_000, failureCode: "MANAGED_PAYMENTS_TEST_PAYMENT_NOT_COMPLETED" }));
      const paidSession = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["invoice"] });
      if (paidSession.livemode !== false || paidSession.status !== "complete" || paidSession.payment_status !== "paid" ||
          paidSession.managed_payments?.enabled !== true || stripeObjectId(paidSession.subscription) === undefined) {
        throw Object.assign(new Error("MANAGED_PAYMENTS_PAYMENT_BINDING_INVALID"), { qualificationCode: "MANAGED_PAYMENTS_PAYMENT_BINDING_INVALID" });
      }
      subscription = await runStep("managed-payments-subscription-read", async () =>
        stripe.subscriptions.retrieve(stripeObjectId(paidSession.subscription)));
      if (subscription.livemode !== false || subscription.status !== "active" || subscription.customer !== customer.id) {
        throw Object.assign(new Error("MANAGED_PAYMENTS_SUBSCRIPTION_NOT_ACTIVE"), { qualificationCode: "MANAGED_PAYMENTS_SUBSCRIPTION_NOT_ACTIVE" });
      }
      initialInvoice = typeof paidSession.invoice === "object" ? paidSession.invoice :
        await stripe.invoices.retrieve(paidSession.invoice);
      if (initialInvoice.livemode !== false || initialInvoice.status !== "paid" ||
          stripeObjectId(initialInvoice.parent?.subscription_details?.subscription) !== subscription.id ||
          stripeObjectId(paidSession.invoice) !== initialInvoice.id ||
          stripeObjectId(initialInvoice.customer) !== customer.id ||
          !Number.isSafeInteger(paidSession.amount_total) ||
          paidSession.amount_total <= 0 ||
          initialInvoice.currency !== paidSession.currency ||
          initialInvoice.total !== paidSession.amount_total ||
          initialInvoice.amount_paid !== paidSession.amount_total ||
          initialInvoice.amount_remaining !== 0) {
        throw Object.assign(new Error("MANAGED_PAYMENTS_INITIAL_INVOICE_NOT_PAID"), { qualificationCode: "MANAGED_PAYMENTS_INITIAL_INVOICE_NOT_PAID" });
      }
    } else {
      await runStep("checkout-expiry-webhook", async () => {
        await stripe.checkout.sessions.expire(sessionId);
        await waitUntil(async () => (await pool.query("SELECT attempt_state FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1", [tenantId])).rows[0]?.attempt_state === "expired",
          { timeoutMs: 30_000, failureCode: "CHECKOUT_EXPIRY_WEBHOOK_NOT_APPLIED" });
      });

      subscription = await runStep("trial-subscription-create", async () => stripe.subscriptions.create({ customer: customer.id,
        items: [{ price: checkoutPrice.id }, { price: meteredPrice.id }],
        trial_end: Math.floor(Date.now() / 1000) + (365 * 24 * 60 * 60),
        metadata: { tenant_id: tenantId, besa_sandbox_qualification: runId } },
      { idempotencyKey: `besa-sandbox-qualification-subscription-${runId}` }));
      await runStep("trial-subscription-sandbox-binding", async () => {
        if (subscription.livemode !== false || subscription.status !== "trialing" ||
            subscription.trial_end < Math.floor(Date.now() / 1000) + (364 * 24 * 60 * 60)) {
          throw Object.assign(new Error("TRIAL_SUBSCRIPTION_NOT_SANDBOX"), { qualificationCode: "TRIAL_SUBSCRIPTION_NOT_SANDBOX" });
        }
      });
    }
    await runStep("subscription-webhook-entitlement", async () => waitUntil(async () => {
      const row = (await pool.query("SELECT t.entitlement_status,s.status FROM public.besa_commercial_tenants t JOIN public.besa_stripe_subscriptions s USING (tenant_id) WHERE t.tenant_id=$1 AND s.stripe_subscription_id=$2",
        [tenantId, subscription.id])).rows[0];
      return row?.entitlement_status === "active" && row.status === "active";
    }, { timeoutMs: 30_000, failureCode: "SUBSCRIPTION_WEBHOOK_NOT_APPLIED" }));

    let managedUsagePrice;
    let renewalInvoice;
    let refund;
    if (managedPayments) {
      managedUsagePrice = await runStep("managed-metered-price-create", async () => {
        const page = await stripe.prices.list({ product: checkoutProduct.id, active: true, limit: 100 });
        let price = page.data.find((entry) => entry.metadata?.besa_sandbox_qualification === "managed_payments_metered_price");
        if (!price) price = await stripe.prices.create({ product: checkoutProduct.id, currency: "eur", unit_amount: 1,
          tax_behavior: "exclusive", recurring: { interval: "month", usage_type: "metered", meter: meter.id },
          metadata: { besa_sandbox_qualification: "managed_payments_metered_price", not_for_sale: "true" } },
        { idempotencyKey: "besa-managed-payments-qualification-metered-price-v2" });
        if (price.livemode !== false || price.product !== checkoutProduct.id || price.currency !== "eur" ||
            price.recurring?.meter !== meter.id || price.metadata?.not_for_sale !== "true") {
          throw Object.assign(new Error("MANAGED_METERED_PRICE_BINDING_INVALID"), { qualificationCode: "MANAGED_METERED_PRICE_BINDING_INVALID" });
        }
        return price;
      });
      await runStep("managed-metered-subscription-item-add", async () => {
        const item = await stripe.subscriptionItems.create({ subscription: subscription.id, price: managedUsagePrice.id },
          { idempotencyKey: `besa-managed-payments-metered-item-${runId}` });
        if (subscription.livemode !== false || managedUsagePrice.livemode !== false || item.price?.livemode !== false || item.object !== "subscription_item" || item.subscription !== subscription.id || item.price?.id !== managedUsagePrice.id) {
          throw Object.assign(new Error("MANAGED_METERED_SUBSCRIPTION_ITEM_INVALID"), { qualificationCode: "MANAGED_METERED_SUBSCRIPTION_ITEM_INVALID" });
        }
        return item;
      });
    }

    const eventIdentifier = createHash("sha256").update(`besa-sandbox-meter:${runId}`, "utf8").digest("hex");
    await pool.query("INSERT INTO public.besa_stripe_meter_outbox (event_identifier,tenant_id,stripe_customer_id,event_name,occurred_at,status,next_attempt_at,created_at) VALUES ($1,$2,$3,$4,clock_timestamp(),'pending',clock_timestamp(),clock_timestamp())",
      [eventIdentifier, tenantId, customer.id, meter.event_name]);
    await runStep("meter-event-submission", async () => {
      const meterResult = await flushStripeMeterOutbox({ store: new PostgresCommercialStore(pool), stripe,
        secretKey: key, limit: 1 });
      const meterStatus = (await pool.query("SELECT status FROM public.besa_stripe_meter_outbox WHERE event_identifier=$1", [eventIdentifier])).rows[0]?.status;
      if (meterResult.sent !== 1 || meterStatus !== "sent") throw Object.assign(new Error("METER_EVENT_NOT_ACCEPTED"), { qualificationCode: "METER_EVENT_NOT_ACCEPTED" });
    });

    if (managedPayments) {
      await runStep("managed-subscription-renewal-advance", async () => {
        const target = testClock.frozen_time + 32 * 24 * 60 * 60;
        await stripe.testHelpers.testClocks.advance(testClock.id, { frozen_time: target });
        await waitUntil(async () => (await stripe.testHelpers.testClocks.retrieve(testClock.id)).status === "ready",
          { timeoutMs: 5 * 60_000, intervalMs: 2_000, failureCode: "TEST_CLOCK_ADVANCE_FAILED" });
      });
      renewalInvoice = await runStep("managed-metered-renewal-invoice", async () => {
        let found;
        await waitUntil(async () => {
          const invoices = await stripe.invoices.list({ customer: customer.id, limit: 100 });
          found = invoices.data.find((entry) => invoiceSubscriptionId(entry) === subscription.id &&
            entry.billing_reason === "subscription_cycle" && entry.status === "paid" && entry.livemode === false);
          return Boolean(found);
        }, { timeoutMs: 90_000, intervalMs: 2_000, failureCode: "MANAGED_RENEWAL_INVOICE_NOT_PAID" });
        const invoice = await stripe.invoices.retrieve(found.id, { expand: ["lines.data.price"] });
        if (!invoice.lines?.data?.some((line) => stripeObjectId(line.price) === managedUsagePrice.id && line.amount > 0)) {
          throw Object.assign(new Error("MANAGED_RENEWAL_USAGE_LINE_MISSING"), { qualificationCode: "MANAGED_RENEWAL_USAGE_LINE_MISSING" });
        }
        return invoice;
      });
      await runStep("managed-refund-create-and-verify", async () => {
        const charges = await stripe.charges.list({ customer: customer.id, limit: 100 });
        const charge = charges.data.find((entry) => entry.invoice === renewalInvoice.id && entry.paid && !entry.refunded &&
          entry.livemode === false && typeof entry.payment_intent === "string");
        if (!charge) throw Object.assign(new Error("MANAGED_RENEWAL_CHARGE_NOT_FOUND"), { qualificationCode: "MANAGED_RENEWAL_CHARGE_NOT_FOUND" });
        refund = await stripe.refunds.create({ payment_intent: charge.payment_intent },
          { idempotencyKey: `besa-managed-payments-refund-${runId}` });
        if (refund.livemode !== false || refund.status !== "succeeded" || refund.payment_intent !== charge.payment_intent) {
          throw Object.assign(new Error("MANAGED_REFUND_NOT_CONFIRMED"), { qualificationCode: "MANAGED_REFUND_NOT_CONFIRMED" });
        }
      });
      await runStep("refund-does-not-bypass-subscription-policy", async () => {
        const row = (await pool.query("SELECT entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id=$1", [tenantId])).rows[0];
        if (row?.entitlement_status !== "active") {
          throw Object.assign(new Error("REFUND_ENTITLEMENT_STATE_UNEXPECTED"), { qualificationCode: "REFUND_ENTITLEMENT_STATE_UNEXPECTED" });
        }
      });
    }

    const cancelled = await runStep(managedPayments ? "managed-subscription-cancel" : "trial-subscription-cancel",
      async () => stripe.subscriptions.cancel(subscription.id));
    await runStep("trial-cancellation-sandbox-binding", async () => {
      if (cancelled.livemode !== false || cancelled.status !== "canceled") {
        throw Object.assign(new Error("SUBSCRIPTION_CANCELLATION_NOT_CONFIRMED"), { qualificationCode: "SUBSCRIPTION_CANCELLATION_NOT_CONFIRMED" });
      }
    });
    subscriptionCancelled = true;
    await runStep("cancellation-webhook-entitlement", async () => waitUntil(async () => {
      const row = (await pool.query("SELECT t.entitlement_status,s.status FROM public.besa_commercial_tenants t JOIN public.besa_stripe_subscriptions s USING (tenant_id) WHERE t.tenant_id=$1 AND s.stripe_subscription_id=$2",
        [tenantId, subscription.id])).rows[0];
      return row?.entitlement_status === "canceled" && row.status === "canceled";
    }, { timeoutMs: 30_000, failureCode: "CANCELLATION_WEBHOOK_NOT_APPLIED" }));

    if (!managedPayments) await runStep("no-paid-charge-assertion", async () => {
      let paidCharges;
      try { paidCharges = await stripe.charges.list({ customer: customer.id, limit: 10 }); }
      catch (error) { throw Object.assign(new Error("TEST_CHARGE_READ_FAILED"), { qualificationCode: "TEST_CHARGE_READ_FAILED", statusCode: error?.statusCode }); }
      if (paidCharges.data.some((charge) => charge.livemode !== false || charge.paid)) {
        throw Object.assign(new Error("UNEXPECTED_PAID_CHARGE"), { qualificationCode: "UNEXPECTED_PAID_CHARGE" });
      }
    });
    const eventCoverage = await runStep("webhook-event-coverage", async () => {
      let diagnostic;
      const deadline = Date.now() + 30_000;
      try {
        do {
          const [generatedEvents, persistedEvents] = await Promise.all([
            listQualificationEvents(stripe, { since: runStartedAt, customerId: customer.id, sessionId, subscriptionId: subscription.id,
              requiredEventTypes }),
            readPersistedQualificationEvents(pool, tenantId),
          ]);
          const checkoutAttemptState = (await pool.query("SELECT attempt_state FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1", [tenantId])).rows[0]?.attempt_state;
          diagnostic = summarizeWebhookCoverage({ generatedEvents, forwardedEvents: forwarder.events, persistedEvents,
            checkoutAttemptState, requiredEventTypes });
          if (diagnostic.complete) break;
          if (Date.now() >= deadline) {
            throw Object.assign(new Error("WEBHOOK_EVENT_COVERAGE_INCOMPLETE"), {
              qualificationCode: diagnostic.reasonCode ?? "WEBHOOK_EVENT_COVERAGE_INCOMPLETE",
            });
          }
          await new Promise((resolve) => setTimeout(resolve, 1_000));
        } while (Date.now() < deadline);
      } catch (error) {
        const reasonCode = error?.qualificationCode ?? diagnostic?.reasonCode ?? "WEBHOOK_EVENT_COVERAGE_INCOMPLETE";
        throw Object.assign(error, { qualificationCode: reasonCode, eventCoverage: diagnostic?.byType ?? [] });
      }
      return { eventCoverage: diagnostic.byType, coverage: diagnostic };
    });
    completed = true;
    qualificationResult = { format: "besa-stripe-sandbox-qualification-v1", status: "PASS", liveMode: false,
      accountVerified: true, checkoutCreatedAndExpired: !managedPayments,
      ...(managedPayments ? { managedPaymentsCheckoutPaid: true, initialInvoicePaid: true,
        testClockRenewalPaid: Boolean(renewalInvoice), meteredRenewalInvoiced: Boolean(renewalInvoice), refundSucceeded: refund?.status === "succeeded" } : {}),
      trialSubscriptionWebhook: !managedPayments,
      entitlementProvisionedAndRevoked: true, meterEventAccepted: true,
      paidCharges: managedPayments ? await countQualificationCharges(stripe, customer.id, runStartedAt) : 0,
      webhookEventsApplied: eventCoverage.coverage.byType.reduce((sum, entry) => sum + entry.persistedCount, 0),
      managedPayments: managedPayments ? "SANDBOX_PAID_CHECKOUT_TESTED" : "NOT_TESTED_DISABLED_BY_DEFAULT" };
  } catch (error) {
    qualificationError = error;
  } finally {
    cleanupOk = await cleanupStep("cleanup-test-subscriptions", async () => {
      if (!subscriptionCancelled) {
        const subscriptions = await stripe.subscriptions.list({ customer: customer.id, status: "all", limit: 100 });
        const candidates = subscriptions.data.filter((entry) =>
          (entry.id === subscription?.id || entry.metadata?.tenant_id === tenantId ||
            entry.metadata?.besa_sandbox_qualification === runId) && entry.status !== "canceled");
        for (const candidate of candidates) {
          const cancellation = await stripe.subscriptions.cancel(candidate.id);
          if (cancellation.status !== "canceled" || cancellation.livemode !== false) throw Object.assign(new Error("SUBSCRIPTION_CLEANUP_UNCONFIRMED"), { qualificationCode: "SUBSCRIPTION_CLEANUP_UNCONFIRMED" });
        }
      }
    }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-open-checkout-sessions", async () => {
      const sessions = await stripe.checkout.sessions.list({ customer: customer.id, limit: 100 });
      const openSessions = sessions.data.filter((entry) => entry.metadata?.tenant_id === tenantId && entry.status === "open");
      for (const entry of openSessions) await stripe.checkout.sessions.expire(entry.id);
    }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-bound-checkout-session", async () => {
      if (sessionId) {
        const current = await stripe.checkout.sessions.retrieve(sessionId);
        if (current.status === "open") await stripe.checkout.sessions.expire(sessionId);
        const verified = await stripe.checkout.sessions.retrieve(sessionId);
        if (verified.status === "open") throw Object.assign(new Error("CHECKOUT_CLEANUP_UNCONFIRMED"), { qualificationCode: "CHECKOUT_CLEANUP_UNCONFIRMED" });
      }
    }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-test-customer", async () => {
      const current = await stripe.customers.retrieve(customer.id);
      if (current?.deleted === true) return true;
      if (current?.livemode !== false || current?.metadata?.besa_sandbox_qualification !== runId ||
          current?.metadata?.not_for_sale !== "true") {
        throw Object.assign(new Error("TEST_CUSTOMER_CLEANUP_BINDING_MISMATCH"), {
          qualificationCode: "TEST_CUSTOMER_CLEANUP_BINDING_MISMATCH",
        });
      }
      const deleted = await stripe.customers.del(customer.id);
      if (deleted?.deleted !== true) {
        throw Object.assign(new Error("TEST_CUSTOMER_CLEANUP_UNCONFIRMED"), {
          qualificationCode: "TEST_CUSTOMER_CLEANUP_UNCONFIRMED",
        });
      }
      return true;
    }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-test-clock", async () => {
      if (!testClock) return true;
      await stripe.testHelpers.testClocks.del(testClock.id);
      return true;
    }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-stripe-cli-listener", async () => stopChild(listener?.child)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-webhook-forwarder", async () => stopWebhookForwarder(forwarder)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-verifier-service", async () => stopChild(service)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-client", async () => { if (pool) await pool.end(); }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-container", async () => !containerCreateAttempted || dockerCleanup(containerName, runId)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-temporary-files", async () => { await rm(normalizedTemp, { recursive: true, force: true }); }) && cleanupOk;
    progress("sandbox-cleanup", cleanupOk ? "PASS" : "FAIL", cleanupOk ? {} : { reasonCode: "CLEANUP_INCOMPLETE" });
    if (qualificationError) qualificationError.cleanupOk = cleanupOk;
  }
  const outcome = resolveQualificationOutcome({ error: qualificationError, completed, cleanupOk, result: qualificationResult });
  if (outcome.error) throw outcome.error;
  return outcome.result;
}

async function main() {
  try {
    if (process.argv.includes("--network-preflight")) {
      const network = await verifyStripeNetworkPath();
      process.stdout.write(`${JSON.stringify({ format: "besa-stripe-network-preflight-v1", status: "PASS", ...network })}\n`);
      return;
    }
    if (process.argv.includes("--preflight")) {
      const cliPath = process.env.BESA_STRIPE_CLI_EXE;
      const port = await availablePort();
      const listener = await runStep("stripe-cli-webhook-listener-preflight", async () => startStripeListener(cliPath, port));
      const cleanupOk = await stopChild(listener.child);
      if (!cleanupOk) throw Object.assign(new Error("STRIPE_CLI_LISTENER_CLEANUP_FAILED"), { qualificationCode: "STRIPE_CLI_LISTENER_CLEANUP_FAILED" });
      const result = { format: "besa-stripe-sandbox-preflight-v1", status: "PASS", cliListenerReady: true, cleanupConfirmed: true };
      process.stdout.write(`${JSON.stringify(result)}\n`);
      return;
    }
    const result = await runStripeSandboxQualification({ managedPayments: process.argv.includes("--managed-payments") });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch (error) {
    const code = typeof error?.qualificationCode === "string" ? error.qualificationCode :
      error?.provider?.reasonCode ?? "STRIPE_SANDBOX_QUALIFICATION_FAILED";
    const statusCode = Number.isInteger(error?.statusCode) ? error.statusCode : undefined;
    const provider = safeStripeProviderDetails(error?.provider) ??
      (error?.source !== "besa-service" && (statusCode === 401 || statusCode === 403 || statusCode === 429 || statusCode >= 500)
        ? sanitizedStripeFailure(error) : undefined);
    const format = process.argv.includes("--network-preflight") ? "besa-stripe-network-preflight-v1" :
      process.argv.includes("--preflight") ? "besa-stripe-sandbox-preflight-v1" : "besa-stripe-sandbox-qualification-v1";
    process.stdout.write(`${JSON.stringify({ format, status: "FAIL", reasonCode: code,
      ...(statusCode ? { httpStatus: statusCode, ...(error?.source === "besa-service" ? { statusSource: "besa-service" } : {}) } : {}),
      ...(STRIPE_NETWORK_FAILURES.has(error?.networkFailure) ? { networkFailure: error.networkFailure } : {}),
      ...(provider ? { provider } : {}), cleanupOk: error?.cleanupOk ?? null })}\n`);
    process.exitCode = 1;
  } finally {
    delete process.env.STRIPE_SECRET_KEY;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) await main();
