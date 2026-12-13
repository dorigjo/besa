import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createServer } from "node:net";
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

export function parseStripeCliEventLine(line, events = new Map()) {
  if (typeof line !== "string") return false;
  const received = /^\s*-->\s+([a-z][a-z0-9_.]+)\s+\[(evt_[A-Za-z0-9]+)\]/u.exec(line);
  if (received && REQUIRED_SANDBOX_WEBHOOK_EVENTS.includes(received[1])) {
    const record = events.get(received[2]) ?? { type: received[1], received: true };
    if (record.type === received[1]) events.set(received[2], record);
    return true;
  }
  const response = /^\s*<--\s+\[(\d{3})\]\s+POST\s+https?:\/\/127\.0\.0\.1(?::\d+)?\/v1\/stripe\/webhook.*?\[(evt_[A-Za-z0-9]+)\]/u.exec(line);
  if (!response) return false;
  const record = events.get(response[2]);
  if (!record) return false;
  record.httpStatus = Number(response[1]);
  return true;
}

export function summarizeWebhookCoverage({ generatedEvents, listenerEvents, persistedEvents, checkoutAttemptState }) {
  const generated = new Map();
  for (const entry of generatedEvents) generated.set(entry.type, (generated.get(entry.type) ?? 0) + 1);
  const received = new Map();
  for (const entry of listenerEvents.values()) {
    if (!entry.received) continue;
    const current = received.get(entry.type) ?? { received: 0, responses: [] };
    current.received++;
    if (Number.isInteger(entry.httpStatus)) current.responses.push(entry.httpStatus);
    received.set(entry.type, current);
  }
  const persisted = new Map();
  for (const row of persistedEvents) persisted.set(row.event_type, (persisted.get(row.event_type) ?? 0) + 1);
  const byType = REQUIRED_SANDBOX_WEBHOOK_EVENTS.map((type) => {
    const receivedState = received.get(type) ?? { received: 0, responses: [] };
    const isCheckoutExpiry = type === "checkout.session.expired";
    const generatedCount = generated.get(type) ?? 0;
    const processed = isCheckoutExpiry
      ? checkoutAttemptState === "expired"
      : (persisted.get(type) ?? 0) > 0;
    return {
      type,
      stripeGenerated: generatedCount > 0,
      generatedCount,
      cliReceived: receivedState.received,
      cliForwardedSuccessfully: receivedState.responses.some((status) => status >= 200 && status < 300),
      cliRejected: receivedState.responses.some((status) => status >= 400),
      persistedCount: isCheckoutExpiry ? (checkoutAttemptState === "expired" ? 1 : 0) : (persisted.get(type) ?? 0),
      processingRecord: isCheckoutExpiry ? "checkout_attempt_state" : "stripe_entitlement_event",
      signatureVerifiedByBesa: processed,
      processed,
    };
  });
  const missing = byType.filter((entry) => !entry.stripeGenerated || entry.cliReceived === 0 ||
    !entry.cliForwardedSuccessfully || !entry.processed);
  const reasonCode = missing.length === 0 ? undefined : missing.some((entry) => !entry.stripeGenerated)
    ? "STRIPE_EVENT_NOT_OBSERVED_AT_PROVIDER"
    : missing.some((entry) => entry.cliReceived === 0) ? "STRIPE_EVENT_NOT_FORWARDED"
      : missing.some((entry) => entry.cliRejected) ? "STRIPE_WEBHOOK_REJECTED"
        : "STRIPE_WEBHOOK_NOT_PERSISTED";
  return { complete: missing.length === 0, ...(reasonCode ? { reasonCode } : {}), byType };
}

async function listQualificationEvents(stripe, { since, customerId, sessionId, subscriptionId }) {
  const events = [];
  for (const type of REQUIRED_SANDBOX_WEBHOOK_EVENTS) {
    const page = await stripe.events.list({ type, created: { gte: since }, limit: 100 });
    if (!Array.isArray(page?.data) || page.data.length > 100) {
      throw Object.assign(new Error("STRIPE_EVENT_LIST_RESPONSE_INVALID"), { qualificationCode: "STRIPE_EVENT_LIST_RESPONSE_INVALID" });
    }
    for (const event of page.data) {
      const object = event?.data?.object;
      const eventCustomerId = typeof object?.customer === "string" ? object.customer : object?.customer?.id;
      const matches = type === "checkout.session.expired"
        ? object?.id === sessionId && eventCustomerId === customerId
        : object?.id === subscriptionId && eventCustomerId === customerId;
      if (matches && event?.type === type && event?.livemode === false) events.push({ type });
    }
  }
  return events;
}

async function readPersistedQualificationEvents(pool, tenantId) {
  const result = await pool.query("SELECT event_type FROM public.besa_stripe_events WHERE tenant_id=$1", [tenantId]);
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

async function startStripeListener(cliPath, port) {
  if (typeof cliPath !== "string" || !path.isAbsolute(cliPath)) {
    throw Object.assign(new Error("STRIPE_CLI_NOT_CONFIGURED"), { qualificationCode: "STRIPE_CLI_NOT_CONFIGURED" });
  }
  const cliEnv = { ...process.env };
  delete cliEnv.STRIPE_SECRET_KEY;
  delete cliEnv.STRIPE_API_KEY;
  const child = spawnQuiet(cliPath, ["listen", "--events", "checkout.session.expired,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted",
    "--forward-to", `http://127.0.0.1:${port}/v1/stripe/webhook`], { env: cliEnv });
  const events = new Map();
  const pending = { stdout: "", stderr: "" };
  for (const streamName of ["stdout", "stderr"]) {
    child[streamName].on("data", (chunk) => {
      const lines = (pending[streamName] + chunk.toString("utf8")).split(/\r?\n/u);
      pending[streamName] = lines.pop() ?? "";
      for (const line of lines) parseStripeCliEventLine(line, events);
    });
  }
  try {
    const secret = await waitForReady(child, (line) => /webhook signing secret is (whsec_[A-Za-z0-9_]+)/u.exec(line)?.[1],
      60_000, "STRIPE_WEBHOOK_LISTENER_NOT_READY");
    return { child, secret, events };
  } catch (error) {
    await stopChild(child);
    throw error;
  }
}

async function startService(port, { databaseUrl, tenantsPath, webhookSecret, key, priceId }) {
  const serviceEnv = { ...process.env, PORT: String(port), DATABASE_URL: databaseUrl, BESA_TENANTS_PATH: tenantsPath,
    STRIPE_SECRET_KEY: key, STRIPE_WEBHOOK_SECRET: webhookSecret, BESA_BILLING_RETURN_ORIGIN: "https://example.test",
    STRIPE_PRICE_BUSINESS: priceId, STRIPE_MANAGED_PAYMENTS_ENABLED: "0" };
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

function dockerCleanup(name) {
  try {
    const ids = runBounded("docker", ["ps", "--all", "--quiet", "--filter", `name=^/${name}$`], { timeout: 10_000 });
    const matches = ids.split(/\s+/u).filter((id) => /^[a-f0-9]{64}$/u.test(id));
    if (matches.length === 0) return true;
    runBounded("docker", ["rm", "--force", "--volumes", ...matches], { timeout: 20_000 });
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
  return { inspected, deleted };
}

export async function runStripeSandboxQualification({ stripeCliPath = process.env.BESA_STRIPE_CLI_EXE,
  key = process.env.STRIPE_SECRET_KEY } = {}) {
  if (!isStripeSandboxKey(key)) throw Object.assign(new Error("TEST_KEY_NOT_ACCEPTED"), { qualificationCode: "TEST_KEY_NOT_ACCEPTED" });
  const stripe = new Stripe(key, { maxNetworkRetries: 0, timeout: 20_000 });
  const runStartedAt = Math.floor(Date.now() / 1000) - 2;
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

  const checkoutPrice = await runStep("checkout-test-price", async () => {
    try {
      const pricePage = await stripe.prices.list({ product: product.id, active: true, limit: 100 });
      let price = pricePage.data.find((entry) => entry.metadata?.besa_sandbox_qualification === "checkout" &&
        entry.currency === "eur" && entry.unit_amount === 1 && entry.recurring?.interval === "month" && !entry.recurring.meter);
      if (!price) {
        price = await stripe.prices.create({ product: product.id, currency: "eur", unit_amount: 1,
          recurring: { interval: "month" }, metadata: { besa_sandbox_qualification: "checkout", not_for_sale: "true" } },
        { idempotencyKey: "besa-sandbox-qualification-checkout-price-v1" });
      }
      if (price.livemode !== false || price.active !== true || price.product !== product.id ||
          price.currency !== "eur" || price.unit_amount !== 1 || price.recurring?.interval !== "month" || price.recurring?.meter) {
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

  const runId = randomUUID();
  const tenantId = `besaSandbox${runId.replaceAll("-", "")}`;
  const apiKey = randomBytes(32).toString("base64url");
  const customer = await runStep("test-customer-create", async () => {
    try {
      return await stripe.customers.create({ name: "BESA sandbox qualification (not a customer)",
        metadata: { besa_sandbox_qualification: runId, not_for_sale: "true" } },
      { idempotencyKey: `besa-sandbox-qualification-customer-${runId}` });
    } catch (error) {
      throw Object.assign(new Error("TEST_CUSTOMER_CREATE_FAILED"), {
        qualificationCode: "TEST_CUSTOMER_CREATE_FAILED", statusCode: error?.statusCode,
      });
    }
  });
  if (customer.livemode !== false) throw Object.assign(new Error("CUSTOMER_NOT_SANDBOX"), { qualificationCode: "CUSTOMER_NOT_SANDBOX" });

  const tempRoot = await mkdtemp(path.join(tmpdir(), `besa-stripe-qualification-${process.pid}-`));
  const normalizedTemp = path.resolve(tempRoot);
  if (!normalizedTemp.toLowerCase().startsWith(path.resolve(tmpdir()).toLowerCase() + path.sep)) {
    await rm(normalizedTemp, { recursive: true, force: true }).catch(() => undefined);
    throw Object.assign(new Error("TEMP_PATH_INVALID"), { qualificationCode: "TEMP_PATH_INVALID" });
  }
  const containerName = `besa-stripe-qual-${process.pid}-${randomBytes(5).toString("hex")}`;
  let pool; let listener; let service; let subscription; let subscriptionCancelled = false; let sessionId;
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
      "--label", "com.dorigjo.besa.purpose=stripe-sandbox-qualification", "--env", "POSTGRES_USER=besa",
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

    const port = await availablePort();
    listener = await runStep("stripe-cli-webhook-listener", async () => startStripeListener(stripeCliPath, port));
    service = await runStep("commercial-verifier-service-start", async () => startService(port, { databaseUrl, tenantsPath,
      webhookSecret: listener.secret, key, priceId: checkoutPrice.id }));

    const checkoutBody = await runStep("checkout-session-create", async () => {
      let response;
      try {
        response = await fetch(`http://127.0.0.1:${port}/v1/billing/checkout`, {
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
          value.line_items?.data?.[0]?.price?.id !== checkoutPrice.id) {
        throw Object.assign(new Error("CHECKOUT_SESSION_BINDING_MISMATCH"), { qualificationCode: "CHECKOUT_SESSION_BINDING_MISMATCH" });
      }
      return value;
    });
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
    await runStep("subscription-webhook-entitlement", async () => waitUntil(async () => {
      const row = (await pool.query("SELECT t.entitlement_status,s.status FROM public.besa_commercial_tenants t JOIN public.besa_stripe_subscriptions s USING (tenant_id) WHERE t.tenant_id=$1 AND s.stripe_subscription_id=$2",
        [tenantId, subscription.id])).rows[0];
      return row?.entitlement_status === "active" && row.status === "active";
    }, { timeoutMs: 30_000, failureCode: "SUBSCRIPTION_WEBHOOK_NOT_APPLIED" }));

    const eventIdentifier = createHash("sha256").update(`besa-sandbox-meter:${runId}`, "utf8").digest("hex");
    await pool.query("INSERT INTO public.besa_stripe_meter_outbox (event_identifier,tenant_id,stripe_customer_id,event_name,occurred_at,status,next_attempt_at,created_at) VALUES ($1,$2,$3,$4,clock_timestamp(),'pending',clock_timestamp(),clock_timestamp())",
      [eventIdentifier, tenantId, customer.id, meter.event_name]);
    await runStep("meter-event-submission", async () => {
      const meterResult = await flushStripeMeterOutbox({ store: new PostgresCommercialStore(pool), stripe,
        secretKey: key, limit: 1 });
      const meterStatus = (await pool.query("SELECT status FROM public.besa_stripe_meter_outbox WHERE event_identifier=$1", [eventIdentifier])).rows[0]?.status;
      if (meterResult.sent !== 1 || meterStatus !== "sent") throw Object.assign(new Error("METER_EVENT_NOT_ACCEPTED"), { qualificationCode: "METER_EVENT_NOT_ACCEPTED" });
    });

    const cancelled = await runStep("trial-subscription-cancel", async () => stripe.subscriptions.cancel(subscription.id));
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

    await runStep("no-paid-charge-assertion", async () => {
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
            listQualificationEvents(stripe, { since: runStartedAt, customerId: customer.id, sessionId, subscriptionId: subscription.id }),
            readPersistedQualificationEvents(pool, tenantId),
          ]);
          const checkoutAttemptState = (await pool.query("SELECT attempt_state FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1", [tenantId])).rows[0]?.attempt_state;
          diagnostic = summarizeWebhookCoverage({ generatedEvents, listenerEvents: listener.events, persistedEvents, checkoutAttemptState });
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
      accountVerified: true, checkoutCreatedAndExpired: true, trialSubscriptionWebhook: true,
      entitlementProvisionedAndRevoked: true, meterEventAccepted: true, paidCharges: 0,
      webhookEventsApplied: eventCoverage.coverage.byType.reduce((sum, entry) => sum + entry.persistedCount, 0),
      managedPayments: "NOT_TESTED_DISABLED_BY_DEFAULT" };
  } catch (error) {
    qualificationError = error;
  } finally {
    cleanupOk = await cleanupStep("cleanup-test-subscriptions", async () => {
      if (!subscriptionCancelled) {
        const subscriptions = await stripe.subscriptions.list({ customer: customer.id, status: "all", limit: 100 });
        const candidates = subscriptions.data.filter((entry) => entry.metadata?.besa_sandbox_qualification === runId &&
          entry.status !== "canceled");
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
    cleanupOk = await cleanupStep("cleanup-verifier-service", async () => stopChild(service)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-stripe-cli-listener", async () => stopChild(listener?.child)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-client", async () => { if (pool) await pool.end(); }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-container", async () => !containerCreateAttempted || dockerCleanup(containerName)) && cleanupOk;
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
    const result = await runStripeSandboxQualification();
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
