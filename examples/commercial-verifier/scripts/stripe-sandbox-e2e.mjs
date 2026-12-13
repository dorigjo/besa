import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createServer } from "node:net";
import { Pool } from "pg";
import Stripe from "stripe";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "../src/postgres-usage-store.mjs";
import { tenantApiKeyHash } from "../src/engine.mjs";
import { flushStripeMeterOutbox } from "../src/stripe-meter-outbox.mjs";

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

export function isStripeSandboxKey(value) {
  return typeof value === "string" && TEST_KEY.test(value);
}

export function sanitizedStripeFailure(error) {
  return { reasonCode: "STRIPE_SANDBOX_API_FAILED" };
}

export function verifyPinnedSandboxObjects({ account, product, meter, meteredPrice }, pins = STRIPE_QUALIFICATION_FIXTURES) {
  return account?.id === pins.accountId && product?.id === pins.productId && product?.livemode === false &&
    product?.metadata?.purpose === "sandbox_qualification" &&
    meter?.id === pins.meterId && meter?.event_name === pins.meterEventName && meter?.livemode === false &&
    meteredPrice?.id === pins.meteredPriceId && meteredPrice?.product === pins.productId &&
    meteredPrice?.livemode === false && meteredPrice?.currency === "eur" &&
    meteredPrice?.recurring?.meter === pins.meterId;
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
    progress(step, "PASS");
    return result;
  } catch (error) {
    const reasonCode = typeof error?.qualificationCode === "string" && /^[A-Z0-9_]{1,64}$/u.test(error.qualificationCode)
      ? error.qualificationCode : `${step.replaceAll("-", "_").toUpperCase()}_FAILED`;
    const httpStatus = Number.isInteger(error?.statusCode) ? error.statusCode : undefined;
    progress(step, "FAIL", { reasonCode, ...(httpStatus ? { httpStatus } : {}) });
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
  try {
    const secret = await waitForReady(child, (line) => /webhook signing secret is (whsec_[A-Za-z0-9_]+)/u.exec(line)?.[1],
      60_000, "STRIPE_WEBHOOK_LISTENER_NOT_READY");
    return { child, secret };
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

export async function runStripeSandboxQualification({ stripeCliPath = process.env.BESA_STRIPE_CLI_EXE,
  key = process.env.STRIPE_SECRET_KEY } = {}) {
  if (!isStripeSandboxKey(key)) throw Object.assign(new Error("TEST_KEY_NOT_ACCEPTED"), { qualificationCode: "TEST_KEY_NOT_ACCEPTED" });
  const stripe = new Stripe(key, { maxNetworkRetries: 0, timeout: 20_000 });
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
      catch { throw Object.assign(new Error("CHECKOUT_RESPONSE_INVALID"), { qualificationCode: "CHECKOUT_RESPONSE_INVALID", statusCode: response.status }); }
      if (response.status !== 200 || body.reasonCode !== "CHECKOUT_CREATED" || typeof body.url !== "string") {
        throw Object.assign(new Error("CHECKOUT_SESSION_CREATION_FAILED"), { qualificationCode: "CHECKOUT_SESSION_CREATION_FAILED", statusCode: response.status });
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
    const eventCount = await runStep("webhook-event-coverage", async () => {
      const count = (await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_events WHERE tenant_id=$1", [tenantId])).rows[0]?.count;
      if (count < 3) throw Object.assign(new Error("WEBHOOK_EVENT_COVERAGE_INCOMPLETE"), { qualificationCode: "WEBHOOK_EVENT_COVERAGE_INCOMPLETE" });
      return count;
    });
    completed = true;
    return { format: "besa-stripe-sandbox-qualification-v1", status: "PASS", liveMode: false,
      accountVerified: true, checkoutCreatedAndExpired: true, trialSubscriptionWebhook: true,
      entitlementProvisionedAndRevoked: true, meterEventAccepted: true, paidCharges: 0,
      webhookEventsApplied: eventCount, managedPayments: "NOT_TESTED_DISABLED_BY_DEFAULT" };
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
    cleanupOk = await cleanupStep("cleanup-verifier-service", async () => stopChild(service)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-stripe-cli-listener", async () => stopChild(listener?.child)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-client", async () => { if (pool) await pool.end(); }) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-postgres-container", async () => !containerCreateAttempted || dockerCleanup(containerName)) && cleanupOk;
    cleanupOk = await cleanupStep("cleanup-temporary-files", async () => { await rm(normalizedTemp, { recursive: true, force: true }); }) && cleanupOk;
    progress("sandbox-cleanup", cleanupOk ? "PASS" : "FAIL", cleanupOk ? {} : { reasonCode: "CLEANUP_INCOMPLETE" });
    if (!completed || !cleanupOk) {
      if (!completed) throw Object.assign(new Error("STRIPE_SANDBOX_QUALIFICATION_FAILED"), { qualificationCode: "STRIPE_SANDBOX_QUALIFICATION_FAILED", cleanupOk });
      if (!cleanupOk) throw Object.assign(new Error("STRIPE_SANDBOX_CLEANUP_INCOMPLETE"), { qualificationCode: "STRIPE_SANDBOX_CLEANUP_INCOMPLETE", cleanupOk });
    }
  }
}

async function main() {
  try {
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
    const provider = error?.provider && typeof error.provider === "object" ? error.provider : undefined;
    const format = process.argv.includes("--preflight") ? "besa-stripe-sandbox-preflight-v1" : "besa-stripe-sandbox-qualification-v1";
    process.stdout.write(`${JSON.stringify({ format, status: "FAIL", reasonCode: code,
      ...(statusCode ? { httpStatus: statusCode } : {}), ...(provider ? { provider } : {}), cleanupOk: error?.cleanupOk ?? null })}\n`);
    process.exitCode = 1;
  } finally {
    delete process.env.STRIPE_SECRET_KEY;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) await main();
