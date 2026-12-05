import http from "node:http";
import { readFileSync } from "node:fs";
import { Pool } from "pg";
import Stripe from "stripe";
import { parseArtifactJson } from "@dorigjo/besa";
import { authenticateTenant, createVerificationEngine } from "./engine.mjs";
import { PostgresCommercialStore } from "./postgres-usage-store.mjs";
import { createStripeSandbox } from "./stripe-billing.mjs";

const MAX_BODY_BYTES = 1_048_576;
const port = Number(process.env.PORT ?? 8788);
const tenantsPath = process.env.BESA_TENANTS_PATH;
const databaseUrl = process.env.DATABASE_URL;
const stripeKey = process.env.STRIPE_SECRET_KEY;
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
const returnOrigin = process.env.BESA_BILLING_RETURN_ORIGIN;
const priceIds = {
  production: process.env.STRIPE_PRICE_PRODUCTION,
  business: process.env.STRIPE_PRICE_BUSINESS,
  infrastructure: process.env.STRIPE_PRICE_INFRASTRUCTURE,
};

if (!Number.isSafeInteger(port) || port < 1 || port > 65_535 || !tenantsPath || !databaseUrl ||
    !stripeKey || !webhookSecret || !returnOrigin) {
  throw new Error("PORT, BESA_TENANTS_PATH, DATABASE_URL, Stripe test key, webhook secret, and billing return origin are required");
}
const billingOrigin = new URL(returnOrigin);
if (billingOrigin.protocol !== "https:" || billingOrigin.pathname !== "/" || billingOrigin.search || billingOrigin.hash) {
  throw new Error("BESA_BILLING_RETURN_ORIGIN must be an HTTPS origin without path, query, or fragment");
}

const tenants = parseArtifactJson(readFileSync(tenantsPath));
const pool = new Pool({ connectionString: databaseUrl, max: 10, idleTimeoutMillis: 10_000,
  connectionTimeoutMillis: 3_000, statement_timeout: 5_000 });
const store = new PostgresCommercialStore(pool);
const engine = createVerificationEngine({ tenants, usageStore: store });
const stripe = new Stripe(stripeKey);
const billing = createStripeSandbox({ stripe, secretKey: stripeKey, webhookSecret, store });
const rateWindows = new Map();

function rateAllowed(key) {
  const now = Date.now();
  let window = rateWindows.get(key);
  if (!window || now - window.start >= 60_000) {
    if (rateWindows.size >= 10_000) rateWindows.delete(rateWindows.keys().next().value);
    rateWindows.set(key, { start: now, count: 1 });
    return true;
  }
  if (window.count >= 120) return false;
  window.count += 1;
  return true;
}

function send(res, status, body) {
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(raw),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'",
  });
  res.end(raw);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("too large"), { status: 413 }));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method !== "POST" || !["/v1/verify/pre-execution", "/v1/stripe/webhook",
    "/v1/billing/checkout", "/v1/billing/portal"].includes(req.url)) {
    send(res, 404, { valid: false, reasonCode: "ROUTE_NOT_FOUND" });
    return;
  }
  if (req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    req.resume();
    send(res, 415, { valid: false, reasonCode: "CONTENT_TYPE_UNSUPPORTED" });
    return;
  }
  const clientKey = req.socket.remoteAddress ?? "unknown";
  if (!rateAllowed(clientKey)) {
    req.resume();
    send(res, 429, { valid: false, reasonCode: "RATE_LIMITED" });
    return;
  }
  let rawBody;
  try { rawBody = await readBody(req); }
  catch (error) {
    send(res, error.status === 413 ? 413 : 400,
      { valid: false, reasonCode: error.status === 413 ? "BODY_TOO_LARGE" : "BODY_INVALID" });
    return;
  }
  if (req.url === "/v1/stripe/webhook") {
    const outcome = await billing.handleWebhook(rawBody, req.headers["stripe-signature"]);
    send(res, outcome.status, { received: outcome.status < 400, reasonCode: outcome.reasonCode });
    return;
  }
  if (req.url === "/v1/billing/checkout" || req.url === "/v1/billing/portal") {
    const tenant = authenticateTenant(req.headers.authorization, tenants);
    if (!tenant) {
      req.resume();
      send(res, 401, { valid: false, reasonCode: "API_KEY_INVALID" });
      return;
    }
    let parsed;
    try { parsed = parseArtifactJson(rawBody); }
    catch { send(res, 400, { valid: false, reasonCode: "JSON_INVALID" }); return; }
    if (req.url === "/v1/billing/checkout") {
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
          Object.keys(parsed).length !== 1 || typeof parsed.plan !== "string") {
        send(res, 400, { valid: false, reasonCode: "SCHEMA_REQUEST_INVALID" });
        return;
      }
      const outcome = await billing.createCheckout({
        tenantId: tenant.id,
        plan: parsed.plan,
        idempotencyKey: req.headers["idempotency-key"],
        priceIds,
        successUrl: `${billingOrigin.origin}/billing/success?session_id={CHECKOUT_SESSION_ID}`,
        cancelUrl: `${billingOrigin.origin}/billing/cancelled`,
      });
      send(res, outcome.status, { reasonCode: outcome.reasonCode, ...(outcome.url ? { url: outcome.url } : {}) });
      return;
    }
    let customerId;
    try { customerId = await store.stripeCustomerForTenant(tenant.id); }
    catch { send(res, 503, { valid: false, reasonCode: "BILLING_STORE_UNAVAILABLE" }); return; }
    if (!customerId) {
      send(res, 403, { valid: false, reasonCode: "BILLING_ENTITLEMENT_INACTIVE" });
      return;
    }
    const outcome = await billing.createCustomerPortal({ tenantId: tenant.id, customerId,
      returnUrl: `${billingOrigin.origin}/billing` });
    send(res, outcome.status, { reasonCode: outcome.reasonCode, ...(outcome.url ? { url: outcome.url } : {}) });
    return;
  }
  const outcome = await engine.verify({
    authorization: req.headers.authorization,
    idempotencyKey: req.headers["idempotency-key"],
    rawBody,
  });
  send(res, outcome.status, outcome.body);
});

server.requestTimeout = 10_000;
server.headersTimeout = 5_000;
server.keepAliveTimeout = 5_000;
server.listen(port, "127.0.0.1", () => process.stdout.write(`commercial verifier listening on 127.0.0.1:${port}\n`));

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.close(async () => { await pool.end(); process.exit(0); }));
}
