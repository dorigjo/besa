import http from "node:http";
import { readFileSync } from "node:fs";
import { Pool } from "pg";
import Stripe from "stripe";
import { parseArtifactJson } from "@dorigjo/besa";
import { authenticateTenant, createVerificationEngine, tenantApiKeyHash } from "./engine.mjs";
import { PostgresCommercialStore } from "./postgres-usage-store.mjs";
import { createStripeSandbox } from "./stripe-billing.mjs";
import { createOidcAccountAuth } from "./oidc-account-auth.mjs";
import { createTenantControlPlane } from "./tenant-control.mjs";
import { createAccountRoutes } from "./account-routes.mjs";
import { loadCommercialVerifierConfig } from "./server-config.mjs";

const MAX_BODY_BYTES = 1_048_576;
const config = loadCommercialVerifierConfig();
const { port, tenantsPath, accountMode, databaseUrl, oidc, billingConfigured, billingOrigin, priceIds } = config;
const stripeKey = process.env.STRIPE_SECRET_KEY;
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

const tenants = tenantsPath ? parseArtifactJson(readFileSync(tenantsPath)) : [];
const pool = new Pool({ connectionString: databaseUrl, max: 10, idleTimeoutMillis: 10_000,
  connectionTimeoutMillis: 3_000, statement_timeout: 5_000 });
const store = new PostgresCommercialStore(pool);
function apiToken(authorization) {
  return /^Bearer ([A-Za-z0-9._~-]{32,512})$/.exec(authorization ?? "")?.[1];
}
async function resolveTenant(authorization) {
  const token = apiToken(authorization);
  if (!token) return undefined;
  const tenant = await store.tenantForApiKeyHash(tenantApiKeyHash(token));
  if (tenant && (!tenant.verification || typeof tenant.verification !== "object")) {
    throw new Error("tenant verification configuration unavailable");
  }
  return tenant;
}
const oidcAuth = accountMode ? await createOidcAccountAuth({ ...oidc, store }) : undefined;
const accountRoutes = accountMode ? createAccountRoutes({ oidc: oidcAuth,
  control: createTenantControlPlane({ store }), store, publicOrigin: oidc.publicOrigin }) : undefined;
const engine = createVerificationEngine({ tenants, usageStore: store,
  resolveTenant: accountMode ? resolveTenant : undefined });
const stripe = billingConfigured ? new Stripe(stripeKey) : undefined;
const billing = stripe ? createStripeSandbox({ stripe, secretKey: stripeKey, webhookSecret, store }) : undefined;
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
  const pathname = (req.url ?? "").split("?", 1)[0];
  if (accountMode && /^\/v1\/(account|tenants)(\/|$)/.test(pathname)) {
    const clientKey = req.socket.remoteAddress ?? "unknown";
    if (!rateAllowed(clientKey)) {
      req.resume(); send(res, 429, { valid: false, reasonCode: "RATE_LIMITED" }); return;
    }
    if (req.method === "POST" && pathname !== "/v1/account/logout" &&
        req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      req.resume(); send(res, 415, { reasonCode: "CONTENT_TYPE_UNSUPPORTED" }); return;
    }
    await accountRoutes(req, res, { send, readBody });
    return;
  }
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
    if (!billing) { send(res, 503, { received: false, reasonCode: "BILLING_NOT_CONFIGURED" }); return; }
    const outcome = await billing.handleWebhook(rawBody, req.headers["stripe-signature"]);
    send(res, outcome.status, { received: outcome.status < 400, reasonCode: outcome.reasonCode });
    return;
  }
  if (req.url === "/v1/billing/checkout" || req.url === "/v1/billing/portal") {
    if (!billing) { send(res, 503, { valid: false, reasonCode: "BILLING_NOT_CONFIGURED" }); return; }
    const tenant = accountMode
      ? await resolveTenant(req.headers.authorization).catch(() => undefined)
      : authenticateTenant(req.headers.authorization, tenants);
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
server.listen(port, "127.0.0.1", () => {
  const address = server.address();
  process.stdout.write(`commercial verifier listening on 127.0.0.1:${address.port}\n`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.close(async () => { await pool.end(); process.exit(0); }));
}
