import http from "node:http";
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { performance, monitorEventLoopDelay } from "node:perf_hooks";
import { Pool } from "pg";
import Stripe from "stripe";
import { parseArtifactJson } from "@dorigjo/besa";
import { authenticateTenant, createVerificationEngine, tenantApiKeyHash } from "./engine.mjs";
import { PostgresCommercialStore } from "./postgres-usage-store.mjs";
import { createStripeBilling } from "./stripe-billing.mjs";
import { createOidcAccountAuth } from "./oidc-account-auth.mjs";
import { createTenantControlPlane } from "./tenant-control.mjs";
import { createAccountRoutes } from "./account-routes.mjs";
import { loadCommercialVerifierConfig } from "./server-config.mjs";
import { createBenchmarkMetrics } from "./benchmark-metrics.mjs";
import { admitSourceRequest, createClientAddressResolver, sourceRateLimitHash } from "./source-admission.mjs";
import { createEdgeIngress } from "./edge-ingress.mjs";

const MAX_BODY_BYTES = 1_048_576;
const config = loadCommercialVerifierConfig();
const edgeIngress = process.env.BESA_RENDER_MODE === "1"
  ? createEdgeIngress(process.env.BESA_EDGE_INGRESS_SECRET) : undefined;
if (process.env.BESA_RENDER_MODE && !edgeIngress) throw new Error("invalid Render mode");
const { port, tenantsPath, accountMode, databaseUrl, oidc, billingConfigured, billingOrigin,
  meterWebhookConfigured, meterWebhookSecret, priceIds } = config;
const benchmarkMetrics = config.benchmarkMode ? createBenchmarkMetrics() : undefined;
const eventLoopDelay = config.benchmarkMode ? monitorEventLoopDelay({ resolution: 20 }) : undefined;
if (eventLoopDelay) eventLoopDelay.enable();
let lastCpuUsage = process.cpuUsage();
const stripeKey = process.env.STRIPE_SECRET_KEY;
const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

const tenants = tenantsPath ? parseArtifactJson(readFileSync(tenantsPath)) : [];
const pool = new Pool({ connectionString: databaseUrl, max: config.benchmarkMode ? config.benchmarkPoolMax : 10,
  idleTimeoutMillis: 10_000,
  application_name: config.benchmarkMode ? "besa-benchmark-server" : "besa-commercial-verifier",
  connectionTimeoutMillis: 3_000, statement_timeout: 5_000, query_timeout: 6_000 });
pool.on("error", () => {
  process.stderr.write(`${JSON.stringify({ event: "postgres-idle-connection-error" })}\n`);
});
const store = new PostgresCommercialStore(pool, { benchmarkMetrics });
function benchmarkSnapshot() {
  const cpu = process.cpuUsage(lastCpuUsage);
  lastCpuUsage = process.cpuUsage();
  const memory = process.memoryUsage();
  const eventLoop = eventLoopDelay ? {
    meanMs: Number((eventLoopDelay.mean / 1e6).toFixed(3)),
    p95Ms: Number((eventLoopDelay.percentile(95) / 1e6).toFixed(3)),
    maxMs: Number((eventLoopDelay.max / 1e6).toFixed(3)),
  } : undefined;
  eventLoopDelay?.reset();
  return {
    format: "besa-commercial-benchmark-metrics-v1",
    node: { cpuUserMs: Number((cpu.user / 1000).toFixed(3)),
      cpuSystemMs: Number((cpu.system / 1000).toFixed(3)), rssBytes: memory.rss,
      heapUsedBytes: memory.heapUsed, eventLoopDelay: eventLoop },
    pool: { max: pool.options.max, total: pool.totalCount, idle: pool.idleCount, waiting: pool.waitingCount },
    observations: benchmarkMetrics.snapshotAndReset(),
  };
}
if (config.benchmarkMode) {
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  input.on("line", (line) => {
    if (line === "BESA_BENCHMARK_SNAPSHOT") {
      process.stdout.write(`BESA_BENCHMARK_METRICS ${JSON.stringify(benchmarkSnapshot())}\n`);
    }
  });
}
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
const engine = createVerificationEngine({ tenants, usageStore: store, benchmarkMetrics,
  resolveTenant: accountMode ? resolveTenant : undefined,
  tenantRateLimiter: ({ tenantId }) => store.consumeTenantRequestLimit({ tenantId,
    limit: 120 }) });
const stripe = billingConfigured ? new Stripe(stripeKey) : undefined;
const billing = stripe ? createStripeBilling({ stripe, secretKey: stripeKey, webhookSecret,
  mode: config.billingMode, liveAuthorized: config.liveBillingAuthorized,
  meterWebhookSecret: meterWebhookConfigured ? meterWebhookSecret : undefined, store }) : undefined;
const accountRoutes = accountMode ? createAccountRoutes({ oidc: oidcAuth,
  control: createTenantControlPlane({ store }), store, publicOrigin: oidc.publicOrigin, billing, priceIds }) : undefined;
const resolveClientAddress = edgeIngress ? request => {
  const address = edgeIngress(request);
  if (!address) throw new Error("EDGE_AUTH_INVALID");
  return address;
} : createClientAddressResolver(process.env.BESA_TRUSTED_PROXY_ADDRESSES
  ? process.env.BESA_TRUSTED_PROXY_ADDRESSES.split(",") : []);
const consumeSourceRateLimit = address => store.consumeSourceRequestLimit({
  sourceHash: sourceRateLimitHash(databaseUrl, address), limit: 120 });
const sourceAllowed = (req, res) => admitSourceRequest(req, { resolveClientAddress, consumeSourceRateLimit,
  send: (status, body) => send(res, status, body) });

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
  const requestStarted = benchmarkMetrics ? performance.now() : 0;
  if (benchmarkMetrics) res.once("finish", () => {
    benchmarkMetrics.observe("http.response", performance.now() - requestStarted);
  });
  const pathname = (req.url ?? "").split("?", 1)[0];
  if (edgeIngress && !(req.method === "GET" && ["/health", "/ready"].includes(req.url)) && !edgeIngress(req)) {
    send(res, 403, { reasonCode: "EDGE_AUTH_REQUIRED" });
    return;
  }
  if (req.method === "GET" && req.url === "/health") {
    send(res, 200, { status: "alive" });
    return;
  }
  if (req.method === "GET" && req.url === "/ready") {
    try {
      await pool.query("SELECT 1 FROM public.besa_commercial_tenants LIMIT 0");
      send(res, 200, { status: "ready" });
    } catch {
      send(res, 503, { status: "not-ready" });
    }
    return;
  }
  if (accountMode && /^\/v1\/(account|tenants)(\/|$)/.test(pathname)) {
    if (!await sourceAllowed(req, res)) return;
    if (req.method === "POST" && pathname !== "/v1/account/logout" &&
        req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      req.resume(); send(res, 415, { reasonCode: "CONTENT_TYPE_UNSUPPORTED" }); return;
    }
    await accountRoutes(req, res, { send, readBody });
    return;
  }
  if (req.method !== "POST" || !["/v1/verify/pre-execution", "/v1/stripe/webhook", "/v1/stripe/meter-errors",
    "/v1/billing/checkout", "/v1/billing/portal"].includes(req.url)) {
    send(res, 404, { valid: false, reasonCode: "ROUTE_NOT_FOUND" });
    return;
  }
  if (req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    req.resume();
    send(res, 415, { valid: false, reasonCode: "CONTENT_TYPE_UNSUPPORTED" });
    return;
  }
  if (!await sourceAllowed(req, res)) return;
  let rawBody;
  try { rawBody = await readBody(req); }
  catch (error) {
    send(res, error.status === 413 ? 413 : 400,
      { valid: false, reasonCode: error.status === 413 ? "BODY_TOO_LARGE" : "BODY_INVALID" });
    return;
  }
  if (req.url === "/v1/stripe/meter-errors") {
    if (!billing || !meterWebhookConfigured) {
      send(res, 503, { received: false, reasonCode: "METER_ERROR_WEBHOOK_NOT_CONFIGURED" }); return;
    }
    const outcome = await billing.handleMeterErrorWebhook(rawBody, req.headers["stripe-signature"]);
    send(res, outcome.status, { received: outcome.status < 400, reasonCode: outcome.reasonCode });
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
server.listen(port, process.env.BESA_RENDER_MODE === "1" ? "0.0.0.0" : "127.0.0.1", () => {
  const address = server.address();
  process.stdout.write(`commercial verifier listening on 127.0.0.1:${address.port}\n`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.close(async () => { await pool.end(); process.exit(0); }));
}
