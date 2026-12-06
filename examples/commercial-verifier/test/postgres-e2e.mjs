import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "../src/postgres-usage-store.mjs";

const image = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const name = `besa-commercial-${process.pid}-${randomBytes(5).toString("hex")}`;
const password = randomBytes(24).toString("base64url");
let container;
let pool;
function docker(args) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 90_000 });
  if (result.status !== 0) throw new Error(`docker ${args[0]} failed: ${result.stderr || result.status}`);
  return result.stdout.trim();
}

try {
  assert.equal(COMMERCIAL_SCHEMA_SQL,
    readFileSync(fileURLToPath(new URL("../schema.sql", import.meta.url)), "utf8"));
  container = docker(["run", "--detach", "--rm", "--name", name,
    "--env", "POSTGRES_USER=besa", `--env=POSTGRES_PASSWORD=${password}`,
    "--env", "POSTGRES_DB=besa_commercial", "--publish", "127.0.0.1::5432", image]);
  const port = Number(docker(["port", container, "5432/tcp"]).split(":").at(-1));
  pool = new Pool({ connectionString: `postgres://besa:${password}@127.0.0.1:${port}/besa_commercial`,
    max: 20, connectionTimeoutMillis: 1_000 });
  let ready = false;
  for (let attempt = 0; attempt < 60 && !ready; attempt++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch { await new Promise((resolve) => setTimeout(resolve, 500)); }
  }
  assert.equal(ready, true, "ephemeral PostgreSQL did not become ready");
  await pool.query(`CREATE TABLE public.besa_commercial_tenants (
    tenant_id text PRIMARY KEY,
    entitlement_status text NOT NULL CHECK (entitlement_status IN ('active', 'past_due', 'canceled', 'indeterminate')),
    monthly_limit bigint NOT NULL CHECK (monthly_limit > 0),
    stripe_customer_id text UNIQUE,
    last_billing_event_created bigint NOT NULL DEFAULT 0,
    last_billing_event_status text NOT NULL DEFAULT 'indeterminate'
  )`);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  const at = new Date();
  const currentMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), 1)).toISOString().slice(0, 10);
  const previousMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 1)).toISOString().slice(0, 10);
  const nextMonthAt = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() + 1, 1));
  const nextMonth = nextMonthAt.toISOString().slice(0, 10);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_customer_id, stripe_meter_event_name) VALUES ($1,'active',2,'cus_besaTest','besa_verification')", ["tenant:integration"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',1)", ["tenant:other"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_meter_event_name) VALUES ($1,'active',5,'besa_verification')", ["tenant:bad-meter"]);
  await pool.query("INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1,$2::date,$3,$4,$5::timestamptz)",
    ["tenant:integration", previousMonth, "legacy-usage-entry-01", "b".repeat(64), new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 15)).toISOString()]);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", previousMonth])).rows[0].count, 1, "schema migration backfills existing usage");
  const store = new PostgresCommercialStore(pool);
  await assert.rejects(() => store.reserve({ tenantId: "tenant:bad-meter", idempotencyKey: "bad-meter-request-01",
    requestDigest: "c".repeat(64), meterIdentifier: "d".repeat(64), monthlyLimit: 5, at }), /incomplete billing configuration/);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1", ["tenant:bad-meter"])).rows[0].count, 0,
    "metered tenant without a customer fails closed before usage reservation");
  const candidates = Array.from({ length: 12 }, (_, index) => store.reserve({
    tenantId: "tenant:integration", idempotencyKey: `integration-request-${String(index).padStart(4, "0")}`,
    requestDigest: String(index).padStart(64, "0"), meterIdentifier: String(index + 1).padStart(64, "0"), monthlyLimit: 99, at,
  }));
  const results = await Promise.all(candidates);
  assert.equal(results.filter((result) => result === "recorded").length, 2);
  assert.equal(results.filter((result) => result === "limit").length, 10);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "billable reservations enqueue one metering event in the same transaction");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2026-12-01"])).rows[0].count, 2, "reapplying schema does not double-count");
  const firstReserved = results.findIndex((result) => result === "recorded");
  const reservedKey = `integration-request-${String(firstReserved).padStart(4, "0")}`;
  const reservedDigest = String(firstReserved).padStart(64, "0");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "duplicate");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "idempotent usage retries do not duplicate outbox events");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: "f".repeat(64), monthlyLimit: 99, at }), "conflict");
  assert.equal(await store.reserve({ tenantId: "tenant:missing", idempotencyKey: "integration-request-0099",
    requestDigest: "9".repeat(64), monthlyLimit: 99, at }), "inactive");
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: "next-month-request-01",
    requestDigest: "a".repeat(64), monthlyLimit: 1, at: nextMonthAt }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", nextMonth])).rows[0].count, 1);
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", currentMonth])).rows[0].count, 1);

  const secondStore = new PostgresCommercialStore(pool);
  const claimAt = new Date(Date.now() + 1_000);
  const concurrentClaims = await Promise.all([
    store.claimStripeMeterEvents({ limit: 10 }),
    secondStore.claimStripeMeterEvents({ limit: 10 }),
  ]);
  const firstClaim = concurrentClaims.flatMap((claim) => claim.events);
  assert.equal(firstClaim.length, 1, "separate workers serialize meter delivery per Stripe customer/meter");
  assert.equal(await store.completeStripeMeterEvent({ eventIdentifier: firstClaim[0].event_identifier,
    leaseToken: firstClaim[0].lease_token }), true);
  const secondClaim = await secondStore.claimStripeMeterEvents({ limit: 10 });
  assert.equal(secondClaim.events.length, 1);
  assert.notEqual(secondClaim.events[0].event_identifier, firstClaim[0].event_identifier);
  assert.equal(await secondStore.failStripeMeterEvent({
    eventIdentifier: secondClaim.events[0].event_identifier, leaseToken: secondClaim.events[0].lease_token,
    retryDelayMs: 1_000, errorCode: "STRIPE_RATE_LIMIT", disposition: "retry",
  }), "pending");
  await new Promise((resolve) => setTimeout(resolve, 1_200));
  const retryClaim = await store.claimStripeMeterEvents({ limit: 10 });
  assert.equal(retryClaim.events.length, 1);
  assert.equal(retryClaim.events[0].event_identifier, secondClaim.events[0].event_identifier,
    "provider retries retain the original deduplication identifier");
  assert.equal(await store.completeStripeMeterEvent({ eventIdentifier: retryClaim.events[0].event_identifier,
    leaseToken: retryClaim.events[0].lease_token }), true);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1 AND status='sent'", ["tenant:integration"])).rows[0].count, 2);
  await pool.query(
    "INSERT INTO public.besa_stripe_meter_outbox (event_identifier, tenant_id, stripe_customer_id, event_name, occurred_at, status, attempts, first_attempt_at, next_attempt_at, created_at) VALUES ($1,$2,'cus_besaTest','besa_verification',$3,'pending',1,$4,$3,$3),($5,$2,'cus_besaTest','besa_verification',$6,'pending',0,NULL,$7,$7)",
    ["e".repeat(64), "tenant:integration", claimAt.toISOString(), new Date(claimAt.getTime() - 24 * 60 * 60_000).toISOString(),
      "f".repeat(64), new Date(claimAt.getTime() - 36 * 24 * 60 * 60_000).toISOString(), claimAt.toISOString()]);
  const aged = await store.claimStripeMeterEvents({ limit: 10 });
  assert.equal(aged.events.length, 0);
  assert.equal(aged.ambiguous, 1, "provider dedupe window expiry becomes visible as ambiguous, never auto-retried");
  assert.equal(aged.rejected, 1, "provider timestamp expiry becomes visible as rejected");

  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-cancel-1", eventType: "customer.subscription.deleted",
    tenantId: "tenant:integration", customerId: "cus_besaTest", created: 20, status: "canceled", at }), "applied");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-old-active", eventType: "customer.subscription.updated",
    tenantId: "tenant:integration", customerId: "cus_besaTest", created: 19, status: "active", at }), "stale");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-cancel-1", eventType: "customer.subscription.deleted",
    tenantId: "tenant:integration", customerId: "cus_besaTest", created: 20, status: "canceled", at }), "duplicate");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-tie-active", eventType: "customer.subscription.updated",
    tenantId: "tenant:integration", customerId: "cus_besaTest", created: 20, status: "active", at }), "indeterminate");
  assert.equal(await store.stripeCustomerForTenant("tenant:integration"), undefined);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);
  process.stdout.write(JSON.stringify({ image, concurrentRequests: 12, reservations: 2,
    monthlyLimitFailClosed: true, idempotency: "tenant-scoped", aggregateCounter: "transactional-with-legacy-backfill",
    stripeMeterOutbox: "transactional-idempotent-per-customer-worker-lease-and-bounded-retry-window", cancellation: "applied",
    staleEvent: "ignored", ambiguousTimestamp: "indeterminate-fail-closed" }) + "\n");
} finally {
  if (pool) await pool.end().catch(() => undefined);
  if (container) spawnSync("docker", ["rm", "--force", container], { stdio: "ignore", timeout: 30_000 });
}
