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
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',2)", ["tenant:integration"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',1)", ["tenant:other"]);
  await pool.query("INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1,$2::date,$3,$4,$5::timestamptz)",
    ["tenant:integration", "2026-11-01", "legacy-usage-entry-01", "b".repeat(64), "2026-11-15T00:00:00.000Z"]);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2026-11-01"])).rows[0].count, 1, "schema migration backfills existing usage");
  const store = new PostgresCommercialStore(pool);
  const at = new Date("2026-12-06T10:00:00.000Z");
  const candidates = Array.from({ length: 12 }, (_, index) => store.reserve({
    tenantId: "tenant:integration", idempotencyKey: `integration-request-${String(index).padStart(4, "0")}`,
    requestDigest: String(index).padStart(64, "0"), monthlyLimit: 99, at,
  }));
  const results = await Promise.all(candidates);
  assert.equal(results.filter((result) => result === "recorded").length, 2);
  assert.equal(results.filter((result) => result === "limit").length, 10);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2026-12-01"])).rows[0].count, 2, "reapplying schema does not double-count");
  const firstReserved = results.findIndex((result) => result === "recorded");
  const reservedKey = `integration-request-${String(firstReserved).padStart(4, "0")}`;
  const reservedDigest = String(firstReserved).padStart(64, "0");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "duplicate");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: "f".repeat(64), monthlyLimit: 99, at }), "conflict");
  assert.equal(await store.reserve({ tenantId: "tenant:missing", idempotencyKey: "integration-request-0099",
    requestDigest: "9".repeat(64), monthlyLimit: 99, at }), "inactive");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: "next-month-request-01",
    requestDigest: "a".repeat(64), monthlyLimit: 99, at: new Date("2027-01-01T00:00:00.000Z") }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2027-01-01"])).rows[0].count, 1);
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", "2026-12-01"])).rows[0].count, 1);

  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-cancel-1", eventType: "customer.subscription.deleted",
    tenantId: "tenant:integration", customerId: "cus_besa_test", created: 20, status: "canceled", at }), "applied");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-old-active", eventType: "customer.subscription.updated",
    tenantId: "tenant:integration", customerId: "cus_besa_test", created: 19, status: "active", at }), "stale");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-cancel-1", eventType: "customer.subscription.deleted",
    tenantId: "tenant:integration", customerId: "cus_besa_test", created: 20, status: "canceled", at }), "duplicate");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-tie-active", eventType: "customer.subscription.updated",
    tenantId: "tenant:integration", customerId: "cus_besa_test", created: 20, status: "active", at }), "indeterminate");
  assert.equal(await store.stripeCustomerForTenant("tenant:integration"), undefined);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2026-12-01"])).rows[0].count, 2);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", "2026-12-01"])).rows[0].count, 2);
  process.stdout.write(JSON.stringify({ image, concurrentRequests: 12, reservations: 2,
    monthlyLimitFailClosed: true, idempotency: "tenant-scoped", aggregateCounter: "transactional-with-legacy-backfill", cancellation: "applied",
    staleEvent: "ignored", ambiguousTimestamp: "indeterminate-fail-closed" }) + "\n");
} finally {
  if (pool) await pool.end().catch(() => undefined);
  if (container) spawnSync("docker", ["rm", "--force", container], { stdio: "ignore", timeout: 30_000 });
}
