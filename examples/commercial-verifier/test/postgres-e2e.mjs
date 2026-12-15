import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "../src/postgres-usage-store.mjs";
import { canonicalize, generateKeyPair, publicKeyId } from "@dorigjo/besa";
import { tenantApiKeyHash } from "../src/engine.mjs";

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
  const at = (await pool.query("SELECT clock_timestamp() AS now")).rows[0].now;
  const currentMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), 1)).toISOString().slice(0, 10);
  const previousMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 1)).toISOString().slice(0, 10);
  const nextMonthAt = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() + 1, 1));
  const nextMonth = nextMonthAt.toISOString().slice(0, 10);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_customer_id, stripe_meter_event_name, stripe_entitlement_expires_at) VALUES ($1,'active',2,'cus_besaTest','besa_verification',clock_timestamp()+interval '1 day')", ["tenant:integration"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',1)", ["tenant:other"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_meter_event_name) VALUES ($1,'active',5,'besa_verification')", ["tenant:bad-meter"]);
  await pool.query("INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1,$2::date,$3,$4,$5::timestamptz)",
    ["tenant:integration", previousMonth, "legacy-usage-entry-01", "b".repeat(64), new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 15)).toISOString()]);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", previousMonth])).rows[0].count, 1, "schema migration backfills existing usage");
  const store = new PostgresCommercialStore(pool);
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: "consent-required-0001",
    requestDigest: "a".repeat(64), meterIdentifier: "b".repeat(64), monthlyLimit: 2, at }), "inactive");
  await pool.query(`UPDATE public.besa_commercial_tenants SET stripe_usage_terms=$2::jsonb,
    stripe_entitlement_price_id='price_test' WHERE tenant_id=$1`, ["tenant:integration",
    JSON.stringify({ version: 1, priceId: "price_test", currency: "eur", unitAmountMinor: 5 })]);
  const consentOwner = { tenantId: "tenant:integration", issuer: "https://identity.example/", subject: "owner" };
  await pool.query("UPDATE public.besa_commercial_tenants SET owner_issuer=$2,owner_subject=$3 WHERE tenant_id=$1",
    [consentOwner.tenantId, consentOwner.issuer, consentOwner.subject]);
  const offer = (await store.getUsageConsentOffer(consentOwner)).terms;
  assert.ok(offer?.digest);
  assert.equal(await store.getUsageConsentOffer({ ...consentOwner, subject: "other" }), undefined);
  assert.equal(await store.usageConsent({ ...consentOwner, subject: "other", expectedDigest: offer.digest }), undefined);
  assert.deepEqual(await store.usageConsent({ ...consentOwner, expectedDigest: "0".repeat(64) }), { conflict: true });
  assert.equal((await store.usageConsent({ ...consentOwner, expectedDigest: offer.digest })).digest, offer.digest);
  assert.equal(await store.reserve({ tenantId: "tenant:bad-meter", idempotencyKey: "bad-meter-request-01",
    requestDigest: "c".repeat(64), meterIdentifier: "d".repeat(64), monthlyLimit: 5, at }), "inactive");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1", ["tenant:bad-meter"])).rows[0].count, 0,
    "metered tenant without a customer fails closed before usage reservation");
  const candidates = Array.from({ length: 12 }, (_, index) => store.reserve({
    tenantId: "tenant:integration", idempotencyKey: `integration-request-${String(index).padStart(4, "0")}`,
    requestDigest: String(index).padStart(64, "0"), meterIdentifier: String(index + 1).padStart(64, "0"), monthlyLimit: 99, at,
  }));
  const results = await Promise.all(candidates);
  assert.equal(results.filter((result) => result === "recorded").length, 2);
  assert.equal(results.filter((result) => result === "limit").length, 10);
  assert.deepEqual(await store.usageConsent({ ...consentOwner, revoke: true }), { revoked: true });
  assert.equal(await store.reserve({ tenantId: consentOwner.tenantId, idempotencyKey: "integration-request-0000",
    requestDigest: "0".repeat(64), meterIdentifier: "1".repeat(64), monthlyLimit: 2, at }), "inactive",
  "revocation blocks even cached requests");
  assert.equal((await store.usageConsent({ ...consentOwner, expectedDigest: offer.digest })).digest, offer.digest);
  await pool.query("UPDATE public.besa_commercial_tenants SET monthly_limit=3 WHERE tenant_id=$1", [consentOwner.tenantId]);
  assert.equal(await store.reserve({ tenantId: consentOwner.tenantId, idempotencyKey: "changed-offer-request-01",
    requestDigest: "a".repeat(64), meterIdentifier: "2".repeat(64), monthlyLimit: 3, at }), "inactive");
  await pool.query("UPDATE public.besa_commercial_tenants SET monthly_limit=2 WHERE tenant_id=$1", [consentOwner.tenantId]);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "billable reservations enqueue one metering event in the same transaction");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2, "reapplying schema does not double-count");
  const firstReserved = results.findIndex((result) => result === "recorded");
  const reservedKey = `integration-request-${String(firstReserved).padStart(4, "0")}`;
  const reservedDigest = String(firstReserved).padStart(64, "0");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "duplicate");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "idempotent usage retries do not duplicate outbox events");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: "f".repeat(64), monthlyLimit: 99, at }), "conflict");
  const heldTenantLock = await pool.connect();
  try {
    await heldTenantLock.query("BEGIN");
    await heldTenantLock.query("SELECT tenant_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 FOR UPDATE",
      ["tenant:integration"]);
    let timer;
    try {
      const duplicate = await Promise.race([
        store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
          requestDigest: reservedDigest, monthlyLimit: 99, at }),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("duplicate waited on tenant lock")), 5_000); }),
      ]);
      assert.equal(duplicate, "duplicate", "committed duplicates do not wait on the tenant row lock");
    } finally { clearTimeout(timer); }
  } finally {
    await heldTenantLock.query("ROLLBACK");
    heldTenantLock.release();
  }
  assert.equal(await store.reserve({ tenantId: "tenant:missing", idempotencyKey: "integration-request-0099",
    requestDigest: "9".repeat(64), monthlyLimit: 99, at }), "inactive");
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ('tenant:clock-skew','active',1)");
  assert.equal(await store.reserve({ tenantId: "tenant:clock-skew", idempotencyKey: "next-month-request-01",
    requestDigest: "a".repeat(64), monthlyLimit: 1, at: nextMonthAt }), "recorded");
  assert.notEqual(nextMonth, currentMonth);
  assert.equal((await pool.query(`SELECT usage_month::text AS month
    FROM public.besa_verification_usage WHERE tenant_id=$1 AND idempotency_key=$2`,
  ["tenant:clock-skew", "next-month-request-01"])).rows[0]?.month, currentMonth,
  "a skewed application clock cannot move usage into a future billing period");
  assert.equal(await store.reserve({ tenantId: "tenant:clock-skew", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "limit", "clock skew cannot reset the quota");
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", currentMonth])).rows[0].count, 1);

  const secondStore = new PostgresCommercialStore(pool);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ('tenant:checkout-race','canceled',10)");
  const checkoutRequest = { tenantId: "tenant:checkout-race", priceId: "price_Test", successUrl: "https://example.test/success",
    cancelUrl: "https://example.test/cancel", expiresAt: new Date(Date.now() + 3600000) };
  const claims = await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? store : secondStore)
    .reserveStripeCheckout({ ...checkoutRequest, idempotencyKey: `checkout-request-${i}` })));
  assert.equal(claims.filter(x => x.status === "reserved").length, 1);
  assert.equal(claims.filter(x => x.status === "pending").length, 11);
  const checkoutIndex = claims.findIndex(x => x.status === "reserved");
  const checkoutWinner = claims[checkoutIndex];
  const checkoutRetry = await secondStore.reserveStripeCheckout({ ...checkoutRequest, idempotencyKey: `checkout-request-${checkoutIndex}` });
  assert.equal(checkoutRetry.providerKey, checkoutWinner.providerKey);
  assert.equal(await store.recordStripeCheckoutSession({ tenantId: checkoutRequest.tenantId, providerKey: checkoutWinner.providerKey, sessionId: "cs_test_race" }), true);
  assert.equal(await secondStore.recordStripeCheckoutSession({ tenantId: checkoutRequest.tenantId, providerKey: checkoutWinner.providerKey, sessionId: "cs_test_other" }), false);
  assert.equal(await store.finishStripeCheckout({ tenantId: checkoutRequest.tenantId, providerKey: checkoutWinner.providerKey, sessionId: "cs_test_race", state: "completed" }), true);
  assert.equal((await secondStore.reserveStripeCheckout({ ...checkoutRequest, idempotencyKey: "checkout-new-request" })).status, "blocked");
  // Old requests omitted managed_payments. Never reuse their provider key for
  // the new explicit request, or recreate a terminal attempt with the same key.
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ('tenant:legacy-checkout','canceled',10)");
  const legacyRequest = { ...checkoutRequest, tenantId: "tenant:legacy-checkout", idempotencyKey: "legacy-checkout-0001" };
  const legacyAttempt = await store.reserveStripeCheckout(legacyRequest);
  const legacyHash = createHash("sha256").update(JSON.stringify([
    legacyRequest.idempotencyKey, legacyRequest.priceId, legacyRequest.successUrl, legacyRequest.cancelUrl,
  ])).digest("hex");
  await pool.query("UPDATE public.besa_stripe_checkout_attempts SET request_hash=$2 WHERE tenant_id=$1",
    [legacyRequest.tenantId, legacyHash]);
  assert.equal((await secondStore.reserveStripeCheckout(legacyRequest)).status, "pending");
  await pool.query("UPDATE public.besa_stripe_checkout_attempts SET state='expired' WHERE tenant_id=$1",
    [legacyRequest.tenantId]);
  assert.equal((await secondStore.reserveStripeCheckout(legacyRequest)).status, "terminal");
  await assert.rejects(store.consumeTenantRequestLimit({ tenantId: "tenant:integration", limit: 121 }),
    /valid tenant rate-limit claim required/);
  await pool.query(
    `INSERT INTO public.besa_tenant_api_rate_limits (tenant_id,window_start,request_count)
     VALUES ($1,date_trunc('minute',clock_timestamp()) + interval '1 day',1)
     ON CONFLICT (tenant_id) DO UPDATE SET window_start=EXCLUDED.window_start,request_count=1`,
    ["tenant:integration"],
  );
  const rateResults = await Promise.all(Array.from({ length: 100 }, (_, index) =>
    (index % 2 ? store : secondStore).consumeTenantRequestLimit({ tenantId: "tenant:integration", limit: 38 })));
  assert.equal(rateResults.filter(Boolean).length, 37,
    "independent application instances share one atomic per-tenant request limit");
  assert.equal((await pool.query("SELECT request_count FROM public.besa_tenant_api_rate_limits WHERE tenant_id=$1",
    ["tenant:integration"])).rows[0].request_count, 39,
  "the counter saturates at the first denied request");
  assert.equal(await secondStore.consumeTenantRequestLimit({ tenantId: "tenant:other", limit: 37 }), true,
    "one tenant cannot consume another tenant's rate budget");
  await pool.query("UPDATE public.besa_tenant_api_rate_limits SET window_start=date_trunc('minute',clock_timestamp()) - interval '1 minute',request_count=100 WHERE tenant_id=$1",
    ["tenant:other"]);
  assert.equal(await store.consumeTenantRequestLimit({ tenantId: "tenant:other", limit: 37 }), true,
    "the database-authoritative minute boundary resets an older tenant bucket");
  assert.equal((await pool.query("SELECT request_count FROM public.besa_tenant_api_rate_limits WHERE tenant_id=$1",
    ["tenant:other"])).rows[0].request_count, 1);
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
  const snapshot = await store.meterInvoiceOutboxSnapshot({ tenantId: "tenant:integration", customerId: "cus_besaTest",
    eventName: "besa_verification", start: 0, end: 4_000_000_000 });
  assert.equal(snapshot.complete, true);
  assert.equal(snapshot.events.filter(event => event.status === "sent").length, 2);
  assert.equal((await store.meterInvoiceOutboxSnapshot({ tenantId: "tenant:other", customerId: "cus_besaTest",
    eventName: "besa_verification", start: 0, end: 4_000_000_000 })).events.length, 0,
  "invoice snapshots cannot cross tenant boundaries");
  const sampledIdentifier = String(firstReserved + 1).padStart(64, "0");
  const meterReport = { eventId: "evt_meter_report_e2e1", eventType: "v1.billing.meter.error_report_triggered",
    validationStart: new Date(at.getTime() - 60_000), validationEnd: at, errorCount: 1,
    errorCodes: ["meter_event_invalid_value"], eventIdentifiers: [sampledIdentifier], receivedAt: at };
  assert.equal(await store.recordStripeMeterErrorReport(meterReport), "recorded");
  assert.equal(await store.recordStripeMeterErrorReport(meterReport), "duplicate");
  assert.equal((await pool.query("SELECT status,last_error_code FROM public.besa_stripe_meter_outbox WHERE event_identifier=$1",
    [sampledIdentifier])).rows[0].status, "rejected", "an identified asynchronous Stripe failure is applied to its matching usage event");
  assert.equal((await pool.query("SELECT matched_event_count FROM public.besa_stripe_meter_error_reports WHERE event_id=$1",
    [meterReport.eventId])).rows[0].matched_event_count, 1);

  const secondReserved = results.findIndex((result, index) => result === "recorded" && index !== firstReserved);
  const concurrentReport = { ...meterReport, eventId: "evt_meter_report_race1",
    eventIdentifiers: [String(secondReserved + 1).padStart(64, "0")] };
  const concurrentReports = await Promise.all([
    store.recordStripeMeterErrorReport(concurrentReport),
    secondStore.recordStripeMeterErrorReport(concurrentReport),
  ]);
  assert.deepEqual([...concurrentReports].sort(), ["duplicate", "recorded"],
    "concurrent delivery of one Stripe report is recorded and correlated exactly once");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_error_reports WHERE event_id=$1",
    [concurrentReport.eventId])).rows[0].count, 1);
  assert.equal((await pool.query("SELECT status FROM public.besa_stripe_meter_outbox WHERE event_identifier=$1",
    [concurrentReport.eventIdentifiers[0]])).rows[0].status, "rejected",
  "the unique report claim and outbox reconciliation commit atomically under concurrent delivery");

  const reportLease = "shared-test-lease";
  await pool.query("UPDATE public.besa_commercial_tenants SET meter_lease_token=$2,meter_lease_until=$3 WHERE tenant_id=ANY($1::text[])",
    [["tenant:integration", "tenant:other"], reportLease, new Date(at.getTime() + 60_000).toISOString()]);
  await pool.query(
    "INSERT INTO public.besa_stripe_meter_outbox (event_identifier,tenant_id,stripe_customer_id,event_name,occurred_at,status,attempts,first_attempt_at,next_attempt_at,lease_token,lease_until,created_at) VALUES ($1,'tenant:integration','cus_besaTest','besa_verification',$3,'leased',1,$3,$3,$4,$5,$3),($2,'tenant:other','cus_besaTest','besa_verification',$3,'leased',1,$3,$3,$4,$5,$3)",
    ["9".repeat(64), "8".repeat(64), at.toISOString(), reportLease, new Date(at.getTime() + 60_000).toISOString()]);
  assert.equal(await store.recordStripeMeterErrorReport({ ...meterReport, eventId: "evt_meter_report_e2e2",
    eventIdentifiers: ["9".repeat(64)] }), "recorded");
  const tenantLeases = await pool.query("SELECT tenant_id,meter_lease_token FROM public.besa_commercial_tenants WHERE tenant_id=ANY($1::text[]) ORDER BY tenant_id",
    [["tenant:integration", "tenant:other"]]);
  assert.equal(tenantLeases.rows.find((row) => row.tenant_id === "tenant:integration").meter_lease_token, null);
  assert.equal(tenantLeases.rows.find((row) => row.tenant_id === "tenant:other").meter_lease_token, reportLease,
    "a report for one tenant cannot clear another tenant's in-flight meter lease");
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
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ('tenant:checkout-lifecycle','canceled',10)");
  const lifecycle = await store.reserveStripeCheckout({ tenantId: "tenant:checkout-lifecycle",
    idempotencyKey: "checkout-lifecycle-0001", priceId: "price_test", successUrl: "https://example.test/success",
    cancelUrl: "https://example.test/cancel", expiresAt: new Date(Date.now() + 22 * 3600000) });
  assert.equal(lifecycle.status, "reserved");
  const boundEvent = { tenantId: "tenant:checkout-lifecycle", customerId: "cus_lifecycle", providerKey: lifecycle.providerKey,
    subscriptionId: "sub_lifecycle", priceId: "price_test", at, entitlementExpiresAt: new Date(Date.now() + 3600_000) };
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, priceId: "price_other", eventId: "evt_wrongprice", eventType: "customer.subscription.created", created: 99, status: "active" }), "tenant-mismatch",
    "a different Stripe price cannot grant entitlement");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, eventId: "evt_lifecycle1", eventType: "customer.subscription.created", created: 100, status: "active" }), "applied");
  const lifecycleReserve = { tenantId: boundEvent.tenantId, idempotencyKey: "expiry-boundary-test-01",
    requestDigest: "a".repeat(64), monthlyLimit: 10, at };
  assert.equal(await store.reserve(lifecycleReserve), "recorded");
  await pool.query("UPDATE public.besa_commercial_tenants SET stripe_entitlement_expires_at=clock_timestamp() WHERE tenant_id=$1", [boundEvent.tenantId]);
  assert.equal(await secondStore.reserve(lifecycleReserve), "inactive", "expired access cannot reuse a committed result");
  assert.equal(await store.reserve({ ...lifecycleReserve, idempotencyKey: "expiry-boundary-test-02" }), "inactive", "expired access cannot reserve usage");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, eventId: "evt_lifecycle_renewal", eventType: "customer.subscription.updated", created: 101, status: "active" }), "applied");
  assert.equal(await store.reserve(lifecycleReserve), "duplicate", "a verified renewal restores access");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, entitlementExpiresAt: undefined,
    eventId: "evt_missing_period", eventType: "customer.subscription.updated", created: 102, status: "active" }), "applied");
  assert.equal(await store.reserve(lifecycleReserve), "inactive", "missing period evidence cannot grant access");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, priceId: "price_changed", eventId: "evt_changedprice", eventType: "customer.subscription.updated", created: 103, status: "active" }), "applied");
  assert.equal(await store.stripeCustomerForTenant(boundEvent.tenantId), undefined,
    "a bound subscription changed to an unreserved price loses access");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, subscriptionId: "sub_foreign", eventId: "evt_foreign", eventType: "customer.subscription.deleted", created: 101, status: "canceled" }), "tenant-mismatch");
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, eventId: "evt_lifecycle2", eventType: "customer.subscription.deleted", created: 103, status: "canceled" }), "applied",
    "a bound terminal cancellation wins a same-second update without granting access");
  const renewed = await store.reserveStripeCheckout({ tenantId: "tenant:checkout-lifecycle", idempotencyKey: "checkout-lifecycle-0002",
    priceId: "price_test", successUrl: "https://example.test/success", cancelUrl: "https://example.test/cancel", expiresAt: new Date(Date.now() + 22 * 3600000) });
  assert.equal(renewed.status, "reserved");
  assert.notEqual(renewed.providerKey, lifecycle.providerKey);
  assert.equal(await store.applyEntitlementEvent({ ...boundEvent, eventId: "evt_late_old", eventType: "customer.subscription.updated", created: 103, status: "active" }), "tenant-mismatch");
  await pool.query(`INSERT INTO public.besa_commercial_tenants
    (tenant_id,entitlement_status,monthly_limit,owner_issuer,owner_subject,stripe_customer_id)
    VALUES ('tenant:plan','canceled',10,'issuer','owner','cus_plan')`);
  const planCheckout = await store.reserveStripeCheckout({ tenantId: "tenant:plan", idempotencyKey: "plan-checkout-0001",
    priceId: "price_old", successUrl: "https://example.test/s", cancelUrl: "https://example.test/c",
    expiresAt: new Date(Date.now() + 3600000) });
  const planEvent = { tenantId: "tenant:plan", customerId: "cus_plan", subscriptionId: "sub_plan",
    providerKey: planCheckout.providerKey, priceId: "price_old", entitlementExpiresAt: new Date(Date.now() + 3600000), at };
  assert.equal(await store.applyEntitlementEvent({ ...planEvent, eventId: "evt_plan1", eventType: "customer.subscription.created", created: 100, status: "active" }), "applied");
  await store.finishStripeCheckout({ tenantId: "tenant:plan", providerKey: planCheckout.providerKey, sessionId: "cs_test_plan", state: "completed" });
  const change = { tenantId: "tenant:plan", issuer: "issuer", subject: "owner", requestKey: "plan-change-key-0001",
    subscriptionId: "sub_plan", itemId: "si_plan", fromPrice: "price_old", toPrice: "price_new", offerDigest: "a".repeat(64) };
  assert.equal((await store.reserveStripePlanChange({ ...change, subject: "other" })).status, "not-found");
  const changes = await Promise.all([store.reserveStripePlanChange(change), secondStore.reserveStripePlanChange(change)]);
  assert.equal(changes[0].providerKey, changes[1].providerKey);
  assert.equal((await store.reserveStripePlanChange({ ...change, toPrice: "price_other" })).status, "conflict");
  assert.equal(await store.applyEntitlementEvent({ ...planEvent, priceId: "price_new", itemId: "si_plan", eventId: "evt_plan2",
    eventType: "customer.subscription.updated", created: 101, status: "active" }), "applied");
  assert.equal((await store.reserveStripePlanChange(change)).status, "applied");
  assert.equal((await pool.query("SELECT stripe_entitlement_price_id AS price FROM public.besa_commercial_tenants WHERE tenant_id='tenant:plan'")).rows[0].price, "price_new");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);

  const account = { issuer: "https://identity.example.test/", subject: "owner-1" };
  const otherAccount = { issuer: "https://identity.example.test/", subject: "owner-2" };
  const verificationConfig = {
    policy: { version: 1, policyId: "policy:test", delegationRequired: false, rules: [] },
    audience: "https://receiver.example.test",
    trustStore: { version: 1, keys: [] },
    authorityTrustStore: { version: 1, keys: [] },
    delegationTrustStore: { version: 1, keys: [] },
    classificationPolicy: {
      version: 1,
      policyId: "classification:postgres-test",
      defaultOutcome: "DENY",
      rules: [{
        ruleId: "read-only",
        tools: ["demo.read"],
        operations: ["read"],
        resources: ["resource:demo"],
        allowedScopes: ["demo:read"],
        maxRisk: "low",
        exactConstraints: {},
        maximumConstraints: {},
        outcome: "ALLOW",
      }],
    },
  };
  const owned = await store.createOwnedTenant({ name: "Owner workspace", ...account,
    verification: verificationConfig, at });
  assert.ok(owned?.id);
  assert.equal((await store.listOwnedTenants(account)).find((tenant) => tenant.id === owned.id).entitlement, "canceled",
    "self-service account creation must not grant commercial execution access");
  assert.equal(await store.reserve({ tenantId: owned.id, idempotencyKey: "unpaid-onboarding-01",
    requestDigest: "a".repeat(64), monthlyLimit: 1000, at }), "inactive");
  assert.equal((await store.listOwnedTenants(account)).some((tenant) => tenant.id === owned.id), true);
  assert.equal((await store.listOwnedTenants(otherAccount)).some((tenant) => tenant.id === owned.id), false,
    "tenant ownership is bound to the OIDC issuer and subject");

  await store.createLoginTransaction({ stateHash: "a".repeat(64), nonce: "nonce", codeVerifier: "verifier",
    expiresAt: new Date(at.getTime() + 60_000).toISOString() });
  const consumed = await Promise.all([
    store.consumeLoginTransaction({ stateHash: "a".repeat(64), at: at.toISOString() }),
    store.consumeLoginTransaction({ stateHash: "a".repeat(64), at: at.toISOString() }),
  ]);
  assert.equal(consumed.filter(Boolean).length, 1, "OIDC login state is consumed atomically once");
  await store.createAccountSession({ tokenHash: "b".repeat(64), csrfHash: "c".repeat(64),
    ...account, authTime: Math.floor(at.getTime() / 1000), expiresAt: new Date(at.getTime() + 60_000).toISOString() });
  assert.equal((await store.resolveAccountSession({ tokenHash: "b".repeat(64), at: at.toISOString() })).subject,
    account.subject);
  assert.equal(await store.revokeAccountSession({ tokenHash: "b".repeat(64) }), true);
  assert.equal(await store.resolveAccountSession({ tokenHash: "b".repeat(64), at: at.toISOString() }), undefined);

  const apiSecret = randomBytes(32).toString("base64url");
  const apiKey = await store.createTenantApiKey({ tenantId: owned.id, ...account,
    keyHash: tenantApiKeyHash(apiSecret), at });
  assert.ok(apiKey?.keyId);
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(apiSecret))).id, owned.id);
  assert.equal(await store.revokeTenantApiKey({ tenantId: owned.id, keyId: apiKey.keyId,
    ...otherAccount, at }), false, "another account cannot revoke a tenant API key");
  assert.equal(await store.rotateTenantApiKey({ tenantId: owned.id, keyId: apiKey.keyId,
    ...otherAccount, keyHash: "d".repeat(64), at }), undefined);
  await assert.rejects(store.rotateTenantApiKey({ tenantId: owned.id, keyId: apiKey.keyId,
    ...account, keyHash: tenantApiKeyHash(apiSecret), at }), /duplicate key/);
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(apiSecret))).id, owned.id,
    "failed replacement rolls back revocation");
  const replacementHashes = ["d".repeat(64), "e".repeat(64)];
  const rotations = await Promise.all(replacementHashes.map((keyHash) => store.rotateTenantApiKey({
    tenantId: owned.id, keyId: apiKey.keyId, ...account, keyHash, at,
  })));
  assert.equal(rotations.filter(Boolean).length, 1, "concurrent rotation has one winner");
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(apiSecret)), undefined);
  const winner = rotations.findIndex(Boolean);
  assert.equal((await store.tenantForApiKeyHash(replacementHashes[winner])).id, owned.id);
  assert.equal(await store.tenantForApiKeyHash(replacementHashes[1 - winner]), undefined);
  await pool.query("UPDATE public.besa_tenant_api_keys SET expires_at=clock_timestamp() WHERE key_id=$1", [rotations[winner].keyId]);
  assert.equal(await store.tenantForApiKeyHash(replacementHashes[winner]), undefined,
    "expired API keys cannot authenticate even if not revoked");
  assert.equal(await store.revokeTenantApiKey({ tenantId: owned.id, keyId: rotations[winner].keyId,
    ...account, at }), true);
  assert.equal(await store.tenantForApiKeyHash(replacementHashes[winner]), undefined);

  const issuerKey = generateKeyPair();
  const issuerId = publicKeyId(issuerKey.publicKeyDer);
  const payload = { version: 1, challengeId: randomBytes(16).toString("hex"), tenantId: owned.id,
    purpose: "authority", publicKeyId: issuerId, publicKey: issuerKey.publicKeyDer,
    challenge: randomBytes(32).toString("base64url"), expiresAt: new Date(at.getTime() + 60_000).toISOString() };
  const payloadDigest = createHash("sha256").update(canonicalize(payload)).digest("hex");
  assert.equal(await store.createTrustEnrollmentChallenge({ challengeId: payload.challengeId,
    tenantId: owned.id, ...account, purpose: payload.purpose, publicKeyId: issuerId,
    publicKey: issuerKey.publicKeyDer, challenge: payload.challenge, payloadDigest,
    expiresAt: payload.expiresAt, at }), true);
  assert.equal(await store.getTrustEnrollmentChallenge({ challengeId: payload.challengeId,
    tenantId: owned.id, ...otherAccount, at: at.toISOString() }), undefined,
  "challenge state is not readable across tenant ownership boundaries");
  const activated = await Promise.all([
    store.activateTrustEnrollment({ challengeId: payload.challengeId, tenantId: owned.id,
      ...account, payloadDigest, anchor: { publicKeyId: issuerId, publicKey: issuerKey.publicKeyDer,
        status: "active", addedAt: at.toISOString() }, at }),
    store.activateTrustEnrollment({ challengeId: payload.challengeId, tenantId: owned.id,
      ...account, payloadDigest, anchor: { publicKeyId: issuerId, publicKey: issuerKey.publicKeyDer,
        status: "active", addedAt: at.toISOString() }, at }),
  ]);
  assert.equal(activated.filter(Boolean).length, 1, "a trust-enrollment challenge activates at most once");
  const persistedTrust = (await pool.query("SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    [owned.id])).rows[0].verification_config;
  assert.deepEqual(persistedTrust.classificationPolicy, verificationConfig.classificationPolicy,
    "receiver-owned classification policy persists with the tenant trust configuration");
  assert.equal(persistedTrust.authorityTrustStore.keys[0].publicKeyId, issuerId);
  assert.equal(await store.revokeTrustAnchor({ tenantId: owned.id, ...otherAccount, purpose: "authority", keyId: issuerId, at }), false);
  assert.equal(await store.revokeTrustAnchor({ tenantId: owned.id, ...account, purpose: "authority", keyId: issuerId, at }), true);
  const revokedTrust = (await pool.query("SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    [owned.id])).rows[0].verification_config;
  assert.equal(revokedTrust.authorityTrustStore.keys[0].status, "revoked");
  assert.ok((await store.listTenantControlAudit({ tenantId: owned.id, ...account })).length >= 5);
  const auditRows = await store.listTenantControlAudit({ tenantId: owned.id, ...account });
  const auditEventId = auditRows[0].eventId;
  await assert.rejects(pool.query("UPDATE public.besa_tenant_control_audit SET details='{}'::jsonb WHERE event_id=$1",
    [auditEventId]), /append-only/);
  await assert.rejects(pool.query("DELETE FROM public.besa_tenant_control_audit WHERE event_id=$1", [auditEventId]), /append-only/);
  await assert.rejects(pool.query("TRUNCATE public.besa_tenant_control_audit"), /append-only/);
  assert.equal((await store.listTenantControlAudit({ tenantId: owned.id, ...account })).length, auditRows.length,
    "control audit rows reject update, delete, and truncate mutations");

  process.stdout.write(JSON.stringify({ image, concurrentRequests: 12, reservations: 2,
    monthlyLimitFailClosed: true, idempotency: "tenant-scoped", aggregateCounter: "transactional-with-legacy-backfill",
    stripeMeterOutbox: "transactional-idempotent-per-customer-worker-lease-and-bounded-retry-window", cancellation: "applied",
    staleEvent: "ignored", ambiguousTimestamp: "indeterminate-fail-closed",
    accountOwnership: "issuer-subject-bound", loginState: "atomic-single-use",
    apiKeyRotation: "hash-only-and-revocable", trustEnrollment: "owner-plus-proof-of-possession-single-use",
    controlAudit: "update-delete-truncate-trigger-guards" }) + "\n");
} finally {
  if (pool) await pool.end().catch(() => undefined);
  if (container) spawnSync("docker", ["rm", "--force", container], { stdio: "ignore", timeout: 30_000 });
}
