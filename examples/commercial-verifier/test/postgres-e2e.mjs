import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "../src/postgres-usage-store.mjs";
import { canonicalize, generateKeyPair, publicKeyId, signWithKeyPair } from "@dorigjo/besa";
import { tenantApiKeyHash } from "../src/engine.mjs";
import { createTenantControlPlane } from "../src/tenant-control.mjs";
import { createStripeSandbox } from "../src/stripe-billing.mjs";
import { postgresE2EDiagnostic } from "./postgres-e2e-diagnostics.mjs";

const image = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const name = `besa-commercial-${process.pid}-${randomBytes(5).toString("hex")}`;
const password = randomBytes(24).toString("base64url");
const DOCKER_PULL_TIMEOUT_MS = 180_000;
const DOCKER_RUN_TIMEOUT_MS = 30_000;
const DOCKER_CLEANUP_TIMEOUT_MS = 30_000;
let container;
let pool;
let phase = "schema-sync";
let testFailure;
let cleanupFailure;
let postgresClientClosed = false;
let postgresContainerRemoved = false;
function docker(args, timeout) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout, maxBuffer: 8 * 1024 * 1024 });
  if (result.error) throw Object.assign(new Error("Docker subprocess failed"), {
    code: result.error.code ?? "DOCKER_SPAWN_FAILED", operation: args[0], stderr: result.stderr,
  });
  if (result.status !== 0) throw Object.assign(new Error("Docker command failed"), {
    code: "DOCKER_EXIT_NONZERO", operation: args[0], exitCode: result.status,
    stderr: result.stderr || result.stdout,
  });
  return result.stdout.trim();
}

try {
  assert.equal(COMMERCIAL_SCHEMA_SQL,
    readFileSync(fileURLToPath(new URL("../schema.sql", import.meta.url)), "utf8"));
  phase = "postgres-image-pull";
  docker(["pull", "--quiet", image], DOCKER_PULL_TIMEOUT_MS);
  phase = "container-start";
  container = docker(["run", "--detach", "--rm", "--name", name,
    "--env", "POSTGRES_USER=besa", `--env=POSTGRES_PASSWORD=${password}`,
    "--env", "POSTGRES_DB=besa_commercial", "--publish", "127.0.0.1::5432", "--pull=never", image],
  DOCKER_RUN_TIMEOUT_MS);
  phase = "host-port-discovery";
  const port = Number(docker(["port", container, "5432/tcp"], DOCKER_RUN_TIMEOUT_MS).split(":").at(-1));
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw Object.assign(new Error("Docker returned an invalid PostgreSQL host port"), { code: "DOCKER_PORT_INVALID" });
  }
  pool = new Pool({ connectionString: `postgres://besa:${password}@127.0.0.1:${port}/besa_commercial`,
    max: 20, connectionTimeoutMillis: 1_000 });
  let ready = false;
  let lastReadinessError;
  phase = "postgres-readiness";
  for (let attempt = 0; attempt < 60 && !ready; attempt++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch (error) { lastReadinessError = error; await new Promise((resolve) => setTimeout(resolve, 500)); }
  }
  if (!ready) {
    throw Object.assign(new Error("PostgreSQL readiness deadline exceeded"), {
      code: "POSTGRES_READINESS_TIMEOUT", cause: lastReadinessError,
    });
  }
  phase = "schema-migration";
  await pool.query(`CREATE TABLE public.besa_commercial_tenants (
    tenant_id text PRIMARY KEY,
    entitlement_status text NOT NULL CHECK (entitlement_status IN ('active', 'past_due', 'canceled', 'indeterminate')),
    monthly_limit bigint NOT NULL CHECK (monthly_limit > 0),
    stripe_customer_id text UNIQUE,
    last_billing_event_created bigint NOT NULL DEFAULT 0,
    last_billing_event_status text NOT NULL DEFAULT 'indeterminate'
  )`);
  await pool.query(`CREATE TABLE public.besa_verification_usage (
    tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
    usage_month date NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
    request_digest text NOT NULL CHECK (length(request_digest) = 64 AND request_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
  )`);
  await pool.query(`CREATE TABLE public.besa_tenant_api_keys (
    key_id text PRIMARY KEY, tenant_id text NOT NULL REFERENCES public.besa_commercial_tenants(tenant_id),
    key_hash text NOT NULL UNIQUE, created_by_issuer text NOT NULL, created_by_subject text NOT NULL,
    created_at timestamptz NOT NULL, revoked_at timestamptz
  )`);
  const legacyKeySecret = randomBytes(32).toString("base64url");
  const legacyKeyCreatedAt = new Date(Date.now() - 120 * 24 * 60 * 60 * 1000);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ('tenant:legacy-key','active',10)");
  await pool.query(`INSERT INTO public.besa_tenant_api_keys
    (key_id,tenant_id,key_hash,created_by_issuer,created_by_subject,created_at)
    VALUES ($1,$2,$3,$4,$5,$6::timestamptz)`,
    ["key:legacy", "tenant:legacy-key", tenantApiKeyHash(legacyKeySecret),
      "https://identity.example.test/", "legacy-owner", legacyKeyCreatedAt.toISOString()]);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  await pool.query("ALTER TABLE public.besa_tenant_control_audit DROP CONSTRAINT besa_tenant_control_audit_event_type_check");
  await pool.query(`ALTER TABLE public.besa_tenant_control_audit
    ADD CONSTRAINT besa_tenant_control_audit_event_type_check CHECK (event_type IN
      ('tenant.created', 'api_key.created', 'api_key.revoked', 'trust_anchor.enrolled', 'trust_anchor.revoked'))`);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  await pool.query("ALTER TABLE public.besa_stripe_checkout_attempts DROP COLUMN managed_payments_enabled");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  const managedPaymentsMigration = await pool.query(
    "SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='besa_stripe_checkout_attempts' AND column_name='managed_payments_enabled'");
  assert.equal(managedPaymentsMigration.rows[0]?.is_nullable, "YES",
    "migration adds a nullable snapshot so pre-existing attempts retain their original omitted parameter");
  const auditEventConstraint = await pool.query(
    "SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE conrelid='public.besa_tenant_control_audit'::regclass AND conname='besa_tenant_control_audit_event_type_check'");
  assert.match(auditEventConstraint.rows[0].definition, /trust_anchor\.enrollment_challenge_created/u,
    "schema migration must expand a pre-existing control-audit event constraint");
  assert.match(auditEventConstraint.rows[0].definition, /api_key\.rotated/u,
    "schema migration must include the atomic API-key rotation event");
  const usageColumns = await pool.query("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='besa_verification_usage'");
  assert.ok(usageColumns.rows.some((row) => row.column_name === "verification_result"),
    "schema migration adds result caching to an existing usage table");
  assert.ok((await pool.query("SELECT 1 FROM pg_constraint WHERE conname='besa_verification_lease_check' AND conrelid='public.besa_verification_usage'::regclass")).rowCount === 1,
    "schema migration installs the lease consistency constraint on existing tables");
  const apiKeyExpiryColumn = await pool.query(
    "SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='besa_tenant_api_keys' AND column_name='expires_at'");
  assert.equal(apiKeyExpiryColumn.rows[0]?.is_nullable, "NO",
    "API keys must have a non-null expiration after both fresh install and migration");
  phase = "commercial-postgres-assertions";
  const migratedKey = await pool.query("SELECT expires_at FROM public.besa_tenant_api_keys WHERE key_id='key:legacy'");
  assert.equal(new Date(migratedKey.rows[0].expires_at).getTime(),
    legacyKeyCreatedAt.getTime() + 90 * 24 * 60 * 60 * 1000,
    "legacy keys receive a deterministic 90-day expiry from their recorded creation time");
  const at = new Date();
  const currentMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), 1)).toISOString().slice(0, 10);
  const previousMonth = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 1)).toISOString().slice(0, 10);
  const nextMonthAt = new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() + 1, 1));
  const nextMonth = nextMonthAt.toISOString().slice(0, 10);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_customer_id, stripe_meter_event_name) VALUES ($1,'active',2,'cus_besaTest','besa_verification')", ["tenant:integration"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',1)", ["tenant:other"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_meter_event_name) VALUES ($1,'active',5,'besa_verification')", ["tenant:bad-meter"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',5)", ["tenant:idempotency"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'active',5),($2,'active',5)",
    ["tenant:checkout", "tenant:checkout-other"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit) VALUES ($1,'canceled',5)",
    ["tenant:checkout-recovery"]);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id, entitlement_status, monthly_limit, stripe_customer_id) VALUES ($1,'canceled',5,'cus_multiSubscription')",
    ["tenant:multi-subscription"]);
  await pool.query("INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1,$2::date,$3,$4,$5::timestamptz)",
    ["tenant:integration", previousMonth, "legacy-usage-entry-01", "b".repeat(64), new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth() - 1, 15)).toISOString()]);
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", previousMonth])).rows[0].count, 1, "schema migration backfills existing usage");
  const store = new PostgresCommercialStore(pool);
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(legacyKeySecret)), undefined,
    "legacy API keys already beyond their migration expiry must not authenticate");
  const secondStore = new PostgresCommercialStore(pool);
  const subEvent = (eventId, subscriptionId, created, status) => ({ eventId,
    eventType: status === "canceled" ? "customer.subscription.deleted" : "customer.subscription.updated",
    tenantId: "tenant:multi-subscription", customerId: "cus_multiSubscription", subscriptionId,
    created, status, at: new Date(created * 1000) });
  assert.equal(await store.applyEntitlementEvent(subEvent("evt_multi_A_active", "sub_multiA", 101, "active")), "applied");
  assert.equal(await secondStore.applyEntitlementEvent(subEvent("evt_multi_B_active", "sub_multiB", 102, "active")), "applied");
  assert.equal(await store.applyEntitlementEvent(subEvent("evt_multi_B_canceled", "sub_multiB", 103, "canceled")), "applied");
  assert.equal((await pool.query("SELECT entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    ["tenant:multi-subscription"])).rows[0].entitlement_status, "active",
  "canceling one subscription cannot remove an entitlement still backed by another active subscription");
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:multi-subscription", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
    idempotencyKey: "checkout-multi-subscription-01", expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status,
  "subscription-exists", "another checkout remains blocked while any known subscription is active");
  assert.equal(await secondStore.applyEntitlementEvent(subEvent("evt_multi_A_stale", "sub_multiA", 100, "canceled")), "stale",
    "an older event cannot overwrite the state of its own subscription");
  assert.equal(await store.applyEntitlementEvent(subEvent("evt_multi_A_canceled", "sub_multiA", 104, "canceled")), "applied");
  assert.equal((await pool.query("SELECT entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    ["tenant:multi-subscription"])).rows[0].entitlement_status, "canceled",
  "the tenant becomes canceled only after all known subscriptions are canceled");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_subscriptions WHERE tenant_id=$1",
    ["tenant:multi-subscription"])).rows[0].count, 2);
  const checkoutExpiry = new Date(Date.now() + 22 * 60 * 60 * 1000);
  const checkoutClaims = await Promise.all(Array.from({ length: 12 }, (_, index) => {
    const checkoutStore = index % 2 === 0 ? store : secondStore;
    return checkoutStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "production",
      priceId: "price_Production", successUrl: "https://app.example/success",
      cancelUrl: "https://app.example/cancel", idempotencyKey: `checkout-concurrent-${String(index).padStart(4, "0")}`,
      expiresAt: checkoutExpiry, managedPaymentsEnabled: index % 2 === 0 });
  }));
  assert.equal(checkoutClaims.filter((claim) => claim.status === "reserved").length, 1,
    "row lock permits only one checkout reservation for a tenant across store instances");
  assert.equal(checkoutClaims.filter((claim) => claim.status === "checkout-pending").length, 11);
  const winningIndex = checkoutClaims.findIndex((claim) => claim.status === "reserved");
  const winningKey = `checkout-concurrent-${String(winningIndex).padStart(4, "0")}`;
  const winner = checkoutClaims[winningIndex];
  const retriedCheckout = await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "production",
    priceId: "price_Changed", successUrl: "https://changed.example/success",
    cancelUrl: "https://changed.example/cancel", idempotencyKey: winningKey, expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000),
    managedPaymentsEnabled: !winner.managedPaymentsEnabled });
  assert.equal(retriedCheckout.status, "reserved");
  assert.equal(retriedCheckout.providerIdempotencyKey, winner.providerIdempotencyKey,
    "same-key retries preserve the provider idempotency key after process or network failure");
  assert.equal(retriedCheckout.priceId, "price_Production");
  assert.equal(retriedCheckout.successUrl, "https://app.example/success");
  assert.equal(retriedCheckout.cancelUrl, "https://app.example/cancel");
  assert.equal(retriedCheckout.managedPaymentsEnabled, winner.managedPaymentsEnabled,
    "same-key retries preserve the original Managed Payments parameter despite later process configuration changes");
  assert.equal(retriedCheckout.expiresAt.getTime(), winner.expiresAt.getTime());
  await pool.query("UPDATE public.besa_stripe_checkout_attempts SET managed_payments_enabled=NULL WHERE tenant_id=$1",
    ["tenant:checkout"]);
  const legacyCheckoutRetry = await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
    idempotencyKey: winningKey, expiresAt: checkoutExpiry, managedPaymentsEnabled: true });
  assert.equal(legacyCheckoutRetry.managedPaymentsEnabled, null,
    "pre-migration reservation rows retain the legacy omitted-parameter request on retry");
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: winningKey, expiresAt: checkoutExpiry })).status,
  "checkout-pending", "same idempotency key cannot be reused for a different plan");
  assert.equal(await store.recordStripeCheckoutSession({ tenantId: "tenant:checkout", idempotencyKey: winningKey,
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_checkoutE2E01" }), true);
  assert.equal(await secondStore.recordStripeCheckoutSession({ tenantId: "tenant:checkout", idempotencyKey: winningKey,
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_checkoutE2E01" }), true);
  assert.equal(await secondStore.recordStripeCheckoutSession({ tenantId: "tenant:checkout", idempotencyKey: winningKey,
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_substituted01" }), false,
  "a checkout attempt cannot be rebound to another provider session");
  const checkoutColumns = await pool.query("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='besa_stripe_checkout_attempts'");
  assert.ok(checkoutColumns.rows.some((row) => row.column_name === "stripe_session_id"));
  assert.ok(checkoutColumns.rows.some((row) => row.column_name === "managed_payments_enabled"));
  assert.ok(checkoutColumns.rows.some((row) => row.column_name === "idempotency_key_hash"));
  assert.ok(!checkoutColumns.rows.some((row) => row.column_name === "idempotency_key"));
  assert.ok(!checkoutColumns.rows.some((row) => row.column_name === "checkout_url"),
    "bearer checkout URL is not persisted");
  const savedCheckoutKey = (await pool.query("SELECT idempotency_key_hash FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1",
    ["tenant:checkout"])).rows[0].idempotency_key_hash;
  assert.equal(savedCheckoutKey, createHash("sha256").update(winningKey, "utf8").digest("hex"));
  assert.notEqual(savedCheckoutKey, winningKey, "client idempotency key is stored only as a digest");
  await pool.query("UPDATE public.besa_stripe_checkout_attempts SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1",
    ["tenant:checkout"]);
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-after-expiry-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "checkout-expiry-unconfirmed",
  "database time alone cannot release a checkout while the provider session may still complete");
  assert.equal(await store.finishStripeCheckout({ tenantId: "tenant:checkout",
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_checkoutE2E01", state: "expired" }), true,
  "a matched provider expiration event releases only its exact attempt");
  assert.equal(await secondStore.finishStripeCheckout({ tenantId: "tenant:checkout",
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_checkoutE2E01", state: "expired" }), true,
  "replaying the same terminal expiration is idempotent");
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: winningKey,
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "checkout-terminal",
  "a confirmed terminal attempt cannot silently create a new provider session with the same client key");
  const replacementCheckout = await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-after-expiry-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) });
  assert.equal(replacementCheckout.status, "reserved");
  assert.notEqual(replacementCheckout.providerIdempotencyKey, winner.providerIdempotencyKey,
    "expired sessions receive a fresh Stripe idempotency key rather than reusing the old provider result");
  assert.equal(await store.recordStripeCheckoutSession({ tenantId: "tenant:checkout", idempotencyKey: winningKey,
    providerIdempotencyKey: winner.providerIdempotencyKey, sessionId: "cs_test_checkoutE2E01" }), false,
  "an expired attempt cannot bind a provider response after its reservation was replaced");
  const replacementSession = "cs_test_checkoutE2E02";
  assert.equal(await store.recordStripeCheckoutSession({ tenantId: "tenant:checkout", idempotencyKey: "checkout-after-expiry-01",
    providerIdempotencyKey: replacementCheckout.providerIdempotencyKey, sessionId: replacementSession }), true);
  assert.equal(await store.finishStripeCheckout({ tenantId: "tenant:checkout",
    providerIdempotencyKey: replacementCheckout.providerIdempotencyKey, sessionId: replacementSession, state: "completed" }), true);
  await pool.query("UPDATE public.besa_stripe_checkout_attempts SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1",
    ["tenant:checkout"]);
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-after-completion-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "checkout-pending",
  "an ambiguously provisioned completed session cannot be replaced until subscription state is reconciled");
  await pool.query("UPDATE public.besa_commercial_tenants SET entitlement_status='canceled',stripe_customer_id='cus_checkoutRenewal' WHERE tenant_id=$1",
    ["tenant:checkout"]);
  assert.equal((await store.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-after-expiry-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "checkout-terminal",
  "a new subscription requires a fresh client idempotency key after the prior session completed");
  const renewalCheckout = await store.reserveStripeCheckout({ tenantId: "tenant:checkout", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-after-cancellation-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) });
  assert.equal(renewalCheckout.status, "reserved",
    "an explicitly canceled subscription can create a fresh checkout after a completed attempt");
  assert.equal(renewalCheckout.customerId, "cus_checkoutRenewal",
    "resubscription reuses the already-bound Stripe customer");
  assert.equal((await secondStore.reserveStripeCheckout({ tenantId: "tenant:checkout-other", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-other-tenant-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "reserved",
  "pending checkout state is tenant-isolated");
  assert.equal((await store.reserveStripeCheckout({ tenantId: "tenant:integration", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-active-tenant-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status, "subscription-exists",
  "an already-subscribed tenant cannot create another checkout session");

  const recoveryAttempt = await store.reserveStripeCheckout({ tenantId: "tenant:checkout-recovery", plan: "business",
    priceId: "price_Business", successUrl: "https://app.example/success",
    cancelUrl: "https://app.example/cancel", idempotencyKey: "checkout-recovery-attempt-01",
    expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) });
  assert.equal(recoveryAttempt.status, "reserved");
  const recoverySession = "cs_test_recoveryE2E01";
  assert.equal(await store.recordStripeCheckoutSession({ tenantId: "tenant:checkout-recovery",
    idempotencyKey: "checkout-recovery-attempt-01", providerIdempotencyKey: recoveryAttempt.providerIdempotencyKey,
    sessionId: recoverySession }), true);
  const checkoutEvent = { id: "evt_checkoutRecovery01", type: "checkout.session.completed", created: Math.floor(Date.now() / 1000),
    livemode: false, data: { object: { object: "checkout.session", id: recoverySession, mode: "subscription",
      status: "complete", payment_status: "paid", customer: "cus_checkoutRecovery", subscription: "sub_checkoutRecovery",
      metadata: { tenant_id: "tenant:checkout-recovery", besa_checkout_attempt: recoveryAttempt.providerIdempotencyKey } } } };
  await pool.query(`CREATE SEQUENCE public.besa_test_entitlement_failure_seq START 1;
    CREATE FUNCTION public.besa_test_fail_first_entitlement() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.tenant_id = 'tenant:checkout-recovery' AND nextval('public.besa_test_entitlement_failure_seq') = 1 THEN
        RAISE EXCEPTION 'synthetic transient entitlement database failure';
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER besa_test_fail_first_entitlement BEFORE INSERT ON public.besa_stripe_events
    FOR EACH ROW EXECUTE FUNCTION public.besa_test_fail_first_entitlement();`);
  const billing = createStripeSandbox({ stripe: { webhooks: { constructEvent: () => checkoutEvent } },
    secretKey: "sk_test_disposable_key_12345678", webhookSecret: "whsec_disposable", store });
  assert.deepEqual(await billing.handleWebhook(Buffer.from("synthetic"), "synthetic-signature"),
    { status: 503, reasonCode: "STRIPE_ENTITLEMENT_STORE_UNAVAILABLE" });
  assert.equal((await pool.query("SELECT attempt_state FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1",
    ["tenant:checkout-recovery"])).rows[0].attempt_state, "completed",
  "successful provider checkout remains recorded while local entitlement application is retried");
  assert.equal((await pool.query("SELECT entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    ["tenant:checkout-recovery"])).rows[0].entitlement_status, "canceled",
  "failed entitlement transaction does not partially activate the tenant");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_events WHERE tenant_id=$1",
    ["tenant:checkout-recovery"])).rows[0].count, 0,
  "database failure rolls back the billing event and entitlement transaction");
  assert.deepEqual(await billing.handleWebhook(Buffer.from("synthetic"), "synthetic-signature"),
    { status: 200, reasonCode: "STRIPE_EVENT_APPLIED" },
  "a Stripe retry can idempotently reapply entitlement after checkout terminal state was committed");
  assert.deepEqual((await pool.query("SELECT entitlement_status,stripe_customer_id FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    ["tenant:checkout-recovery"])).rows[0], { entitlement_status: "active", stripe_customer_id: "cus_checkoutRecovery" });
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_events WHERE tenant_id=$1",
    ["tenant:checkout-recovery"])).rows[0].count, 1, "retried webhook event is persisted exactly once");

  await assert.rejects(() => store.reserve({ tenantId: "tenant:bad-meter", idempotencyKey: "bad-meter-request-01",
    requestDigest: "c".repeat(64), meterIdentifier: "d".repeat(64), monthlyLimit: 5, at,
    verificationLeaseToken: randomUUID() }), /incomplete billing configuration/);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1", ["tenant:bad-meter"])).rows[0].count, 0,
    "metered tenant without a customer fails closed before usage reservation");
  const candidateTokens = Array.from({ length: 12 }, () => randomUUID());
  const candidates = Array.from({ length: 12 }, (_, index) => store.reserve({
    tenantId: "tenant:integration", idempotencyKey: `integration-request-${String(index).padStart(4, "0")}`,
    requestDigest: String(index).padStart(64, "0"), meterIdentifier: String(index + 1).padStart(64, "0"), monthlyLimit: 99, at,
    verificationLeaseToken: candidateTokens[index],
  }));
  const results = await Promise.all(candidates);
  assert.equal(results.filter((result) => result === "recorded").length, 2);
  assert.equal(results.filter((result) => result === "limit").length, 10);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "billable reservations enqueue one metering event in the same transaction");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2, "reapplying schema does not double-count");
  const firstReserved = results.findIndex((result) => result === "recorded");
  const reservedKey = `integration-request-${String(firstReserved).padStart(4, "0")}`;
  const reservedDigest = String(firstReserved).padStart(64, "0");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at, verificationLeaseToken: randomUUID() }), "in-progress");
  const originalResult = { status: 200, body: { tenantId: "tenant:integration", valid: true,
    checkedAt: at.toISOString(), usage: { idempotent: false } } };
  assert.equal(await store.completeVerification({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, verificationLeaseToken: candidateTokens[firstReserved], result: originalResult }), true);
  assert.deepEqual(await secondStore.getVerificationResult({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest }), originalResult, "completed response persists across store instances");
  assert.equal(await secondStore.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at, verificationLeaseToken: randomUUID() }), "duplicate");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1", ["tenant:integration"])).rows[0].count, 2,
    "idempotent usage retries do not duplicate outbox events");
  assert.equal(await store.reserve({ tenantId: "tenant:integration", idempotencyKey: reservedKey,
    requestDigest: "f".repeat(64), monthlyLimit: 99, at, verificationLeaseToken: randomUUID() }), "conflict");
  assert.equal(await store.reserve({ tenantId: "tenant:missing", idempotencyKey: "integration-request-0099",
    requestDigest: "9".repeat(64), monthlyLimit: 99, at, verificationLeaseToken: randomUUID() }), "inactive");
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: "next-month-request-01",
    requestDigest: "a".repeat(64), monthlyLimit: 1, at: nextMonthAt, verificationLeaseToken: randomUUID() }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", nextMonth])).rows[0].count, 1);
  assert.equal(await store.reserve({ tenantId: "tenant:other", idempotencyKey: reservedKey,
    requestDigest: reservedDigest, monthlyLimit: 99, at, verificationLeaseToken: randomUUID() }), "recorded");
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:other", currentMonth])).rows[0].count, 1);

  const duplicateKey = "concurrent-idempotency-0001";
  const duplicateDigest = "e".repeat(64);
  const duplicateTokens = Array.from({ length: 8 }, () => randomUUID());
  const duplicateClaims = await Promise.all(duplicateTokens.map((token, index) =>
    (index % 2 ? store : secondStore).reserve({ tenantId: "tenant:idempotency", idempotencyKey: duplicateKey,
      requestDigest: duplicateDigest, monthlyLimit: 5, at, verificationLeaseToken: token })));
  assert.equal(duplicateClaims.filter((result) => result === "recorded").length, 1);
  assert.equal(duplicateClaims.filter((result) => result === "in-progress").length, 7,
    "concurrent duplicate requests across independent store instances must not acquire verification work");
  const winnerIndex = duplicateClaims.indexOf("recorded");
  const duplicateResult = { status: 200, body: { tenantId: "tenant:idempotency", valid: false,
    checkedAt: at.toISOString(), usage: { idempotent: false } } };
  assert.equal(await secondStore.completeVerification({ tenantId: "tenant:idempotency", idempotencyKey: duplicateKey,
    requestDigest: duplicateDigest, verificationLeaseToken: duplicateTokens[winnerIndex], result: duplicateResult }), true);
  assert.deepEqual(await store.getVerificationResult({ tenantId: "tenant:idempotency", idempotencyKey: duplicateKey,
    requestDigest: duplicateDigest }), duplicateResult);
  assert.equal(await store.getVerificationResult({ tenantId: "tenant:other", idempotencyKey: duplicateKey,
    requestDigest: duplicateDigest }), undefined, "cached results remain tenant scoped");
  assert.equal(await store.reserve({ tenantId: "tenant:idempotency", idempotencyKey: duplicateKey,
    requestDigest: duplicateDigest, monthlyLimit: 5, at, verificationLeaseToken: randomUUID() }), "duplicate");

  const abandonedKey = "abandoned-verification-0001";
  const abandonedDigest = "d".repeat(64);
  const oldToken = randomUUID();
  assert.equal(await store.reserve({ tenantId: "tenant:idempotency", idempotencyKey: abandonedKey,
    requestDigest: abandonedDigest, monthlyLimit: 5, at, verificationLeaseToken: oldToken }), "recorded");
  await pool.query("UPDATE public.besa_verification_usage SET verification_lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND idempotency_key=$2",
    ["tenant:idempotency", abandonedKey]);
  const newToken = randomUUID();
  assert.equal(await secondStore.reserve({ tenantId: "tenant:idempotency", idempotencyKey: abandonedKey,
    requestDigest: abandonedDigest, monthlyLimit: 5, at, verificationLeaseToken: newToken }), "retry");
  assert.equal(await store.completeVerification({ tenantId: "tenant:idempotency", idempotencyKey: abandonedKey,
    requestDigest: abandonedDigest, verificationLeaseToken: oldToken, result: duplicateResult }), false,
  "an expired worker cannot overwrite the reclaimed result");
  assert.equal(await secondStore.completeVerification({ tenantId: "tenant:idempotency", idempotencyKey: abandonedKey,
    requestDigest: abandonedDigest, verificationLeaseToken: newToken, result: duplicateResult }), true);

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

  const sourceHash = createHash("sha256").update("synthetic-source-a").digest("hex");
  // Pin the bucket ahead of the clock to prevent a minute rollover during claims.
  await pool.query(`INSERT INTO public.besa_source_api_rate_limits (source_hash,window_start,request_count)
    VALUES ($1,date_trunc('minute',clock_timestamp()) + interval '1 day',1)`, [sourceHash]);
  const sourceClaims = await Promise.all(Array.from({ length: 100 }, (_, index) =>
    (index % 2 ? store : secondStore).consumeSourceRequestLimit({ sourceHash, limit: 38 })));
  assert.equal(sourceClaims.filter(Boolean).length, 37,
    "independent application instances share one atomic source request limit");
  assert.equal((await pool.query("SELECT request_count FROM public.besa_source_api_rate_limits WHERE source_hash=$1",
    [sourceHash])).rows[0].request_count, 39,
  "source request counter saturates on the first denied request");
  const otherSourceHash = createHash("sha256").update("synthetic-source-b").digest("hex");
  assert.equal(await secondStore.consumeSourceRequestLimit({ sourceHash: otherSourceHash, limit: 1 }), true,
    "source buckets are isolated");
  await pool.query(`UPDATE public.besa_source_api_rate_limits
    SET window_start=date_trunc('minute',clock_timestamp()) + interval '1 day' WHERE source_hash=$1`, [otherSourceHash]);
  assert.equal(await store.consumeSourceRequestLimit({ sourceHash: otherSourceHash, limit: 1 }), false,
    "the shared source bucket rejects the next concurrent-instance claim");
  await pool.query(`INSERT INTO public.besa_source_api_rate_limits (source_hash,window_start,request_count)
    VALUES ($1,date_trunc('minute',clock_timestamp()) - interval '2 days',10)`,
    [createHash("sha256").update("synthetic-expired-source").digest("hex")]);
  await store.consumeSourceRequestLimit({ sourceHash: sourceHash, limit: 120 });
  assert.equal((await pool.query("SELECT 1 FROM public.besa_source_api_rate_limits WHERE source_hash=$1",
    [createHash("sha256").update("synthetic-expired-source").digest("hex")])).rowCount, 0,
  "bounded cleanup removes stale source keys on subsequent traffic");
  const unavailableRateStore = new PostgresCommercialStore({
    connect: async () => { throw new Error("offline"); },
    query: async () => { throw new Error("offline"); },
  });
  await assert.rejects(unavailableRateStore.consumeSourceRequestLimit({ sourceHash, limit: 10 }), /offline/,
    "database failure is surfaced to the HTTP layer for fail-closed handling");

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
    retryDelayMs: 900_000, errorCode: "STRIPE_RATE_LIMIT", disposition: "retry",
  }), "pending");
  const retrySchedule = (await pool.query(
    "SELECT next_attempt_at > clock_timestamp() AS scheduled FROM public.besa_stripe_meter_outbox WHERE event_identifier=$1",
    [secondClaim.events[0].event_identifier])).rows[0];
  assert.equal(retrySchedule?.scheduled, true, "provider failure schedules a future retry using database time");
  assert.equal((await store.claimStripeMeterEvents({ limit: 10 })).events.length, 0,
    "a scheduled retry cannot be claimed before it is due");
  await pool.query("UPDATE public.besa_stripe_meter_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE event_identifier=$1 AND status='pending'",
    [secondClaim.events[0].event_identifier]);
  const retryClaim = await store.claimStripeMeterEvents({ limit: 10 });
  assert.equal(retryClaim.events.length, 1);
  assert.equal(retryClaim.events[0].event_identifier, secondClaim.events[0].event_identifier,
    "provider retries retain the original deduplication identifier");
  assert.equal(await store.completeStripeMeterEvent({ eventIdentifier: retryClaim.events[0].event_identifier,
    leaseToken: retryClaim.events[0].lease_token }), true);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_stripe_meter_outbox WHERE tenant_id=$1 AND status='sent'", ["tenant:integration"])).rows[0].count, 2);
  const claimAt = (await pool.query("SELECT clock_timestamp() - interval '1 second' AS now")).rows[0].now;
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
  const canceledCheckout = await store.reserveStripeCheckout({ tenantId: "tenant:integration", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
    idempotencyKey: "checkout-canceled-customer-01", expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) });
  assert.equal(canceledCheckout.status, "reserved");
  assert.equal(canceledCheckout.customerId, "cus_besaTest",
    "resubscription preserves the existing tenant-to-customer webhook binding");
  assert.equal(await store.applyEntitlementEvent({ eventId: "evt-tie-active", eventType: "customer.subscription.updated",
    tenantId: "tenant:integration", customerId: "cus_besaTest", created: 20, status: "active", at }), "indeterminate");
  assert.equal(await store.stripeCustomerForTenant("tenant:integration"), undefined);
  assert.equal((await store.reserveStripeCheckout({ tenantId: "tenant:integration", plan: "production",
    priceId: "price_Production", successUrl: "https://app.example/success", cancelUrl: "https://app.example/cancel",
    idempotencyKey: "checkout-restart-cancelled-01", expiresAt: new Date(Date.now() + 22 * 60 * 60 * 1000) })).status,
  "indeterminate", "ambiguous billing state blocks checkout");
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);
  assert.equal((await pool.query("SELECT used_count::int AS count FROM public.besa_verification_usage_monthly WHERE tenant_id=$1 AND usage_month=$2::date",
    ["tenant:integration", currentMonth])).rows[0].count, 2);

  const account = { issuer: "https://identity.example.test/", subject: "owner-1" };
  const otherAccount = { issuer: "https://identity.example.test/", subject: "owner-2" };
  await assert.rejects(() => store.createTenantApiKey({ tenantId: "tenant:integration", ...account,
    keyHash: tenantApiKeyHash(randomBytes(32).toString("base64url")), ttlSeconds: 299 }),
  /API key TTL/u, "the persistence layer rejects invalid TTLs before issuing a key");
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
    executorId: "executor:regulatory-test",
    regulatory: {
      policy: { version: 2, policyId: "regulatory:postgres-test", effectiveFrom: at.toISOString(),
        expiresAt: null, profiles: [{ profileId: "dora", framework: "DORA", jurisdiction: "EU",
          entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2"] }],
        rules: [{ ruleId: "control", controlId: "DORA-2022-2554-ART9-2", tools: ["demo.write"],
          operations: ["write"], resources: ["resource:demo"], outcome: "ALLOW", required: true,
          approvalRoles: [], minApprovers: 0, separationFromAgent: false }] },
      issuerId: "regulatory:postgres-test", issuerPublicKeyId: "0".repeat(64), trustedApprovers: [],
      executorId: "executor:regulatory-test",
      trustStore: { version: 1, keys: [] },
    },
  };
  const owned = await store.createOwnedTenant({ name: "Owner workspace", ...account,
    verification: verificationConfig, at });
  assert.ok(owned?.id);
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
  const issuanceLowerBound = (await pool.query("SELECT clock_timestamp()::text AS bound")).rows[0].bound;
  const apiKey = await store.createTenantApiKey({ tenantId: owned.id, ...account,
    keyHash: tenantApiKeyHash(apiSecret), ttlSeconds: 86_400, at: new Date("2000-01-01T00:00:00.000Z") });
  assert.ok(apiKey?.keyId);
  const issuedApiKeyTiming = await pool.query(
    "SELECT extract(epoch FROM expires_at-created_at)::int AS ttl_seconds,created_at BETWEEN $2::timestamptz AND clock_timestamp() AS within_issuance FROM public.besa_tenant_api_keys WHERE key_id=$1",
    [apiKey.keyId, issuanceLowerBound]);
  assert.equal(issuedApiKeyTiming.rows[0].ttl_seconds, 86_400);
  assert.equal(issuedApiKeyTiming.rows[0].within_issuance, true,
  "database time, not the application clock, establishes issuance time");
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(apiSecret))).id, owned.id);
  assert.equal(await store.revokeTenantApiKey({ tenantId: owned.id, keyId: apiKey.keyId,
    ...otherAccount, at }), false, "another account cannot revoke a tenant API key");
  assert.equal(await store.revokeTenantApiKey({ tenantId: owned.id, keyId: apiKey.keyId,
    ...account, at }), true);
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(apiSecret)), undefined);

  const rotationSourceSecret = randomBytes(32).toString("base64url");
  const rotationSource = await store.createTenantApiKey({ tenantId: owned.id, ...account,
    keyHash: tenantApiKeyHash(rotationSourceSecret), at });
  assert.ok(rotationSource?.keyId);
  await assert.rejects(() => store.rotateTenantApiKey({ tenantId: owned.id, keyId: rotationSource.keyId,
    ...account, keyHash: tenantApiKeyHash(apiSecret), at }),
  /duplicate key value violates unique constraint/u,
  "replacement hash collision must roll back old-key revocation");
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(rotationSourceSecret))).id, owned.id,
    "failed replacement insertion must leave the old key active");
  assert.equal(await store.rotateTenantApiKey({ tenantId: owned.id, keyId: rotationSource.keyId,
    ...otherAccount, keyHash: tenantApiKeyHash(randomBytes(32).toString("base64url")), at }), undefined,
  "a different account cannot rotate a tenant key");
  const replacementSecret = randomBytes(32).toString("base64url");
  const replacement = await store.rotateTenantApiKey({ tenantId: owned.id, keyId: rotationSource.keyId,
    ...account, keyHash: tenantApiKeyHash(replacementSecret), at });
  assert.ok(replacement?.keyId);
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(rotationSourceSecret)), undefined,
    "successful rotation immediately revokes the replaced key");
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(replacementSecret))).id, owned.id);
  const expirySecret = randomBytes(32).toString("base64url");
  const expiryKey = await store.createTenantApiKey({ tenantId: owned.id, ...account,
    keyHash: tenantApiKeyHash(expirySecret), at, ttlSeconds: 300 });
  assert.ok(expiryKey?.keyId);
  const expiryTiming = await pool.query(
    "SELECT created_at,expires_at,extract(epoch FROM expires_at-created_at)::int AS ttl_seconds FROM public.besa_tenant_api_keys WHERE key_id=$1",
    [expiryKey.keyId]);
  assert.equal(expiryTiming.rows[0].ttl_seconds, 300,
    "the database clock anchors both creation and expiry so application clock skew cannot extend the key lifetime");
  assert.equal(new Date(expiryKey.expiresAt).getTime(), new Date(expiryTiming.rows[0].expires_at).getTime());
  assert.equal((await store.tenantForApiKeyHash(tenantApiKeyHash(expirySecret))).id, owned.id);
  await pool.query("UPDATE public.besa_tenant_api_keys SET expires_at=clock_timestamp() WHERE key_id=$1", [expiryKey.keyId]);
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(expirySecret)), undefined,
    "a key at the database-clock expiration boundary must no longer authenticate");
  const rotationAudit = (await pool.query(
    "SELECT event_type,object_id,details FROM public.besa_tenant_control_audit WHERE tenant_id=$1 AND event_type='api_key.rotated' ORDER BY occurred_at DESC LIMIT 1",
    [owned.id])).rows[0];
  assert.equal(rotationAudit.object_id, replacement.keyId);
  assert.deepEqual(rotationAudit.details, { replacedKeyId: rotationSource.keyId });

  const concurrentSourceSecret = randomBytes(32).toString("base64url");
  const concurrentSource = await store.createTenantApiKey({ tenantId: owned.id, ...account,
    keyHash: tenantApiKeyHash(concurrentSourceSecret), at });
  const concurrentSecrets = [randomBytes(32).toString("base64url"), randomBytes(32).toString("base64url")];
  const concurrentRotations = await Promise.all(concurrentSecrets.map((secret) => store.rotateTenantApiKey({
    tenantId: owned.id, keyId: concurrentSource.keyId, ...account, keyHash: tenantApiKeyHash(secret), at,
  })));
  assert.equal(concurrentRotations.filter(Boolean).length, 1,
    "concurrent rotations of one source key must create exactly one replacement");
  assert.equal(await store.tenantForApiKeyHash(tenantApiKeyHash(concurrentSourceSecret)), undefined,
    "the source key cannot remain active after a successful concurrent rotation");
  assert.equal((await Promise.all(concurrentSecrets.map((secret) => store.tenantForApiKeyHash(tenantApiKeyHash(secret)))))
    .filter(Boolean).length, 1, "exactly one concurrent replacement secret is active");
  const concurrentAudit = await pool.query(
    "SELECT count(*)::int AS count FROM public.besa_tenant_control_audit WHERE tenant_id=$1 AND event_type='api_key.rotated' AND details->>'replacedKeyId'=$2",
    [owned.id, concurrentSource.keyId]);
  assert.equal(concurrentAudit.rows[0].count, 1, "the source key has exactly one rotation audit event");

  const issuerKey = generateKeyPair();
  const issuerId = publicKeyId(issuerKey.publicKeyDer);
  const tenantControl = createTenantControlPlane({ store, clock: () => at });
  const enrollment = await tenantControl.createTrustChallenge(account, owned.id, {
    purpose: "authority", publicKey: issuerKey.publicKeyDer,
  });
  assert.ok(enrollment);
  assert.equal(await store.getTrustEnrollmentChallenge({ challengeId: enrollment.payload.challengeId,
    tenantId: owned.id, ...otherAccount, at: at.toISOString() }), undefined,
  "challenge state is not readable across tenant ownership boundaries");
  const proof = signWithKeyPair(Buffer.from(enrollment.signingMessage, "base64url"), issuerKey).toString("base64url");
  const activated = await Promise.all([
    tenantControl.confirmTrustChallenge(account, owned.id, enrollment.payload.challengeId, proof),
    tenantControl.confirmTrustChallenge(account, owned.id, enrollment.payload.challengeId, proof),
  ]);
  assert.equal(activated.filter(Boolean).length, 1,
    "the complete proof-of-possession path activates a trust-enrollment challenge at most once");
  const enrollmentEvents = await store.listTenantControlAudit({ tenantId: owned.id, ...account });
  assert.equal(enrollmentEvents.find((event) => event.objectId === enrollment.payload.challengeId)?.eventType,
    "trust_anchor.enrollment_challenge_created",
    "a pending proof-of-possession challenge must not be recorded as an enrolled anchor");
  assert.equal(enrollmentEvents.find((event) => event.objectId === issuerId)?.eventType,
    "trust_anchor.enrolled", "only successful challenge consumption records anchor enrollment");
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
  const regulatoryKey = generateKeyPair();
  const regulatoryKeyId = publicKeyId(regulatoryKey.publicKeyDer);
  const regulatoryChallenge = { version: 1, challengeId: randomBytes(16).toString("hex"),
    tenantId: owned.id, purpose: "regulatory", publicKeyId: regulatoryKeyId,
    publicKey: regulatoryKey.publicKeyDer, challenge: randomBytes(32).toString("base64url"),
    expiresAt: new Date(at.getTime() + 60_000).toISOString() };
  const regulatoryChallengeDigest = createHash("sha256").update(canonicalize(regulatoryChallenge)).digest("hex");
  assert.equal(await store.createTrustEnrollmentChallenge({ challengeId: regulatoryChallenge.challengeId,
    tenantId: owned.id, ...account, purpose: "regulatory", publicKeyId: regulatoryKeyId,
    publicKey: regulatoryKey.publicKeyDer, challenge: regulatoryChallenge.challenge,
    payloadDigest: regulatoryChallengeDigest, expiresAt: regulatoryChallenge.expiresAt, at }), true);
  assert.equal(await store.activateTrustEnrollment({ challengeId: regulatoryChallenge.challengeId,
    tenantId: owned.id, ...account, payloadDigest: regulatoryChallengeDigest,
    anchor: { publicKeyId: regulatoryKeyId, publicKey: regulatoryKey.publicKeyDer,
      status: "active", addedAt: at.toISOString() }, at }), true);
  const enrolledRegulatory = (await pool.query("SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    [owned.id])).rows[0].verification_config;
  assert.equal(enrolledRegulatory.regulatory.trustStore.keys[0].publicKeyId, regulatoryKeyId);
  assert.equal(await store.activateTenantTrustAnchor({ tenantId: owned.id, ...otherAccount,
    purpose: "regulatory", keyId: regulatoryKeyId, at }), false,
  "a different account cannot activate a tenant issuer key");
  assert.equal(await store.activateTenantTrustAnchor({ tenantId: owned.id, ...account,
    purpose: "regulatory", keyId: regulatoryKeyId, at }), true);
  const replacementKey = generateKeyPair();
  const replacementKeyId = publicKeyId(replacementKey.publicKeyDer);
  const replacementChallenge = await tenantControl.createTrustChallenge(account, owned.id, {
    purpose: "regulatory", publicKey: replacementKey.publicKeyDer,
  });
  assert.ok(replacementChallenge);
  const replacementProof = signWithKeyPair(Buffer.from(replacementChallenge.signingMessage, "base64url"), replacementKey)
    .toString("base64url");
  assert.equal(await tenantControl.confirmTrustChallenge(account, owned.id,
    replacementChallenge.payload.challengeId, replacementProof), true,
  "replacement issuer key requires successful proof of possession");
  const rotatedAt = new Date(at.getTime() + 1_000);
  assert.equal(await store.activateTenantTrustAnchor({ tenantId: owned.id, ...account,
    purpose: "regulatory", keyId: replacementKeyId, at: rotatedAt }), true);
  const rotatedRegulatory = (await pool.query("SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    [owned.id])).rows[0].verification_config;
  assert.equal(rotatedRegulatory.regulatory.issuerPublicKeyId, replacementKeyId);
  assert.deepEqual(rotatedRegulatory.regulatory.trustStore.keys.map((key) => [key.publicKeyId, key.status]), [
    [regulatoryKeyId, "retired"], [replacementKeyId, "active"],
  ], "issuer activation and previous-key retirement persist atomically");
  assert.equal(rotatedRegulatory.regulatory.trustStore.keys[0].retiredAt, rotatedAt.toISOString());
  const rotationEvent = (await store.listTenantControlAudit({ tenantId: owned.id, ...account }))
    .find((event) => event.objectId === replacementKeyId && event.eventType === "trust_anchor.issuer_rotated");
  assert.deepEqual(rotationEvent.details, { purpose: "regulatory", previousKeyId: regulatoryKeyId,
    activeKeyId: replacementKeyId });
  assert.equal(await store.revokeTrustAnchor({ tenantId: owned.id, ...account, purpose: "regulatory",
    keyId: replacementKeyId, at: rotatedAt }), true);
  const revokedRegulatory = (await pool.query("SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1",
    [owned.id])).rows[0].verification_config;
  assert.equal(revokedRegulatory.regulatory.trustStore.keys[1].status, "revoked");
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
    sourceRateLimit: "cross-instance-postgres-atomic-hmac-keyed-fail-closed",
    stripeMeterOutbox: "transactional-idempotent-per-customer-worker-lease-and-bounded-retry-window", cancellation: "applied",
    staleEvent: "ignored", ambiguousTimestamp: "indeterminate-fail-closed",
    accountOwnership: "issuer-subject-bound", loginState: "atomic-single-use",
    apiKeyRotation: "hash-only-and-revocable", trustEnrollment: "owner-plus-proof-of-possession-single-use",
    regulatoryIssuerRotation: "owner-selected-atomic-activation-with-historical-retirement",
    controlAudit: "update-delete-truncate-trigger-guards" }) + "\n");
} catch (error) {
  testFailure = error;
  process.stderr.write(`${JSON.stringify(postgresE2EDiagnostic({ phase, error }))}\n`);
} finally {
  if (pool) {
    try { await pool.end(); postgresClientClosed = true; }
    catch (error) {
      cleanupFailure = { phase: "postgres-client-cleanup", error };
      process.stderr.write(`${JSON.stringify(postgresE2EDiagnostic(cleanupFailure))}\n`);
    }
  } else postgresClientClosed = true;
  if (container) {
    const removal = spawnSync("docker", ["rm", "--force", name], {
      encoding: "utf8", timeout: DOCKER_CLEANUP_TIMEOUT_MS, maxBuffer: 64 * 1024,
    });
    let removed = removal.status === 0 && !removal.error;
    if (!removed && !removal.error && /no such (?:object|container)/iu.test(removal.stderr ?? "")) removed = true;
    if (removed) {
      const inspection = spawnSync("docker", ["inspect", name], {
        encoding: "utf8", timeout: DOCKER_CLEANUP_TIMEOUT_MS, maxBuffer: 64 * 1024,
      });
      removed = inspection.status !== 0 && !inspection.error && /no such (?:object|container)/iu.test(inspection.stderr ?? "");
      if (!removed) {
        cleanupFailure ??= { phase: "postgres-container-cleanup", error: {
          code: inspection.error?.code ?? (inspection.error ? "ETIMEDOUT" : "DOCKER_EXIT_NONZERO"),
          operation: "inspect", exitCode: inspection.status ?? undefined,
          stderr: inspection.stderr,
        } };
      }
    }
    postgresContainerRemoved = removed;
    if (!removed) {
      cleanupFailure ??= { phase: "postgres-container-cleanup", error: {
        code: removal.error?.code ?? (removal.error ? "ETIMEDOUT" : "DOCKER_EXIT_NONZERO"),
        operation: "rm", exitCode: removal.status ?? undefined,
        stderr: removal.stderr,
      } };
      process.stderr.write(`${JSON.stringify(postgresE2EDiagnostic(cleanupFailure))}\n`);
    }
  } else postgresContainerRemoved = true;
}
if (testFailure || cleanupFailure || !postgresClientClosed || !postgresContainerRemoved) process.exitCode = 1;
else process.stdout.write(`${JSON.stringify({
  format: "besa-commercial-postgres-e2e-cleanup-v1",
  status: "PASS",
  postgresClientClosed,
  postgresContainerRemoved,
})}\n`);
