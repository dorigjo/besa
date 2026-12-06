import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";

export const COMMERCIAL_SCHEMA_SQL = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");

function monthStart(date) {
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-01`;
}

export class PostgresCommercialStore {
  #pool;

  constructor(pool) {
    if (!pool || typeof pool.connect !== "function") throw new TypeError("PostgreSQL pool required");
    this.#pool = pool;
  }

  async reserve({ tenantId, idempotencyKey, requestDigest, meterIdentifier, monthlyLimit, at }) {
    if (!(at instanceof Date) || !Number.isFinite(at.getTime())) throw new TypeError("invalid timestamp");
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const tenantResult = await client.query(
        "SELECT entitlement_status, monthly_limit, stripe_customer_id, stripe_meter_event_name FROM public.besa_commercial_tenants WHERE tenant_id = $1 FOR UPDATE",
        [tenantId],
      );
      const tenant = tenantResult.rows?.[0];
      if (!tenant) {
        await client.query("ROLLBACK");
        open = false;
        return "inactive";
      }
      if (tenant.entitlement_status !== "active") {
        await client.query("ROLLBACK");
        open = false;
        return "inactive";
      }

      const existing = await client.query(
        "SELECT request_digest FROM public.besa_verification_usage WHERE tenant_id = $1 AND idempotency_key = $2",
        [tenantId, idempotencyKey],
      );
      if (existing.rows?.length) {
        await client.query("COMMIT");
        open = false;
        return existing.rows[0].request_digest === requestDigest ? "duplicate" : "conflict";
      }

      if (tenant.stripe_meter_event_name &&
          (!tenant.stripe_customer_id || !/^[a-f0-9]{64}$/.test(meterIdentifier ?? ""))) {
        throw new Error("metered tenant has incomplete billing configuration");
      }

      const month = monthStart(at);
      await client.query(
        "INSERT INTO public.besa_verification_usage_monthly (tenant_id, usage_month, used_count, updated_at) VALUES ($1, $2::date, 0, $3::timestamptz) ON CONFLICT (tenant_id, usage_month) DO NOTHING",
        [tenantId, month, at.toISOString()],
      );
      const usage = await client.query(
        "SELECT used_count FROM public.besa_verification_usage_monthly WHERE tenant_id = $1 AND usage_month = $2::date FOR UPDATE",
        [tenantId, month],
      );
      const cap = BigInt(tenant.monthly_limit ?? monthlyLimit);
      if (!usage.rows?.length) throw new Error("monthly usage counter missing after initialization");
      if (BigInt(usage.rows[0].used_count) >= cap) {
        await client.query("COMMIT");
        open = false;
        return "limit";
      }

      await client.query(
        "INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1, $2::date, $3, $4, $5::timestamptz)",
        [tenantId, month, idempotencyKey, requestDigest, at.toISOString()],
      );
      if (tenant.stripe_meter_event_name) {
        await client.query(
          "INSERT INTO public.besa_stripe_meter_outbox (event_identifier, tenant_id, stripe_customer_id, event_name, occurred_at, status, next_attempt_at, created_at) VALUES ($1, $2, $3, $4, clock_timestamp(), 'pending', clock_timestamp(), clock_timestamp())",
          [meterIdentifier, tenantId, tenant.stripe_customer_id, tenant.stripe_meter_event_name],
        );
      }
      await client.query(
        "UPDATE public.besa_verification_usage_monthly SET used_count = used_count + 1, updated_at = $3::timestamptz WHERE tenant_id = $1 AND usage_month = $2::date",
        [tenantId, month, at.toISOString()],
      );
      await client.query("COMMIT");
      open = false;
      return "recorded";
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("usage transaction failed");
      if (open) {
        try { await client.query("ROLLBACK"); }
        catch { releaseError = new Error("usage transaction rollback failed"); }
      }
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async claimStripeMeterEvents({ limit = 20, leaseMs = 300_000 }) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
        !Number.isSafeInteger(leaseMs) || leaseMs < 1_000 || leaseMs > 300_000) {
      throw new TypeError("meter outbox claim parameters are invalid");
    }
    const leaseToken = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN");
      open = true;
      const databaseClock = await client.query("SELECT clock_timestamp() AS now");
      const nowDate = databaseClock.rows?.[0]?.now;
      if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
        throw new Error("database clock unavailable");
      }
      const now = nowDate.toISOString();
      const leaseUntil = new Date(nowDate.getTime() + leaseMs).toISOString();
      const expiredRetries = await client.query(
        "UPDATE public.besa_stripe_meter_outbox SET status = 'ambiguous', lease_token = NULL, lease_until = NULL, last_error_code = 'RETRY_WINDOW_EXPIRED' WHERE (status = 'pending' OR (status = 'leased' AND lease_until <= $1::timestamptz)) AND first_attempt_at <= $1::timestamptz - interval '23 hours' RETURNING event_identifier",
        [now],
      );
      const expiredEvents = await client.query(
        "UPDATE public.besa_stripe_meter_outbox SET status = 'rejected', lease_token = NULL, lease_until = NULL, last_error_code = 'EVENT_TIMESTAMP_EXPIRED' WHERE (status = 'pending' OR (status = 'leased' AND lease_until <= $1::timestamptz)) AND occurred_at < $1::timestamptz - interval '35 days' RETURNING event_identifier",
        [now],
      );
      const claimed = await client.query(
        `WITH tenant_candidates AS (
           SELECT t.tenant_id
           FROM public.besa_commercial_tenants t
           WHERE (t.meter_lease_until IS NULL OR t.meter_lease_until <= $1::timestamptz)
             AND EXISTS (
               SELECT 1 FROM public.besa_stripe_meter_outbox o
               WHERE o.tenant_id = t.tenant_id
                 AND ((o.status = 'pending' AND o.next_attempt_at <= $1::timestamptz)
                   OR (o.status = 'leased' AND o.lease_until <= $1::timestamptz))
             )
           ORDER BY t.tenant_id
           FOR UPDATE SKIP LOCKED
           LIMIT $2
         ), tenant_leases AS (
           UPDATE public.besa_commercial_tenants t
           SET meter_lease_token = $3, meter_lease_until = $4::timestamptz
           FROM tenant_candidates c
           WHERE t.tenant_id = c.tenant_id
           RETURNING t.tenant_id
         ), event_candidates AS (
           SELECT t.tenant_id, candidate.event_identifier
           FROM tenant_leases t
           CROSS JOIN LATERAL (
             SELECT o.event_identifier
             FROM public.besa_stripe_meter_outbox o
             WHERE o.tenant_id = t.tenant_id
               AND ((o.status = 'pending' AND o.next_attempt_at <= $1::timestamptz)
                 OR (o.status = 'leased' AND o.lease_until <= $1::timestamptz))
             ORDER BY o.created_at, o.event_identifier
             LIMIT 1
             FOR UPDATE SKIP LOCKED
           ) candidate
         )
         UPDATE public.besa_stripe_meter_outbox o
         SET status = 'leased', attempts = attempts + 1,
             first_attempt_at = COALESCE(first_attempt_at, $1::timestamptz),
             lease_token = $3, lease_until = $4::timestamptz
         FROM event_candidates c
         WHERE o.event_identifier = c.event_identifier
         RETURNING o.event_identifier, o.tenant_id, o.stripe_customer_id,
                   o.event_name, o.occurred_at, o.attempts, o.first_attempt_at, o.lease_token`,
        [now, limit, leaseToken, leaseUntil],
      );
      await client.query("COMMIT");
      open = false;
      return {
        events: claimed.rows ?? [],
        ambiguous: expiredRetries.rowCount ?? 0,
        rejected: expiredEvents.rowCount ?? 0,
      };
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async completeStripeMeterEvent({ eventIdentifier, leaseToken }) {
    return this.#finishStripeMeterEvent({ eventIdentifier, leaseToken, status: "sent" });
  }

  async failStripeMeterEvent({ eventIdentifier, leaseToken, retryDelayMs, errorCode, disposition }) {
    if (!/^[A-Z0-9_]{1,64}$/.test(errorCode ?? "") ||
        !["retry", "reject", "ambiguous"].includes(disposition) ||
        (disposition === "retry" && (!Number.isSafeInteger(retryDelayMs) || retryDelayMs < 1_000 || retryDelayMs > 900_000))) {
      throw new TypeError("sanitized meter failure disposition required");
    }
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN");
      open = true;
      const failed = await client.query(
        `UPDATE public.besa_stripe_meter_outbox
         SET status = CASE
               WHEN $5 = 'reject' THEN 'rejected'
               WHEN $5 = 'ambiguous' THEN 'ambiguous'
               WHEN attempts >= 8 OR first_attempt_at <= clock_timestamp() - interval '23 hours' THEN 'ambiguous'
               ELSE 'pending' END,
             next_attempt_at = CASE WHEN $5 = 'retry'
               THEN clock_timestamp() + ($3::integer * interval '1 millisecond')
               ELSE next_attempt_at END,
             last_error_code = $4, lease_token = NULL, lease_until = NULL
         WHERE event_identifier = $1 AND lease_token = $2 AND status = 'leased'
         RETURNING tenant_id, status`,
        [eventIdentifier, leaseToken, retryDelayMs ?? null, errorCode, disposition],
      );
      if (failed.rows?.length) {
        await client.query(
          "UPDATE public.besa_commercial_tenants SET meter_lease_token = NULL, meter_lease_until = NULL WHERE tenant_id = $1 AND meter_lease_token = $2",
          [failed.rows[0].tenant_id, leaseToken],
        );
      }
      await client.query("COMMIT");
      open = false;
      return failed.rows?.[0]?.status;
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async #finishStripeMeterEvent({ eventIdentifier, leaseToken, status }) {
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN");
      open = true;
      const updated = await client.query(
        `UPDATE public.besa_stripe_meter_outbox
         SET status = $3, sent_at = CASE WHEN $3 = 'sent' THEN clock_timestamp() ELSE sent_at END,
             lease_token = NULL, lease_until = NULL
         WHERE event_identifier = $1 AND lease_token = $2 AND status = 'leased'
         RETURNING tenant_id`,
        [eventIdentifier, leaseToken, status],
      );
      if (updated.rows?.length) {
        await client.query(
          "UPDATE public.besa_commercial_tenants SET meter_lease_token = NULL, meter_lease_until = NULL WHERE tenant_id = $1 AND meter_lease_token = $2",
          [updated.rows[0].tenant_id, leaseToken],
        );
      }
      await client.query("COMMIT");
      open = false;
      return updated.rows?.length === 1;
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async applyEntitlementEvent({ eventId, eventType, tenantId, customerId, created, status, at }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const found = await client.query(
        "SELECT entitlement_status, stripe_customer_id, last_billing_event_created FROM public.besa_commercial_tenants WHERE tenant_id = $1 FOR UPDATE",
        [tenantId],
      );
      const tenant = found.rows?.[0];
      if (!tenant || (tenant.stripe_customer_id && tenant.stripe_customer_id !== customerId)) {
        await client.query("ROLLBACK");
        open = false;
        return "tenant-mismatch";
      }
      const inserted = await client.query(
        "INSERT INTO public.besa_stripe_events (event_id, tenant_id, event_type, event_created, status_applied, received_at) VALUES ($1,$2,$3,$4,$5,$6::timestamptz) ON CONFLICT (event_id) DO NOTHING RETURNING event_id",
        [eventId, tenantId, eventType, created, status, at.toISOString()],
      );
      if (inserted.rows?.length !== 1) {
        await client.query("COMMIT");
        open = false;
        return "duplicate";
      }
      const lastCreated = Number(tenant.last_billing_event_created ?? 0);
      let applied = "stale";
      if (created > lastCreated) {
        await client.query(
          "UPDATE public.besa_commercial_tenants SET entitlement_status = $2, stripe_customer_id = COALESCE(stripe_customer_id, $3), last_billing_event_created = $4, last_billing_event_status = $2 WHERE tenant_id = $1",
          [tenantId, status, customerId, created],
        );
        applied = "applied";
      } else if (created === lastCreated && status !== tenant.entitlement_status) {
        await client.query(
          "UPDATE public.besa_commercial_tenants SET entitlement_status = 'indeterminate', last_billing_event_status = 'indeterminate' WHERE tenant_id = $1",
          [tenantId],
        );
        applied = "indeterminate";
      }
      await client.query("COMMIT");
      open = false;
      return applied;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("entitlement transaction failed");
      if (open) {
        try { await client.query("ROLLBACK"); }
        catch { releaseError = new Error("entitlement transaction rollback failed"); }
      }
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async tenantForStripeCustomer(customerId) {
    const result = await this.#pool.query(
      "SELECT tenant_id FROM public.besa_commercial_tenants WHERE stripe_customer_id = $1",
      [customerId],
    );
    return result.rows?.length === 1 ? result.rows[0].tenant_id : undefined;
  }

  async stripeCustomerForTenant(tenantId) {
    const result = await this.#pool.query(
      "SELECT stripe_customer_id, entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id = $1",
      [tenantId],
    );
    return result.rows?.length === 1 && result.rows[0].entitlement_status === "active"
      ? result.rows[0].stripe_customer_id ?? undefined
      : undefined;
  }
}
