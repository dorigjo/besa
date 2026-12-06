import { readFileSync } from "node:fs";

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

  async reserve({ tenantId, idempotencyKey, requestDigest, monthlyLimit, at }) {
    if (!(at instanceof Date) || !Number.isFinite(at.getTime())) throw new TypeError("invalid timestamp");
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const tenantResult = await client.query(
        "SELECT entitlement_status, monthly_limit FROM public.besa_commercial_tenants WHERE tenant_id = $1 FOR UPDATE",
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
