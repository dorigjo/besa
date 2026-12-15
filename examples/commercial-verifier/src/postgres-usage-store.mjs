import { readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { usageConsentTerms } from "./usage-consent.mjs";

export const COMMERCIAL_SCHEMA_SQL = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");

export class PostgresCommercialStore {
  #pool;
  #benchmarkMetrics;

  constructor(pool, { benchmarkMetrics } = {}) {
    if (!pool || typeof pool.connect !== "function") throw new TypeError("PostgreSQL pool required");
    if (benchmarkMetrics !== undefined && typeof benchmarkMetrics.observe !== "function") {
      throw new TypeError("benchmark metric observer is invalid");
    }
    this.#pool = pool;
    this.#benchmarkMetrics = benchmarkMetrics;
  }

  async #reserveQuery(client, name, sql, parameters) {
    if (!this.#benchmarkMetrics) return client.query(sql, parameters);
    const started = performance.now();
    try { return await client.query(sql, parameters); }
    finally { this.#benchmarkMetrics.observe(`db.reserve.${name}`, performance.now() - started); }
  }

  async usageConsent({ tenantId, issuer, subject, expectedDigest, revoke = false }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const row = (await client.query(`SELECT stripe_usage_terms,stripe_meter_event_name,monthly_limit,
        stripe_entitlement_price_id,stripe_customer_id FROM public.besa_commercial_tenants
        WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE`, [tenantId, issuer, subject])).rows[0];
      if (!row) { await client.query("ROLLBACK"); open = false; return undefined; }
      const terms = usageConsentTerms({ terms: row.stripe_usage_terms, meter: row.stripe_meter_event_name,
        monthlyLimit: row.monthly_limit, priceId: row.stripe_entitlement_price_id });
      if (!revoke && (!row.stripe_customer_id || !terms || expectedDigest !== terms.digest)) {
        await client.query("ROLLBACK"); open = false; return { conflict: true };
      }
      await client.query(`UPDATE public.besa_commercial_tenants SET stripe_usage_consent_at=CASE WHEN $2 THEN NULL ELSE clock_timestamp() END,
        stripe_usage_consent_digest=$3 WHERE tenant_id=$1`, [tenantId, revoke, revoke ? null : terms.digest]);
      await client.query(`INSERT INTO public.besa_tenant_control_audit
        (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at)
        VALUES ($1,$2,$3,$4,$5,$2,$6::jsonb,clock_timestamp())`,
      [randomUUID(), tenantId, issuer, subject, revoke ? "usage_consent.revoked" : "usage_consent.granted",
        JSON.stringify(revoke ? {} : terms)]);
      await client.query("COMMIT"); open = false;
      return revoke ? { revoked: true } : terms;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async getUsageConsentOffer({ tenantId, issuer, subject }) {
    const row = (await this.#pool.query(`SELECT stripe_usage_terms,stripe_meter_event_name,monthly_limit,
      stripe_entitlement_price_id,stripe_customer_id FROM public.besa_commercial_tenants
      WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3`, [tenantId, issuer, subject])).rows[0];
    if (!row) return undefined;
    return { terms: row.stripe_customer_id ? usageConsentTerms({ terms: row.stripe_usage_terms,
      meter: row.stripe_meter_event_name, monthlyLimit: row.monthly_limit,
      priceId: row.stripe_entitlement_price_id }) : undefined };
  }

  async createLoginTransaction({ stateHash, nonce, codeVerifier, expiresAt }) {
    await this.#pool.query(
      "WITH stale AS (SELECT state_hash FROM public.besa_account_login_transactions WHERE expires_at <= clock_timestamp() ORDER BY expires_at LIMIT 1000) DELETE FROM public.besa_account_login_transactions t USING stale WHERE t.state_hash=stale.state_hash",
    );
    await this.#pool.query(
      "INSERT INTO public.besa_account_login_transactions (state_hash, nonce, code_verifier, expires_at) VALUES ($1,$2,$3,$4::timestamptz)",
      [stateHash, nonce, codeVerifier, expiresAt],
    );
  }

  async consumeLoginTransaction({ stateHash, at }) {
    const result = await this.#pool.query(
      "DELETE FROM public.besa_account_login_transactions WHERE state_hash = $1 AND expires_at > $2::timestamptz RETURNING nonce, code_verifier",
      [stateHash, at],
    );
    const row = result.rows?.[0];
    return row ? { nonce: row.nonce, codeVerifier: row.code_verifier } : undefined;
  }

  async createAccountSession({ tokenHash, csrfHash, issuer, subject, authTime, expiresAt }) {
    await this.#pool.query(
      "WITH stale AS (SELECT session_hash FROM public.besa_account_sessions WHERE expires_at <= clock_timestamp() OR revoked_at IS NOT NULL ORDER BY expires_at LIMIT 1000) DELETE FROM public.besa_account_sessions s USING stale WHERE s.session_hash=stale.session_hash",
    );
    await this.#pool.query(
      "INSERT INTO public.besa_account_sessions (session_hash, csrf_hash, owner_issuer, owner_subject, auth_time, expires_at) VALUES ($1,$2,$3,$4,$5,$6::timestamptz)",
      [tokenHash, csrfHash, issuer, subject, authTime, expiresAt],
    );
  }

  async resolveAccountSession({ tokenHash, at }) {
    const result = await this.#pool.query(
      "SELECT owner_issuer AS issuer, owner_subject AS subject, csrf_hash AS \"csrfHash\", auth_time AS \"authTime\", expires_at AS \"expiresAt\" FROM public.besa_account_sessions WHERE session_hash = $1 AND revoked_at IS NULL AND expires_at > $2::timestamptz",
      [tokenHash, at],
    );
    return result.rows?.[0];
  }

  async revokeAccountSession({ tokenHash }) {
    const result = await this.#pool.query(
      "UPDATE public.besa_account_sessions SET revoked_at = clock_timestamp() WHERE session_hash = $1 AND revoked_at IS NULL RETURNING session_hash",
      [tokenHash],
    );
    return result.rows?.length === 1;
  }

  async createOwnedTenant({ name, issuer, subject, verification, monthlyLimit = 1000, at = new Date() }) {
    const tenantId = `tenant:${randomUUID()}`;
    const eventId = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [JSON.stringify([issuer, subject])]);
      const count = await client.query(
        "SELECT count(*)::int AS count FROM public.besa_commercial_tenants WHERE owner_issuer = $1 AND owner_subject = $2",
        [issuer, subject],
      );
      if (count.rows?.[0]?.count >= 10) {
        await client.query("ROLLBACK");
        open = false;
        return undefined;
      }
      await client.query(
        "INSERT INTO public.besa_commercial_tenants (tenant_id, tenant_name, owner_issuer, owner_subject, verification_config, entitlement_status, monthly_limit) VALUES ($1,$2,$3,$4,$5::jsonb,'canceled',$6)",
        [tenantId, name, issuer, subject, JSON.stringify(verification), monthlyLimit],
      );
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'tenant.created',$2,$5::jsonb,$6::timestamptz)",
        [eventId, tenantId, issuer, subject, JSON.stringify({ name }), at.toISOString()],
      );
      await client.query("COMMIT");
      open = false;
      return { id: tenantId, name, monthlyLimit };
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async listOwnedTenants({ issuer, subject }) {
    const result = await this.#pool.query(
      "SELECT tenant_id AS id, tenant_name AS name, entitlement_status AS entitlement, monthly_limit AS monthlyLimit FROM public.besa_commercial_tenants WHERE owner_issuer = $1 AND owner_subject = $2 ORDER BY created_at NULLS LAST, tenant_id LIMIT 10",
      [issuer, subject],
    );
    return result.rows ?? [];
  }

  async createTenantApiKey({ tenantId, issuer, subject, keyHash, at = new Date() }) {
    const keyId = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const owned = await client.query(
        "SELECT tenant_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      if (owned.rows?.length !== 1) {
        await client.query("ROLLBACK"); open = false; return undefined;
      }
      const activeKeys = await client.query(
        "SELECT count(*)::int AS count FROM public.besa_tenant_api_keys WHERE tenant_id=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()",
        [tenantId],
      );
      if (activeKeys.rows?.[0]?.count >= 5) {
        await client.query("ROLLBACK"); open = false; return undefined;
      }
      await client.query(
        "INSERT INTO public.besa_tenant_api_keys (key_id,tenant_id,key_hash,created_by_issuer,created_by_subject,created_at) VALUES ($1,$2,$3,$4,$5,$6::timestamptz)",
        [keyId, tenantId, keyHash, issuer, subject, at.toISOString()],
      );
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,occurred_at) VALUES ($1,$2,$3,$4,'api_key.created',$5,$6::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId, at.toISOString()],
      );
      await client.query("COMMIT"); open = false;
      return { keyId };
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async rotateTenantApiKey({ tenantId, keyId, issuer, subject, keyHash, at = new Date() }) {
    const replacementId = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const owner = await client.query(
        "SELECT tenant_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      if (owner.rows?.length !== 1) { await client.query("ROLLBACK"); open = false; return undefined; }
      const revoked = await client.query(
        "UPDATE public.besa_tenant_api_keys SET revoked_at=$3::timestamptz WHERE tenant_id=$1 AND key_id=$2 AND revoked_at IS NULL RETURNING key_id",
        [tenantId, keyId, at.toISOString()],
      );
      if (revoked.rows?.length !== 1) { await client.query("ROLLBACK"); open = false; return undefined; }
      await client.query(
        "INSERT INTO public.besa_tenant_api_keys (key_id,tenant_id,key_hash,created_by_issuer,created_by_subject,created_at) VALUES ($1,$2,$3,$4,$5,$6::timestamptz)",
        [replacementId, tenantId, keyHash, issuer, subject, at.toISOString()],
      );
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'api_key.created',$5,$6::jsonb,$7::timestamptz),($8,$2,$3,$4,'api_key.revoked',$9,$10::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, replacementId, JSON.stringify({ replaces: keyId }),
          at.toISOString(), randomUUID(), keyId, JSON.stringify({ replacement: replacementId })],
      );
      await client.query("COMMIT"); open = false; return { keyId: replacementId };
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async revokeTenantApiKey({ tenantId, keyId, issuer, subject, at = new Date() }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const updated = await client.query(
        "UPDATE public.besa_tenant_api_keys k SET revoked_at=$4::timestamptz FROM public.besa_commercial_tenants t WHERE k.tenant_id=$1 AND k.key_id=$2 AND k.revoked_at IS NULL AND t.tenant_id=k.tenant_id AND t.owner_issuer=$3 AND t.owner_subject=$5 RETURNING k.key_id",
        [tenantId, keyId, issuer, at.toISOString(), subject],
      );
      if (updated.rows?.length !== 1) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,occurred_at) VALUES ($1,$2,$3,$4,'api_key.revoked',$5,$6::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId, at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async tenantForApiKeyHash(keyHash) {
    const result = await this.#pool.query(
      "SELECT t.tenant_id AS id, t.monthly_limit AS \"monthlyLimit\", t.entitlement_status AS entitlement, t.verification_config AS verification FROM public.besa_tenant_api_keys k JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE k.key_hash=$1 AND k.revoked_at IS NULL AND k.expires_at > clock_timestamp()",
      [keyHash],
    );
    return result.rows?.length === 1 ? result.rows[0] : undefined;
  }

  async consumeSourceRequestLimit({ sourceHash, limit = 120 }) {
    if (typeof sourceHash !== "string" || !/^[0-9a-f]{64}$/.test(sourceHash) ||
        !Number.isSafeInteger(limit) || limit < 1 || limit > 600) {
      throw new TypeError("valid source rate-limit claim required");
    }
    const result = await this.#pool.query(
      `WITH stale AS MATERIALIZED (
         SELECT source_hash FROM public.besa_source_api_rate_limits
         WHERE window_start < date_trunc('minute', clock_timestamp()) - interval '1 day'
         ORDER BY window_start LIMIT 100
       ), deleted AS (
         DELETE FROM public.besa_source_api_rate_limits stored USING stale
         WHERE stored.source_hash = stale.source_hash
           AND stored.window_start < date_trunc('minute', clock_timestamp()) - interval '1 day'
         RETURNING 1
       )
       INSERT INTO public.besa_source_api_rate_limits AS stored
         (source_hash, window_start, request_count)
       VALUES ($1, date_trunc('minute', clock_timestamp()), 1)
       ON CONFLICT (source_hash) DO UPDATE SET
         window_start = GREATEST(stored.window_start, EXCLUDED.window_start),
         request_count = CASE WHEN EXCLUDED.window_start > stored.window_start
           THEN 1 ELSE LEAST(stored.request_count + 1, $2 + 1) END
       RETURNING request_count`, [sourceHash, limit]);
    if (result.rows?.length !== 1 || !Number.isSafeInteger(result.rows[0].request_count)) {
      throw new Error("source rate-limit store returned an invalid result");
    }
    return result.rows[0].request_count <= limit;
  }

  async consumeTenantRequestLimit({ tenantId, limit = 120 }) {
    if (typeof tenantId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId) ||
        !Number.isSafeInteger(limit) || limit < 1 || limit > 120) {
      throw new TypeError("valid tenant rate-limit claim required");
    }
    const result = await this.#pool.query(
      `INSERT INTO public.besa_tenant_api_rate_limits AS stored
         (tenant_id, window_start, request_count)
       VALUES ($1,date_trunc('minute',clock_timestamp()),1)
       ON CONFLICT (tenant_id) DO UPDATE SET
         window_start = GREATEST(stored.window_start, EXCLUDED.window_start),
         request_count = CASE WHEN EXCLUDED.window_start > stored.window_start
           THEN 1 ELSE LEAST(stored.request_count + 1, $2 + 1) END
       RETURNING request_count`,
      [tenantId, limit],
    );
    if (result.rows?.length !== 1 || !Number.isSafeInteger(result.rows[0].request_count)) {
      throw new Error("tenant rate-limit store returned an invalid result");
    }
    return result.rows[0].request_count <= limit;
  }

  async createTrustEnrollmentChallenge({ challengeId, tenantId, issuer, subject, purpose,
    publicKeyId, publicKey, challenge, payloadDigest, expiresAt, at = new Date() }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const tenant = await client.query(
        "SELECT tenant_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      if (tenant.rows?.length !== 1) { await client.query("ROLLBACK"); open = false; return false; }
      await client.query(
        "WITH stale AS (SELECT challenge_id FROM public.besa_trust_enrollment_challenges WHERE tenant_id=$1 AND expires_at <= $2::timestamptz ORDER BY expires_at LIMIT 1000) DELETE FROM public.besa_trust_enrollment_challenges c USING stale WHERE c.challenge_id=stale.challenge_id",
        [tenantId, at.toISOString()],
      );
      const pending = await client.query(
        "SELECT count(*)::int AS count FROM public.besa_trust_enrollment_challenges WHERE tenant_id=$1 AND expires_at > $2::timestamptz",
        [tenantId, at.toISOString()],
      );
      if (pending.rows?.[0]?.count >= 10) { await client.query("ROLLBACK"); open = false; return false; }
      const result = await client.query(
        "INSERT INTO public.besa_trust_enrollment_challenges (challenge_id,tenant_id,purpose,public_key_id,public_key,challenge,payload_digest,created_by_issuer,created_by_subject,expires_at) SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10::timestamptz WHERE EXISTS (SELECT 1 FROM public.besa_commercial_tenants WHERE tenant_id=$2 AND owner_issuer=$8 AND owner_subject=$9 AND entitlement_status <> 'indeterminate') RETURNING challenge_id",
        [challengeId, tenantId, purpose, publicKeyId, publicKey, challenge, payloadDigest, issuer, subject, expiresAt],
      );
      if (result.rows?.length !== 1) { await client.query("ROLLBACK"); open = false; return false; }
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.enrolled',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, challengeId, JSON.stringify({ status: "challenge-created", purpose, publicKeyId }), at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async getTrustEnrollmentChallenge({ challengeId, tenantId, issuer, subject, at }) {
    const result = await this.#pool.query(
      "SELECT c.challenge_id AS \"challengeId\",c.tenant_id AS \"tenantId\",c.purpose,c.public_key_id AS \"publicKeyId\",c.public_key AS \"publicKey\",c.challenge,c.payload_digest AS \"payloadDigest\",c.expires_at AS \"expiresAt\" FROM public.besa_trust_enrollment_challenges c JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE c.challenge_id=$1 AND c.tenant_id=$2 AND c.created_by_issuer=$3 AND c.created_by_subject=$4 AND t.owner_issuer=$3 AND t.owner_subject=$4 AND c.expires_at > $5::timestamptz",
      [challengeId, tenantId, issuer, subject, at],
    );
    return result.rows?.[0];
  }

  async activateTrustEnrollment({ challengeId, tenantId, issuer, subject, payloadDigest,
    anchor, at = new Date() }) {
    const purposeStores = { admission: "trustStore", authority: "authorityTrustStore",
      delegation: "delegationTrustStore", execution: "executionTrustStore" };
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const challenge = await client.query(
        "DELETE FROM public.besa_trust_enrollment_challenges WHERE challenge_id=$1 AND tenant_id=$2 AND created_by_issuer=$3 AND created_by_subject=$4 AND payload_digest=$5 AND expires_at > $6::timestamptz RETURNING purpose,public_key_id,public_key",
        [challengeId, tenantId, issuer, subject, payloadDigest, at.toISOString()],
      );
      if (challenge.rows?.length !== 1 || challenge.rows[0].public_key_id !== anchor.publicKeyId ||
          challenge.rows[0].public_key !== anchor.publicKey || !purposeStores[challenge.rows[0].purpose]) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      const tenant = await client.query(
        "SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      const config = tenant.rows?.[0]?.verification_config;
      if (!config) { await client.query("ROLLBACK"); open = false; return false; }
      const field = purposeStores[challenge.rows[0].purpose];
      const trustStore = config[field] ?? { version: 1, keys: [] };
      if (trustStore.keys.some((key) => key.publicKeyId === anchor.publicKeyId) || trustStore.keys.length >= 128) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      config[field] = { version: 1, keys: [...trustStore.keys, anchor] };
      await client.query(
        "UPDATE public.besa_commercial_tenants SET verification_config=$2::jsonb WHERE tenant_id=$1",
        [tenantId, JSON.stringify(config)],
      );
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.enrolled',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, anchor.publicKeyId,
          JSON.stringify({ purpose: challenge.rows[0].purpose }), at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async revokeTrustAnchor({ tenantId, issuer, subject, purpose, keyId, at = new Date() }) {
    const purposeStores = { admission: "trustStore", authority: "authorityTrustStore",
      delegation: "delegationTrustStore", execution: "executionTrustStore" };
    const field = purposeStores[purpose];
    if (!field) return false;
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const result = await client.query(
        "SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      const config = result.rows?.[0]?.verification_config;
      if (!config || !config[field]) { await client.query("ROLLBACK"); open = false; return false; }
      let changed = false;
      const keys = config[field].keys.map((key) => {
        if (key.publicKeyId !== keyId || key.status !== "active") return key;
        changed = true;
        return { ...key, status: "revoked", revokedAt: at.toISOString() };
      });
      if (!changed) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      config[field] = { version: 1, keys };
      await client.query("UPDATE public.besa_commercial_tenants SET verification_config=$2::jsonb WHERE tenant_id=$1",
        [tenantId, JSON.stringify(config)]);
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.revoked',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId, JSON.stringify({ purpose }), at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async listTenantControlAudit({ tenantId, issuer, subject, limit = 100 }) {
    const result = await this.#pool.query(
      "SELECT a.event_id AS \"eventId\",a.event_type AS \"eventType\",a.object_id AS \"objectId\",a.details,a.occurred_at AS \"occurredAt\" FROM public.besa_tenant_control_audit a JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE a.tenant_id=$1 AND t.owner_issuer=$2 AND t.owner_subject=$3 ORDER BY a.occurred_at DESC,a.event_id LIMIT $4",
      [tenantId, issuer, subject, limit],
    );
    return result.rows ?? [];
  }

  async reserve({ tenantId, idempotencyKey, requestDigest, meterIdentifier, monthlyLimit, at }) {
    if (!(at instanceof Date) || !Number.isFinite(at.getTime())) throw new TypeError("invalid timestamp");
    const transactionStarted = this.#benchmarkMetrics ? performance.now() : 0;
    const connectStarted = this.#benchmarkMetrics ? performance.now() : 0;
    const client = await this.#pool.connect();
    if (this.#benchmarkMetrics) {
      this.#benchmarkMetrics.observe("db.pool_acquire", performance.now() - connectStarted);
    }
    let open = false;
    let releaseError;
    try {
      // A committed ledger row and current entitlement can be read in one snapshot.
      // Misses still take the tenant lock and repeat the lookup before inserting.
      const replay = await this.#reserveQuery(client, "committed_duplicate",
        "SELECT t.entitlement_status, t.stripe_usage_terms, t.stripe_usage_consent_digest, t.stripe_entitlement_price_id, t.stripe_meter_event_name, t.monthly_limit, t.stripe_usage_consent_at <= clock_timestamp() AS usage_consented, (t.stripe_customer_id IS NULL OR t.stripe_entitlement_expires_at > clock_timestamp()) AS within_period, u.request_digest FROM public.besa_commercial_tenants t LEFT JOIN public.besa_verification_usage u ON u.tenant_id=t.tenant_id AND u.idempotency_key=$2 WHERE t.tenant_id=$1",
        [tenantId, idempotencyKey],
      );
      if (!replay.rows?.length || replay.rows[0].entitlement_status !== "active" || replay.rows[0].within_period !== true) return "inactive";
      const replayTenant = replay.rows[0];
      if (replayTenant.stripe_meter_event_name && (replayTenant.usage_consented !== true ||
          !replayTenant.stripe_usage_consent_digest || replayTenant.stripe_usage_consent_digest !== usageConsentTerms({
            terms: replayTenant.stripe_usage_terms, meter: replayTenant.stripe_meter_event_name,
            monthlyLimit: replayTenant.monthly_limit, priceId: replayTenant.stripe_entitlement_price_id })?.digest)) return "inactive";
      if (replay.rows[0].request_digest !== null && replay.rows[0].request_digest !== undefined) {
        return replay.rows[0].request_digest === requestDigest ? "duplicate" : "conflict";
      }
      await this.#reserveQuery(client, "begin", "BEGIN");
      open = true;
      const tenantResult = await this.#reserveQuery(client, "tenant_lock",
        "SELECT entitlement_status, monthly_limit, stripe_customer_id, stripe_meter_event_name, stripe_usage_terms, stripe_usage_consent_digest, stripe_entitlement_price_id, stripe_usage_consent_at <= clock_timestamp() AS usage_consented, (stripe_customer_id IS NULL OR stripe_entitlement_expires_at > clock_timestamp()) AS within_period FROM public.besa_commercial_tenants WHERE tenant_id = $1 FOR UPDATE",
        [tenantId],
      );
      const tenant = tenantResult.rows?.[0];
      if (!tenant) {
        await client.query("ROLLBACK");
        open = false;
        return "inactive";
      }
      if (tenant.entitlement_status !== "active" || tenant.within_period !== true) {
        await client.query("ROLLBACK");
        open = false;
        return "inactive";
      }

      const existing = await this.#reserveQuery(client, "idempotency_lookup",
        "SELECT request_digest FROM public.besa_verification_usage WHERE tenant_id = $1 AND idempotency_key = $2",
        [tenantId, idempotencyKey],
      );
      if (existing.rows?.length) {
        await this.#reserveQuery(client, "commit", "COMMIT");
        open = false;
        return existing.rows[0].request_digest === requestDigest ? "duplicate" : "conflict";
      }

      if (tenant.stripe_meter_event_name &&
          (!tenant.stripe_customer_id || tenant.usage_consented !== true || !tenant.stripe_usage_consent_digest ||
            tenant.stripe_usage_consent_digest !== usageConsentTerms({ terms: tenant.stripe_usage_terms,
              meter: tenant.stripe_meter_event_name, monthlyLimit: tenant.monthly_limit,
              priceId: tenant.stripe_entitlement_price_id })?.digest || !/^[a-f0-9]{64}$/.test(meterIdentifier ?? ""))) {
        throw new Error("metered tenant has incomplete billing configuration");
      }

      // One database timestamp binds the ledger, quota and outbox to the same UTC period.
      const timestamp = (await this.#reserveQuery(client, "database_clock", "SELECT clock_timestamp() AS now")).rows?.[0]?.now;
      if (!(timestamp instanceof Date) || !Number.isFinite(timestamp.getTime())) throw new Error("database clock unavailable");
      const month = `${timestamp.getUTCFullYear()}-${String(timestamp.getUTCMonth() + 1).padStart(2, "0")}-01`;
      const recordedAt = timestamp.toISOString();
      await this.#reserveQuery(client, "counter_initialize",
        "INSERT INTO public.besa_verification_usage_monthly (tenant_id, usage_month, used_count, updated_at) VALUES ($1, $2::date, 0, $3::timestamptz) ON CONFLICT (tenant_id, usage_month) DO NOTHING",
        [tenantId, month, recordedAt],
      );
      const usage = await this.#reserveQuery(client, "counter_lock",
        "SELECT used_count FROM public.besa_verification_usage_monthly WHERE tenant_id = $1 AND usage_month = $2::date FOR UPDATE",
        [tenantId, month],
      );
      const cap = BigInt(tenant.monthly_limit ?? monthlyLimit);
      if (!usage.rows?.length) throw new Error("monthly usage counter missing after initialization");
      if (BigInt(usage.rows[0].used_count) >= cap) {
        await this.#reserveQuery(client, "commit", "COMMIT");
        open = false;
        return "limit";
      }

      await this.#reserveQuery(client, "usage_insert",
        "INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at) VALUES ($1, $2::date, $3, $4, $5::timestamptz)",
        [tenantId, month, idempotencyKey, requestDigest, recordedAt],
      );
      if (tenant.stripe_meter_event_name) {
        await this.#reserveQuery(client, "outbox_insert",
          "INSERT INTO public.besa_stripe_meter_outbox (event_identifier, tenant_id, stripe_customer_id, event_name, occurred_at, status, next_attempt_at, created_at) VALUES ($1, $2, $3, $4, $5::timestamptz, 'pending', $5::timestamptz, $5::timestamptz)",
          [meterIdentifier, tenantId, tenant.stripe_customer_id, tenant.stripe_meter_event_name, recordedAt],
        );
      }
      await this.#reserveQuery(client, "counter_update",
        "UPDATE public.besa_verification_usage_monthly SET used_count = used_count + 1, updated_at = $3::timestamptz WHERE tenant_id = $1 AND usage_month = $2::date",
        [tenantId, month, recordedAt],
      );
      await this.#reserveQuery(client, "commit", "COMMIT");
      open = false;
      return "recorded";
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("usage transaction failed");
      if (open) {
        try { await this.#reserveQuery(client, "rollback", "ROLLBACK"); }
        catch { releaseError = new Error("usage transaction rollback failed"); }
      }
      throw error;
    } finally {
      client.release(releaseError);
      if (this.#benchmarkMetrics) {
        this.#benchmarkMetrics.observe("db.reserve.transaction", performance.now() - transactionStarted);
      }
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
    let releaseError;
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
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally {
      client.release(releaseError);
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
    let releaseError;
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
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async recordStripeMeterErrorReport({ eventId, eventType, validationStart, validationEnd,
    errorCount, errorCodes, eventIdentifiers, receivedAt }) {
    if (!/^evt_[A-Za-z0-9_]+$/.test(eventId ?? "") ||
        !["v1.billing.meter.error_report_triggered", "v1.billing.meter.no_meter_found"].includes(eventType) ||
        !(validationStart instanceof Date) || !Number.isFinite(validationStart.getTime()) ||
        !(validationEnd instanceof Date) || !Number.isFinite(validationEnd.getTime()) ||
        validationEnd < validationStart || !Number.isSafeInteger(errorCount) || errorCount < 0 ||
        !Array.isArray(errorCodes) || errorCodes.some((code) => !/^[a-z0-9_]{1,80}$/.test(code)) ||
        !Array.isArray(eventIdentifiers) || eventIdentifiers.length > 10_000 ||
        eventIdentifiers.some((id) => !/^[a-f0-9]{64}$/.test(id)) ||
        !(receivedAt instanceof Date) || !Number.isFinite(receivedAt.getTime())) {
      throw new TypeError("validated Stripe meter error report required");
    }
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const inserted = await client.query(
        `INSERT INTO public.besa_stripe_meter_error_reports
           (event_id,event_type,validation_start,validation_end,error_count,error_codes,matched_event_count,received_at)
         VALUES ($1,$2,$3::timestamptz,$4::timestamptz,$5,$6::jsonb,0,$7::timestamptz)
         ON CONFLICT (event_id) DO NOTHING RETURNING event_id`,
        [eventId, eventType, validationStart.toISOString(), validationEnd.toISOString(), errorCount,
          JSON.stringify(errorCodes), receivedAt.toISOString()],
      );
      if (!inserted.rowCount) {
        await client.query("COMMIT");
        open = false;
        return "duplicate";
      }
      let matched = 0;
      if (eventIdentifiers.length) {
        const affected = await client.query(
          "SELECT event_identifier,tenant_id,lease_token FROM public.besa_stripe_meter_outbox WHERE event_identifier=ANY($1::text[]) AND status IN ('pending','sent','ambiguous','leased') FOR UPDATE",
          [eventIdentifiers],
        );
        const affectedIdentifiers = (affected.rows ?? []).map((row) => row.event_identifier);
        matched = affectedIdentifiers.length;
        if (affectedIdentifiers.length) {
          const result = await client.query(
            `UPDATE public.besa_stripe_meter_outbox
             SET status = 'rejected', last_error_code = 'STRIPE_ASYNC_METER_REJECTED',
                 lease_token = NULL, lease_until = NULL
             WHERE event_identifier = ANY($1::text[])`, [affectedIdentifiers],
          );
          if (result.rowCount !== matched) throw new Error("meter error event set changed during transaction");
          const leaseRows = (affected.rows ?? []).filter((row) => row.lease_token);
          if (leaseRows.length) {
            await client.query(
              `UPDATE public.besa_commercial_tenants t
               SET meter_lease_token=NULL, meter_lease_until=NULL
               WHERE (t.tenant_id,t.meter_lease_token) IN
                 (SELECT tenant_id,lease_token FROM unnest($1::text[],$2::text[]) AS leases(tenant_id,lease_token))`,
              [leaseRows.map((row) => row.tenant_id), leaseRows.map((row) => row.lease_token)],
            );
          }
        }
      }
      await client.query(
        "UPDATE public.besa_stripe_meter_error_reports SET matched_event_count=$2 WHERE event_id=$1",
        [eventId, matched],
      );
      await client.query("COMMIT");
      open = false;
      return "recorded";
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async #finishStripeMeterEvent({ eventIdentifier, leaseToken, status }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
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
      releaseError = error instanceof Error ? error : new Error("transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("transaction rollback failed"); });
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async reserveStripeCheckout({ tenantId, idempotencyKey, priceId, successUrl, cancelUrl, expiresAt }) {
    // Version the request shape: pre-existing pending Stripe keys must not be
    // reused with the newly explicit Managed Payments parameter.
    const requestHash = createHash("sha256").update(JSON.stringify(["checkout-v2-standard", idempotencyKey, priceId, successUrl, cancelUrl])).digest("hex");
    const legacyHash = createHash("sha256").update(JSON.stringify([idempotencyKey, priceId, successUrl, cancelUrl])).digest("hex");
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN"); open = true;
      const tenant = (await client.query("SELECT entitlement_status,stripe_customer_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 FOR UPDATE", [tenantId])).rows[0];
      const existing = (await client.query("SELECT *,expires_at > clock_timestamp() AS unexpired FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1", [tenantId])).rows[0];
      let result;
      if (!tenant) result = { status: "tenant-not-found" };
      else if (existing?.state === "pending") {
        result = existing.request_hash === requestHash && existing.unexpired
          ? { status: "reserved", providerKey: existing.provider_key, customerId: existing.customer_id, expiresAt: existing.expires_at }
          : { status: "pending" };
      } else if (existing?.state === "completed") result = { status: "blocked" };
      else if (tenant.entitlement_status !== "canceled" && tenant.stripe_customer_id ||
          tenant.entitlement_status === "indeterminate") result = { status: "blocked" };
      else if ([requestHash, legacyHash].includes(existing?.request_hash)) result = { status: "terminal" };
      else {
        const providerKey = `besa_checkout_${randomUUID()}`;
        await client.query(`INSERT INTO public.besa_stripe_checkout_attempts
          (tenant_id,request_hash,provider_key,price_id,success_url,cancel_url,customer_id,state,expires_at)
          VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8) ON CONFLICT (tenant_id) DO UPDATE SET
          request_hash=EXCLUDED.request_hash,provider_key=EXCLUDED.provider_key,price_id=EXCLUDED.price_id,
          success_url=EXCLUDED.success_url,cancel_url=EXCLUDED.cancel_url,customer_id=EXCLUDED.customer_id,
          state='pending',session_id=NULL,subscription_id=NULL,expires_at=EXCLUDED.expires_at`,
        [tenantId, requestHash, providerKey, priceId, successUrl, cancelUrl, tenant.stripe_customer_id, expiresAt]);
        result = { status: "reserved", providerKey, customerId: tenant.stripe_customer_id, expiresAt };
      }
      await client.query("COMMIT"); open = false;
      return result;
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("checkout transaction failed");
      if (open) await client.query("ROLLBACK").catch(() => { releaseError = new Error("checkout rollback failed"); });
      throw error;
    } finally { client.release(releaseError); }
  }

  async reserveStripePlanChange({ tenantId, issuer, subject, requestKey, subscriptionId, itemId, fromPrice, toPrice, offerDigest }) {
    const client = await this.#pool.connect();
    let releaseError;
    try {
      await client.query("BEGIN");
      const tenant = (await client.query(`SELECT t.stripe_entitlement_price_id,t.entitlement_status,t.stripe_customer_id,a.subscription_id
        FROM public.besa_commercial_tenants t JOIN public.besa_stripe_checkout_attempts a USING (tenant_id)
        WHERE t.tenant_id=$1 AND t.owner_issuer=$2 AND t.owner_subject=$3 AND a.state='completed'
        FOR UPDATE OF t,a`, [tenantId, issuer, subject])).rows[0];
      if (!tenant) { await client.query("ROLLBACK"); return { status: "not-found" }; }
      const prior = (await client.query(`SELECT * FROM public.besa_stripe_plan_changes
        WHERE tenant_id=$1 AND request_key=$2`, [tenantId, requestKey])).rows[0];
      if (prior) {
        await client.query("COMMIT");
        return prior.subscription_id === subscriptionId && prior.item_id === itemId && prior.from_price === fromPrice &&
          prior.to_price === toPrice && prior.offer_digest === offerDigest
          ? { status: prior.state, providerKey: prior.provider_key, customerId: tenant.stripe_customer_id } : { status: "conflict" };
      }
      if (tenant.entitlement_status !== "active" || tenant.subscription_id !== subscriptionId ||
          tenant.stripe_entitlement_price_id !== fromPrice || fromPrice === toPrice) {
        await client.query("ROLLBACK"); return { status: "conflict" };
      }
      const pending = await client.query(`SELECT 1 FROM public.besa_stripe_plan_changes WHERE tenant_id=$1 AND state='pending'`, [tenantId]);
      if (pending.rowCount) { await client.query("ROLLBACK"); return { status: "conflict" }; }
      const providerKey = `besa_plan_${randomUUID()}`;
      await client.query(`INSERT INTO public.besa_stripe_plan_changes
        (tenant_id,request_key,provider_key,subscription_id,item_id,from_price,to_price,offer_digest,state)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending')`,
      [tenantId, requestKey, providerKey, subscriptionId, itemId, fromPrice, toPrice, offerDigest]);
      await client.query(`INSERT INTO public.besa_tenant_control_audit
        (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at)
        VALUES ($1,$2,$3,$4,'billing.plan_change_requested',$5,$6::jsonb,clock_timestamp())`,
      [randomUUID(), tenantId, issuer, subject, providerKey, JSON.stringify({ fromPrice, toPrice, offerDigest })]);
      await client.query("COMMIT");
      return { status: "pending", providerKey, customerId: tenant.stripe_customer_id };
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("plan change failed");
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(releaseError); }
  }

  async recordStripeCheckoutSession({ tenantId, providerKey, sessionId }) {
    const result = await this.#pool.query(`UPDATE public.besa_stripe_checkout_attempts SET session_id=$3
      WHERE tenant_id=$1 AND provider_key=$2 AND (session_id IS NULL OR session_id=$3) RETURNING tenant_id`,
    [tenantId, providerKey, sessionId]);
    return result.rowCount === 1;
  }

  async finishStripeCheckout({ tenantId, providerKey, sessionId, state }) {
    if (!["completed", "expired"].includes(state)) return false;
    const result = await this.#pool.query(`UPDATE public.besa_stripe_checkout_attempts SET state=$4,session_id=$3
      WHERE tenant_id=$1 AND provider_key=$2 AND (session_id IS NULL OR session_id=$3)
      AND (state='pending' OR state=$4) RETURNING tenant_id`, [tenantId, providerKey, sessionId, state]);
    return result.rowCount === 1;
  }

  async matchesStripeCheckout({ tenantId, providerKey, sessionId }) {
    const result = await this.#pool.query(`SELECT 1 FROM public.besa_stripe_checkout_attempts
      WHERE tenant_id=$1 AND provider_key=$2 AND (session_id IS NULL OR session_id=$3)
      AND state IN ('pending','completed')`, [tenantId, providerKey, sessionId]);
    return result.rowCount === 1;
  }

  async matchesStripeSubscriptionAttempt({ tenantId, providerKey, customerId }) {
    const result = await this.#pool.query(`SELECT 1 FROM public.besa_stripe_checkout_attempts a
      JOIN public.besa_commercial_tenants t USING (tenant_id)
      WHERE a.tenant_id=$1 AND a.provider_key=$2 AND a.state IN ('pending','completed')
      AND (t.stripe_customer_id IS NULL OR t.stripe_customer_id=$3)
      AND (a.customer_id IS NULL OR a.customer_id=$3)`, [tenantId, providerKey, customerId]);
    return result.rowCount === 1;
  }

  async stripeAttemptForSubscription({ subscriptionId, customerId }) {
    const result = await this.#pool.query(`SELECT a.tenant_id,a.provider_key FROM public.besa_stripe_checkout_attempts a
      JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE a.subscription_id=$1
      AND t.stripe_customer_id=$2 AND a.state IN ('pending','completed')`, [subscriptionId, customerId]);
    return result.rows[0] ? { tenantId: result.rows[0].tenant_id, providerKey: result.rows[0].provider_key } : undefined;
  }

  async meterInvoiceOutboxSnapshot({ tenantId, customerId, eventName, start, end }) {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId ?? "") || !/^cus_[A-Za-z0-9]+$/.test(customerId ?? "") ||
        !/^[A-Za-z0-9_]{1,100}$/.test(eventName ?? "") || !Number.isSafeInteger(start) || start < 0 ||
        !Number.isSafeInteger(end) || end <= start) throw new TypeError("invalid invoice window");
    const result = await this.#pool.query(`SELECT event_identifier,tenant_id,stripe_customer_id,event_name,
      floor(extract(epoch FROM occurred_at))::bigint AS occurred_at,status FROM public.besa_stripe_meter_outbox
      WHERE tenant_id=$1 AND stripe_customer_id=$2 AND event_name=$3
      AND occurred_at >= to_timestamp($4) AND occurred_at < to_timestamp($5) ORDER BY event_identifier LIMIT 10001`,
    [tenantId, customerId, eventName, start, end]);
    return { complete: result.rows.length <= 10000, events: result.rows.slice(0, 10000).map(row => ({
      identifier: row.event_identifier, tenantId: row.tenant_id, customerId: row.stripe_customer_id,
      eventName: row.event_name, occurredAt: Number(row.occurred_at), status: row.status,
    })) };
  }

  async applyEntitlementEvent({ eventId, eventType, tenantId, customerId, created, status, at,
    providerKey, subscriptionId, priceId, itemId, entitlementExpiresAt }) {
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const found = await client.query(
        "SELECT entitlement_status, stripe_customer_id, last_billing_event_created, stripe_entitlement_expires_at FROM public.besa_commercial_tenants WHERE tenant_id = $1 FOR UPDATE",
        [tenantId],
      );
      const tenant = found.rows?.[0];
      if (!tenant || (tenant.stripe_customer_id && tenant.stripe_customer_id !== customerId)) {
        await client.query("ROLLBACK");
        open = false;
        return "tenant-mismatch";
      }
      const prior = await client.query(`SELECT tenant_id,event_type FROM public.besa_stripe_events WHERE event_id=$1`, [eventId]);
      if (prior.rowCount) {
        const same = prior.rows[0].tenant_id === tenantId && prior.rows[0].event_type === eventType;
        await client.query("COMMIT"); open = false;
        return same ? "duplicate" : "tenant-mismatch";
      }
      if (providerKey || subscriptionId) {
        if (status === "active" && (!(entitlementExpiresAt instanceof Date) || !Number.isFinite(entitlementExpiresAt.getTime()))) {
          status = "indeterminate";
        }
        const attempt = await client.query(`SELECT subscription_id,price_id FROM public.besa_stripe_checkout_attempts
          WHERE tenant_id=$1 AND provider_key=$2 AND state IN ('pending','completed')
          AND (subscription_id IS NULL OR subscription_id=$3) AND (customer_id IS NULL OR customer_id=$4) FOR UPDATE`,
        [tenantId, providerKey, subscriptionId, customerId]);
        if (!/^sub_[A-Za-z0-9]+$/.test(subscriptionId ?? "") || attempt.rowCount !== 1) {
          await client.query("ROLLBACK"); open = false;
          return "tenant-mismatch";
        }
        if (status === "active" && priceId !== undefined && attempt.rows[0].price_id !== priceId) {
          if (!attempt.rows[0].subscription_id) {
            await client.query("ROLLBACK"); open = false;
            return "tenant-mismatch";
          }
          const change = await client.query(`SELECT provider_key FROM public.besa_stripe_plan_changes
            WHERE tenant_id=$1 AND subscription_id=$2 AND from_price=$3 AND to_price=$4 AND item_id=$5 AND state='pending' FOR UPDATE`,
          [tenantId, subscriptionId, attempt.rows[0].price_id, priceId, itemId]);
          if (eventType === "customer.subscription.updated" && change.rowCount === 1 && created > Number(tenant.last_billing_event_created ?? 0)) {
            await client.query(`UPDATE public.besa_stripe_checkout_attempts SET price_id=$3
              WHERE tenant_id=$1 AND provider_key=$2`, [tenantId, providerKey, priceId]);
            await client.query(`UPDATE public.besa_stripe_plan_changes SET state='applied'
              WHERE tenant_id=$1 AND provider_key=$2`, [tenantId, change.rows[0].provider_key]);
            await client.query(`UPDATE public.besa_commercial_tenants SET stripe_usage_consent_at=NULL,
              stripe_usage_consent_digest=NULL WHERE tenant_id=$1`, [tenantId]);
          } else status = "indeterminate";
        }
        await client.query(`UPDATE public.besa_stripe_checkout_attempts SET subscription_id=$3
          WHERE tenant_id=$1 AND provider_key=$2`, [tenantId, providerKey, subscriptionId]);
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
      const terminalCancellation = providerKey && status === "canceled" && eventType === "customer.subscription.deleted";
      if (created > lastCreated || (created === lastCreated && terminalCancellation)) {
        await client.query(
          "UPDATE public.besa_commercial_tenants SET entitlement_status = $2, stripe_customer_id = COALESCE(stripe_customer_id, $3), last_billing_event_created = $4, last_billing_event_status = $2, stripe_entitlement_expires_at = $5, stripe_entitlement_price_id = $6 WHERE tenant_id = $1",
          [tenantId, status, customerId, created, status === "active" ? entitlementExpiresAt ?? null : null,
            status === "active" ? priceId ?? null : null],
        );
        applied = "applied";
        if (terminalCancellation) {
          await client.query(`UPDATE public.besa_stripe_checkout_attempts SET state='canceled'
            WHERE tenant_id=$1 AND provider_key=$2 AND subscription_id=$3`, [tenantId, providerKey, subscriptionId]);
        }
      } else if (created === lastCreated && (status !== tenant.entitlement_status ||
          (status === "active" && entitlementExpiresAt instanceof Date &&
            tenant.stripe_entitlement_expires_at?.getTime() !== entitlementExpiresAt.getTime()))) {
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
