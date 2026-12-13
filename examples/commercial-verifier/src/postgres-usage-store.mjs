import { readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";

export const COMMERCIAL_SCHEMA_SQL = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const VERIFICATION_LEASE_SECONDS = 300;
const MAX_VERIFICATION_RESULT_BYTES = 262_144;
const DEFAULT_API_KEY_TTL_SECONDS = 7_776_000;
const MAX_API_KEY_TTL_SECONDS = 31_536_000;

function validatedApiKeyTtlSeconds(value) {
  const ttlSeconds = value ?? DEFAULT_API_KEY_TTL_SECONDS;
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 300 || ttlSeconds > MAX_API_KEY_TTL_SECONDS) {
    throw new TypeError("API key TTL must be an integer from 300 through 31536000 seconds");
  }
  return ttlSeconds;
}

function monthStart(date) {
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}-01`;
}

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
        "INSERT INTO public.besa_commercial_tenants (tenant_id, tenant_name, owner_issuer, owner_subject, verification_config, entitlement_status, monthly_limit) VALUES ($1,$2,$3,$4,$5::jsonb,'active',$6)",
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
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async listOwnedTenants({ issuer, subject }) {
    const result = await this.#pool.query(
      "SELECT tenant_id AS id, tenant_name AS name, entitlement_status AS entitlement, monthly_limit AS monthlyLimit FROM public.besa_commercial_tenants WHERE owner_issuer = $1 AND owner_subject = $2 ORDER BY created_at NULLS LAST, tenant_id LIMIT 10",
      [issuer, subject],
    );
    return result.rows ?? [];
  }

  async createTenantApiKey({ tenantId, issuer, subject, keyHash, ttlSeconds, at = new Date() }) {
    const ttl = validatedApiKeyTtlSeconds(ttlSeconds);
    const keyId = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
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
      const issued = await client.query(
        `WITH issuance AS (SELECT clock_timestamp() AS created_at)
         INSERT INTO public.besa_tenant_api_keys
           (key_id,tenant_id,key_hash,created_by_issuer,created_by_subject,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,issuance.created_at,issuance.created_at + make_interval(secs => $6::double precision)
         FROM issuance
         RETURNING key_id,created_at,expires_at`,
        [keyId, tenantId, keyHash, issuer, subject, ttl],
      );
      const createdAt = new Date(issued.rows[0].created_at).toISOString();
      const expiresAt = new Date(issued.rows[0].expires_at).toISOString();
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,occurred_at) VALUES ($1,$2,$3,$4,'api_key.created',$5,$6::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId, createdAt],
      );
      await client.query("COMMIT"); open = false;
      return { keyId, expiresAt };
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async revokeTenantApiKey({ tenantId, keyId, issuer, subject, at = new Date() }) {
    const client = await this.#pool.connect();
    let open = false;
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
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async rotateTenantApiKey({ tenantId, keyId, issuer, subject, keyHash, ttlSeconds, at = new Date() }) {
    const ttl = validatedApiKeyTtlSeconds(ttlSeconds);
    const replacementKeyId = randomUUID();
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN"); open = true;
      const owned = await client.query(
        "SELECT tenant_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      if (owned.rows?.length !== 1) {
        await client.query("ROLLBACK"); open = false; return undefined;
      }
      const revoked = await client.query(
        "UPDATE public.besa_tenant_api_keys SET revoked_at=$3::timestamptz WHERE tenant_id=$1 AND key_id=$2 AND revoked_at IS NULL RETURNING key_id",
        [tenantId, keyId, at.toISOString()],
      );
      if (revoked.rows?.length !== 1) {
        await client.query("ROLLBACK"); open = false; return undefined;
      }
      const issued = await client.query(
        `WITH issuance AS (SELECT clock_timestamp() AS created_at)
         INSERT INTO public.besa_tenant_api_keys
           (key_id,tenant_id,key_hash,created_by_issuer,created_by_subject,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,issuance.created_at,issuance.created_at + make_interval(secs => $6::double precision)
         FROM issuance
         RETURNING key_id,created_at,expires_at`,
        [replacementKeyId, tenantId, keyHash, issuer, subject, ttl],
      );
      const createdAt = new Date(issued.rows[0].created_at).toISOString();
      const expiresAt = new Date(issued.rows[0].expires_at).toISOString();
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'api_key.rotated',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, replacementKeyId, JSON.stringify({ replacedKeyId: keyId }), createdAt],
      );
      await client.query("COMMIT"); open = false;
      return { keyId: replacementKeyId, expiresAt };
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async tenantForApiKeyHash(keyHash) {
    const result = await this.#pool.query(
      "SELECT t.tenant_id AS id, t.monthly_limit AS \"monthlyLimit\", t.entitlement_status AS entitlement, t.verification_config AS verification FROM public.besa_tenant_api_keys k JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE k.key_hash=$1 AND k.revoked_at IS NULL AND k.expires_at > clock_timestamp()",
      [keyHash],
    );
    return result.rows?.length === 1 ? result.rows[0] : undefined;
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
       RETURNING request_count`,
      [sourceHash, limit],
    );
    if (result.rows?.length !== 1 || !Number.isSafeInteger(result.rows[0].request_count)) {
      throw new Error("source rate-limit store returned an invalid result");
    }
    return result.rows[0].request_count <= limit;
  }

  async createTrustEnrollmentChallenge({ challengeId, tenantId, issuer, subject, purpose,
    publicKeyId, publicKey, challenge, payloadDigest, expiresAt, at = new Date() }) {
    const client = await this.#pool.connect();
    let open = false;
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
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.enrollment_challenge_created',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, challengeId, JSON.stringify({ status: "challenge-created", purpose, publicKeyId }), at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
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
    const purposeStores = { admission: ["trustStore"], authority: ["authorityTrustStore"],
      delegation: ["delegationTrustStore"], execution: ["executionTrustStore"],
      regulatory: ["regulatory", "trustStore"] };
    const client = await this.#pool.connect();
    let open = false;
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
      const path = purposeStores[challenge.rows[0].purpose];
      const [field, nested] = path;
      if (nested && !config[field]) { await client.query("ROLLBACK"); open = false; return false; }
      const trustStore = nested ? config[field][nested] ?? { version: 1, keys: [] } : config[field] ?? { version: 1, keys: [] };
      if (trustStore.keys.some((key) => key.publicKeyId === anchor.publicKeyId) || trustStore.keys.length >= 128) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      if (nested) config[field][nested] = { version: 1, keys: [...trustStore.keys, anchor] };
      else config[field] = { version: 1, keys: [...trustStore.keys, anchor] };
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
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async activateTenantTrustAnchor({ tenantId, issuer, subject, purpose, keyId, at = new Date() }) {
    if (purpose !== "regulatory" || typeof keyId !== "string" || !/^[a-f0-9]{64}$/.test(keyId)) return false;
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN"); open = true;
      const result = await client.query(
        "SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      const config = result.rows?.[0]?.verification_config;
      const regulatory = config?.regulatory;
      const trustStore = regulatory?.trustStore;
      if (!regulatory || trustStore?.version !== 1 || !Array.isArray(trustStore.keys)) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      const selected = trustStore.keys.find((key) => key.publicKeyId === keyId &&
        (key.status === "active" || key.status === "retired"));
      if (!selected) { await client.query("ROLLBACK"); open = false; return false; }
      const previousKeyId = regulatory.issuerPublicKeyId;
      if (previousKeyId === keyId && selected.status === "active") {
        await client.query("COMMIT"); open = false; return true;
      }
      const timestamp = at.toISOString();
      trustStore.keys = trustStore.keys.map((key) => {
        if (key.publicKeyId === keyId) {
          const { retiredAt: _retiredAt, revokedAt: _revokedAt, ...rest } = key;
          return { ...rest, status: "active" };
        }
        if (key.publicKeyId === previousKeyId && key.status === "active") {
          const { revokedAt: _revokedAt, ...rest } = key;
          return { ...rest, status: "retired", retiredAt: timestamp };
        }
        return key;
      });
      regulatory.issuerPublicKeyId = keyId;
      await client.query("UPDATE public.besa_commercial_tenants SET verification_config=$2::jsonb WHERE tenant_id=$1",
        [tenantId, JSON.stringify(config)]);
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.issuer_rotated',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId,
          JSON.stringify({ purpose, previousKeyId, activeKeyId: keyId }), timestamp],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async revokeTrustAnchor({ tenantId, issuer, subject, purpose, keyId, at = new Date() }) {
    const purposeStores = { admission: ["trustStore"], authority: ["authorityTrustStore"],
      delegation: ["delegationTrustStore"], execution: ["executionTrustStore"],
      regulatory: ["regulatory", "trustStore"] };
    const path = purposeStores[purpose];
    if (!path) return false;
    const [field, nested] = path;
    const client = await this.#pool.connect();
    let open = false;
    try {
      await client.query("BEGIN"); open = true;
      const result = await client.query(
        "SELECT verification_config FROM public.besa_commercial_tenants WHERE tenant_id=$1 AND owner_issuer=$2 AND owner_subject=$3 FOR UPDATE",
        [tenantId, issuer, subject],
      );
      const config = result.rows?.[0]?.verification_config;
      if (!config || !config[field] || nested && !config[field][nested]) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      let changed = false;
      const trustStore = nested ? config[field][nested] : config[field];
      const keys = trustStore.keys.map((key) => {
        if (key.publicKeyId !== keyId || key.status !== "active") return key;
        changed = true;
        return { ...key, status: "revoked", revokedAt: at.toISOString() };
      });
      if (!changed) {
        await client.query("ROLLBACK"); open = false; return false;
      }
      if (nested) config[field][nested] = { version: 1, keys };
      else config[field] = { version: 1, keys };
      await client.query("UPDATE public.besa_commercial_tenants SET verification_config=$2::jsonb WHERE tenant_id=$1",
        [tenantId, JSON.stringify(config)]);
      await client.query(
        "INSERT INTO public.besa_tenant_control_audit (event_id,tenant_id,actor_issuer,actor_subject,event_type,object_id,details,occurred_at) VALUES ($1,$2,$3,$4,'trust_anchor.revoked',$5,$6::jsonb,$7::timestamptz)",
        [randomUUID(), tenantId, issuer, subject, keyId, JSON.stringify({ purpose }), at.toISOString()],
      );
      await client.query("COMMIT"); open = false; return true;
    } catch (error) {
      if (open) await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async listTenantControlAudit({ tenantId, issuer, subject, limit = 100 }) {
    const result = await this.#pool.query(
      "SELECT a.event_id AS \"eventId\",a.event_type AS \"eventType\",a.object_id AS \"objectId\",a.details,a.occurred_at AS \"occurredAt\" FROM public.besa_tenant_control_audit a JOIN public.besa_commercial_tenants t USING (tenant_id) WHERE a.tenant_id=$1 AND t.owner_issuer=$2 AND t.owner_subject=$3 ORDER BY a.occurred_at DESC,a.event_id LIMIT $4",
      [tenantId, issuer, subject, limit],
    );
    return result.rows ?? [];
  }

  async reserve({ tenantId, idempotencyKey, requestDigest, meterIdentifier, monthlyLimit, at, verificationLeaseToken }) {
    if (!(at instanceof Date) || !Number.isFinite(at.getTime()) ||
        typeof verificationLeaseToken !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(verificationLeaseToken)) {
      throw new TypeError("invalid usage reservation parameters");
    }
    const transactionStarted = this.#benchmarkMetrics ? performance.now() : 0;
    const connectStarted = this.#benchmarkMetrics ? performance.now() : 0;
    const client = await this.#pool.connect();
    if (this.#benchmarkMetrics) {
      this.#benchmarkMetrics.observe("db.pool_acquire", performance.now() - connectStarted);
    }
    let open = false;
    let releaseError;
    try {
      await this.#reserveQuery(client, "begin", "BEGIN");
      open = true;
      const tenantResult = await this.#reserveQuery(client, "tenant_lock",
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

      const existing = await this.#reserveQuery(client, "idempotency_lookup",
        "SELECT request_digest, verification_result, verification_lease_until > clock_timestamp() AS lease_active FROM public.besa_verification_usage WHERE tenant_id = $1 AND idempotency_key = $2 FOR UPDATE",
        [tenantId, idempotencyKey],
      );
      if (existing.rows?.length) {
        if (existing.rows[0].request_digest !== requestDigest) {
          await this.#reserveQuery(client, "commit", "COMMIT");
          open = false;
          return "conflict";
        }
        if (existing.rows[0].verification_result !== null) {
          await this.#reserveQuery(client, "commit", "COMMIT");
          open = false;
          return "duplicate";
        }
        if (existing.rows[0].lease_active) {
          await this.#reserveQuery(client, "commit", "COMMIT");
          open = false;
          return "in-progress";
        }
        const reclaimed = await this.#reserveQuery(client, "lease_reclaim",
          "UPDATE public.besa_verification_usage SET verification_lease_token=$3::uuid, verification_lease_until=clock_timestamp() + ($4 * interval '1 second') WHERE tenant_id=$1 AND idempotency_key=$2 AND request_digest=$5 AND verification_result IS NULL RETURNING idempotency_key",
          [tenantId, idempotencyKey, verificationLeaseToken, VERIFICATION_LEASE_SECONDS, requestDigest],
        );
        if (reclaimed.rows?.length !== 1) throw new Error("verification lease could not be reclaimed");
        await this.#reserveQuery(client, "commit", "COMMIT");
        open = false;
        return "retry";
      }

      if (tenant.stripe_meter_event_name &&
          (!tenant.stripe_customer_id || !/^[a-f0-9]{64}$/.test(meterIdentifier ?? ""))) {
        throw new Error("metered tenant has incomplete billing configuration");
      }

      const month = monthStart(at);
      await this.#reserveQuery(client, "counter_initialize",
        "INSERT INTO public.besa_verification_usage_monthly (tenant_id, usage_month, used_count, updated_at) VALUES ($1, $2::date, 0, $3::timestamptz) ON CONFLICT (tenant_id, usage_month) DO NOTHING",
        [tenantId, month, at.toISOString()],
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
        "INSERT INTO public.besa_verification_usage (tenant_id, usage_month, idempotency_key, request_digest, created_at, verification_lease_token, verification_lease_until) VALUES ($1, $2::date, $3, $4, $5::timestamptz, $6::uuid, clock_timestamp() + ($7 * interval '1 second'))",
        [tenantId, month, idempotencyKey, requestDigest, at.toISOString(), verificationLeaseToken, VERIFICATION_LEASE_SECONDS],
      );
      if (tenant.stripe_meter_event_name) {
        await this.#reserveQuery(client, "outbox_insert",
          "INSERT INTO public.besa_stripe_meter_outbox (event_identifier, tenant_id, stripe_customer_id, event_name, occurred_at, status, next_attempt_at, created_at) VALUES ($1, $2, $3, $4, clock_timestamp(), 'pending', clock_timestamp(), clock_timestamp())",
          [meterIdentifier, tenantId, tenant.stripe_customer_id, tenant.stripe_meter_event_name],
        );
      }
      await this.#reserveQuery(client, "counter_update",
        "UPDATE public.besa_verification_usage_monthly SET used_count = used_count + 1, updated_at = $3::timestamptz WHERE tenant_id = $1 AND usage_month = $2::date",
        [tenantId, month, at.toISOString()],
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

  async getVerificationResult({ tenantId, idempotencyKey, requestDigest }) {
    const result = await this.#pool.query(
      "SELECT request_digest AS \"requestDigest\", verification_result AS result FROM public.besa_verification_usage WHERE tenant_id=$1 AND idempotency_key=$2",
      [tenantId, idempotencyKey],
    );
    const row = result.rows?.[0];
    if (!row || row.requestDigest !== requestDigest || row.result === null) return undefined;
    return row.result;
  }

  async completeVerification({ tenantId, idempotencyKey, requestDigest, verificationLeaseToken, result }) {
    if (typeof verificationLeaseToken !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(verificationLeaseToken) ||
        !result || typeof result !== "object" || Array.isArray(result) || result.status !== 200 ||
        !result.body || typeof result.body !== "object" || Array.isArray(result.body)) {
      throw new TypeError("verification result is invalid");
    }
    const serialized = JSON.stringify(result);
    if (Buffer.byteLength(serialized, "utf8") > MAX_VERIFICATION_RESULT_BYTES) {
      throw new RangeError("verification result exceeds the persistence limit");
    }
    const updated = await this.#pool.query(
      "UPDATE public.besa_verification_usage SET verification_result=$5::jsonb, verification_lease_token=NULL, verification_lease_until=NULL WHERE tenant_id=$1 AND idempotency_key=$2 AND request_digest=$3 AND verification_lease_token=$4::uuid AND verification_result IS NULL RETURNING idempotency_key",
      [tenantId, idempotencyKey, requestDigest, verificationLeaseToken, serialized],
    );
    return updated.rows?.length === 1;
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

  async applyEntitlementEvent({ eventId, eventType, tenantId, customerId, subscriptionId, created, status, at }) {
    if (subscriptionId !== undefined &&
        (!/^sub_[A-Za-z0-9]+$/.test(subscriptionId) ||
         !["active", "past_due", "canceled", "indeterminate"].includes(status))) {
      throw new TypeError("Stripe subscription event is invalid");
    }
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
      if (subscriptionId) {
        const priorResult = await client.query(
          "SELECT status, last_event_created FROM public.besa_stripe_subscriptions WHERE tenant_id=$1 AND stripe_subscription_id=$2 FOR UPDATE",
          [tenantId, subscriptionId],
        );
        const prior = priorResult.rows?.[0];
        let applied = "stale";
        if (!prior || created > Number(prior.last_event_created)) {
          await client.query(
            "INSERT INTO public.besa_stripe_subscriptions (tenant_id,stripe_subscription_id,stripe_customer_id,status,last_event_created,updated_at) " +
              "VALUES ($1,$2,$3,$4,$5,$6::timestamptz) ON CONFLICT (tenant_id,stripe_subscription_id) DO UPDATE SET " +
              "stripe_customer_id=EXCLUDED.stripe_customer_id,status=EXCLUDED.status,last_event_created=EXCLUDED.last_event_created,updated_at=EXCLUDED.updated_at",
            [tenantId, subscriptionId, customerId, status, created, at.toISOString()],
          );
          applied = "applied";
        } else if (created === Number(prior.last_event_created) && status !== prior.status &&
            prior.status !== "indeterminate") {
          await client.query(
            "UPDATE public.besa_stripe_subscriptions SET status='indeterminate', updated_at=$3::timestamptz " +
              "WHERE tenant_id=$1 AND stripe_subscription_id=$2",
            [tenantId, subscriptionId, at.toISOString()],
          );
          applied = "indeterminate";
        }
        const aggregate = await client.query(
          "SELECT coalesce(bool_or(status='active'),false) AS active, " +
            "coalesce(bool_or(status='indeterminate'),false) AS indeterminate, " +
            "coalesce(bool_or(status='past_due'),false) AS past_due " +
            "FROM public.besa_stripe_subscriptions WHERE tenant_id=$1",
          [tenantId],
        );
        const states = aggregate.rows?.[0];
        const entitlement = states?.active ? "active"
          : states?.indeterminate ? "indeterminate"
            : states?.past_due ? "past_due" : "canceled";
        await client.query(
          "UPDATE public.besa_commercial_tenants SET entitlement_status=$2, " +
            "stripe_customer_id=coalesce(stripe_customer_id,$3), " +
            "last_billing_event_created=greatest(last_billing_event_created,$4), last_billing_event_status=$2 " +
            "WHERE tenant_id=$1",
          [tenantId, entitlement, customerId, created],
        );
        await client.query("COMMIT");
        open = false;
        return applied;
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

  async reserveStripeCheckout({ tenantId, plan, priceId, successUrl, cancelUrl, idempotencyKey,
    expiresAt, managedPaymentsEnabled = false }) {
    if (typeof managedPaymentsEnabled !== "boolean") throw new TypeError("managed payments setting must be boolean");
    const idempotencyKeyHash = createHash("sha256").update(idempotencyKey, "utf8").digest("hex");
    const client = await this.#pool.connect();
    let open = false;
    let releaseError;
    try {
      await client.query("BEGIN");
      open = true;
      const tenantResult = await client.query(
        "SELECT entitlement_status, stripe_customer_id FROM public.besa_commercial_tenants WHERE tenant_id=$1 FOR UPDATE",
        [tenantId],
      );
      const tenant = tenantResult.rows?.[0];
      if (!tenant) {
        await client.query("COMMIT");
        open = false;
        return { status: "tenant-not-found" };
      }
      if (tenant.entitlement_status === "indeterminate") {
        await client.query("COMMIT");
        open = false;
        return { status: "indeterminate" };
      }
      if (tenant.stripe_customer_id && tenant.entitlement_status !== "canceled") {
        await client.query("COMMIT");
        open = false;
        return { status: "subscription-exists" };
      }
      if (tenant.stripe_customer_id) {
        const knownSubscription = await client.query(
          "SELECT 1 FROM public.besa_stripe_subscriptions WHERE tenant_id=$1 AND stripe_customer_id=$2 " +
            "AND status <> 'canceled' LIMIT 1",
          [tenantId, tenant.stripe_customer_id],
        );
        if (knownSubscription.rows?.length) {
          await client.query("COMMIT");
          open = false;
          return { status: "subscription-exists" };
        }
      }

      const existingResult = await client.query(
        "SELECT idempotency_key_hash, plan, price_id, success_url, cancel_url, provider_idempotency_key, stripe_customer_id, " +
          "managed_payments_enabled, " +
          "stripe_session_id, attempt_state, expires_at, " +
          "(expires_at > clock_timestamp()) AS unexpired FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1 FOR UPDATE",
        [tenantId],
      );
      const existing = existingResult.rows?.[0];
      if (existing?.attempt_state === "pending" && !existing.unexpired) {
        await client.query("COMMIT");
        open = false;
        return { status: "checkout-expiry-unconfirmed" };
      }
      if (existing?.attempt_state === "pending") {
        if (existing.idempotency_key_hash !== idempotencyKeyHash || existing.plan !== plan) {
          await client.query("COMMIT");
          open = false;
          return { status: "checkout-pending" };
        }
        await client.query("COMMIT");
        open = false;
        return {
          status: "reserved",
          providerIdempotencyKey: existing.provider_idempotency_key,
          expiresAt: existing.expires_at,
          priceId: existing.price_id,
          successUrl: existing.success_url,
          cancelUrl: existing.cancel_url,
          customerId: existing.stripe_customer_id ?? undefined,
          managedPaymentsEnabled: existing.managed_payments_enabled,
        };
      }
      if (existing && existing.idempotency_key_hash === idempotencyKeyHash) {
        await client.query("COMMIT");
        open = false;
        return { status: "checkout-terminal", state: existing.attempt_state };
      }

      const providerIdempotencyKey = `besa_checkout_${randomUUID()}`;
      const inserted = await client.query(
        "INSERT INTO public.besa_stripe_checkout_attempts " +
        "(tenant_id,idempotency_key_hash,plan,price_id,success_url,cancel_url,provider_idempotency_key,stripe_customer_id,managed_payments_enabled,expires_at) " +
          "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::timestamptz) " +
          "ON CONFLICT (tenant_id) DO UPDATE SET idempotency_key_hash=EXCLUDED.idempotency_key_hash, plan=EXCLUDED.plan, " +
          "price_id=EXCLUDED.price_id, success_url=EXCLUDED.success_url, cancel_url=EXCLUDED.cancel_url, " +
          "provider_idempotency_key=EXCLUDED.provider_idempotency_key, stripe_customer_id=EXCLUDED.stripe_customer_id, " +
          "managed_payments_enabled=EXCLUDED.managed_payments_enabled, " +
          "stripe_session_id=NULL, attempt_state='pending', expires_at=EXCLUDED.expires_at, " +
          "created_at=clock_timestamp() WHERE public.besa_stripe_checkout_attempts.attempt_state = 'expired' " +
          "OR (public.besa_stripe_checkout_attempts.attempt_state = 'completed' AND $11 = 'canceled') " +
          "RETURNING provider_idempotency_key, expires_at, price_id, success_url, cancel_url, managed_payments_enabled",
        [tenantId, idempotencyKeyHash, plan, priceId, successUrl, cancelUrl, providerIdempotencyKey,
          tenant.stripe_customer_id, managedPaymentsEnabled, expiresAt.toISOString(), tenant.entitlement_status],
      );
      if (inserted.rows?.length !== 1) {
        await client.query("ROLLBACK");
        open = false;
        return { status: "checkout-pending" };
      }
      await client.query("COMMIT");
      open = false;
      return {
        status: "reserved",
        providerIdempotencyKey: inserted.rows[0].provider_idempotency_key,
        customerId: tenant.stripe_customer_id ?? undefined,
        expiresAt: inserted.rows[0].expires_at,
        priceId: inserted.rows[0].price_id,
        successUrl: inserted.rows[0].success_url,
        cancelUrl: inserted.rows[0].cancel_url,
        managedPaymentsEnabled: inserted.rows[0].managed_payments_enabled,
      };
    } catch (error) {
      releaseError = error instanceof Error ? error : new Error("checkout reservation transaction failed");
      if (open) {
        try { await client.query("ROLLBACK"); }
        catch { releaseError = new Error("checkout reservation rollback failed"); }
      }
      throw error;
    } finally {
      client.release(releaseError);
    }
  }

  async recordStripeCheckoutSession({ tenantId, idempotencyKey, providerIdempotencyKey, sessionId }) {
    const idempotencyKeyHash = createHash("sha256").update(idempotencyKey, "utf8").digest("hex");
    const result = await this.#pool.query(
      "UPDATE public.besa_stripe_checkout_attempts SET stripe_session_id=$4 " +
        "WHERE tenant_id=$1 AND idempotency_key_hash=$2 AND provider_idempotency_key=$3 " +
        "AND attempt_state='pending' AND expires_at > clock_timestamp() " +
        "AND (stripe_session_id IS NULL OR stripe_session_id=$4) " +
        "RETURNING tenant_id",
      [tenantId, idempotencyKeyHash, providerIdempotencyKey, sessionId],
    );
    return result.rows?.length === 1;
  }

  async matchesStripeCheckout({ tenantId, providerIdempotencyKey, sessionId }) {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId ?? "") ||
        !/^besa_checkout_[0-9a-f-]{36}$/.test(providerIdempotencyKey ?? "") ||
        !/^cs_test_[A-Za-z0-9]+$/.test(sessionId ?? "")) return false;
    const result = await this.#pool.query(
      "SELECT 1 FROM public.besa_stripe_checkout_attempts WHERE tenant_id=$1 AND provider_idempotency_key=$2 " +
        "AND attempt_state IN ('pending','expired','completed') " +
        "AND (stripe_session_id IS NULL OR stripe_session_id=$3) LIMIT 1",
      [tenantId, providerIdempotencyKey, sessionId],
    );
    return result.rows?.length === 1;
  }

  async finishStripeCheckout({ tenantId, providerIdempotencyKey, sessionId, state }) {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(tenantId ?? "") ||
        !/^besa_checkout_[0-9a-f-]{36}$/.test(providerIdempotencyKey ?? "") ||
        !/^cs_test_[A-Za-z0-9]+$/.test(sessionId ?? "") ||
        !new Set(["expired", "completed"]).has(state)) return false;
    const result = await this.#pool.query(
      "UPDATE public.besa_stripe_checkout_attempts SET attempt_state=$4, stripe_session_id=COALESCE(stripe_session_id,$3) " +
        "WHERE tenant_id=$1 AND provider_idempotency_key=$2 AND (stripe_session_id IS NULL OR stripe_session_id=$3) " +
        "AND (attempt_state='pending' OR attempt_state=$4) RETURNING tenant_id",
      [tenantId, providerIdempotencyKey, sessionId, state],
    );
    return result.rows?.length === 1;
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

  async stripeCheckoutState(tenantId) {
    const result = await this.#pool.query(
      "SELECT stripe_customer_id, entitlement_status FROM public.besa_commercial_tenants WHERE tenant_id=$1",
      [tenantId],
    );
    const row = result.rows?.[0];
    return row ? { customerId: row.stripe_customer_id ?? undefined, entitlementStatus: row.entitlement_status } : undefined;
  }
}
