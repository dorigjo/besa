import { createHash } from "node:crypto";
import { REPLAY_REASON, type ReplayConsumeResult, type ReplayStore } from "./replay.js";

export interface ReplaySqlResult {
  rowCount?: number | null;
  rows?: readonly unknown[];
}

export type ReplaySqlQuery = (
  statement: string,
  values?: readonly unknown[],
) => Promise<ReplaySqlResult>;

export interface PostgresReplayStoreOptions {
  namespace: string;
}

export const POSTGRES_REPLAY_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS public.besa_replay_claims (
  namespace text NOT NULL CHECK (length(namespace) BETWEEN 1 AND 128),
  key_digest char(64) NOT NULL CHECK (key_digest ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL,
  PRIMARY KEY (namespace, key_digest)
)`;

const INSERT_CLAIM = `
INSERT INTO public.besa_replay_claims (namespace, key_digest, expires_at, consumed_at)
VALUES ($1, $2, $3::timestamptz, $4::timestamptz)
ON CONFLICT (namespace, key_digest) DO NOTHING
RETURNING key_digest`;

function validTimestamp(value: string): boolean {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function unavailable(detail: string, reasonCode: string = REPLAY_REASON.UNAVAILABLE): ReplayConsumeResult {
  return { status: "unavailable", reasonCode, detail, enforced: true };
}

/**
 * Shared-PostgreSQL atomic replay claims. Every executor must use the same
 * database primary and namespace. The SQL driver is injected to keep it out of
 * the BESA runtime dependency graph.
 */
export class PostgresReplayStore implements ReplayStore {
  readonly mode = "enforced" as const;
  readonly namespace: string;
  readonly #query: ReplaySqlQuery;
  #initialized = false;

  constructor(query: ReplaySqlQuery, options: PostgresReplayStoreOptions) {
    if (typeof query !== "function") throw new TypeError("replay SQL query function required");
    if (typeof options?.namespace !== "string" ||
        !/^[A-Za-z0-9._:-]{1,128}$/.test(options.namespace)) {
      throw new TypeError("namespace must be a fixed 1-128 character identifier");
    }
    this.#query = query;
    this.namespace = options.namespace;
  }

  async initialize(): Promise<void> {
    this.#initialized = false;
    await this.#query("SELECT key_digest FROM public.besa_replay_claims LIMIT 0");
    this.#initialized = true;
  }

  async consume(key: string, expiresAt: string, now = new Date()): Promise<ReplayConsumeResult> {
    if (typeof key !== "string" || key.length === 0 || key.length > 512 ||
        typeof expiresAt !== "string" || !validTimestamp(expiresAt) ||
        !(now instanceof Date) || !Number.isFinite(now.getTime()) ||
        Date.parse(expiresAt) <= now.getTime()) {
      return unavailable("invalid replay input", REPLAY_REASON.INVALID);
    }
    if (!this.#initialized) return unavailable("replay store has not been initialized");

    const keyDigest = createHash("sha256")
      .update("besa:postgres-replay-key:v1\0", "utf8")
      .update(key, "utf8")
      .digest("hex");
    try {
      const result = await this.#query(INSERT_CLAIM, [
        this.namespace,
        keyDigest,
        expiresAt,
        now.toISOString(),
      ]);
      const inserted = result.rows
        ? result.rows.length === 1
        : result.rowCount === 1;
      const conflict = result.rows
        ? result.rows.length === 0
        : result.rowCount === 0;
      if (inserted) {
        return {
          status: "consumed",
          reasonCode: REPLAY_REASON.CONSUMED,
          detail: "replay claim committed by the shared database",
          enforced: true,
        };
      }
      if (conflict) {
        return {
          status: "replay",
          reasonCode: REPLAY_REASON.DETECTED,
          detail: "replay key has already been consumed in this namespace",
          enforced: true,
        };
      }
      return unavailable("database returned an ambiguous replay claim result");
    } catch {
      return unavailable("database replay claim could not be committed");
    }
  }
}
