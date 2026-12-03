import { test } from "node:test";
import assert from "node:assert/strict";
import {
  POSTGRES_REPLAY_SCHEMA_SQL,
  PostgresReplayStore,
  type ReplaySqlClient,
  type ReplaySqlPool,
} from "../postgres-replay-store.js";

const expiry = "2030-01-01T00:00:00.000Z";
const now = new Date("2029-01-01T00:00:00.000Z");

test("PostgresReplayStore requires initialization and fails closed on SQL errors", async () => {
  let calls = 0;
  const pool = fakePool(async () => { calls++; throw new Error("offline"); });
  const store = new PostgresReplayStore(pool,
    { namespace: "tenant-a" });
  const before = await store.consume("action-nonce-key", expiry, now);
  assert.equal(before.status, "unavailable");
  assert.equal(calls, 0);
  await assert.rejects(store.initialize(), /offline/);
  assert.equal((await store.consume("action-nonce-key", expiry, now)).status, "unavailable");
});

test("PostgresReplayStore uses parameterized namespaced atomic inserts and maps conflict", async () => {
  const calls: Array<{ sql: string; values?: readonly unknown[] }> = [];
  let existing = false;
  const pool = fakePool(async (sql, values) => {
    calls.push({ sql, values });
    if (sql.startsWith("SELECT key_digest")) return { rows: [], rowCount: 0 };
    if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK") return { rows: [], rowCount: 0 };
    if (existing) return { rows: [], rowCount: 0 };
    existing = true;
    return { rows: [{ key_digest: values?.[1] }], rowCount: 1 };
  });
  const store = new PostgresReplayStore(pool, { namespace: "tenant-a" });
  await store.initialize();
  const first = await store.consume("action-nonce-key", expiry, now);
  const second = await store.consume("action-nonce-key", expiry, now);
  assert.equal(first.status, "consumed");
  assert.equal(second.status, "replay");
  assert.equal(calls[0].sql, "SELECT key_digest FROM public.besa_replay_claims LIMIT 0");
  assert.match(POSTGRES_REPLAY_SCHEMA_SQL, /PRIMARY KEY \(namespace, key_digest\)/);
  const insertIndex = calls.findIndex((call) => call.sql.trimStart().startsWith("INSERT INTO public.besa_replay_claims"));
  assert.ok(insertIndex > 0);
  assert.equal(calls[insertIndex - 1].sql, "BEGIN");
  assert.equal(calls[insertIndex + 1].sql, "COMMIT");
  assert.equal(calls.at(-1)?.sql, "COMMIT");
  assert.match(calls[insertIndex].sql, /ON CONFLICT \(namespace, key_digest\) DO NOTHING/);
  assert.match(calls[insertIndex].sql, /\$1[\s\S]*\$4/);
  assert.deepEqual(calls[insertIndex].values?.slice(0, 1), ["tenant-a"]);
  assert.match(String(calls[insertIndex].values?.[1]), /^[a-f0-9]{64}$/);
  assert.notEqual(calls[insertIndex].values?.[1], "action-nonce-key");
});

test("PostgresReplayStore rejects invalid, expired and ambiguous claims", async () => {
  let queries = 0;
  const pool = fakePool(async () => {
    queries++;
    return {};
  });
  const store = new PostgresReplayStore(pool, { namespace: "tenant-b" });
  await store.initialize();
  assert.equal((await store.consume("key", expiry, new Date(expiry))).reasonCode, "REPLAY_INPUT_INVALID");
  assert.equal(queries, 1);
  assert.equal((await store.consume("key", expiry, now)).status, "unavailable");
});

test("PostgresReplayStore rejects unsafe namespaces before they reach SQL", () => {
  const pool = fakePool(async () => ({ rowCount: 1 }));
  for (const namespace of ["", "x".repeat(129), "tenant'; DROP TABLE public.besa_replay_claims;--"]) {
    assert.throws(() => new PostgresReplayStore(pool, { namespace }), /namespace/);
  }
});

test("PostgresReplayStore never reports a claim consumed before COMMIT", async () => {
  const calls: string[] = [];
  const pool = fakePool(async (sql) => {
    calls.push(sql);
    if (sql.startsWith("SELECT key_digest")) return { rows: [] };
    if (sql.trimStart().startsWith("INSERT INTO")) return { rows: [{ key_digest: "a".repeat(64) }] };
    if (sql === "COMMIT") throw new Error("connection lost during commit");
    return { rows: [] };
  });
  const store = new PostgresReplayStore(pool, { namespace: "tenant-commit" });
  await store.initialize();
  const result = await store.consume("action-nonce-key", expiry, now);
  assert.equal(result.status, "unavailable");
  assert.deepEqual(calls.slice(1, 5), ["BEGIN", calls[2], "COMMIT", "ROLLBACK"]);
});

function fakePool(query: (sql: string, values?: unknown[]) => Promise<{
  rowCount?: number | null;
  rows?: readonly unknown[];
}>): ReplaySqlPool {
  return {
    async connect(): Promise<ReplaySqlClient> {
      return {
        query,
        release() {},
      };
    },
  };
}
