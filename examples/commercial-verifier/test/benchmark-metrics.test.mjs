import assert from "node:assert/strict";
import test from "node:test";
import { createBenchmarkMetrics } from "../src/benchmark-metrics.mjs";

test("benchmark metrics aggregate bounded timing samples and reset between trials", () => {
  const metrics = createBenchmarkMetrics();
  metrics.observe("db.reserve.transaction", 4);
  metrics.observe("db.reserve.transaction", 1);
  metrics.observe("db.reserve.transaction", 9);
  metrics.observe("attacker controlled name", 2);
  metrics.observe("db.reserve.invalid", Number.POSITIVE_INFINITY);
  assert.deepEqual(metrics.snapshotAndReset(), {
    "db.reserve.transaction": { samples: 3, p50Ms: 4, p95Ms: 9, p99Ms: 9, maxMs: 9 },
  });
  assert.deepEqual(metrics.snapshotAndReset(), {});
});
