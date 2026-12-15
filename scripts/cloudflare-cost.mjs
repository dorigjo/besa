import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

// Standard paid Workers example; not a quote or a benchmark.
export function estimateWorkerCost(requests, cpuMs) {
  if (!Number.isSafeInteger(requests) || requests < 0 || !Number.isFinite(cpuMs) || cpuMs < 0) {
    throw new TypeError("Nonnegative request count and CPU milliseconds required");
  }
  return 5 + Math.max(0, requests - 10_000_000) / 1_000_000 * 0.30 +
    Math.max(0, requests * cpuMs - 30_000_000) / 1_000_000 * 0.02;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  assert.equal(estimateWorkerCost(100_000_000, 7).toFixed(2), "45.40");
  process.stdout.write(JSON.stringify({
    currency: "USD", assumptionCpuMs: 7, includes: "Workers Standard only; excludes database and origin",
    scenarios: [1000, 100000, 1000000, 10000000, 100000000].map(requests => ({
      requests, estimatedMonthlyUsd: Number(estimateWorkerCost(requests, 7).toFixed(2))
    }))
  }) + "\n");
}
