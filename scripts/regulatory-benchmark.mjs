#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const MAX_SAMPLES = 100_000;
const parseCount = (value) => {
  const parsed = Number(value ?? 10_000);
  if (!Number.isSafeInteger(parsed) || parsed < 100 || parsed > MAX_SAMPLES) {
    throw new Error(`sample count must be between 100 and ${MAX_SAMPLES}`);
  }
  return parsed;
};

const sdk = await import(pathToFileURL(resolve("dist/sdk.js")).href);
const count = parseCount(process.argv[2]);
const policy = sdk.parseArtifactJson(readFileSync("examples/regulatory-v2/policy.json"));
const action = sdk.parseArtifactJson(readFileSync("examples/regulatory-v2/action.json"));
for (let index = 0; index < 2_000; index += 1) sdk.evaluateRegulatoryPolicyV2(action, policy);

const before = process.memoryUsage();
const samples = new Float64Array(count);
const started = performance.now();
for (let index = 0; index < count; index += 1) {
  const sampleStart = performance.now();
  const result = sdk.evaluateRegulatoryPolicyV2(action, policy);
  samples[index] = (performance.now() - sampleStart) * 1_000;
  if (result.outcome !== "ALLOW") throw new Error(`unexpected evaluation: ${result.reasonCode}`);
}
const elapsedMs = performance.now() - started;
samples.sort();
const percentile = (fraction) => samples[Math.min(count - 1, Math.ceil(count * fraction) - 1)];
const after = process.memoryUsage();
console.log(JSON.stringify({
  scope: "single-process deterministic policy evaluation; no admission, signature, approval, replay or network",
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  samples: count,
  throughputPerSecond: Math.round(count / (elapsedMs / 1_000)),
  latencyMicroseconds: { p50: percentile(0.50), p95: percentile(0.95), p99: percentile(0.99) },
  heapUsedDeltaBytes: after.heapUsed - before.heapUsed,
  rssDeltaBytes: after.rss - before.rss,
  totalElapsedMs: elapsedMs,
  note: "Local microbenchmark only; not production capacity or hosted unit economics.",
}, null, 2));
