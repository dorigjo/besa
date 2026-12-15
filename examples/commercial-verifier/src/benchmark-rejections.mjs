import { performance } from "node:perf_hooks";
import { fetchBenchmarkTarget } from "./benchmark-network.mjs";

// Count expected rejections separately from transport errors and accidental acceptance.
export async function measureRejectedInputs(endpoint, apiKey, count = 50, workers = 8) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 100 ||
      !Number.isSafeInteger(workers) || workers < 1 || workers > 32) {
    throw new RangeError("invalid rejection workload");
  }
  const latencies = [];
  let next = 0, rejected = 0;
  const started = performance.now();
  await Promise.all(Array.from({ length: Math.min(count, workers) }, async () => {
    while (next < count) {
      const index = next++;
      const before = performance.now();
      const response = await fetchBenchmarkTarget(endpoint, { method: "POST",
        headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json",
          "idempotency-key": `http-bench-rejected-${String(index).padStart(5, "0")}` },
        body: '{"input":', signal: AbortSignal.timeout(10_000) });
      const body = await response.json();
      if (response.status !== 400 || body.reasonCode !== "JSON_INVALID") {
        throw new Error("malformed benchmark input was not rejected as expected");
      }
      rejected++;
      latencies.push(performance.now() - before);
    }
  }));
  latencies.sort((a, b) => a - b);
  const percentile = p => Number(latencies[Math.ceil(p * count) - 1].toFixed(3));
  const durationMs = performance.now() - started;
  return { requests: count, rejected, workers, durationMs: Number(durationMs.toFixed(3)),
    rejectedPerSecond: Number((rejected * 1000 / durationMs).toFixed(2)),
    latencyMs: { p50: percentile(0.5), p95: percentile(0.95), p99: percentile(0.99) } };
}

export async function measureInvalidEvidence(endpoint, apiKey, validBody, count = 20) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 50) throw new RangeError("invalid evidence workload");
  const body = structuredClone(validBody);
  if (typeof body.receipt?.signature !== "string" || !body.receipt.signature.length) {
    throw new TypeError("signed receipt required");
  }
  const signature = Buffer.from(body.receipt.signature, "base64");
  if (!signature.length) throw new TypeError("signed receipt required");
  signature[0] ^= 1;
  body.receipt.signature = signature.toString("base64");
  const raw = JSON.stringify(body);
  const started = performance.now();
  for (let index = 0; index < count; index++) {
    const response = await fetchBenchmarkTarget(endpoint, { method: "POST",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json",
        "idempotency-key": `http-bench-invalid-proof-${String(index).padStart(5, "0")}` },
      body: raw, signal: AbortSignal.timeout(10_000) });
    const result = await response.json();
    if (response.status !== 200 || result.valid !== false || result.admissionValid !== false ||
        result.authorizedNow !== false || result.usage?.idempotent !== false) {
      throw new Error("invalid signed evidence was not rejected as a fresh historical verification");
    }
  }
  return { requests: count, rejected: count, durationMs: Number((performance.now() - started).toFixed(3)) };
}
