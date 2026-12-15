import assert from "node:assert/strict";
import test from "node:test";
import { estimateCpuCost } from "./benchmark-cpu-cost.mjs";

const benchmark = { format: "besa-commercial-http-benchmark-v2", samplesPerRun: 50,
  summaries: [{ scenario: "metered", workers: 16, totalErrors: 0,
    nodeMedian: { cpuUserMs: 100, cpuSystemMs: 50 } }] };
const assumptions = { usdPerVcpuHour: 2, monthlySuccessfulRequests: 1_200_000 };

test("converts measured process milliseconds into explicitly priced vCPU hours", () => {
  const row = estimateCpuCost(benchmark, assumptions).rows[0];
  assert.equal(row.cpuMsPerRequest, 3);
  assert.equal(row.projectedVcpuHours, 1);
  assert.equal(row.estimatedVerifierCpuUsd, 2);
});

test("rejects failed workloads, missing measurements and invalid assumptions", () => {
  for (const summary of [{ ...benchmark.summaries[0], totalErrors: 1 },
    { ...benchmark.summaries[0], nodeMedian: {} }]) {
    assert.throws(() => estimateCpuCost({ ...benchmark, summaries: [summary] }, assumptions), RangeError);
  }
  assert.throws(() => estimateCpuCost(benchmark, { ...assumptions, usdPerVcpuHour: NaN }), RangeError);
  assert.throws(() => estimateCpuCost(benchmark, { ...assumptions, monthlySuccessfulRequests: -1 }), RangeError);
});
