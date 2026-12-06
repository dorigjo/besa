const volumes = [1_000, 100_000, 1_000_000, 100_000_000];
const verificationMs = Number(process.env.BESA_VERIFY_MS ?? "2.23048");
const memoryMb = Number(process.env.BESA_LAMBDA_MEMORY_MB ?? "128");
const gbSecondRate = Number(process.env.BESA_LAMBDA_GB_SECOND_USD ?? "0.0000166667");
const requestPerMillion = Number(process.env.BESA_LAMBDA_REQUEST_PER_MILLION_USD ?? "0.20");
const planPrices = [499, 2_499, 9_999];

if (![verificationMs, memoryMb, gbSecondRate, requestPerMillion].every(Number.isFinite) ||
    verificationMs <= 0 || memoryMb < 128 || memoryMb > 10_240 || gbSecondRate < 0 || requestPerMillion < 0) {
  throw new TypeError("commercial economics assumptions are outside the accepted range");
}

const billedMs = Math.ceil(verificationMs);
const computeCost = (count) => count * (memoryMb / 1024) * (billedMs / 1000) * gbSecondRate;
const requestCost = (count) => count / 1_000_000 * requestPerMillion;
const rows = volumes.map((count) => {
  const compute = computeCost(count);
  const requests = requestCost(count);
  return {
    monthlyVerifications: count,
    computeAndRequestUsd: Number((compute + requests).toFixed(6)),
    computeUsd: Number(compute.toFixed(6)),
    requestUsd: Number(requests.toFixed(6)),
    maximumCogsPerVerificationAt95PercentMarginByMonthlyPlan: Object.fromEntries(
      planPrices.map((price) => [String(price), Number(((price * 0.05 - compute - requests) / count).toFixed(9))]),
    ),
  };
});

process.stdout.write(`${JSON.stringify({
  model: "compute-and-request-only; not total cost of service",
  assumptions: {
    verificationMs,
    billedMilliseconds: billedMs,
    memoryMb,
    lambdaGbSecondUsd: gbSecondRate,
    lambdaRequestUsdPerMillion: requestPerMillion,
    freeTierApplied: false,
    benchmarkExcludes: ["HTTP/network", "cold starts", "database", "replay", "logging", "monitoring", "billing fees", "support", "taxes"],
  },
  rows,
})}\n`);
