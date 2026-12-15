import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

// CPU is measured for the verifier process only, not PostgreSQL or the host.
export function estimateCpuCost(benchmark, { usdPerVcpuHour, monthlySuccessfulRequests }) {
  if (benchmark?.format !== "besa-commercial-http-benchmark-v2" ||
      !Number.isSafeInteger(benchmark.samplesPerRun) || benchmark.samplesPerRun < 1 ||
      !Array.isArray(benchmark.summaries) || !benchmark.summaries.length ||
      !Number.isFinite(usdPerVcpuHour) || usdPerVcpuHour < 0 ||
      !Number.isSafeInteger(monthlySuccessfulRequests) || monthlySuccessfulRequests < 0) {
    throw new RangeError("Invalid benchmark or explicit cost assumptions");
  }
  const rows = benchmark.summaries.map(({ scenario, workers, totalErrors, nodeMedian }) => {
    const user = nodeMedian?.cpuUserMs;
    const system = nodeMedian?.cpuSystemMs;
    if (totalErrors !== 0 || typeof scenario !== "string" || !Number.isSafeInteger(workers) || workers < 1 ||
        !Number.isFinite(user) || user < 0 || !Number.isFinite(system) || system < 0) {
      throw new RangeError("Only successful, measured benchmark workloads can be modeled");
    }
    const cpuMsPerRequest = (user + system) / benchmark.samplesPerRun;
    const projectedVcpuHours = cpuMsPerRequest * monthlySuccessfulRequests / 3_600_000;
    return { scenario, workers, cpuMsPerRequest, projectedVcpuHours,
      estimatedVerifierCpuUsd: projectedVcpuHours * usdPerVcpuHour };
  });
  return { scope: "illustrative verifier CPU only; excludes database, idle capacity, network and all other costs",
    assumptions: { usdPerVcpuHour, monthlySuccessfulRequests }, rows };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, rate, volume] = process.argv.slice(2);
  if (!file || rate === undefined || volume === undefined) {
    throw new Error("Usage: node scripts/benchmark-cpu-cost.mjs <benchmark.json> <USD/vCPU-hour> <monthly-successes>");
  }
  const result = estimateCpuCost(JSON.parse(await readFile(file, "utf8")), {
    usdPerVcpuHour: Number(rate), monthlySuccessfulRequests: Number(volume),
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}
