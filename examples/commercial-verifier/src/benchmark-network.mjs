const VERIFY_PATH = "/v1/verify/pre-execution";

export function benchmarkEndpoint(port) {
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new TypeError("benchmark port must be an assigned TCP port");
  }
  return `http://127.0.0.1:${port}${VERIFY_PATH}`;
}

export function validateBenchmarkEndpoint(value) {
  if (typeof value !== "string") throw new TypeError("benchmark target must be a URL string");
  const url = new URL(value);
  if (url.href !== value || url.protocol !== "http:" || url.hostname !== "127.0.0.1" ||
      !url.port || url.pathname !== VERIFY_PATH || url.search || url.hash || url.username || url.password) {
    throw new TypeError("benchmark target must be the canonical IPv4 loopback verification endpoint");
  }
  return url;
}

export async function fetchBenchmarkTarget(value, init) {
  const url = validateBenchmarkEndpoint(value);
  return fetch(url, { ...init, redirect: "error" });
}

export function createBenchmarkServerEnvironment({ port, databaseUrl, tenantsPath, systemRoot, poolMax = 10 }) {
  const database = new URL(databaseUrl);
  if (port !== 0 || !["postgres:", "postgresql:"].includes(database.protocol) ||
      database.hostname !== "127.0.0.1" || database.pathname !== "/besa_benchmark" ||
      !tenantsPath || database.search || database.hash || !Number.isSafeInteger(poolMax) || poolMax < 1 || poolMax > 64) {
    throw new TypeError("benchmark server configuration must use an ephemeral port and local benchmark database");
  }
  return Object.freeze({
    PORT: "0",
    BESA_BENCHMARK_MODE: "1",
    BESA_BENCHMARK_POOL_MAX: String(poolMax),
    DATABASE_URL: database.href,
    BESA_TENANTS_PATH: tenantsPath,
    STRIPE_SECRET_KEY: "sk_test_benchmark_only",
    STRIPE_WEBHOOK_SECRET: "whsec_benchmark_only",
    BESA_BILLING_RETURN_ORIGIN: "https://billing.example.test",
    ...(systemRoot ? { SystemRoot: systemRoot } : {}),
  });
}
