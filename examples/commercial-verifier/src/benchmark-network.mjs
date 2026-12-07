const VERIFY_PATH = "/v1/verify/pre-execution";
const METRICS_PATH = "/__benchmark/metrics";

export function benchmarkEndpoint(port) {
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new TypeError("benchmark port must be an assigned TCP port");
  }
  return `http://127.0.0.1:${port}${VERIFY_PATH}`;
}

export function benchmarkMetricsEndpoint(port) {
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new TypeError("benchmark port must be an assigned TCP port");
  }
  return `http://127.0.0.1:${port}${METRICS_PATH}`;
}

export function validateBenchmarkEndpoint(value) {
  if (typeof value !== "string") throw new TypeError("benchmark target must be a URL string");
  const url = new URL(value);
  if (url.href !== value || url.protocol !== "http:" || url.hostname !== "127.0.0.1" ||
      !url.port || ![VERIFY_PATH, METRICS_PATH].includes(url.pathname) ||
      url.search || url.hash || url.username || url.password) {
    throw new TypeError("benchmark target must be a canonical IPv4 loopback benchmark endpoint");
  }
  return url;
}

export function serializeBenchmarkTenants(tenants) {
  if (!Array.isArray(tenants) || tenants.length < 1 || tenants.length > 10_000) {
    throw new TypeError("benchmark tenants must be a non-empty bounded array");
  }
  const safeTenants = tenants.map((entry) => {
    const { id, apiKey, apiKeySha256, monthlyLimit, verification } = entry ?? {};
    if (typeof apiKey !== "string" || !/^[A-Za-z0-9_-]{32,64}$/.test(apiKey) ||
        typeof id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(id) ||
        typeof apiKeySha256 !== "string" || !/^[a-f0-9]{64}$/.test(apiKeySha256) ||
        !Number.isSafeInteger(monthlyLimit) || monthlyLimit < 1 ||
        !verification || typeof verification !== "object" || Array.isArray(verification)) {
      throw new TypeError("benchmark tenant configuration is invalid");
    }
    return { id, apiKeySha256, monthlyLimit, verification };
  });
  return JSON.stringify(safeTenants);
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
    NODE_ENV: "test",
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
