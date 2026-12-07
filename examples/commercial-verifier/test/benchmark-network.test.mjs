import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { benchmarkEndpoint, benchmarkMetricsEndpoint, createBenchmarkServerEnvironment, fetchBenchmarkTarget,
  serializeBenchmarkTenants, validateBenchmarkEndpoint } from "../src/benchmark-network.mjs";

test("benchmark target accepts only a canonical IPv4 loopback endpoint", () => {
  const target = benchmarkEndpoint(43127);
  assert.equal(validateBenchmarkEndpoint(target).hostname, "127.0.0.1");
  assert.equal(validateBenchmarkEndpoint(benchmarkMetricsEndpoint(43127)).pathname, "/__benchmark/metrics");
  for (const value of ["http://example.com:43127/v1/verify/pre-execution",
    "http://localhost:43127/v1/verify/pre-execution",
    "http://[::1]:43127/v1/verify/pre-execution",
    "http://127.1:43127/v1/verify/pre-execution",
    "http://127.0.0.1:43127/other",
    "http://127.0.0.1:43127/__benchmark/metrics/extra",
    "http://user:pass@127.0.0.1:43127/v1/verify/pre-execution",
    "https://127.0.0.1:43127/v1/verify/pre-execution"]) {
    assert.throws(() => validateBenchmarkEndpoint(value), TypeError, value);
  }
});

test("non-loopback targets fail before fetch can perform DNS or a network request", async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async () => { fetchCalls++; throw new Error("fetch must not be called"); };
  try {
    await assert.rejects(fetchBenchmarkTarget("http://attacker.example/v1/verify/pre-execution", {
      method: "POST", headers: { authorization: "Bearer disposable-test-key" }, body: "synthetic-only",
    }), /canonical IPv4 loopback/);
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(fetchCalls, 0);
});

test("benchmark endpoint rejects redirect responses without following them", async (t) => {
  let destinationCalls = 0;
  const server = createServer((request, response) => {
    if (request.url === "/v1/verify/pre-execution") {
      response.writeHead(302, { location: "https://attacker.example/collect" }).end();
      return;
    }
    destinationCalls++;
    response.end("unexpected");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const target = benchmarkEndpoint(server.address().port);
  await assert.rejects(fetchBenchmarkTarget(target, { method: "POST",
    headers: { authorization: "Bearer disposable-test-key" }, body: "synthetic-only" }));
  assert.equal(destinationCalls, 0);
});

test("benchmark server gets only synthetic allowlisted settings and a local database", () => {
  const env = createBenchmarkServerEnvironment({ port: 0,
    databaseUrl: "postgres://besa:synthetic@127.0.0.1:54321/besa_benchmark",
    tenantsPath: "C:/temporary/tenants.json", systemRoot: "C:/Windows" });
  assert.deepEqual(Object.keys(env).sort(), ["BESA_BENCHMARK_MODE", "BESA_BILLING_RETURN_ORIGIN", "NODE_ENV",
    "BESA_BENCHMARK_POOL_MAX", "BESA_TENANTS_PATH", "DATABASE_URL", "PORT", "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET", "SystemRoot"].sort());
  assert.equal(env.STRIPE_SECRET_KEY, "sk_test_benchmark_only");
  assert.equal(env.PORT, "0");
  assert.equal(env.BESA_BENCHMARK_POOL_MAX, "10");
  for (const databaseUrl of ["postgres://u:p@db.example/besa_benchmark",
    "postgres://u:p@127.0.0.1:54321/other", "postgres://u:p@127.0.0.1:54321/besa_benchmark?sslmode=require"]) {
    assert.throws(() => createBenchmarkServerEnvironment({ port: 0, databaseUrl,
      tenantsPath: "C:/temporary/tenants.json" }), TypeError);
  }
  assert.throws(() => createBenchmarkServerEnvironment({ port: 43127,
    databaseUrl: "postgres://u:p@127.0.0.1:54321/besa_benchmark",
    tenantsPath: "C:/temporary/tenants.json" }), TypeError);
  assert.throws(() => createBenchmarkServerEnvironment({ port: 0,
    databaseUrl: "postgres://u:p@127.0.0.1:54321/besa_benchmark",
    tenantsPath: "C:/temporary/tenants.json", poolMax: 65 }), TypeError);
});

test("benchmark tenant files contain hashes but never the disposable bearer keys", () => {
  const key = "benchmark_0123456789abcdefghijklmnopqrstuv";
  const serialized = serializeBenchmarkTenants([{ id: "http-bench-demo", apiKey: key,
    apiKeySha256: "a".repeat(64), monthlyLimit: 100, verification: { synthetic: true }, metered: false }]);
  const [tenant] = JSON.parse(serialized);
  assert.equal(tenant.apiKey, undefined);
  assert.equal(tenant.metered, undefined);
  assert.equal(tenant.apiKeySha256, "a".repeat(64));
  assert.equal(serialized.includes(key), false);
  assert.throws(() => serializeBenchmarkTenants([{ id: "bad", apiKey: "real-ish", apiKeySha256: "a".repeat(64) }]),
    /benchmark tenant configuration is invalid/);
});
