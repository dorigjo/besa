import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";
import { tenantApiKeyHash } from "./engine.mjs";
import { createBenchmarkFixture } from "./benchmark-fixture.mjs";
import { sourceRateLimitHash } from "./source-admission.mjs";
import { measureInvalidEvidence, measureRejectedInputs } from "./benchmark-rejections.mjs";
import { benchmarkEndpoint, benchmarkMetricsEndpoint, createBenchmarkServerEnvironment,
  fetchBenchmarkTarget, serializeBenchmarkTenants } from "./benchmark-network.mjs";
import { COMMERCIAL_SCHEMA_SQL } from "./postgres-usage-store.mjs";

const root = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const exampleRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const image = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const count = Number(process.env.BESA_HTTP_BENCH_SAMPLES ?? 100);
const repeats = Number(process.env.BESA_HTTP_BENCH_REPEATS ?? 3);
const poolMax = Number(process.env.BESA_HTTP_BENCH_POOL_SIZE ?? 10);
const warmupRequests = 20;
const profile = process.env.BESA_HTTP_BENCH_PROFILE ?? "full";
const concurrencyLevels = profile === "pool-tuning" ? [16, 32, 64] : [1, 2, 4, 8, 16, 32, 64];
const tenantPoolSize = 64;
const fullScenarios = [
  { tenantMode: "same-tenant", metered: false },
  { tenantMode: "independent-tenants", metered: false },
  { tenantMode: "same-tenant", metered: true },
  { tenantMode: "independent-tenants", metered: true },
];
const scenarios = profile === "pool-tuning"
  ? fullScenarios.filter((scenario) => scenario.tenantMode === "independent-tenants")
  : fullScenarios;
if (!Number.isSafeInteger(count) || count < 50 || count > 100 || count + warmupRequests > 120 ||
    !Number.isSafeInteger(repeats) || repeats < 2 || repeats > 5 ||
    !Number.isSafeInteger(poolMax) || poolMax < 1 || poolMax > 64 ||
    !["full", "pool-tuning"].includes(profile)) {
  throw new TypeError("benchmark requires 50-100 requests, 20 warm-ups, and 2-5 repeats per workload");
}

const run = (command, args, options = {}) => {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 90_000,
    maxBuffer: 1_048_576, ...options });
  if (result.error || result.status !== 0) {
    throw new Error(`${command} ${args[0]} failed (${result.status ?? result.error?.code ?? "unknown"})`);
  }
  return result.stdout.trim();
};

async function responseFor(url, authorization, body, idempotencyKey) {
  const response = await fetchBenchmarkTarget(url, {
    method: "POST",
    headers: { authorization: `Bearer ${authorization}`, "content-type": "application/json",
      "idempotency-key": idempotencyKey },
    body,
    signal: AbortSignal.timeout(10_000),
  });
  const result = await response.json();
  assert.equal(response.status, 200, `verification HTTP ${response.status}: ${result.reasonCode ?? "unknown"}`);
  assert.equal(result.valid, true, `verification denied: ${result.reasonCode ?? "unknown"}`);
  assert.equal(result.authorizedNow, false, "historical verification must not authorize execution now");
  assert.equal(result.externalEffectVerified, false, "receipt must not claim external effect confirmation");
  return result;
}

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return Number(sorted[Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1)].toFixed(3));
}

async function measureWorkload(url, body, tenantEntries, workers, total, keyPrefix) {
  const latencies = [];
  let errors = 0;
  const failureCodes = {};
  let next = 0;
  const start = performance.now();
  await Promise.all(Array.from({ length: Math.min(workers, total) }, async () => {
    while (next < total) {
      const index = next++;
      const tenant = tenantEntries[index % tenantEntries.length];
      const before = performance.now();
      try {
        await responseFor(url, tenant.apiKey, body, `${keyPrefix}-${String(index).padStart(5, "0")}`);
      } catch (error) {
        errors++;
        const responseError = /verification HTTP (\d+): ([A-Z0-9_]+)/.exec(error.message ?? "");
        const code = responseError ? `HTTP_${responseError[1]}_${responseError[2]}`
          : error?.name === "TimeoutError" ? "REQUEST_TIMEOUT" : "REQUEST_FAILED";
        failureCodes[code] = (failureCodes[code] ?? 0) + 1;
      }
      latencies.push(performance.now() - before);
    }
  }));
  const durationMs = performance.now() - start;
  const successfulRequests = total - errors;
  return { requests: total, successfulRequests, errors, failureCodes, workers,
    durationMs: Number(durationMs.toFixed(3)),
    requestsPerSecond: Number((total * 1000 / durationMs).toFixed(2)),
    successfulPerSecond: Number((successfulRequests * 1000 / durationMs).toFixed(2)),
    latencyMs: { p50: percentile(latencies, 0.50), p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99), max: Number(Math.max(...latencies).toFixed(3)) } };
}

function parseDockerStats(containerId) {
  const stats = JSON.parse(run("docker", ["stats", "--no-stream", "--format", "{{json .}}", containerId]));
  return { cpuPercent: stats.CPUPerc, memoryUsage: stats.MemUsage, memoryPercent: stats.MemPerc,
    blockIo: stats.BlockIO, pids: Number(stats.PIDs) };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

async function databaseActivity() {
  const result = await pool.query(`SELECT
    count(*) FILTER (WHERE application_name='besa-benchmark-server')::int AS connections,
    count(*) FILTER (WHERE application_name='besa-benchmark-server' AND state='active')::int AS active,
    count(*) FILTER (WHERE application_name='besa-benchmark-server' AND wait_event_type='Lock')::int AS lock_waits,
    count(*) FILTER (WHERE application_name='besa-benchmark-server' AND state='idle in transaction')::int AS idle_transactions
    FROM pg_stat_activity WHERE datname=current_database()`);
  return result.rows[0];
}

async function outboxDepth(tenantIds) {
  const result = await pool.query(`SELECT count(*)::int AS pending
    FROM public.besa_stripe_meter_outbox WHERE tenant_id = ANY($1::text[]) AND status='pending'`, [tenantIds]);
  return result.rows[0].pending;
}

function verifyOutboxGrowth(before, after, metered, successfulRequests) {
  const growth = after - before;
  assert.equal(growth, metered ? successfulRequests : 0,
    "outbox growth must match successful metered verifications exactly");
  return { before, after, growth, deliveryWorkerRunning: false };
}

const work = mkdtempSync(join(tmpdir(), "besa-commercial-http-bench-"));
const containerName = `besa-commercial-http-${process.pid}-${randomBytes(4).toString("hex")}`;
const databasePassword = randomBytes(24).toString("base64url");
let containerId;
let pool;
let server;
let serverOutput = "";
let serverStdoutBuffer = "";
const benchmarkMetricWaiters = [];
function consumeServerStdout(value) {
  serverStdoutBuffer += value;
  const lines = serverStdoutBuffer.split("\n");
  serverStdoutBuffer = lines.pop().slice(-16_384);
  for (const line of lines) {
    if (line.startsWith("BESA_BENCHMARK_METRICS ")) {
      const waiter = benchmarkMetricWaiters.shift();
      if (!waiter) continue;
      try { waiter.resolve(JSON.parse(line.slice("BESA_BENCHMARK_METRICS ".length))); }
      catch { waiter.reject(new Error("benchmark metrics IPC returned malformed JSON")); }
    } else {
      serverOutput = `${serverOutput}${line}\n`.slice(-4096);
    }
  }
}
function requestBenchmarkMetrics(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const index = benchmarkMetricWaiters.indexOf(waiter);
      if (index >= 0) benchmarkMetricWaiters.splice(index, 1);
      reject(new Error("benchmark metrics IPC timed out"));
    }, 5_000);
    const waiter = {
      resolve: (value) => { clearTimeout(timer); resolve(value); },
      reject: (error) => { clearTimeout(timer); reject(error); },
    };
    benchmarkMetricWaiters.push(waiter);
    child.stdin.write("BESA_BENCHMARK_SNAPSHOT\n", (error) => {
      if (!error) return;
      const index = benchmarkMetricWaiters.indexOf(waiter);
      if (index >= 0) benchmarkMetricWaiters.splice(index, 1);
      waiter.reject(error);
    });
  });
}
try {
  const fixture = await createBenchmarkFixture();
  const trust = fixture.verifierTrust;
  const verifierBody = JSON.stringify({ input: fixture.input, receipt: fixture.receipt,
    execution: { result: fixture.result, evidence: fixture.evidence } });
  const tenantsPath = join(work, "tenants.json");
  const postgresEnvPath = join(work, "postgres.env");
  const tenants = [];
  for (const scenario of scenarios) {
    const scenarioName = `${scenario.tenantMode}-${scenario.metered ? "metered" : "unmetered"}`;
    const size = scenario.tenantMode === "same-tenant" ? 1 : tenantPoolSize;
    for (let index = 0; index < size; index++) {
      const scenarioApiKey = randomBytes(32).toString("base64url");
      tenants.push({ id: `http-bench-${scenarioName}-${index}`, apiKey: scenarioApiKey,
        apiKeySha256: tenantApiKeyHash(scenarioApiKey), monthlyLimit: 1_000_000, verification: trust,
        metered: scenario.metered });
    }
  }
  writeFileSync(tenantsPath, serializeBenchmarkTenants(tenants), { flag: "wx", mode: 0o600 });

  writeFileSync(postgresEnvPath, `POSTGRES_USER=besa\nPOSTGRES_PASSWORD=${databasePassword}\nPOSTGRES_DB=besa_benchmark\n`,
    { flag: "wx", mode: 0o600 });
  containerId = run("docker", ["run", "--detach", "--rm", "--name", containerName,
    "--env-file", postgresEnvPath, "--publish", "127.0.0.1::5432", image]);
  const publishedPort = /^127\.0\.0\.1:(\d+)$/m.exec(run("docker", ["port", containerId, "5432/tcp"]));
  assert.ok(publishedPort, "Docker must publish PostgreSQL only on IPv4 loopback");
  const databasePort = Number(publishedPort[1]);
  assert.ok(Number.isSafeInteger(databasePort) && databasePort > 0 && databasePort <= 65_535);
  pool = new Pool({ connectionString: `postgres://besa:${databasePassword}@127.0.0.1:${databasePort}/besa_benchmark`,
    max: 20, connectionTimeoutMillis: 1_000, statement_timeout: 5_000,
    application_name: "besa-benchmark-driver" });
  let ready = false;
  for (let i = 0; i < 60 && !ready; i++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch { await delay(500); }
  }
  assert.equal(ready, true, "ephemeral PostgreSQL did not become ready");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  // Match the server's source bucket in this isolated, disposable database only.
  const databaseUrl = `postgres://besa:${databasePassword}@127.0.0.1:${databasePort}/besa_benchmark`;
  const sourceHash = sourceRateLimitHash(databaseUrl, "127.0.0.1");
  async function resetSourceBucket() {
    await pool.query("DELETE FROM public.besa_source_api_rate_limits WHERE source_hash=$1", [sourceHash]);
  }
  const values = [];
  const rows = tenants.map((tenant, index) => {
    const offset = index * 4;
    values.push(tenant.id, tenant.monthlyLimit,
      tenant.metered ? `cus_bench${index}` : null,
      tenant.metered ? "besa_benchmark_verification" : null);
    return `($${offset + 1},'active',$${offset + 2},$${offset + 3},$${offset + 4},NULL)`;
  });
  await pool.query(`INSERT INTO public.besa_commercial_tenants
    (tenant_id,entitlement_status,monthly_limit,stripe_customer_id,stripe_meter_event_name,stripe_usage_consent_at)
    VALUES ${rows.join(",")}`, values);
  // Benchmark-only synthetic consent, not evidence of customer acceptance.
  const { usageConsentTerms } = await import("./usage-consent.mjs");
  for (const tenant of tenants.filter((entry) => entry.metered)) {
    const terms = { version: 1, priceId: "price_benchmark", currency: "eur", unitAmountMinor: 1 };
    const consent = usageConsentTerms({ terms, meter: "besa_benchmark_verification", monthlyLimit: tenant.monthlyLimit, priceId: terms.priceId });
    await pool.query(`UPDATE public.besa_commercial_tenants SET stripe_usage_terms=$2::jsonb,
      stripe_entitlement_price_id=$3,stripe_usage_consent_digest=$4,stripe_usage_consent_at=clock_timestamp(),
      stripe_entitlement_expires_at=clock_timestamp()+interval '1 day' WHERE tenant_id=$1`,
    [tenant.id, JSON.stringify(terms), terms.priceId, consent.digest]);
  }

  async function startVerifierServer({ verifyHttpBoundary = false } = {}) {
    serverOutput = "";
    serverStdoutBuffer = "";
    server = spawn(process.execPath, [join(exampleRoot, "src/server.mjs")], {
      cwd: exampleRoot,
      env: createBenchmarkServerEnvironment({ port: 0, poolMax,
        databaseUrl,
        tenantsPath, systemRoot: process.env.SystemRoot }),
      stdio: ["pipe", "pipe", "pipe"],
    });
    server.stdin.setDefaultEncoding("utf8");
    server.stdout.setEncoding("utf8");
    server.stderr.setEncoding("utf8");
    server.stdout.on("data", consumeServerStdout);
    server.stderr.on("data", (value) => { serverOutput = `${serverOutput}${value}`.slice(-4096); });

    let endpoint;
    for (let i = 0; i < 100 && !endpoint; i++) {
      if (server.exitCode !== null) throw new Error(`commercial verifier exited during startup (${server.exitCode})`);
      const port = /commercial verifier listening on 127\.0\.0\.1:(\d+)/.exec(serverOutput);
      if (port) endpoint = benchmarkEndpoint(Number(port[1]));
      else await delay(50);
    }
    assert.ok(endpoint, "commercial verifier did not bind its ephemeral IPv4 loopback port");
    if (verifyHttpBoundary) {
      const unauthenticatedProbe = await fetchBenchmarkTarget(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": "benchmark-unauthenticated-probe" },
        body: verifierBody,
        signal: AbortSignal.timeout(2_000),
      });
      assert.equal(unauthenticatedProbe.status, 401,
        "benchmark mode must preserve API-key authentication on the verification route");
      assert.equal((await unauthenticatedProbe.json()).reasonCode, "API_KEY_INVALID");

      const metricsRouteProbe = await fetchBenchmarkTarget(
        benchmarkMetricsEndpoint(Number(new URL(endpoint).port)), {
          method: "GET", signal: AbortSignal.timeout(2_000),
        });
      assert.equal(metricsRouteProbe.status, 404, "benchmark metrics must not be exposed over HTTP");
    }
    return endpoint;
  }

  async function stopVerifierServer() {
    if (!server || server.exitCode !== null) return;
    server.kill("SIGTERM");
    await Promise.race([new Promise((resolve) => server.once("close", resolve)), delay(5_000)]);
    server = undefined;
  }
  const rejectionEndpoint = await startVerifierServer({ verifyHttpBoundary: true });
  const rejectedInputs = await measureRejectedInputs(rejectionEndpoint, tenants[0].apiKey);
  const rejectedLedger = await pool.query(
    "SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE idempotency_key LIKE 'http-bench-rejected-%'");
  assert.equal(rejectedLedger.rows[0].count, 0, "malformed inputs must not reserve billable usage");
  const invalidEvidence = await measureInvalidEvidence(rejectionEndpoint, tenants[0].apiKey, JSON.parse(verifierBody));
  const invalidLedger = await pool.query(
    "SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id=$1 AND idempotency_key LIKE 'http-bench-invalid-proof-%'",
    [tenants[0].id]);
  assert.equal(invalidLedger.rows[0].count, invalidEvidence.requests,
    "well-formed invalid evidence remains a billable verification attempt");
  await stopVerifierServer();
  const dbSamples = [];
  const results = [];
  for (let scenarioIndex = 0; scenarioIndex < scenarios.length; scenarioIndex++) {
    const scenario = scenarios[scenarioIndex];
    const scenarioName = `${scenario.tenantMode}-${scenario.metered ? "metered" : "unmetered"}`;
    const group = tenants.filter((tenant) => tenant.id.startsWith(`http-bench-${scenarioName}-`));
    for (const workers of concurrencyLevels) {
      for (let repeat = 0; repeat < repeats; repeat++) {
        const label = `${scenarioName}-w${workers}-r${repeat}`;
        const groupIds = group.map((tenant) => tenant.id);
        await pool.query("DELETE FROM public.besa_tenant_api_rate_limits WHERE tenant_id = ANY($1::text[])",
          [groupIds]);
        await resetSourceBucket();
        const endpoint = await startVerifierServer();
        const warmupTenants = scenario.tenantMode === "same-tenant" ? group.slice(0, 1) : group;
        const warmup = await measureWorkload(endpoint, verifierBody, warmupTenants, workers, warmupRequests,
          `http-bench-warm-${label}`);
        if (warmup.errors) throw new Error(`benchmark warm-up failed: ${JSON.stringify({ label, failureCodes: warmup.failureCodes })}`);
        await requestBenchmarkMetrics(server);
        const dbBefore = await databaseActivity();
        const outboxBefore = await outboxDepth(groupIds);
        let dbSampleCount = 0;
        let dbMaxActive = 0;
        let dbMaxLockWaits = 0;
        let dbMaxIdleTransactions = 0;
        let dbSumActive = 0;
        let sampling = true;
        let samplerBusy = false;
        let samplingError;
        const sampler = setInterval(async () => {
          if (!sampling || samplerBusy) return;
          samplerBusy = true;
          try {
            const activity = await databaseActivity();
            dbSampleCount++;
            dbMaxActive = Math.max(dbMaxActive, activity.active);
            dbMaxLockWaits = Math.max(dbMaxLockWaits, activity.lock_waits);
            dbMaxIdleTransactions = Math.max(dbMaxIdleTransactions, activity.idle_transactions);
            dbSumActive += activity.active;
          } catch { samplingError = true; }
          finally { samplerBusy = false; }
        }, 100);
        const measurement = await measureWorkload(endpoint, verifierBody, group, workers, count,
          `http-bench-${label}`);
        sampling = false;
        clearInterval(sampler);
        await new Promise((resolve) => setTimeout(resolve, 20));
        if (samplingError) throw new Error("PostgreSQL activity sampling failed");
        const dbAfter = await databaseActivity();
        const outbox = verifyOutboxGrowth(outboxBefore, await outboxDepth(groupIds),
          scenario.metered, measurement.successfulRequests);
        const appMetrics = await requestBenchmarkMetrics(server);
        const containerMetrics = parseDockerStats(containerId);
        results.push({ scenario: scenarioName, repeat: repeat + 1, ...measurement,
          node: appMetrics.node, nodeObservations: appMetrics.observations,
          pool: appMetrics.pool, outbox, database: { activityBefore: dbBefore, activityAfter: dbAfter,
            samples: dbSampleCount, averageActiveConnections: dbSampleCount
              ? Number((dbSumActive / dbSampleCount).toFixed(2)) : 0,
            maxActiveConnections: dbMaxActive, maxLockWaits: dbMaxLockWaits,
            maxIdleTransactions: dbMaxIdleTransactions, container: containerMetrics } });
        dbSamples.push(dbSampleCount);
        process.stderr.write(`${JSON.stringify({ event: "benchmark-run", scenario: scenarioName,
          workers, repeat: repeat + 1, errors: measurement.errors })}\n`);
        await stopVerifierServer();
      }
    }
  }
  const summaries = [];
  const phases = ["db.pool_acquire", "db.reserve.transaction", "db.reserve.tenant_lock",
    "db.reserve.counter_lock", "db.reserve.outbox_insert", "db.reserve.commit",
    "crypto.admission_verification", "crypto.execution_evidence_verification"];
  for (const scenario of scenarios) {
    const scenarioName = `${scenario.tenantMode}-${scenario.metered ? "metered" : "unmetered"}`;
    for (const workers of concurrencyLevels) {
      const group = results.filter((result) => result.scenario === scenarioName && result.workers === workers);
      const failureCodes = {};
      for (const runResult of group) {
        for (const [code, amount] of Object.entries(runResult.failureCodes)) {
          failureCodes[code] = (failureCodes[code] ?? 0) + amount;
        }
      }
      const phaseP95Ms = Object.fromEntries(phases.map((name) => [name,
        Number(median(group.map((runResult) => runResult.nodeObservations[name]?.p95Ms ?? 0)).toFixed(3))]));
      summaries.push({ scenario: scenarioName, workers, repeats: group.length,
        medianRequestsPerSecond: Number(median(group.map((result) => result.requestsPerSecond)).toFixed(2)),
        medianSuccessfulPerSecond: Number(median(group.map((result) => result.successfulPerSecond)).toFixed(2)),
        medianP50Ms: Number(median(group.map((result) => result.latencyMs.p50)).toFixed(3)),
        medianP95Ms: Number(median(group.map((result) => result.latencyMs.p95)).toFixed(3)),
        medianP99Ms: Number(median(group.map((result) => result.latencyMs.p99)).toFixed(3)),
        totalErrors: group.reduce((sum, result) => sum + result.errors, 0), failureCodes,
        outbox: { pendingGrowth: group.reduce((sum, result) => sum + result.outbox.growth, 0),
          deliveryWorkerRunning: false },
        repeatSamples: group.map((result) => ({ requestsPerSecond: result.requestsPerSecond,
          p95Ms: result.latencyMs.p95, errors: result.errors })),
        nodeMedian: { cpuUserMs: Number(median(group.map((result) => result.node.cpuUserMs)).toFixed(3)),
          cpuSystemMs: Number(median(group.map((result) => result.node.cpuSystemMs)).toFixed(3)),
          rssBytes: median(group.map((result) => result.node.rssBytes)),
          heapUsedBytes: median(group.map((result) => result.node.heapUsedBytes)),
          eventLoopP95Ms: Number(median(group.map((result) => result.node.eventLoopDelay.p95Ms)).toFixed(3)) },
        phaseP95Ms,
        database: { maxActiveConnections: Math.max(...group.map((result) => result.database.maxActiveConnections)),
          maxLockWaits: Math.max(...group.map((result) => result.database.maxLockWaits)),
          maxIdleTransactions: Math.max(...group.map((result) => result.database.maxIdleTransactions)),
          medianAverageActiveConnections: Number(median(group.map((result) => result.database.averageActiveConnections)).toFixed(2)),
          containerSamples: group.map((result) => result.database.container) } });
    }
  }
  process.stdout.write(`${JSON.stringify({
    format: "besa-commercial-http-benchmark-v2",
    profile,
    mode: "local-loopback-http-with-ephemeral-postgresql",
    evidence: "synthetic-two-hop-allow-with-linked-execution-evidence",
    applicationExternalServicesUsed: false,
    paymentAttempted: false,
    samplesPerRun: count,
    repeatedRunsPerScenario: repeats,
    warmupRequestsPerRun: warmupRequests,
    concurrencyLevels,
    scenarios: scenarios.map(({ tenantMode, metered }) => ({ tenantMode, metered })),
    databaseSamplingIntervalMs: 100,
    host: { node: process.version, platform: process.platform, arch: process.arch,
      logicalCpuCount: cpus().length, cpuModel: cpus()[0]?.model ?? "unknown" },
    database: { image, serverPoolMax: poolMax, sampledWorkloadCount: dbSamples.length },
    rejectedInputs: { ...rejectedInputs, billableReservations: rejectedLedger.rows[0].count },
    invalidEvidence: { ...invalidEvidence, billableReservations: invalidLedger.rows[0].count },
    summaries,
    ...(process.env.BESA_HTTP_BENCH_VERBOSE === "1" ? { runs: results } : {}),
    limitations: ["Loopback plaintext HTTP; no production TLS proxy, auth provider, or remote network",
      "Ephemeral local PostgreSQL; no managed database cost or storage growth measured",
      "No hosted cloud cost, billing fee, monitoring, backup, abuse, or support cost measured",
      "Rejection workload covers authenticated malformed JSON only, not cryptographic or network attacks",
      "Local synthetic workload on one Windows host; not production capacity, SLA, or margin evidence"],
  })}\n`);
} finally {
  if (server && server.exitCode === null) {
    server.kill("SIGTERM");
    await Promise.race([new Promise((resolve) => server.once("close", resolve)), delay(5_000)]);
  }
  await pool?.end().catch(() => undefined);
  if (containerId) spawnSync("docker", ["rm", "--force", containerId], { stdio: "ignore", timeout: 30_000 });
  rmSync(work, { recursive: true, force: true });
}
