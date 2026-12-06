import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";
import { parseArtifactJson } from "@dorigjo/besa";
import { tenantApiKeyHash } from "./engine.mjs";
import { COMMERCIAL_SCHEMA_SQL } from "./postgres-usage-store.mjs";

const root = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const exampleRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const image = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const count = Number(process.env.BESA_HTTP_BENCH_SAMPLES ?? 40);
const concurrency = Number(process.env.BESA_HTTP_BENCH_CONCURRENCY ?? 8);
if (!Number.isSafeInteger(count) || count < 10 || count > 50 ||
    !Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 20 ||
    count * 2 + 11 > 120) {
  throw new TypeError("benchmark bounds exceed the sample limits or local API rate limit");
}

const run = (command, args, options = {}) => {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 90_000,
    maxBuffer: 1_048_576, ...options });
  if (result.error || result.status !== 0) {
    throw new Error(`${command} ${args[0]} failed (${result.status ?? result.error?.code ?? "unknown"})`);
  }
  return result.stdout.trim();
};

async function unusedPort() {
  const net = await import("node:net");
  const server = net.createServer();
  await new Promise((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const { port } = server.address();
  await new Promise((resolveClose, reject) => server.close((error) => error ? reject(error) : resolveClose()));
  return port;
}

async function responseFor(url, authorization, body, idempotencyKey) {
  const response = await fetch(url, {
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

async function measureSequential(url, token, body, label) {
  const latencies = [];
  const start = performance.now();
  for (let i = 0; i < count; i++) {
    const before = performance.now();
    await responseFor(url, token, body, `http-bench-${label}-seq-${String(i).padStart(3, "0")}`);
    latencies.push(performance.now() - before);
  }
  return summarize(label, latencies, performance.now() - start, 1);
}

async function measureConcurrent(url, token, body) {
  const latencies = [];
  let next = 0;
  const start = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < count) {
      const index = next++;
      const before = performance.now();
      await responseFor(url, token, body, `http-bench-concurrent-${String(index).padStart(3, "0")}`);
      latencies.push(performance.now() - before);
    }
  }));
  return summarize("concurrent", latencies, performance.now() - start, concurrency);
}

function summarize(mode, latencies, elapsedMs, workers) {
  return { mode, requests: latencies.length, workers,
    durationMs: Number(elapsedMs.toFixed(3)), requestsPerSecond: Number((latencies.length * 1000 / elapsedMs).toFixed(2)),
    latencyMs: { p50: percentile(latencies, 0.50), p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99), max: Number(Math.max(...latencies).toFixed(3)) } };
}

const work = mkdtempSync(join(tmpdir(), "besa-commercial-http-bench-"));
const containerName = `besa-commercial-http-${process.pid}-${randomBytes(4).toString("hex")}`;
const databasePassword = randomBytes(24).toString("base64url");
const apiKey = randomBytes(32).toString("base64url");
const tenantId = "http-benchmark-tenant";
let containerId;
let pool;
let server;
let proofWorkspace;
let serverOutput = "";
try {
  const proofOutput = run(process.execPath, [join(root, "examples/cross-operator-proof.mjs"), "--keep"]);
  const proof = parseArtifactJson(proofOutput);
  proofWorkspace = dirname(proof.proofBundle);
  const bundle = parseArtifactJson(readFileSync(proof.proofBundle));
  const trust = parseArtifactJson(readFileSync(proof.verifierTrust));
  const request = bundle.admission.input;
  const verifierBody = JSON.stringify({ input: request, receipt: bundle.admission.receipt,
    execution: bundle.execution });
  const tenantsPath = join(work, "tenants.json");
  const monthlyLimit = count * 2 + 11;
  writeFileSync(tenantsPath, JSON.stringify([{ id: tenantId, apiKeySha256: tenantApiKeyHash(apiKey),
    monthlyLimit, verification: trust }]), { flag: "wx", mode: 0o600 });

  containerId = run("docker", ["run", "--detach", "--rm", "--name", containerName,
    "--env", "POSTGRES_USER=besa", `--env=POSTGRES_PASSWORD=${databasePassword}`,
    "--env", "POSTGRES_DB=besa_benchmark", "--publish", "127.0.0.1::5432", image]);
  const databasePort = Number(run("docker", ["port", containerId, "5432/tcp"]).split(":").at(-1));
  pool = new Pool({ connectionString: `postgres://besa:${databasePassword}@127.0.0.1:${databasePort}/besa_benchmark`,
    max: 20, connectionTimeoutMillis: 1_000, statement_timeout: 5_000 });
  let ready = false;
  for (let i = 0; i < 60 && !ready; i++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch { await delay(500); }
  }
  assert.equal(ready, true, "ephemeral PostgreSQL did not become ready");
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ($1,'active',$2)",
    [tenantId, monthlyLimit]);

  const port = await unusedPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, [join(exampleRoot, "src/server.mjs")], {
    cwd: exampleRoot,
    env: { ...process.env, PORT: String(port), DATABASE_URL: `postgres://besa:${databasePassword}@127.0.0.1:${databasePort}/besa_benchmark`,
      BESA_TENANTS_PATH: tenantsPath, STRIPE_SECRET_KEY: "sk_test_local_benchmark_only",
      STRIPE_WEBHOOK_SECRET: "whsec_local_benchmark_only", BESA_BILLING_RETURN_ORIGIN: "https://billing.example.test" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  server.stdout.setEncoding("utf8");
  server.stderr.setEncoding("utf8");
  server.stdout.on("data", (value) => { serverOutput = `${serverOutput}${value}`.slice(-4096); });
  server.stderr.on("data", (value) => { serverOutput = `${serverOutput}${value}`.slice(-4096); });

  const endpoint = `${baseUrl}/v1/verify/pre-execution`;
  let started = false;
  for (let i = 0; i < 100 && !started; i++) {
    if (server.exitCode !== null) throw new Error(`commercial verifier exited during startup (${server.exitCode})`);
    try {
      await responseFor(endpoint, apiKey, verifierBody, "http-bench-readiness-0001");
      started = true;
    } catch (error) {
      if (String(error.message).startsWith("verification HTTP ") || String(error.message).startsWith("verification denied:")) throw error;
      await delay(100);
    }
  }
  assert.equal(started, true, `commercial verifier did not start: ${serverOutput.slice(-1000)}`);

  const warmup = 10;
  for (let i = 0; i < warmup; i++) {
    await responseFor(endpoint, apiKey, verifierBody, `http-bench-warmup-${String(i).padStart(3, "0")}`);
  }
  const sequential = await measureSequential(endpoint, apiKey, verifierBody, "sequential");
  const parallel = await measureConcurrent(endpoint, apiKey, verifierBody);
  process.stdout.write(`${JSON.stringify({
    format: "besa-commercial-http-benchmark-v1",
    mode: "local-loopback-http-with-ephemeral-postgresql",
    evidence: "synthetic-two-hop-allow-with-linked-execution-evidence",
    applicationExternalServicesUsed: false,
    paymentAttempted: false,
    samplesPerMode: count,
    warmupRequests: warmup,
    host: { node: process.version, platform: process.platform, arch: process.arch,
      logicalCpuCount: cpus().length, cpuModel: cpus()[0]?.model ?? "unknown" },
    database: { image, rowsBeforeMeasurements: 0 },
    results: [sequential, parallel],
    limitations: ["Loopback plaintext HTTP; no production TLS proxy, auth provider, or remote network",
      "Ephemeral local PostgreSQL; no managed database cost or storage growth measured",
      "No hosted cloud cost, billing fee, monitoring, backup, abuse, or support cost measured",
      "Only successful verification path measured; malformed and negative requests are not load-tested",
      "Small bounded sample; results are a local smoke benchmark, not service capacity or an SLA"],
  })}\n`);
} finally {
  if (server && server.exitCode === null) {
    server.kill("SIGTERM");
    await Promise.race([new Promise((resolve) => server.once("close", resolve)), delay(5_000)]);
  }
  await pool?.end().catch(() => undefined);
  if (containerId) spawnSync("docker", ["rm", "--force", containerId], { stdio: "ignore", timeout: 30_000 });
  rmSync(work, { recursive: true, force: true });
  if (proofWorkspace) rmSync(proofWorkspace, { recursive: true, force: true });
}
