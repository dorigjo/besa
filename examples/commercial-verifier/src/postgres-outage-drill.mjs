import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";
import { tenantApiKeyHash } from "./engine.mjs";
import { createBenchmarkFixture } from "./benchmark-fixture.mjs";
import { benchmarkEndpoint, createBenchmarkServerEnvironment, fetchBenchmarkTarget, serializeBenchmarkTenants } from "./benchmark-network.mjs";
import { COMMERCIAL_SCHEMA_SQL, PostgresCommercialStore } from "./postgres-usage-store.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const image = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const name = `besa-outage-drill-${process.pid}-${randomBytes(6).toString("hex")}`;
const password = randomBytes(24).toString("base64url");
const apiKey = randomBytes(32).toString("base64url");
const work = mkdtempSync(join(tmpdir(), "besa-outage-drill-"));
let pool, server, attempted = false, output = "", phase = "setup", failure, diagnostic;
const docker = (args, env = process.env) => {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 90_000, env, maxBuffer: 1_048_576 });
  if (result.error || result.status !== 0) throw new Error("Docker operation failed");
  return result.stdout.trim();
};
async function until(check, timeout = 30_000) {
  const deadline = Date.now() + timeout;
  do {
    if (await check()) return;
    await delay(250);
  } while (Date.now() < deadline);
  throw new Error("Readiness deadline exceeded");
}
try {
  const fixture = await createBenchmarkFixture();
  const body = JSON.stringify({ input: fixture.input, receipt: fixture.receipt,
    execution: { result: fixture.result, evidence: fixture.evidence } });
  const tenantsPath = join(work, "tenants.json");
  writeFileSync(tenantsPath, serializeBenchmarkTenants([{ id: "outage-drill", apiKey,
    apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 100, verification: fixture.verifierTrust }]),
  { flag: "wx", mode: 0o600 });
  phase = "database-start";
  attempted = true;
  docker(["run", "--detach", "--rm", "--name", name, "--label", `besa.outage-drill=${name}`,
    "--env", "POSTGRES_USER=besa", "--env", "POSTGRES_PASSWORD", "--env", "POSTGRES_DB=besa_benchmark",
    "--publish", "127.0.0.1::5432", "--pull=never", image], { ...process.env, POSTGRES_PASSWORD: password });
  const port = /^127\.0\.0\.1:(\d+)$/m.exec(docker(["port", name, "5432/tcp"]))?.[1];
  assert.ok(port && Number(port) <= 65535);
  const databaseUrl = `postgres://besa:${password}@127.0.0.1:${port}/besa_benchmark`;
  pool = new Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 1000 });
  pool.on("error", () => {});
  await until(async () => { try { await pool.query("SELECT 1"); return true; } catch { return false; } });
  await pool.query(COMMERCIAL_SCHEMA_SQL);
  phase = "distributed-source-limit";
  const stores = [new PostgresCommercialStore(pool), new PostgresCommercialStore(pool)];
  const sourceHash = randomBytes(32).toString("hex");
  const claims = await Promise.all(Array.from({ length: 20 }, (_, i) =>
    stores[i % 2].consumeSourceRequestLimit({ sourceHash, limit: 5 })));
  assert.equal(claims.filter(Boolean).length, 5);
  assert.equal(await stores[0].consumeSourceRequestLimit({ sourceHash: randomBytes(32).toString("hex"), limit: 5 }), true);
  await pool.query("INSERT INTO public.besa_commercial_tenants (tenant_id,entitlement_status,monthly_limit) VALUES ('outage-drill','active',100)");
  phase = "service-start";
  server = spawn(process.execPath, [join(root, "src/server.mjs")], { cwd: root,
    env: createBenchmarkServerEnvironment({ port: 0, databaseUrl, tenantsPath, systemRoot: process.env.SystemRoot }),
    stdio: ["pipe", "pipe", "pipe"] });
  server.on("error", () => { output += "\nspawn-failed"; });
  server.stdout.on("data", chunk => { output = (output + chunk.toString()).slice(-8192); });
  server.stderr.on("data", () => {});
  await until(() => {
    if (server.exitCode !== null) throw new Error("Service exited");
    return /commercial verifier listening on 127\.0\.0\.1:\d+/.test(output);
  });
  const endpoint = benchmarkEndpoint(Number(/127\.0\.0\.1:(\d+)/.exec(output)[1]));
  const origin = new URL(endpoint).origin;
  const probe = async path => {
    const response = await fetch(`${origin}${path}`, { redirect: "error", signal: AbortSignal.timeout(10_000) });
    return response.status;
  };
  const verify = async () => {
    const response = await fetchBenchmarkTarget(endpoint, { method: "POST", headers: {
      authorization: `Bearer ${apiKey}`, "content-type": "application/json", "idempotency-key": "outage-drill-request-001" },
    body, signal: AbortSignal.timeout(10_000) });
    return { status: response.status, body: await response.json() };
  };
  phase = "initial-verification";
  assert.equal(await probe("/health"), 200);
  assert.equal(await probe("/ready"), 200);
  const initial = await verify();
  assert.equal(initial.status, 200);
  assert.equal(initial.body.valid, true);
  phase = "database-outage";
  // Pause the owned container: existing idle sockets remain connected but queries time out.
  docker(["pause", name]);
  assert.equal(await probe("/health"), 200);
  assert.equal(await probe("/ready"), 503);
  const unavailable = await verify();
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.valid, false);
  docker(["unpause", name]);
  assert.equal(await probe("/ready"), 200);
  const resumed = await verify();
  assert.equal(resumed.status, 200);
  assert.equal(resumed.body.valid, true);
  phase = "connection-loss";
  // Terminate only connections belonging to this isolated service, exercising pg pool idle errors.
  const terminated = await pool.query("SELECT pg_terminate_backend(pid) AS terminated FROM pg_stat_activity WHERE application_name='besa-benchmark-server' AND datname=current_database()");
  assert.ok(terminated.rows.length > 0 && terminated.rows.every(row => row.terminated),
    "the drill must terminate at least one service connection");
  await delay(500);
  assert.equal(server.exitCode, null, "idle connection errors must not terminate the service");
  phase = "recovery";
  const recovered = await verify();
  assert.equal(recovered.status, 200);
  assert.equal(recovered.body.valid, true);
  const count = await pool.query("SELECT count(*)::int AS count FROM public.besa_verification_usage WHERE tenant_id='outage-drill'");
  assert.equal(count.rows[0].count, 1, "retry must not create another usage reservation");
  phase = "backup-restore";
  const dump = spawnSync("docker", ["exec", name, "pg_dump", "-U", "besa", "-d", "besa_benchmark", "-Fc"],
    { timeout: 90_000, maxBuffer: 16 * 1024 * 1024 });
  assert.ok(!dump.error && dump.status === 0 && dump.stdout.length > 0);
  docker(["exec", name, "createdb", "-U", "besa", "besa_restore"]);
  const restore = spawnSync("docker", ["exec", "-i", name, "pg_restore", "-U", "besa", "-d", "besa_restore", "--exit-on-error"],
    { input: dump.stdout, timeout: 90_000, maxBuffer: 1_048_576 });
  assert.ok(!restore.error && restore.status === 0);
  const restored = docker(["exec", name, "psql", "-U", "besa", "-d", "besa_restore", "-At", "-c",
    "SELECT count(*) FROM public.besa_verification_usage WHERE tenant_id='outage-drill'"]);
  assert.equal(restored, "1", "restored ledger must preserve the single reservation");
} catch (error) { failure = phase; diagnostic = error?.name === "AssertionError" ? "ASSERTION_FAILED" :
  error?.name === "TimeoutError" ? "HTTP_TIMEOUT" : "OPERATION_FAILED"; }
finally {
  if (server && server.exitCode === null && server.signalCode === null) {
    const exited = new Promise(resolve => server.once("exit", resolve));
    server.kill();
    await Promise.race([exited, delay(3000)]);
    if (server.exitCode === null && server.signalCode === null) server.kill("SIGKILL");
    await Promise.race([exited, delay(3000)]);
    if (server.exitCode === null && server.signalCode === null) failure ??= "service-cleanup";
  }
  if (pool) await pool.end().catch(() => { failure ??= "client-cleanup"; });
  if (attempted) {
    try {
      const owner = docker(["inspect", "--format", '{{index .Config.Labels "besa.outage-drill"}}', name]);
      if (owner !== name) throw new Error("Ownership mismatch");
      docker(["rm", "--force", name]);
      const inspection = spawnSync("docker", ["inspect", name], { encoding: "utf8", timeout: 30_000 });
      if (inspection.error || inspection.status === 0 || !/no such (?:object|container)/iu.test(inspection.stderr)) {
        throw new Error("Container absence not confirmed");
      }
    } catch { failure ??= "container-cleanup"; }
  }
  rmSync(work, { recursive: true, force: true });
}
process.stdout.write(JSON.stringify({ format: "besa-postgres-outage-drill-v1", status: failure ? "FAIL" : "PASS",
  ...(failure ? { phase: failure, diagnostic } : { checks: ["distributed-source-limit", "fail-closed", "idle-connection-loss", "recovery", "idempotent-usage", "backup-restore"] }) }) + "\n");
if (failure) process.exitCode = 1;
