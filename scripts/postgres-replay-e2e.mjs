import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { Pool } from "pg";
import { evaluationEnvironment } from "./external-evaluation.mjs";
import {
  addTrustAnchor, admitPreExecution, createExternalAuthority, emptyTrustStore,
  generateKeyPair, hashActionPolicy, hashRequest, POSTGRES_REPLAY_SCHEMA_SQL,
  PostgresReplayStore, replayKey, withBesaExecutor,
} from "../dist/sdk.js";

const POSTGRES_IMAGE = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const WORKER = fileURLToPath(new URL("./postgres-replay-worker.mjs", import.meta.url));
const root = await mkdtemp(join(tmpdir(), "besa-pg-replay-"));
const tempRelative = relative(resolve(tmpdir()), resolve(root));
if (!tempRelative.startsWith(`besa-pg-replay-`) || isAbsolute(tempRelative) ||
    tempRelative.startsWith(`..${sep}`) || tempRelative === "..") {
  throw new Error("refusing to use an unexpected PostgreSQL test temporary directory");
}
const name = `besa-pg-replay-${process.pid}-${randomBytes(5).toString("hex")}`;
const password = randomBytes(24).toString("base64url");
let containerId;
let pool;

function docker(args, options = {}) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 90_000, ...options });
  if (result.status !== 0) {
    throw new Error(`docker ${args[0]} failed: ${result.stderr || result.error?.message || result.status}`);
  }
  return result.stdout.trim();
}

function runWorker(bundlePath, namespace, mode = "execute") {
  return new Promise((resolveWorker, rejectWorker) => {
    const child = spawn(process.execPath, [WORKER, bundlePath, mode], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...evaluationEnvironment(process.env), BESA_POSTGRES_URL: process.env.BESA_POSTGRES_URL,
        BESA_REPLAY_NAMESPACE: namespace },
    });
    let stdout = "";
    let stderr = "";
    const timeout = setTimeout(() => child.kill(), 60_000);
    child.stdout.setEncoding("utf8").on("data", (value) => { stdout += value; });
    child.stderr.setEncoding("utf8").on("data", (value) => { stderr += value; });
    child.once("error", (error) => { clearTimeout(timeout); rejectWorker(error); });
    child.once("close", (code) => {
      clearTimeout(timeout);
      if (code !== 0) return rejectWorker(new Error(`worker exited ${code}: ${stderr || stdout}`));
      try { resolveWorker(JSON.parse(stdout.trim())); }
      catch { rejectWorker(new Error(`worker returned invalid output: ${stderr || stdout}`)); }
    });
  });
}

function createBundle() {
  const now = new Date();
  const issuedAt = now.toISOString();
  const notBefore = new Date(now.getTime() - 60_000).toISOString();
  const expiresAt = new Date(now.getTime() + 300_000).toISOString();
  const issuer = generateKeyPair();
  const normalizer = generateKeyPair();
  const recorder = generateKeyPair();
  const caller = { principalId: "principal:replay-test", agentId: "agent:replay-test" };
  const audience = "https://replay.example.test/executor";
  const executorId = "executor:replay-test";
  const parameters = { value: "exact-test-action" };
  const context = { executorId, tenant: "tenant:one" };
  const policy = { version: 1, policyId: "replay-test-policy", delegationRequired: false,
    rules: [{ ruleId: "test-write", principals: [caller.principalId], agents: [caller.agentId],
      tools: ["test.write"], operations: ["write"], resources: ["test:one"],
      allowedScopes: ["test:write"], maxRisk: "low",
      constraints: { exact: {}, maximums: {} } }] };
  const input = {
    request: { requestVersion: 1, parameters, context, audience, requestedAt: issuedAt,
      policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
      action: { artifactVersion: 1, ...caller, authority: "authority:replay-test",
        tool: "test.write", operation: "write", resource: "test:one",
        requestHash: hashRequest(parameters), contextHash: hashRequest(context), scopes: ["test:write"],
        constraints: {}, expiresAt, nonce: "postgres_replay_0123456789abcdef", riskClass: "low" } },
    authority: createExternalAuthority({ artifactVersion: 1, mechanism: "mcp-ema-access-token",
      ...caller, issuer: "authority:replay-test", audience, tools: ["test.write"], operations: ["write"],
      resources: ["test:one"], scopes: ["test:write"], constraints: { exact: {}, maximums: {} },
      notBefore, expiresAt, assertionDigest: "a".repeat(64), delegationChainHash: null },
    { id: "normalizer:replay-test", keyPair: normalizer, issuedAt }),
  };
  const trustStore = addTrustAnchor(addTrustAnchor(emptyTrustStore(), issuer.publicKeyDer, notBefore),
    recorder.publicKeyDer, notBefore);
  const authorityTrustStore = addTrustAnchor(emptyTrustStore(), normalizer.publicKeyDer, notBefore);
  const receipt = admitPreExecution(input, { policy, audience, issuerId: "issuer:replay-test",
    keyPair: issuer, trustStore, authorityTrustStore }, now);
  assert.equal(receipt.decision, "allow");
  return { now: now.toISOString(), input, receipt, caller, claimKey: "crash-window-claim-key",
    executor: { policy, audience, trustStore, authorityTrustStore, executorId,
      recorderId: "recorder:replay-test", evidenceKeyPair: recorder } };
}

try {
  containerId = docker(["run", "--detach", "--name", name,
    "--env", "POSTGRES_USER=besa", `--env=POSTGRES_PASSWORD=${password}`,
    "--env", "POSTGRES_DB=besa_replay", "--publish", "127.0.0.1::5432", POSTGRES_IMAGE]);
  const mapped = docker(["port", containerId, "5432/tcp"]);
  const port = Number(mapped.slice(mapped.lastIndexOf(":") + 1));
  assert.ok(Number.isInteger(port) && port > 0);
  process.env.BESA_POSTGRES_URL = `postgres://besa:${password}@127.0.0.1:${port}/besa_replay`;
  pool = new Pool({ connectionString: process.env.BESA_POSTGRES_URL, max: 4, connectionTimeoutMillis: 1000 });

  let ready = false;
  for (let attempt = 0; attempt < 60 && !ready; attempt++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch { await new Promise((resolveWait) => setTimeout(resolveWait, 500)); }
  }
  assert.equal(ready, true, "ephemeral PostgreSQL did not become ready");
  const settings = await pool.query("SELECT current_setting('fsync') AS fsync, current_setting('synchronous_commit') AS synchronous_commit");
  assert.equal(settings.rows[0].fsync, "on");
  assert.equal(settings.rows[0].synchronous_commit, "on");
  await pool.query(POSTGRES_REPLAY_SCHEMA_SQL);

  const namespace = `integration-${randomBytes(5).toString("hex")}`;
  const store = new PostgresReplayStore(pool, { namespace });
  await store.initialize();
  const bundle = createBundle();
  const bundlePath = join(root, "bundle.json");
  await writeFile(bundlePath, JSON.stringify(bundle), { flag: "wx", mode: 0o600 });

  const commitFailurePool = {
    async connect() {
      const client = await pool.connect();
      return {
        async query(sql, values) {
          const result = await client.query(sql, values);
          if (sql === "COMMIT") throw new Error("synthetic lost COMMIT response");
          return result;
        },
        release(error) { client.release(error); },
      };
    },
  };
  const commitFailureStore = new PostgresReplayStore(commitFailurePool,
    { namespace: `${namespace}-commit-failure` });
  await commitFailureStore.initialize();
  let commitFailureHandlerCalls = 0;
  const commitFailureExecutor = withBesaExecutor({ ...bundle.executor,
    replayStore: commitFailureStore,
    clock: () => new Date(bundle.now),
    admissionSink: { async append() {} },
    evidenceSink: { async append() {} },
  }, () => { commitFailureHandlerCalls++; return {}; });
  await assert.rejects(commitFailureExecutor(bundle.input, bundle.receipt, bundle.caller));
  assert.equal(commitFailureHandlerCalls, 0);
  const committedDespiteLostResponse = new PostgresReplayStore(pool,
    { namespace: `${namespace}-commit-failure` });
  await committedDespiteLostResponse.initialize();
  assert.equal((await committedDespiteLostResponse.consume(
    replayKey(bundle.receipt.actionHash, bundle.input.request.action.nonce),
    bundle.input.request.action.expiresAt,
  )).status, "replay");

  const rounds = [];
  for (let round = 0; round < 10; round++) {
    const started = performance.now();
    const contention = await Promise.all(Array.from({ length: 16 }, () =>
      runWorker(bundlePath, `${namespace}-r${round}`)));
    assert.equal(contention.filter((item) => item.executed).length, 1);
    assert.equal(contention.reduce((sum, item) => sum + item.handlerCalls, 0), 1);
    assert.equal(contention.length, 16);
    assert.ok(contention.filter((item) => !item.executed).every((item) => item.handlerCalls === 0 && item.reasonCode === "REPLAY_DETECTED"));
    assert.ok(contention.every(item => Number.isFinite(item.connectionMs) && Number.isFinite(item.executionMs)));
    rounds.push({ elapsedMs: Math.round(performance.now() - started),
      maxConnectionMs: Math.round(Math.max(...contention.map(item => item.connectionMs))),
      maxExecutionMs: Math.round(Math.max(...contention.map(item => item.executionMs))) });
  }
  // The restart and crash-window checks use their own previously consumed namespace.
  const contention = await Promise.all(Array.from({ length: 16 }, () => runWorker(bundlePath, namespace)));
  assert.equal(contention.filter(item => item.executed).length, 1);
  assert.equal(contention.reduce((sum, item) => sum + item.handlerCalls, 0), 1);

  const afterRestart = await runWorker(bundlePath, namespace);
  assert.equal(afterRestart.executed, false);
  assert.equal(afterRestart.handlerCalls, 0);

  const crashClaim = await runWorker(bundlePath, namespace, "claim-only");
  assert.equal(crashClaim.status, "consumed");
  const crashRestart = await runWorker(bundlePath, namespace, "claim-only");
  assert.equal(crashRestart.status, "replay");

  const namespaceA = new PostgresReplayStore(pool, { namespace: `${namespace}-a` });
  const namespaceB = new PostgresReplayStore(pool, { namespace: `${namespace}-b` });
  await namespaceA.initialize();
  await namespaceB.initialize();
  const expiresAt = bundle.input.request.action.expiresAt;
  const isolated = await Promise.all([
    namespaceA.consume("same-key", expiresAt),
    namespaceB.consume("same-key", expiresAt),
  ]);
  assert.deepEqual(isolated.map((item) => item.status), ["consumed", "consumed"]);

  await pool.end();
  pool = undefined;
  docker(["stop", containerId]);
  const failedPool = new Pool({ connectionString: process.env.BESA_POSTGRES_URL, max: 1,
    connectionTimeoutMillis: 500, idleTimeoutMillis: 100 });
  const unavailableStore = new PostgresReplayStore(failedPool, { namespace });
  await assert.rejects(unavailableStore.initialize());
  assert.equal((await unavailableStore.consume("key", expiresAt)).status, "unavailable");
  let unavailableHandlerCalls = 0;
  await assert.rejects(withBesaExecutor({ ...bundle.executor, replayStore: unavailableStore,
    clock: () => new Date(bundle.now), admissionSink: { async append() {} },
    evidenceSink: { async append() {} } }, () => { unavailableHandlerCalls++; return {}; })
    (bundle.input, bundle.receipt, bundle.caller));
  assert.equal(unavailableHandlerCalls, 0);
  await failedPool.end();

  process.stdout.write(`${JSON.stringify({ postgresImage: POSTGRES_IMAGE,
    concurrentExecutors: contention.length, successfulClaims: 1, protectedHandlerCalls: 1,
    qualificationRounds: rounds, completedWorkers: 160, observedTimeouts: 0,
    restartReplayRejected: true, claimSurvivesProcessExit: true, namespaceIsolation: true,
    unavailableStoreFailsClosed: unavailableHandlerCalls === 0,
    commitFailureFailsClosed: commitFailureHandlerCalls === 0,
    committedDespiteLostResponseRejectedOnRetry: true,
    commitFailureHandlerCalls })}\n`);
} finally {
  if (pool) await pool.end().catch(() => undefined);
  if (containerId) spawnSync("docker", ["rm", "--force", containerId], { stdio: "ignore", timeout: 30_000 });
  await rm(root, { recursive: true, force: true });
}
