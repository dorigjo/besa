import { readFile } from "node:fs/promises";
import { Pool } from "pg";
import { performance } from "node:perf_hooks";
import { PostgresReplayStore, withBesaExecutor } from "../dist/sdk.js";

const [, , bundlePath, mode = "execute"] = process.argv;
const bundle = JSON.parse(await readFile(bundlePath, "utf8"));
const pool = new Pool({ connectionString: process.env.BESA_POSTGRES_URL, max: 2,
  connectionTimeoutMillis: 15000 });
const replayStore = new PostgresReplayStore(pool,
  { namespace: process.env.BESA_REPLAY_NAMESPACE });

try {
  const connectStarted = performance.now();
  await replayStore.initialize();
  const connectionMs = performance.now() - connectStarted;
  if (mode === "claim-only") {
    const result = await replayStore.consume(bundle.claimKey, bundle.input.request.action.expiresAt);
    process.stdout.write(`${JSON.stringify({ status: result.status })}\n`);
    if (result.status === "unavailable" || result.status === "not-enforced") process.exitCode = 1;
  } else {
    let handlerCalls = 0;
    const guarded = withBesaExecutor({
      ...bundle.executor,
      replayStore,
      clock: () => new Date(bundle.now),
      admissionSink: { async append() {} },
      evidenceSink: { async append() {} },
    }, () => {
      handlerCalls++;
      return { result: "recorded" };
    });
    const started = performance.now();
    try {
      await guarded(bundle.input, bundle.receipt, bundle.caller);
      process.stdout.write(`${JSON.stringify({ executed: true, handlerCalls, connectionMs, executionMs: performance.now() - started })}\n`);
    } catch (error) {
      process.stdout.write(`${JSON.stringify({ executed: false, handlerCalls,
        connectionMs, executionMs: performance.now() - started,
        reasonCode: error?.reasonCode ?? error?.message ?? "UNKNOWN" })}\n`);
    }
  }
} finally {
  await pool.end();
}
