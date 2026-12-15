import { Pool } from "pg";
import Stripe from "stripe";
import { PostgresCommercialStore } from "./postgres-usage-store.mjs";
import { flushStripeMeterOutbox } from "./stripe-meter-outbox.mjs";
import { stripeBillingMode } from "./stripe-billing.mjs";
import { verifiedDatabaseUrl } from "./server-config.mjs";

const databaseUrl = process.env.DATABASE_URL;
const secretKey = process.env.STRIPE_SECRET_KEY;
const limit = Number(process.env.BESA_METER_EVENT_BATCH_SIZE ?? 10);
const mode = process.env.BESA_STRIPE_MODE ?? "test";
const liveAuthorized = process.env.BESA_LIVE_BILLING_AUTHORIZED === "1";
stripeBillingMode(secretKey, { mode, liveAuthorized });
if ((process.env.BESA_RENDER_MODE === "1" && !verifiedDatabaseUrl(databaseUrl)) ||
    !databaseUrl || !secretKey || !Number.isSafeInteger(limit) || limit < 1 || limit > 20) {
  throw new Error("DATABASE_URL, a Stripe test-mode STRIPE_SECRET_KEY, and a batch size from 1 to 20 are required");
}

const pool = new Pool({ connectionString: databaseUrl, max: 2, connectionTimeoutMillis: 3_000, statement_timeout: 5_000 });
try {
  const store = new PostgresCommercialStore(pool);
  const stripe = new Stripe(secretKey, { maxNetworkRetries: 0, timeout: 30_000 });
  const result = await flushStripeMeterOutbox({ store, stripe, secretKey, limit, mode, liveAuthorized });
  process.stdout.write(`${JSON.stringify(result)}\n`);
  if (result.ambiguous || result.rejected || result.leaseLost) process.exitCode = 2;
} catch (error) {
  const code = typeof error?.code === "string" && /^[A-Z0-9_]{1,48}$/.test(error.code)
    ? error.code : "METER_OUTBOX_FLUSH_FAILED";
  process.stderr.write(`${JSON.stringify({ reasonCode: code })}\n`);
  process.exitCode = 1;
} finally {
  await pool.end();
}
