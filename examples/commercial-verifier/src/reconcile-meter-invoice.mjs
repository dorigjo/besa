import Stripe from "stripe";
import { Pool } from "pg";
import { PostgresCommercialStore } from "./postgres-usage-store.mjs";
import { readMeterInvoice, reconcileMeterInvoice } from "./stripe-invoice-reconciliation.mjs";
import { parseArtifactJson } from "@dorigjo/besa";
import { stripeBillingMode } from "./stripe-billing.mjs";
import { verifiedDatabaseUrl } from "./server-config.mjs";

// Input is a bounded JSON object on stdin, never a secret argument.
let pool;
try {
  const mode = process.env.BESA_STRIPE_MODE ?? "test";
  const liveAuthorized = process.env.BESA_LIVE_BILLING_AUTHORIZED === "1";
  stripeBillingMode(process.env.STRIPE_SECRET_KEY, { mode, liveAuthorized });
  if (!process.env.DATABASE_URL || (process.env.BESA_RENDER_MODE === "1" &&
      !verifiedDatabaseUrl(process.env.DATABASE_URL))) throw new Error();
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 8192) throw new Error();
    chunks.push(chunk);
  }
  const { invoiceId, expected } = parseArtifactJson(Buffer.concat(chunks).toString("utf8"));
  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY, { maxNetworkRetries: 0, timeout: 10000 });
  const invoice = await readMeterInvoice({ stripe, invoiceId, expected, mode, liveAuthorized });
  if (!invoice) throw new Error();
  pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 1, connectionTimeoutMillis: 3000,
    statement_timeout: 5000, query_timeout: 6000 });
  const store = new PostgresCommercialStore(pool);
  const outbox = await store.meterInvoiceOutboxSnapshot(expected);
  const result = reconcileMeterInvoice({ expected, invoice, outbox });
  process.stdout.write(`${JSON.stringify(result)}\n`);
  if (result.status !== "MATCH") process.exitCode = 1;
} catch {
  process.stdout.write('{"status":"INDETERMINATE","reason":"RECONCILIATION_UNAVAILABLE"}\n');
  process.exitCode = 1;
} finally {
  if (pool) await pool.end();
}
