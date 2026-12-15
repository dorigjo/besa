import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import { verifiedDatabaseUrl } from "../../examples/commercial-verifier/src/server-config.mjs";
const require = createRequire(new URL("../../examples/commercial-verifier/package.json", import.meta.url));
const { Pool } = require("pg");

if (process.env.BESA_MIGRATION_APPROVED !== "1" || !verifiedDatabaseUrl(process.env.DATABASE_URL) ||
    !process.env.BESA_APP_ROLE || !/^[a-z][a-z0-9_]{0,62}$/.test(process.env.BESA_APP_ROLE)) {
  throw new Error("MIGRATION_CONFIGURATION_REQUIRED");
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 1,
  connectionTimeoutMillis: 3000, statement_timeout: 60000 });
let client;
try {
  client = await pool.connect();
  await client.query("BEGIN");
  await client.query("SELECT pg_advisory_xact_lock(741928163)");
  await client.query(await readFile(new URL("../../examples/commercial-verifier/schema.sql", import.meta.url), "utf8"));
  const role = '"' + process.env.BESA_APP_ROLE + '"';
  await client.query(`GRANT USAGE ON SCHEMA public TO ${role}`);
  const tables = (await client.query("SELECT tablename FROM pg_tables WHERE schemaname='public' AND left(tablename, 5) = 'besa_'")).rows;
  for (const { tablename } of tables) {
    if (!/^besa_[a-z0-9_]+$/.test(tablename)) throw new Error("INVALID_TABLE");
    await client.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public."${tablename}" TO ${role}`);
  }
  await client.query("COMMIT");
} catch {
  if (client) await client.query("ROLLBACK").catch(() => {});
  process.stderr.write("MIGRATION_FAILED\n");
  process.exitCode = 1;
} finally {
  client?.release();
  await pool.end();
}
