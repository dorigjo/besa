import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const require = createRequire(new URL("../examples/commercial-verifier/package.json", import.meta.url));
const { Pool } = require("pg");
const name = "besa-render-test-" + randomBytes(8).toString("hex");
const password = randomBytes(24).toString("hex");
function docker(args) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 90000 });
  if (result.status !== 0) throw new Error("DOCKER_TEST_FAILED");
  return result.stdout.trim();
}
const certTool = name + "-cert";
const dir = mkdtempSync(join(tmpdir(), "besa-migration-tls-"));
let id, pool, app;
try {
  id = docker(["run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=" + password,
    "-p", "127.0.0.1::5432", "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"]);
  const port = Number(docker(["port", id, "5432/tcp"]).split(":").at(-1));
  let listening = false;
  for (let i = 0; i < 60 && !listening; i++) {
    const probe = spawnSync("docker", ["exec", id, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
      { timeout: 5000 });
    listening = probe.status === 0;
    if (!listening) await new Promise(resolve => setTimeout(resolve, 500));
  }
  assert.ok(listening, "PostgreSQL TCP readiness required");
  docker(["run", "--name", certTool, "--network", "none", "--entrypoint", "openssl",
    "besa-render-local:qualification", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", "/tmp/test.key", "-out", "/tmp/test.crt", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"]);
  const cert = join(dir, "test.crt"), key = join(dir, "test.key");
  docker(["cp", certTool + ":/tmp/test.crt", cert]);
  docker(["cp", certTool + ":/tmp/test.key", key]);
  docker(["cp", cert, id + ":/tmp/besa-test.crt"]);
  docker(["cp", key, id + ":/tmp/besa-test.key"]);
  docker(["exec", "-u", "root", id, "sh", "-c",
    "chown postgres:postgres /tmp/besa-test.key && chmod 600 /tmp/besa-test.key"]);
  for (const setting of ["ssl_cert_file='/tmp/besa-test.crt'", "ssl_key_file='/tmp/besa-test.key'", "ssl=on"]) {
    docker(["exec", id, "psql", "-U", "postgres", "-c", "ALTER SYSTEM SET " + setting]);
  }
  docker(["exec", id, "psql", "-U", "postgres", "-c", "SELECT pg_reload_conf()"]);
  const url = "postgres://postgres:" + password + "@127.0.0.1:" + port +
    "/postgres?sslmode=verify-full&sslrootcert=" + encodeURIComponent(cert);
  pool = new Pool({ connectionString: url, max: 1, connectionTimeoutMillis: 1000 });
  let ready = false;
  for (let i = 0; i < 60 && !ready; i++) {
    try { await pool.query("SELECT 1"); ready = true; }
    catch { await new Promise(resolve => setTimeout(resolve, 500)); }
  }
  assert.ok(ready);
  await pool.query("CREATE ROLE besa_app LOGIN PASSWORD '" + password + "'");
  const migration = spawnSync(process.execPath, ["infra/render/migrate.mjs"], {
    env: { ...process.env, DATABASE_URL: url, BESA_MIGRATION_APPROVED: "1", BESA_APP_ROLE: "besa_app" },
    encoding: "utf8", timeout: 70000,
  });
  assert.equal(migration.status, 0, "migration must succeed");
  app = new Pool({ connectionString: url.replace("postgres:" + password, "besa_app:" + password), max: 1 });
  await app.query("SELECT * FROM public.besa_commercial_tenants LIMIT 0");
  await assert.rejects(app.query("CREATE TABLE public.besa_forbidden (id integer)"), /permission denied/);
  await assert.rejects(app.query("ALTER TABLE public.besa_commercial_tenants ADD COLUMN forbidden integer"), /must be owner/);
  process.stdout.write(JSON.stringify({ status: "PASS", migration: true, appDdlDenied: true }) + "\n");
} finally {
  await app?.end();
  await pool?.end();
  if (id) docker(["rm", "-f", id]);
  spawnSync("docker", ["rm", "-f", certTool], { timeout: 10000 });
  rmSync(dir, { recursive: true, force: true });
}
