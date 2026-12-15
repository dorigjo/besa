import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const suffix = randomBytes(8).toString("hex");
const network = "besa-render-net-" + suffix;
const db = "besa-render-db-" + suffix;
const api = "besa-render-api-" + suffix;
const password = randomBytes(24).toString("hex");
const edgeSecret = randomBytes(32).toString("base64url");
function docker(args, optional = false, input) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 90000, input });
  if (result.status !== 0 && !optional) {
    const category = ["ModuleNotFoundError", "AssertionError", "ValueError", "SyntaxError", "Traceback",
      "connection refused", "does not exist", "FATAL:", "No such container"]
      .find(code => result.stderr?.includes(code)) ?? "PROCESS_FAILED";
    throw new Error("DOCKER_QUALIFICATION_FAILED_" + category);
  }
  return result.status === 0 ? result.stdout.trim() : undefined;
}
try {
  docker(["network", "create", "--internal", network]);
  docker(["run", "-d", "--name", db, "--network", network, "--network-alias", "db",
    "-e", "POSTGRES_PASSWORD=" + password,
    "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"]);
  let ready = false;
  for (let i = 0; i < 60 && !ready; i++) {
    // The image's initialization server accepts Unix sockets before final TCP startup.
    ready = docker(["exec", db, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"], true) !== undefined;
    if (!ready) await new Promise(resolve => setTimeout(resolve, 500));
  }
  assert.ok(ready);
  docker(["exec", db, "psql", "-h", "127.0.0.1", "-U", "postgres", "-c",
    "CREATE TABLE public.besa_commercial_tenants (tenant_id text)"]);
  docker(["run", "-d", "--name", api, "--network", network,
    "-e", "BESA_RENDER_MODE=1", "-e", "BESA_EDGE_INGRESS_SECRET=" + edgeSecret,
    "-e", "PORT=8788", "-e", "BESA_TENANTS_PATH=/tmp/tenants.json",
    "-e", "DATABASE_URL=postgres://postgres:" + password + "@db:5432/postgres",
    "-e", "STRIPE_SECRET_KEY=sk_test_syntheticonly",
    "-e", "STRIPE_WEBHOOK_SECRET=whsec_syntheticonly",
    "-e", "BESA_BILLING_RETURN_ORIGIN=https://example.invalid",
    "--entrypoint", "node", "besa-render-local:qualification", "-e",
    "require('fs').writeFileSync('/tmp/tenants.json',JSON.stringify([{id:'synthetic',apiKeySha256:'a'.repeat(64),monthlyLimit:1,verification:{}}])); import('./examples/commercial-verifier/src/server.mjs')"]);
  ready = false;
  const probe = "const r=await fetch('http://127.0.0.1:8788/ready'); if(r.status!==200)process.exit(1);";
  for (let i = 0; i < 40 && !ready; i++) {
    if (docker(["inspect", "--format", "{{.State.Running}}", api], true) === "false") break;
    ready = docker(["exec", api, "node", "--input-type=module", "-e", probe], true) !== undefined;
    if (!ready) await new Promise(resolve => setTimeout(resolve, 500));
  }
  if (!ready) {
    const logResult = spawnSync("docker", ["logs", api], { encoding: "utf8", timeout: 10000 });
    const logs = (logResult.stdout ?? "") + (logResult.stderr ?? "");
    const reason = ["Stripe test-mode secret key required", "Stripe SDK and entitlement store are required",
      "configure BESA_TENANTS_PATH", "BESA_EDGE_INGRESS_SECRET", "TypeError", "ERR_MODULE_NOT_FOUND", "SyntaxError", "invalid Render mode"]
      .find(code => logs.includes(code)) ?? "STARTUP_OR_DATABASE_UNAVAILABLE";
    throw new Error("CONTAINER_NOT_READY_" + reason);
  }
  docker(["exec", api, "node", "--input-type=module", "-e",
    "const u='http://127.0.0.1:8788'; const bad=await fetch(u+'/v1/verify/pre-execution');" +
    "if(bad.status!==403)process.exit(1);" +
    "const ok=await fetch(u+'/unknown',{headers:{'x-besa-edge-auth':process.env.BESA_EDGE_INGRESS_SECRET," +
    "'x-besa-edge-client':'2001:db8::1'}});if(ok.status!==404)process.exit(1);"]);
  const fixture = {
    bundle: JSON.parse(readFileSync(new URL("../conformance/receiver-audit-v1.proof.json", import.meta.url))),
    trust: JSON.parse(readFileSync(new URL("../conformance/receiver-audit-v1.trust.json", import.meta.url)))
  };
  const python = "import sys,json; sys.path.insert(0,'/app/conformance'); " +
    "from verify_receiver_audit import verify_bundle,datetime,timezone; d=json.load(sys.stdin); " +
    "assert verify_bundle('openssl',d['bundle'],d['trust'],datetime.now(timezone.utc))['valid']";
  docker(["exec", "-i", api, "python3", "-B", "-c", python], false, JSON.stringify(fixture));
  const tampered = structuredClone(fixture);
  tampered.bundle.execution.result = { altered: true };
  assert.equal(docker(["exec", "-i", api, "python3", "-B", "-c", python], true,
    JSON.stringify(tampered)), undefined, "tampered evidence must be rejected");
  const stats = docker(["stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", api]);
  process.stdout.write(JSON.stringify({ status: "PASS", readiness: true, directDenied: true,
    authenticatedIpv6: true, independentPythonOpenSsl: true, tamperedEvidenceDenied: true,
    idleContainerStats: stats, productionCapacityVerified: false }) + "\n");
} finally {
  docker(["rm", "-f", api], true);
  docker(["rm", "-f", db], true);
  docker(["network", "rm", network], true);
}
