import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const image = "quay.io/keycloak/keycloak@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406";
const clientImage = "node@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5";
const random = () => randomBytes(24).toString("base64url");
function command(exe, args, timeout = 30_000) {
  const result = spawnSync(exe, args, { encoding: "utf8", timeout, maxBuffer: 2_000_000 });
  if (result.error || result.status !== 0) throw new Error(`LOCAL_QUALIFICATION_COMMAND_FAILED:${exe}:${args[0]}:${result.status ?? "spawn"}`);
  return result.stdout.trim();
}
if (process.argv[2] === "--client") {
  const { createOidcAccountAuth } = await import("../examples/commercial-verifier/src/oidc-account-auth.mjs");
  const config = JSON.parse(readFileSync(0, "utf8"));
  if (config.issuer !== "https://127.0.0.1:8443/realms/besa-test") {
    throw new Error("LOCAL_ISSUER_INVALID");
  }
  const deadline = Date.now() + 180_000;
  while (true) {
    try {
      const response = await fetch(config.issuer + "/.well-known/openid-configuration",
        { signal: AbortSignal.timeout(3000) });
      if (response.ok) break;
    } catch {}
    if (Date.now() >= deadline) throw new Error("LOCAL_PROVIDER_READINESS_TIMEOUT");
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  const transactions = new Map(), sessions = [];
  const store = {
    async createLoginTransaction(row) { transactions.set(row.stateHash, row); },
    async consumeLoginTransaction({ stateHash, at }) {
      const row = transactions.get(stateHash);
      transactions.delete(stateHash);
      return row && Date.parse(row.expiresAt) > Date.parse(at) ? row : undefined;
    },
    async createAccountSession(row) { sessions.push(row); },
    async resolveAccountSession() {}, async revokeAccountSession() {},
  };
  const auth = await createOidcAccountAuth({ ...config, store });
  const authorization = await auth.beginLogin();
  const cookies = new Map();
  function remember(response) {
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";", 1)[0], separator = pair.indexOf("=");
      if (separator > 0) cookies.set(pair.slice(0, separator), pair.slice(separator + 1));
    }
  }
  const login = await fetch(authorization, { redirect: "manual" });
  remember(login);
  assert.equal(login.status, 200);
  const html = await login.text();
  const match = html.match(/<form[^>]*\baction="([^"]+)"/i);
  assert.ok(match, "provider login form required");
  const action = new URL(match[1].replaceAll("&amp;", "&"));
  assert.equal(action.origin, authorization.origin);
  const response = await fetch(action, { method: "POST", redirect: "manual",
    headers: { cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join("; "),
      "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username: "test-user", password: config.password }) });
  assert.equal(response.status, 302);
  const callback = response.headers.get("location");
  assert.equal(new URL(callback).origin, new URL(config.redirectUri).origin);
  const session = await auth.completeLogin(callback);
  assert.equal(session.issuer, config.issuer);
  assert.equal(sessions.length, 1);
  await assert.rejects(() => auth.completeLogin(callback), /OIDC_LOGIN_TRANSACTION_INVALID/);
  console.log(JSON.stringify({ provider: "keycloak", tlsVerified: true, login: true, replayRejected: true }));
} else {
  const root = mkdtempSync(join(tmpdir(), "besa-oidc-e2e-"));
  const name = `besa-oidc-${randomBytes(10).toString("hex")}`;
  const clientName = `${name}-client`;
  let created = false;
  try {
    const clientSecret = random(), password = random();
    const issuer = "https://127.0.0.1:8443/realms/besa-test";
    const redirectUri = "https://verifier.example.test/v1/account/callback";
    const openssl = process.env.BESA_OPENSSL || (process.platform === "win32"
      ? join(process.env.ProgramFiles || "C:\\Program Files", "Git", "usr", "bin", "openssl.exe") : "openssl");
    command(openssl, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
      "-keyout", join(root, "tls.key"), "-out", join(root, "tls.crt"), "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"]);
    chmodSync(join(root, "tls.key"), 0o644);
    writeFileSync(join(root, "realm.json"), JSON.stringify({ realm: "besa-test", enabled: true,
      clients: [{ clientId: "besa-test", secret: clientSecret, enabled: true, protocol: "openid-connect",
        publicClient: false, standardFlowEnabled: true, redirectUris: [redirectUri] }],
      users: [{ username: "test-user", enabled: true, emailVerified: true, email: "test@example.test",
        firstName: "Test", lastName: "User", credentials: [{ type: "password", value: password, temporary: false }] }],
    }), { mode: 0o644 });
    command("docker", ["create", "--name", name, "--network", "none",
      "--mount", `type=bind,source=${join(root, "tls.crt")},target=/tmp/besa.crt,readonly`,
      "--mount", `type=bind,source=${join(root, "tls.key")},target=/tmp/besa.key,readonly`,
      "--mount", `type=bind,source=${join(root, "realm.json")},target=/opt/keycloak/data/import/besa-test-realm.json,readonly`, image,
      "start-dev", "--hostname", "https://127.0.0.1:8443", "--https-certificate-file=/tmp/besa.crt",
      "--https-certificate-key-file=/tmp/besa.key", "--import-realm"]);
    created = true;
    // Import the isolated realm at startup.
    command("docker", ["start", name]);
    const repo = fileURLToPath(new URL("../", import.meta.url));
    const result = spawnSync("docker", ["run", "--rm", "--name", clientName, "-i", "--network", `container:${name}`,
      "--mount", `type=bind,source=${repo},target=/repo,readonly`,
      "--mount", `type=bind,source=${join(root, "tls.crt")},target=/tmp/ca.crt,readonly`,
      "--env", "NODE_EXTRA_CA_CERTS=/tmp/ca.crt", clientImage,
      "node", "/repo/scripts/oidc-keycloak-e2e.mjs", "--client"], {
      encoding: "utf8", timeout: 600_000,
      input: JSON.stringify({ issuer, clientId: "besa-test", clientSecret, redirectUri, password }),
    });
    if (result.error || result.status !== 0) throw new Error("LOCAL_OIDC_CLIENT_FAILED");
    process.stdout.write(result.stdout);
  } finally {
    try {
      if (created) {
        const client = spawnSync("docker", ["container", "inspect", clientName], { stdio: "ignore", timeout: 30_000 });
        if (client.status === 0) command("docker", ["rm", "--force", "--volumes", clientName]);
        command("docker", ["rm", "--force", "--volumes", name]);
      }
    } finally { rmSync(root, { recursive: true, force: true }); }
  }
}
