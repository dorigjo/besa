import assert from "node:assert/strict";
import { test } from "node:test";
import { createAccountRoutes } from "../src/account-routes.mjs";
import { hashAccountToken } from "../src/oidc-account-auth.mjs";

const origin = "https://verifier.example.test";
const sessionToken = "s".repeat(43);
const csrfToken = "c".repeat(43);

function harness({ authTime = Math.floor(Date.now() / 1000), csrfHash = hashAccountToken(csrfToken),
  revokeSession = async () => true,
  issueApiKey = async () => undefined,
  revokeApiKey = async () => false,
  rotateApiKey = async () => undefined } = {}) {
  const calls = [];
  const session = { issuer: "https://issuer.example.test/", subject: "verified-subject",
    authTime, csrfHash };
  const oidc = {
    async beginLogin() { return new URL("https://issuer.example.test/login?state=state_value_abcdefghijklmnopqrstuvwxyz0123456789"); },
    async completeLogin() { return { sessionToken, csrfToken }; },
    async resolveSession(value) { return value === sessionToken ? session : undefined; },
    revokeSession,
  };
  const control = {
    async createTenant(account, body) { calls.push({ operation: "createTenant", account, body }); return { id: "tenant:new" }; },
    async issueApiKey(account, tenantId) {
      calls.push({ operation: "issueApiKey", account, tenantId }); return issueApiKey();
    },
    async revokeApiKey(account, tenantId, keyId) {
      calls.push({ operation: "revokeApiKey", account, tenantId, keyId }); return revokeApiKey();
    },
    async rotateApiKey(account, tenantId, keyId) {
      calls.push({ operation: "rotateApiKey", account, tenantId, keyId }); return rotateApiKey();
    },
    async activateTrustAnchor(account, tenantId, purpose, keyId) {
      calls.push({ operation: "activateTrustAnchor", account, tenantId, purpose, keyId }); return true;
    },
  };
  const store = { async listOwnedTenants(input) { calls.push({ operation: "listTenants", input }); return []; } };
  const route = createAccountRoutes({ oidc, control, store, publicOrigin: origin });
  function response() {
    return {
      headers: {},
      getHeader(name) { return this.headers[name]; },
      setHeader(name, value) { this.headers[name] = value; },
      writeHead(status, headers = {}) { this.status = status; Object.assign(this.headers, headers); },
      end() { this.ended = true; },
    };
  }
  const send = (res, status, body) => { res.status = status; res.body = body; };
  const readBody = async (req) => req.body;
  const request = (path, body, extras = {}) => ({
    method: "POST",
    url: path,
    headers: {
      origin,
      cookie: `__Host-besa_session=${sessionToken}; __Host-besa_csrf=${csrfToken}`,
      "x-csrf-token": csrfToken,
      ...extras.headers,
    },
    body: Buffer.from(JSON.stringify(body ?? {})),
    socket: { remoteAddress: "127.0.0.1" },
  });
  return { calls, route, response, send, readBody, request };
}

test("account control routes require same-origin CSRF and recent verified login", async () => {
  const f = harness();
  const body = { name: "Pilot", policy: {}, audience: "https://receiver.example.test" };
  const crossSite = f.request("/v1/tenants", body, { headers: { origin: "https://attacker.example" } });
  const crossResponse = f.response();
  await f.route(crossSite, crossResponse, { send: f.send, readBody: f.readBody });
  assert.equal(crossResponse.status, 403);
  assert.equal(f.calls.length, 0);

  const forgedOwner = f.request("/v1/tenants", { ...body, owner_issuer: "https://attacker.example" });
  const forgedResponse = f.response();
  await f.route(forgedOwner, forgedResponse, { send: f.send, readBody: f.readBody });
  assert.equal(forgedResponse.status, 400);
  assert.equal(f.calls.length, 0);

  const stale = harness({ authTime: Math.floor(Date.now() / 1000) - 301 });
  const staleResponse = stale.response();
  await stale.route(stale.request("/v1/tenants", body), staleResponse,
    { send: stale.send, readBody: stale.readBody });
  assert.equal(staleResponse.status, 401);
  assert.equal(staleResponse.body.reasonCode, "ACCOUNT_REAUTHENTICATION_REQUIRED");
  assert.equal(stale.calls.length, 0);
});

test("logout reports session-store failure instead of claiming server-side revocation", async () => {
  const f = harness({ revokeSession: async () => { throw new Error("synthetic store outage"); } });
  const response = f.response();
  const request = f.request("/v1/account/logout", {});
  await f.route(request, response, { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 503);
  assert.equal(response.body.reasonCode, "ACCOUNT_SESSION_REVOCATION_UNAVAILABLE");
  assert.match(response.headers["set-cookie"].join(";"), /__Host-besa_session=; Path=\/; Max-Age=0/);
  assert.match(response.headers["set-cookie"].join(";"), /__Host-besa_csrf=; Path=\/; Max-Age=0/);
});

test("tenant mutation receives only the issuer and subject from the resolved OIDC session", async () => {
  const f = harness();
  const response = f.response();
  await f.route(f.request("/v1/tenants", {
    name: "Pilot", policy: {}, audience: "https://receiver.example.test",
  }), response, { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 201);
  assert.deepEqual(f.calls[0].account, {
    issuer: "https://issuer.example.test/", subject: "verified-subject",
  });
});

test("API-key rotation can issue a replacement before owner-scoped revocation", async () => {
  const replacement = { keyId: "key:replacement", secret: "r".repeat(43), expiresAt: "2027-01-01T00:00:00.000Z" };
  const f = harness({ issueApiKey: async () => replacement, revokeApiKey: async () => true });
  const issued = f.response();
  await f.route(f.request("/v1/tenants/tenant:owned/api-keys", {}), issued,
    { send: f.send, readBody: f.readBody });
  assert.equal(issued.status, 201);
  assert.deepEqual(issued.body, replacement);

  const revokeRequest = f.request("/v1/tenants/tenant:owned/api-keys/key:previous", {});
  revokeRequest.method = "DELETE";
  const revoked = f.response();
  await f.route(revokeRequest, revoked, { send: f.send, readBody: f.readBody });
  assert.equal(revoked.status, 200);
  assert.deepEqual(revoked.body, { revoked: true });
  assert.deepEqual(f.calls.map(({ operation, account, tenantId, keyId }) =>
    ({ operation, account, tenantId, keyId })), [
    { operation: "issueApiKey", account: { issuer: "https://issuer.example.test/",
      subject: "verified-subject" }, tenantId: "tenant:owned", keyId: undefined },
    { operation: "revokeApiKey", account: { issuer: "https://issuer.example.test/",
      subject: "verified-subject" }, tenantId: "tenant:owned", keyId: "key:previous" },
  ]);
});

test("API-key issuance rejects caller-selected metadata and reports store failure", async () => {
  const f = harness({ issueApiKey: async () => { throw new Error("store unavailable"); } });
  const invalid = f.response();
  await f.route(f.request("/v1/tenants/tenant:owned/api-keys", { key: "caller-selected" }), invalid,
    { send: f.send, readBody: f.readBody });
  assert.equal(invalid.status, 400);
  assert.equal(f.calls.length, 0);

  const failed = f.response();
  await f.route(f.request("/v1/tenants/tenant:owned/api-keys", {}), failed,
    { send: f.send, readBody: f.readBody });
  assert.equal(failed.status, 503);
  assert.deepEqual(failed.body, { reasonCode: "API_KEY_ISSUANCE_FAILED" });
});

test("atomic API-key rotation is owner-authenticated and rejects caller-selected metadata", async () => {
  const replacement = { keyId: "key:replacement", secret: "r".repeat(43), expiresAt: "2027-01-01T00:00:00.000Z" };
  const f = harness({ rotateApiKey: async () => replacement });
  const rotated = f.response();
  await f.route(f.request("/v1/tenants/tenant:owned/api-keys/key:previous/rotate", {}), rotated,
    { send: f.send, readBody: f.readBody });
  assert.equal(rotated.status, 201);
  assert.deepEqual(rotated.body, replacement);
  assert.deepEqual(f.calls, [{ operation: "rotateApiKey", account: {
    issuer: "https://issuer.example.test/", subject: "verified-subject",
  }, tenantId: "tenant:owned", keyId: "key:previous" }]);

  const invalid = f.response();
  await f.route(f.request("/v1/tenants/tenant:owned/api-keys/key:previous/rotate", { keyId: "chosen" }), invalid,
    { send: f.send, readBody: f.readBody });
  assert.equal(invalid.status, 400);
  assert.equal(f.calls.length, 1);

  const failed = harness({ rotateApiKey: async () => { throw new Error("store unavailable"); } });
  const unavailable = failed.response();
  await failed.route(failed.request("/v1/tenants/tenant:owned/api-keys/key:previous/rotate", {}), unavailable,
    { send: failed.send, readBody: failed.readBody });
  assert.equal(unavailable.status, 503);
  assert.deepEqual(unavailable.body, { reasonCode: "API_KEY_ROTATION_FAILED" });
});

test("tenant creation forwards an optional receiver-owned classification policy", async () => {
  const f = harness();
  const classificationPolicy = {
    version: 1,
    policyId: "classification:account-test",
    defaultOutcome: "DENY",
    rules: [{
      ruleId: "read-only",
      tools: ["demo.read"],
      operations: ["read"],
      resources: ["resource:demo"],
      allowedScopes: ["demo:read"],
      maxRisk: "low",
      exactConstraints: {},
      maximumConstraints: {},
      outcome: "ALLOW",
    }],
  };
  const response = f.response();
  await f.route(f.request("/v1/tenants", {
    name: "Classified pilot", policy: {}, classificationPolicy,
    audience: "https://receiver.example.test",
  }), response, { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 201);
  assert.deepEqual(f.calls[0].body.classificationPolicy, classificationPolicy);
});

test("tenant creation forwards an optional owner-controlled regulatory profile", async () => {
  const f = harness();
  const regulatory = { policy: { version: 2, policyId: "regulatory:test" },
    issuerId: "regulatory:issuer", issuerPublicKeyId: "a".repeat(64),
    executorId: "executor:test", trustedApprovers: [] };
  const response = f.response();
  await f.route(f.request("/v1/tenants", { name: "Regulated workspace", policy: {},
    regulatory, audience: "https://receiver.example.test" }), response,
  { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 201);
  assert.deepEqual(f.calls[0].body.regulatory, regulatory);
});

test("regulatory issuer activation requires the authenticated owner session and a bounded empty request", async () => {
  const f = harness();
  const keyId = "a".repeat(64);
  const response = f.response();
  await f.route(f.request(`/v1/tenants/tenant:owned/trust-anchors/regulatory/${keyId}/activate`, {}), response,
    { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 200);
  assert.deepEqual(f.calls[0], { operation: "activateTrustAnchor",
    account: { issuer: "https://issuer.example.test/", subject: "verified-subject" },
    tenantId: "tenant:owned", purpose: "regulatory", keyId });

  const unexpected = f.response();
  await f.route(f.request(`/v1/tenants/tenant:owned/trust-anchors/regulatory/${keyId}/activate`,
    { publicKey: "caller-controlled" }), unexpected, { send: f.send, readBody: f.readBody });
  assert.equal(unexpected.status, 400);
  assert.equal(f.calls.length, 1);
});

test("cross-origin deployments cannot start account management over insecure origins", () => {
  assert.throws(() => createAccountRoutes({ oidc: {}, control: {}, store: {},
    publicOrigin: "http://verifier.example.test" }), /HTTPS origin/);
});

test("OIDC login state is bound to the initiating browser and cleared after callback", async () => {
  const f = harness();
  const start = f.response();
  await f.route({ method: "GET", url: "/v1/account/login", headers: {} }, start,
    { send: f.send, readBody: f.readBody });
  assert.equal(start.status, 302);
  const loginCookie = start.headers["set-cookie"].find((value) => value.startsWith("__Host-besa_login_state="));
  assert.match(loginCookie, /__Host-besa_login_state=state_value_abcdefghijklmnopqrstuvwxyz0123456789/);
  assert.match(loginCookie, /Path=\/;/);
  assert.match(loginCookie, /HttpOnly/);
  assert.match(loginCookie, /Secure/);
  assert.doesNotMatch(loginCookie, /Domain=/i);
  const callback = f.response();
  await f.route({ method: "GET", url: "/v1/account/callback?code=code&state=state_value_abcdefghijklmnopqrstuvwxyz0123456789",
    headers: { cookie: "__Host-besa_login_state=state_value_abcdefghijklmnopqrstuvwxyz0123456789" } }, callback,
  { send: f.send, readBody: f.readBody });
  assert.equal(callback.status, 303);
  assert.match(callback.headers["set-cookie"].join(";"), /__Host-besa_login_state=; Path=\/; Max-Age=0/);
  const sessionCookie = callback.headers["set-cookie"].find((value) => value.startsWith("__Host-besa_session="));
  assert.match(sessionCookie, /Path=\/;/);
  assert.match(sessionCookie, /HttpOnly/);
  assert.match(sessionCookie, /Secure/);
  assert.doesNotMatch(sessionCookie, /Domain=/i);
  const csrfCookie = callback.headers["set-cookie"].find((value) => value.startsWith("__Host-besa_csrf="));
  assert.match(csrfCookie, /Path=\/;/);
  assert.match(csrfCookie, /Secure/);
  assert.doesNotMatch(csrfCookie, /Domain=/i);

  const forged = f.response();
  await f.route({ method: "GET", url: "/v1/account/callback?code=code&state=attacker-state",
    headers: { cookie: "__Host-besa_login_state=other-browser-state" } }, forged,
  { send: f.send, readBody: f.readBody });
  assert.equal(forged.status, 401);
});

test("account routes ignore legacy unprefixed cookies that a sibling subdomain could inject", async () => {
  const f = harness();
  const response = f.response();
  const request = f.request("/v1/tenants", {
    name: "Pilot", policy: {}, audience: "https://receiver.example.test",
  }, { headers: { cookie: `besa_session=${sessionToken}; besa_csrf=${csrfToken}` } });
  await f.route(request, response, { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 401);
  assert.equal(f.calls.length, 0);
});

test("account routes reject duplicate session, CSRF, and OIDC state cookies", async () => {
  const f = harness();
  const body = { name: "Pilot", policy: {}, audience: "https://receiver.example.test" };

  const duplicateSession = f.response();
  await f.route(f.request("/v1/tenants", body, { headers: {
    cookie: `__Host-besa_session=attacker; __Host-besa_session=${sessionToken}; __Host-besa_csrf=${csrfToken}`,
  } }), duplicateSession, { send: f.send, readBody: f.readBody });
  assert.equal(duplicateSession.status, 401);

  const duplicateCsrf = f.response();
  await f.route(f.request("/v1/tenants", body, { headers: {
    cookie: `__Host-besa_session=${sessionToken}; __Host-besa_csrf=${csrfToken}; __Host-besa_csrf=attacker`,
  } }), duplicateCsrf, { send: f.send, readBody: f.readBody });
  assert.equal(duplicateCsrf.status, 403);

  const duplicateState = f.response();
  await f.route({ method: "GET", url: "/v1/account/callback?code=code&state=state_value_abcdefghijklmnopqrstuvwxyz0123456789",
    headers: { cookie: "__Host-besa_login_state=state_value_abcdefghijklmnopqrstuvwxyz0123456789; " +
      "__Host-besa_login_state=attacker-state" } }, duplicateState,
  { send: f.send, readBody: f.readBody });
  assert.equal(duplicateState.status, 401);
  assert.equal(f.calls.length, 0);

  const malformedDuplicate = f.response();
  await f.route(f.request("/v1/tenants", body, { headers: {
    cookie: `__Host-besa_session=${sessionToken}; __Host-besa_session=malformed==; __Host-besa_csrf=${csrfToken}`,
  } }), malformedDuplicate, { send: f.send, readBody: f.readBody });
  assert.equal(malformedDuplicate.status, 401);
  assert.equal(f.calls.length, 0);
});
