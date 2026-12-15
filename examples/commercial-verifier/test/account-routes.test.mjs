import assert from "node:assert/strict";
import { test } from "node:test";
import { createAccountRoutes } from "../src/account-routes.mjs";
import { hashAccountToken } from "../src/oidc-account-auth.mjs";

const origin = "https://verifier.example.test";
const sessionToken = "s".repeat(43);
const csrfToken = "c".repeat(43);

function harness({ authTime = Math.floor(Date.now() / 1000), csrfHash = hashAccountToken(csrfToken),
  revokeSession = async () => true, billing, priceIds } = {}) {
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
    async issueApiKey(account, tenantId) { calls.push({ operation: "issueApiKey", account, tenantId }); return undefined; },
    async rotateApiKey(account, tenantId, keyId) {
      calls.push({ operation: "rotateApiKey", account, tenantId, keyId });
      return { keyId: "replacement", secret: "synthetic-test-secret" };
    },
  };
  const store = { async listOwnedTenants(input) { calls.push({ operation: "listTenants", input }); return []; } };
  store.getUsageConsentOffer = async (input) => { calls.push({ operation: "offer", input }); return { terms: { digest: "a".repeat(64) } }; };
  store.usageConsent = async (input) => { calls.push({ operation: "consent", input }); return { revoked: input.revoke }; };
  const route = createAccountRoutes({ oidc, control, store, publicOrigin: origin, billing, priceIds });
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
    method: extras.method ?? "POST",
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

test("plan change requires fresh owner authentication, CSRF and the current server offer", async () => {
  const calls = [];
  const f = harness({ priceIds: { business: "price_new" }, billing: { async changePlan(input) {
    calls.push(input); return { status: 202, reasonCode: "PLAN_CHANGE_AWAITING_WEBHOOK" };
  } } });
  const path = "/v1/tenants/tenant:one/plan-change";
  const body = { subscriptionId: "sub_one", itemId: "si_one", fromPrice: "price_old", plan: "business" };
  const offer = f.response();
  await f.route(f.request(`${path}?${new URLSearchParams(body)}`, {}, { method: "GET" }) , offer, f);
  assert.equal(offer.status, 200);
  const request = { ...body, requestKey: "plan-change-key-0001", offerDigest: offer.body.offerDigest };
  for (const [payload, headers, status] of [[{ ...request, plan: "unknown" }, {}, 400],
    [{ ...request, offerDigest: "b".repeat(64) }, {}, 409], [request, { origin: "https://evil.example" }, 403]]) {
    const res = f.response();
    await f.route(f.request(path, payload, { headers }), res, f);
    assert.equal(res.status, status);
  }
  assert.equal(calls.length, 0);
  const res = f.response();
  await f.route(f.request(path, request), res, f);
  assert.equal(res.status, 202);
  assert.equal(calls[0].subject, "verified-subject");
  assert.equal(calls[0].toPrice, "price_new");
});

test("usage consent requires a fresh owner session, CSRF and an explicit offer digest", async () => {
  const f = harness();
  const path = "/v1/tenants/tenant:one/usage-consent";
  for (const [body, headers, status] of [
    [{}, {}, 400], [{ offerDigest: "a".repeat(64) }, { origin: "https://attacker.example" }, 403],
  ]) {
    const res = f.response();
    await f.route(f.request(path, body, { headers }), res, f);
    assert.equal(res.status, status);
  }
  assert.equal(f.calls.length, 0);
  const res = f.response();
  await f.route(f.request(path, { offerDigest: "a".repeat(64) }), res, f);
  assert.equal(res.status, 200);
  assert.equal(f.calls[0].input.subject, "verified-subject");
  assert.equal(f.calls[0].input.expectedDigest, "a".repeat(64));
  const stale = harness({ authTime: Math.floor(Date.now() / 1000) - 301 });
  const rejected = stale.response();
  await stale.route(stale.request(path, { offerDigest: "a".repeat(64) }), rejected, stale);
  assert.equal(rejected.status, 401);
});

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

test("API-key rotation requires CSRF and rejects client-supplied key material", async () => {
  const f = harness();
  const path = "/v1/tenants/tenant:one/api-keys/key-1";
  for (const [body, headers, status] of [[{}, { origin: "https://attacker.example" }, 403],
    [{ secret: "client-selected" }, {}, 400]]) {
    const response = f.response();
    await f.route(f.request(path, body, { headers }), response, { send: f.send, readBody: f.readBody });
    assert.equal(response.status, status);
  }
  assert.equal(f.calls.length, 0);
  const response = f.response();
  await f.route(f.request(path, {}), response, { send: f.send, readBody: f.readBody });
  assert.equal(response.status, 201);
  assert.equal(f.calls[0].operation, "rotateApiKey");
  assert.equal(f.calls[0].account.subject, "verified-subject");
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
