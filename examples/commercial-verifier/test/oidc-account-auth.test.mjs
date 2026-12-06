import assert from "node:assert/strict";
import { test } from "node:test";
import { createOidcAccountAuth } from "../src/oidc-account-auth.mjs";

const issuer = "https://identity.example.test/";
const redirectUri = "https://service.example.test/v1/account/callback";

function fixture({ claims = { iss: issuer, sub: "user-123", auth_time: 1_798_000_000 } } = {}) {
  const rows = new Map();
  const sessions = [];
  const calls = {};
  const store = {
    async createLoginTransaction(row) { rows.set(row.stateHash, row); },
    async consumeLoginTransaction({ stateHash, at }) {
      const row = rows.get(stateHash);
      rows.delete(stateHash);
      return row && Date.parse(row.expiresAt) > Date.parse(at)
        ? { nonce: row.nonce, codeVerifier: row.codeVerifier } : undefined;
    },
    async createAccountSession(row) { sessions.push(row); },
    async resolveAccountSession() { return undefined; },
    async revokeAccountSession() { return false; },
  };
  const client = {
    enableNonRepudiationChecks() {},
    customFetch: Symbol("customFetch"),
    ClientSecretBasic(secret) { calls.secret = secret; return () => {}; },
    async discovery(...args) { calls.discovery = args; return { issuer }; },
    randomState: () => "state-123456789012345678901234567890123456789012345678",
    randomNonce: () => "nonce-123456789012345678901234567890123456789012345678",
    randomPKCECodeVerifier: () => "verifier-123456789012345678901234567890123456789012345678",
    async calculatePKCECodeChallenge(value) { calls.verifier = value; return "challenge-value"; },
    buildAuthorizationUrl(config, params) {
      calls.params = params;
      return new URL(`https://identity.example.test/authorize?${new URLSearchParams(params)}`);
    },
    async authorizationCodeGrant(config, url, checks) {
      calls.grant = { config, url, checks };
      return { claims: () => claims };
    },
  };
  return { store, client, sessions, calls, rows };
}

test("OIDC login uses one-time state, nonce, PKCE, max_age, and fixed callback", async () => {
  let now = 1_798_000_000_000;
  const f = fixture({ claims: { iss: issuer, sub: "user-123", auth_time: now / 1000 } });
  const auth = await createOidcAccountAuth({ issuer, clientId: "client-id", clientSecret: "secret",
    redirectUri, store: f.store, client: f.client, clock: () => now });
  const login = await auth.beginLogin();
  assert.equal(login.origin, "https://identity.example.test");
  assert.equal(login.searchParams.get("state"), f.calls.params.state);
  assert.equal(login.searchParams.get("nonce"), f.calls.params.nonce);
  assert.equal(login.searchParams.get("code_challenge_method"), "S256");
  assert.equal(login.searchParams.get("max_age"), "300");
  assert.equal(f.calls.discovery[0].href, issuer);
  assert.equal(f.calls.discovery[1], "client-id");
  assert.equal(f.calls.discovery[4][f.client.customFetch] instanceof Function, true);

  const callback = new URL(redirectUri);
  callback.searchParams.set("code", "one-time-code");
  callback.searchParams.set("state", f.calls.params.state);
  const session = await auth.completeLogin(callback.href);
  assert.equal(f.calls.grant.checks.expectedState, f.calls.params.state);
  assert.equal(f.calls.grant.checks.expectedNonce, f.calls.params.nonce);
  assert.equal(f.calls.grant.checks.pkceCodeVerifier, f.calls.verifier);
  assert.equal(f.calls.grant.checks.maxAge, 300);
  assert.equal(session.issuer, issuer);
  assert.equal(session.subject, "user-123");
  assert.equal(f.sessions.length, 1);
  assert.equal(session.sessionToken.length, 43);
  assert.equal(session.csrfToken.length, 43);
  await assert.rejects(() => auth.completeLogin(callback.href), /OIDC_LOGIN_TRANSACTION_INVALID/);
  now += 1;
});

test("OIDC callback rejects mismatch, duplicate state, HTTP origins, and wrong subject issuer", async () => {
  const f = fixture();
  const auth = await createOidcAccountAuth({ issuer, clientId: "client-id", clientSecret: "secret",
    redirectUri, store: f.store, client: f.client });
  await assert.rejects(() => auth.completeLogin("http://identity.example.test/callback?state=x&code=y"),
    /OIDC_CALLBACK_INVALID/);
  const duplicate = new URL(redirectUri);
  duplicate.searchParams.append("state", "first");
  duplicate.searchParams.append("state", "second");
  duplicate.searchParams.set("code", "code");
  await assert.rejects(() => auth.completeLogin(duplicate.href), /OIDC_CALLBACK_INVALID/);
  await assert.rejects(() => createOidcAccountAuth({ issuer: "http://identity.example.test/",
    clientId: "client-id", clientSecret: "secret", redirectUri, store: f.store, client: f.client }),
  /HTTPS URL/);
  const bad = fixture({ claims: { iss: "https://attacker.example/", sub: "user-123", auth_time: 1_798_000_000 } });
  const badAuth = await createOidcAccountAuth({ issuer, clientId: "client-id", clientSecret: "secret",
    redirectUri, store: bad.store, client: bad.client });
  const login = await badAuth.beginLogin();
  const callback = new URL(redirectUri);
  callback.searchParams.set("code", "code");
  callback.searchParams.set("state", login.searchParams.get("state"));
  await assert.rejects(() => badAuth.completeLogin(callback.href), /OIDC_IDENTITY_INVALID/);
  assert.equal(bad.sessions.length, 0);
});

test("OIDC back-channel fetch is issuer-origin pinned, timeout bounded, and redirect rejecting", async () => {
  const f = fixture();
  const fetchCalls = [];
  const auth = await createOidcAccountAuth({ issuer, clientId: "client-id", clientSecret: "secret",
    redirectUri, store: f.store, client: f.client,
    fetchImpl: async (input, init) => { fetchCalls.push({ input, init }); return new Response("{}", { status: 200 }); } });
  assert.ok(auth);
  const boundedFetch = f.calls.discovery[4][f.client.customFetch];
  await boundedFetch(`${issuer}jwks`, { redirect: "follow" });
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].init.redirect, "error");
  assert.ok(fetchCalls[0].init.signal instanceof AbortSignal);
  await assert.rejects(() => boundedFetch("https://attacker.example/jwks"), /outside the configured issuer origin/);
  await assert.rejects(() => boundedFetch("http://identity.example.test/jwks"), /outside the configured issuer origin/);
  assert.equal(fetchCalls.length, 1, "untrusted metadata endpoints never reach the transport");
});
