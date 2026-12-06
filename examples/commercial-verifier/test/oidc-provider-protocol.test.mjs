import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as signBytes } from "node:crypto";
import { test } from "node:test";
import { createOidcAccountAuth } from "../src/oidc-account-auth.mjs";

const issuer = "https://identity.example.test/";
const clientId = "besa-reference-client";
const clientSecret = "synthetic-client-secret";
const redirectUri = "https://verifier.example.test/v1/account/callback";

function makeJwt(privateKey, header, claims) {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${encode(header)}.${encode(claims)}`;
  return `${input}.${signBytes("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`;
}

function response(value) {
  return new Response(JSON.stringify(value), { status: 200,
    headers: { "content-type": "application/json" } });
}

test("real OIDC client validates a synthetic signed provider token, nonce, audience, and expiry", async () => {
  const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const attackerKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "synthetic-provider-key";
  const jwk = { ...keys.publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };
  const transactions = new Map();
  const pendingAuth = new Map();
  const sessions = [];
  const overrides = [];
  let badSignatureResponses = 0;
  let tokenRequests = 0;
  const store = {
    async createLoginTransaction(row) { transactions.set(row.stateHash, row); },
    async consumeLoginTransaction({ stateHash, at }) {
      const row = transactions.get(stateHash);
      transactions.delete(stateHash);
      return row && Date.parse(row.expiresAt) > Date.parse(at)
        ? { nonce: row.nonce, codeVerifier: row.codeVerifier } : undefined;
    },
    async createAccountSession(row) { sessions.push(row); },
    async resolveAccountSession() { return undefined; },
    async revokeAccountSession() { return false; },
  };
  const fetchImpl = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    assert.equal(url.origin, new URL(issuer).origin);
    assert.equal(init.redirect, "error");
    if (url.pathname === "/.well-known/openid-configuration") return response({
      issuer, authorization_endpoint: `${issuer}authorize`, token_endpoint: `${issuer}token`,
      jwks_uri: `${issuer}jwks`, response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic"],
    });
    if (url.pathname === "/jwks") return response({ keys: [jwk] });
    if (url.pathname === "/token") {
      tokenRequests += 1;
      const form = new URLSearchParams(init.body);
      assert.equal(init.method, "POST");
      assert.equal(new Headers(init.headers).get("authorization"),
        `Basic ${Buffer.from("besa%2Dreference%2Dclient:synthetic%2Dclient%2Dsecret").toString("base64")}`);
      assert.equal(form.get("grant_type"), "authorization_code");
      assert.equal(form.get("redirect_uri"), redirectUri);
      const expected = pendingAuth.get(form.get("code"));
      assert.ok(expected);
      const challenge = createHash("sha256").update(form.get("code_verifier")).digest("base64url");
      assert.equal(challenge, expected.challenge);
      const now = Math.floor(Date.now() / 1000);
      const override = overrides.shift() ?? {};
      if (override.badSignature) assert.equal(override.badSignature, true);
      const claims = { iss: issuer, sub: "provider-subject-1", aud: clientId, iat: now,
        exp: now + 300, auth_time: now - 10,
        nonce: expected.nonce,
        ...override.claims };
      let idToken = makeJwt(override.untrustedKey ? attackerKeys.privateKey : keys.privateKey,
        { alg: "RS256", typ: "JWT", kid: override.untrustedKey ? "attacker-key" : kid }, claims);
      if (override.badSignature) {
        badSignatureResponses += 1;
        const parts = idToken.split(".");
        parts[2] = Buffer.alloc(256).toString("base64url");
        idToken = parts.join(".");
      }
      return response({ access_token: "synthetic-access-token", token_type: "Bearer",
        expires_in: 300, id_token: idToken });
    }
    throw new Error("unexpected OIDC endpoint");
  };
  const auth = await createOidcAccountAuth({ issuer, clientId, clientSecret, redirectUri, store, fetchImpl });

  async function complete(overridesForNext = {}) {
    overrides.push(overridesForNext);
    const authorization = await auth.beginLogin();
    const state = authorization.searchParams.get("state");
    const code = `code-${tokenRequests + 1}`;
    pendingAuth.set(code, { nonce: authorization.searchParams.get("nonce"),
      challenge: authorization.searchParams.get("code_challenge") });
    const callback = new URL(redirectUri);
    callback.searchParams.set("code", code);
    callback.searchParams.set("state", state);
    return auth.completeLogin(callback.href);
  }

  const valid = await complete();
  assert.equal(valid.issuer, issuer);
  assert.equal(valid.subject, "provider-subject-1");
  assert.equal(sessions.length, 1);
  await assert.rejects(() => complete({ claims: { aud: "other-client" } }));
  await assert.rejects(() => complete({ claims: { nonce: "wrong-nonce" } }));
  await assert.rejects(() => complete({ claims: { exp: Math.floor(Date.now() / 1000) - 600 } }));
  await assert.rejects(() => complete({ badSignature: true }));
  await assert.rejects(() => complete({ untrustedKey: true }));
  assert.equal(badSignatureResponses, 1);
  assert.equal(sessions.length, 1, "invalid provider tokens cannot create local sessions");
  assert.equal(tokenRequests, 6);
});
