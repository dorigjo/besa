import { createHash, randomBytes } from "node:crypto";
import * as oidcClient from "openid-client";

const LOGIN_TTL_MS = 5 * 60_000;
const SESSION_TTL_MS = 8 * 60 * 60_000;
const SUBJECT = /^[\x21-\x7e]{1,255}$/;

function digest(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function validateHttpsUrl(value, label) {
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password ||
      parsed.search || parsed.hash) throw new TypeError(`${label} must be an HTTPS URL`);
  return parsed;
}

export async function createOidcAccountAuth({ issuer, clientId, clientSecret, redirectUri,
  store, clock = () => Date.now(), client = oidcClient, fetchImpl = fetch }) {
  if (typeof clientId !== "string" || !clientId || typeof clientSecret !== "string" ||
      !clientSecret || !store || typeof store.createLoginTransaction !== "function" ||
      typeof store.consumeLoginTransaction !== "function" || typeof store.createAccountSession !== "function" ||
      typeof store.resolveAccountSession !== "function" || typeof store.revokeAccountSession !== "function") {
    throw new TypeError("OIDC client credentials and account store are required");
  }
  const issuerUrl = validateHttpsUrl(issuer, "OIDC issuer");
  const callback = validateHttpsUrl(redirectUri, "OIDC redirect URI");
  const allowedOrigins = new Set([issuerUrl.origin]);
  const boundedFetch = async (input, init = {}) => {
    const target = new URL(input instanceof Request ? input.url : input);
    if (target.protocol !== "https:" || !allowedOrigins.has(target.origin)) {
      throw new Error("OIDC endpoint is outside the configured issuer origin");
    }
    const timeout = AbortSignal.timeout(5_000);
    const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
    return fetchImpl(input, { ...init, signal, redirect: "error" });
  };
  const fetchSymbol = client.customFetch ?? oidcClient.customFetch;
  const config = await client.discovery(issuerUrl, clientId,
    { client_secret: clientSecret, redirect_uris: [callback.href], response_types: ["code"] },
    client.ClientSecretBasic(clientSecret), { [fetchSymbol]: boundedFetch });
  if (typeof client.enableNonRepudiationChecks !== "function") {
    throw new TypeError("OIDC client must support ID-token signature verification");
  }
  client.enableNonRepudiationChecks(config);

  return Object.freeze({
    async beginLogin() {
      const state = client.randomState();
      const nonce = client.randomNonce();
      const codeVerifier = client.randomPKCECodeVerifier();
      const challenge = await client.calculatePKCECodeChallenge(codeVerifier);
      const stateHash = digest(state);
      const now = clock();
      if (!Number.isSafeInteger(now)) throw new TypeError("clock must return epoch milliseconds");
      await store.createLoginTransaction({ stateHash, nonce, codeVerifier,
        expiresAt: new Date(now + LOGIN_TTL_MS).toISOString() });
      const url = client.buildAuthorizationUrl(config, {
        redirect_uri: callback.href,
        response_type: "code",
        scope: "openid",
        max_age: "300",
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      return url;
    },

    async completeLogin(callbackUrl) {
      const current = new URL(callbackUrl);
      if (current.origin !== callback.origin || current.pathname !== callback.pathname ||
          current.hash || current.searchParams.getAll("state").length !== 1) {
        throw new Error("OIDC_CALLBACK_INVALID");
      }
      const state = current.searchParams.get("state");
      if (!state || state.length > 512) throw new Error("OIDC_CALLBACK_INVALID");
      const now = clock();
      if (!Number.isSafeInteger(now)) throw new TypeError("clock must return epoch milliseconds");
      const transaction = await store.consumeLoginTransaction({ stateHash: digest(state),
        at: new Date(now).toISOString() });
      if (!transaction) throw new Error("OIDC_LOGIN_TRANSACTION_INVALID");
      if (current.searchParams.has("error") || current.searchParams.getAll("code").length !== 1) {
        throw new Error("OIDC_AUTHORIZATION_DENIED");
      }

      const tokens = await client.authorizationCodeGrant(config, current, {
        expectedState: state,
        expectedNonce: transaction.nonce,
        pkceCodeVerifier: transaction.codeVerifier,
        idTokenExpected: true,
        maxAge: 300,
      });
      const claims = tokens.claims();
      if (!claims || claims.iss !== issuerUrl.href ||
          typeof claims.sub !== "string" || !SUBJECT.test(claims.sub) ||
          !Number.isSafeInteger(claims.auth_time)) {
        throw new Error("OIDC_IDENTITY_INVALID");
      }
      const sessionToken = randomBytes(32).toString("base64url");
      const csrfToken = randomBytes(32).toString("base64url");
      const expiresAt = new Date(now + SESSION_TTL_MS).toISOString();
      await store.createAccountSession({ tokenHash: digest(sessionToken),
        csrfHash: digest(csrfToken), issuer: claims.iss, subject: claims.sub,
        authTime: claims.auth_time, expiresAt });
      return Object.freeze({ sessionToken, csrfToken, issuer: claims.iss,
        subject: claims.sub, authTime: claims.auth_time, expiresAt });
    },

    async resolveSession(sessionToken) {
      if (typeof sessionToken !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(sessionToken)) return undefined;
      return store.resolveAccountSession({ tokenHash: digest(sessionToken), at: new Date(clock()).toISOString() });
    },

    async revokeSession(sessionToken) {
      if (typeof sessionToken !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(sessionToken)) return false;
      return store.revokeAccountSession({ tokenHash: digest(sessionToken) });
    },
  });
}

export function hashAccountToken(value) {
  if (typeof value !== "string" || value.length < 32 || value.length > 512) {
    throw new TypeError("account token is invalid");
  }
  return digest(value);
}
