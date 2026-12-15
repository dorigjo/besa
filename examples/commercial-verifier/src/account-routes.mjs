import { createHash, timingSafeEqual } from "node:crypto";
import { parseArtifactJson } from "@dorigjo/besa";
import { hashAccountToken } from "./oidc-account-auth.mjs";

function cookies(header) {
  const result = Object.create(null);
  for (const part of (header ?? "").split(";")) {
    const split = part.indexOf("=");
    if (split < 1) continue;
    const key = part.slice(0, split).trim();
    const value = part.slice(split + 1).trim();
    if (/^[A-Za-z0-9_-]{1,40}$/.test(key) && /^[A-Za-z0-9._~-]{1,512}$/.test(value)) result[key] = value;
  }
  return result;
}

function objectBody(raw) {
  const value = parseArtifactJson(raw);
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value;
}

function hasOnlyKeys(value, keys) {
  return Object.keys(value).every((key) => keys.includes(key));
}

function planOffer(tenantId, body, priceIds) {
  if (!body || !Object.hasOwn(priceIds ?? {}, body.plan) ||
      !/^sub_[A-Za-z0-9]+$/.test(body.subscriptionId ?? "") || !/^si_[A-Za-z0-9]+$/.test(body.itemId ?? "") ||
      !/^price_[A-Za-z0-9]+$/.test(body.fromPrice ?? "")) return undefined;
  const toPrice = priceIds[body.plan];
  if (!/^price_[A-Za-z0-9]+$/.test(toPrice ?? "") || toPrice === body.fromPrice) return undefined;
  const offerDigest = createHash("sha256").update(JSON.stringify(["besa-plan-change-v1", tenantId,
    body.subscriptionId, body.itemId, body.fromPrice, toPrice, "no-proration"])).digest("hex");
  return { toPrice, offerDigest, proration: "none" };
}

function appendCookie(res, value) {
  const previous = res.getHeader("set-cookie");
  const entries = Array.isArray(previous) ? previous : previous ? [previous] : [];
  res.setHeader("set-cookie", [...entries, value]);
}

function csrfMatches(req, session) {
  const cookie = cookies(req.headers.cookie)["__Host-besa_csrf"];
  const header = req.headers["x-csrf-token"];
  if (typeof cookie !== "string" || typeof header !== "string" || cookie !== header) return false;
  let actual;
  try { actual = Buffer.from(hashAccountToken(header), "hex"); } catch { return false; }
  const expected = Buffer.from(session.csrfHash ?? "", "hex");
  return expected.length === 32 && timingSafeEqual(actual, expected);
}

function oidcStateMatches(url, header) {
  const states = url.searchParams.getAll("state");
  const cookieState = cookies(header)["__Host-besa_login_state"];
  if (states.length !== 1 || !cookieState ||
      !/^[A-Za-z0-9._~-]{32,512}$/.test(states[0]) ||
      !/^[A-Za-z0-9._~-]{32,512}$/.test(cookieState) || states[0].length !== cookieState.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(states[0]), Buffer.from(cookieState));
}

export function createAccountRoutes({ oidc, control, store, publicOrigin, billing, priceIds }) {
  const originUrl = new URL(publicOrigin);
  if (originUrl.protocol !== "https:" || originUrl.pathname !== "/" || originUrl.search || originUrl.hash) {
    throw new TypeError("public account origin must be an HTTPS origin");
  }
  const origin = originUrl.origin;

  return async function handleAccountRoute(req, res, { send, readBody }) {
    const url = new URL(req.url, origin);
    const path = url.pathname;
    if (req.method === "GET" && path === "/v1/account/login") {
      try {
        const login = await oidc.beginLogin();
        const state = new URL(login).searchParams.get("state");
        if (!state || !/^[A-Za-z0-9_-]{32,512}$/.test(state)) throw new Error("OIDC_STATE_INVALID");
        appendCookie(res, `__Host-besa_login_state=${state}; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax`);
        res.writeHead(302, { location: login.href, "cache-control": "no-store",
          "referrer-policy": "no-referrer" });
        res.end();
      } catch { send(res, 503, { reasonCode: "OIDC_UNAVAILABLE" }); }
      return true;
    }
    if (req.method === "GET" && path === "/v1/account/callback") {
      try {
        if (!oidcStateMatches(url, req.headers.cookie)) {
          throw new Error("OIDC_BROWSER_STATE_MISMATCH");
        }
        const result = await oidc.completeLogin(new URL(`${path}${url.search}`, origin).href);
        appendCookie(res, `__Host-besa_session=${result.sessionToken}; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax`);
        appendCookie(res, `__Host-besa_csrf=${result.csrfToken}; Path=/; Max-Age=28800; Secure; SameSite=Strict`);
        appendCookie(res, "__Host-besa_login_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
        res.writeHead(303, { location: `${origin}/v1/account/session`, "cache-control": "no-store",
          "referrer-policy": "no-referrer" });
        res.end();
      } catch {
        appendCookie(res, "__Host-besa_login_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
        send(res, 401, { reasonCode: "OIDC_LOGIN_REJECTED" });
      }
      return true;
    }
    if (path === "/v1/account/login" || path === "/v1/account/callback") {
      send(res, 405, { reasonCode: "METHOD_NOT_ALLOWED" }); return true;
    }

    const needsSession = path === "/v1/account/session" || path === "/v1/account/logout" ||
      path === "/v1/tenants" || /^\/v1\/tenants\/[^/]+\/(api-keys|trust-challenges|audit|trust-anchors|usage-consent|plan-change)(\/|$)/.test(path);
    if (!needsSession) return false;
    const cookie = cookies(req.headers.cookie)["__Host-besa_session"];
    const session = await oidc.resolveSession(cookie).catch(() => undefined);
    if (path === "/v1/account/session" && req.method === "GET") {
      if (!session) { send(res, 200, { authenticated: false, tenants: [] }); return true; }
      try {
        const tenants = await store.listOwnedTenants({ issuer: session.issuer, subject: session.subject });
        send(res, 200, { authenticated: true, subject: session.subject, issuer: session.issuer, tenants });
      } catch { send(res, 503, { reasonCode: "ACCOUNT_STORE_UNAVAILABLE" }); }
      return true;
    }
    if (!session) { send(res, 401, { reasonCode: "ACCOUNT_AUTHENTICATION_REQUIRED" }); return true; }
    const unsafe = ["POST", "PUT", "PATCH", "DELETE"].includes(req.method);
    if (unsafe && (req.headers.origin !== origin || !csrfMatches(req, session))) {
      send(res, 403, { reasonCode: "ACCOUNT_CSRF_REJECTED" }); return true;
    }
    const account = { issuer: session.issuer, subject: session.subject };
    if (unsafe && path !== "/v1/account/logout") {
      const authTime = Number(session.authTime);
      const age = Math.floor(Date.now() / 1000) - authTime;
      if (!Number.isSafeInteger(authTime) || age < -60 || age > 300) {
        send(res, 401, { reasonCode: "ACCOUNT_REAUTHENTICATION_REQUIRED",
          loginPath: "/v1/account/login" }); return true;
      }
    }

    if (path === "/v1/account/logout" && req.method === "POST") {
      try { await oidc.revokeSession(cookie); }
      catch {
        appendCookie(res, "__Host-besa_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
        appendCookie(res, "__Host-besa_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict");
        send(res, 503, { reasonCode: "ACCOUNT_SESSION_REVOCATION_UNAVAILABLE" });
        return true;
      }
      appendCookie(res, "__Host-besa_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
      appendCookie(res, "__Host-besa_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict");
      send(res, 200, { authenticated: false }); return true;
    }
    if (path === "/v1/tenants" && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!body || !hasOnlyKeys(body, ["name", "policy", "classificationPolicy", "audience", "executorId", "recorderPublicKeyId"]) ||
          !["name", "policy", "audience"].every((key) => Object.hasOwn(body, key))) {
        send(res, 400, { reasonCode: "TENANT_REQUEST_INVALID" }); return true;
      }
      try {
        const tenant = await control.createTenant(account, body);
        send(res, tenant ? 201 : 429, tenant ? { tenant } : { reasonCode: "TENANT_LIMIT_REACHED" });
      } catch (error) {
        send(res, 400, { reasonCode: typeof error?.message === "string" && /^[A-Z_]{1,64}$/.test(error.message)
          ? error.message : "TENANT_REQUEST_INVALID" });
      }
      return true;
    }

    let match = /^\/v1\/tenants\/([^/]+)\/usage-consent$/.exec(path);
    const planMatch = /^\/v1\/tenants\/([^/]+)\/plan-change$/.exec(path);
    if (planMatch && req.method === "GET") {
      const keys = ["subscriptionId", "itemId", "fromPrice", "plan"];
      if (keys.some(key => url.searchParams.getAll(key).length !== 1) ||
          [...url.searchParams.keys()].some(key => !keys.includes(key))) {
        send(res, 400, { reasonCode: "PLAN_CHANGE_INVALID" }); return true;
      }
      const offer = planOffer(planMatch[1], Object.fromEntries(url.searchParams), priceIds);
      send(res, offer ? 200 : 400, offer ?? { reasonCode: "PLAN_CHANGE_INVALID" }); return true;
    }
    if (planMatch && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!billing || !body || Object.keys(body).sort().join(",") !== "fromPrice,itemId,offerDigest,plan,requestKey,subscriptionId" ||
          !Object.hasOwn(priceIds ?? {}, body.plan)) {
        send(res, 400, { reasonCode: "PLAN_CHANGE_INVALID" }); return true;
      }
      const offer = planOffer(planMatch[1], body, priceIds);
      if (!offer || body.offerDigest !== offer.offerDigest) { send(res, 409, { reasonCode: "PLAN_OFFER_CHANGED" }); return true; }
      const result = await billing.changePlan({ tenantId: planMatch[1], ...account, requestKey: body.requestKey,
        subscriptionId: body.subscriptionId, itemId: body.itemId, fromPrice: body.fromPrice,
        toPrice: offer.toPrice, offerDigest: offer.offerDigest });
      send(res, result.status, { reasonCode: result.reasonCode }); return true;
    }
    if (match && ["GET", "POST", "DELETE"].includes(req.method)) {
      let expectedDigest;
      if (req.method === "POST") {
        let body;
        try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
        if (!body || Object.keys(body).length !== 1 || !/^[a-f0-9]{64}$/.test(body.offerDigest ?? "")) {
          send(res, 400, { reasonCode: "USAGE_CONSENT_INVALID" }); return true;
        }
        expectedDigest = body.offerDigest;
      }
      try {
        const input = { tenantId: match[1], ...account };
        const result = req.method === "GET" ? await store.getUsageConsentOffer(input)
          : await store.usageConsent({ ...input, expectedDigest, revoke: req.method === "DELETE" });
        send(res, !result ? 404 : result.conflict ? 409 : 200,
          !result ? { reasonCode: "TENANT_NOT_FOUND" } : result.conflict ? { reasonCode: "USAGE_OFFER_CHANGED" } : result);
      } catch { send(res, 503, { reasonCode: "USAGE_CONSENT_UNAVAILABLE" }); }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/api-keys$/.exec(path);
    if (match && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!body || Object.keys(body).length) { send(res, 400, { reasonCode: "API_KEY_REQUEST_INVALID" }); return true; }
      try {
        const result = await control.issueApiKey(account, match[1]);
        send(res, result ? 201 : 404, result ? { keyId: result.keyId, secret: result.secret } : { reasonCode: "TENANT_NOT_FOUND" });
      } catch { send(res, 503, { reasonCode: "API_KEY_ISSUANCE_FAILED" }); }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/api-keys\/([^/]+)$/.exec(path);
    if (match && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!body || Object.keys(body).length) { send(res, 400, { reasonCode: "API_KEY_REQUEST_INVALID" }); return true; }
      try {
        const result = await control.rotateApiKey(account, match[1], match[2]);
        send(res, result ? 201 : 404, result ? { keyId: result.keyId, secret: result.secret } : { reasonCode: "API_KEY_NOT_FOUND" });
      } catch { send(res, 503, { reasonCode: "API_KEY_ROTATION_FAILED" }); }
      return true;
    }
    if (match && req.method === "DELETE") {
      try {
        const revoked = await control.revokeApiKey(account, match[1], match[2]);
        send(res, revoked ? 200 : 404, revoked ? { revoked: true } : { reasonCode: "API_KEY_NOT_FOUND" });
      } catch { send(res, 503, { reasonCode: "API_KEY_REVOCATION_FAILED" }); }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/trust-challenges$/.exec(path);
    if (match && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!body || Object.keys(body).length !== 2 || !Object.hasOwn(body, "purpose") ||
          !Object.hasOwn(body, "publicKey")) { send(res, 400, { reasonCode: "TRUST_ENROLLMENT_REQUEST_INVALID" }); return true; }
      try {
        const challenge = await control.createTrustChallenge(account, match[1], body);
        send(res, challenge ? 201 : 404, challenge ? { ...challenge, signatureRequired: true }
          : { reasonCode: "TENANT_NOT_FOUND" });
      } catch (error) {
        send(res, 400, { reasonCode: typeof error?.message === "string" && /^[A-Z_]{1,64}$/.test(error.message)
          ? error.message : "TRUST_ENROLLMENT_REQUEST_INVALID" });
      }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/trust-challenges\/([^/]+)\/confirm$/.exec(path);
    if (match && req.method === "POST") {
      let body;
      try { body = objectBody(await readBody(req)); } catch { send(res, 400, { reasonCode: "JSON_INVALID" }); return true; }
      if (!body || Object.keys(body).length !== 1 || typeof body.signature !== "string") {
        send(res, 400, { reasonCode: "TRUST_PROOF_INVALID" }); return true;
      }
      try {
        const enrolled = await control.confirmTrustChallenge(account, match[1], match[2], body.signature);
        send(res, enrolled ? 200 : 403, enrolled ? { enrolled: true }
          : { reasonCode: "TRUST_PROOF_REJECTED" });
      } catch { send(res, 503, { reasonCode: "TRUST_ENROLLMENT_UNAVAILABLE" }); }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/trust-anchors\/([^/]+)\/([^/]+)$/.exec(path);
    if (match && req.method === "DELETE") {
      try {
        const revoked = await control.revokeTrustAnchor(account, match[1], match[2], match[3]);
        send(res, revoked ? 200 : 404, revoked ? { revoked: true } : { reasonCode: "TRUST_ANCHOR_NOT_FOUND" });
      } catch { send(res, 503, { reasonCode: "TRUST_ANCHOR_REVOCATION_FAILED" }); }
      return true;
    }
    match = /^\/v1\/tenants\/([^/]+)\/audit$/.exec(path);
    if (match && req.method === "GET") {
      const limit = Number(url.searchParams.get("limit") ?? 100);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
        send(res, 400, { reasonCode: "AUDIT_LIMIT_INVALID" }); return true;
      }
      try {
        const events = await store.listTenantControlAudit({ tenantId: match[1], ...account, limit });
        send(res, 200, { events });
      } catch { send(res, 503, { reasonCode: "AUDIT_STORE_UNAVAILABLE" }); }
      return true;
    }
    send(res, 404, { reasonCode: "ACCOUNT_ROUTE_NOT_FOUND" });
    return true;
  };
}
