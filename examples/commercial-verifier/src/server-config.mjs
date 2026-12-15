import { stripeBillingMode } from "./stripe-billing.mjs";

function configured(value) {
  return typeof value === "string" && value.length > 0;
}

function localBenchmarkDatabase(value) {
  try {
    const url = new URL(value);
    return ["postgres:", "postgresql:"].includes(url.protocol) && url.hostname === "127.0.0.1" &&
      url.pathname === "/besa_benchmark" && !url.search && !url.hash;
  } catch { return false; }
}

function httpsOrigin(value, label) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.pathname !== "/" || url.search || url.hash ||
      url.username || url.password) throw new TypeError(`${label} must be an HTTPS origin`);
  return url;
}

export function verifiedDatabaseUrl(value) {
  try {
    const url = new URL(value);
    return ["postgres:", "postgresql:"].includes(url.protocol) && !!url.hostname &&
      !url.hash && [...url.searchParams.keys()].every(key => ["sslmode", "sslrootcert"].includes(key)) &&
      url.searchParams.getAll("sslmode").length === 1 &&
      url.searchParams.get("sslmode") === "verify-full" && url.searchParams.getAll("sslrootcert").length <= 1;
  } catch { return false; }
}

export function loadCommercialVerifierConfig(env = process.env) {
  const oidc = {
    issuer: env.BESA_OIDC_ISSUER,
    clientId: env.BESA_OIDC_CLIENT_ID,
    clientSecret: env.BESA_OIDC_CLIENT_SECRET,
    redirectUri: env.BESA_OIDC_REDIRECT_URI,
    publicOrigin: env.BESA_PUBLIC_ORIGIN,
  };
  const oidcValues = Object.values(oidc);
  const accountMode = oidcValues.every(configured);
  if (oidcValues.some(configured) && !accountMode) throw new TypeError("all OIDC account settings are required together");

  const billingSettings = [env.STRIPE_SECRET_KEY, env.STRIPE_WEBHOOK_SECRET, env.BESA_BILLING_RETURN_ORIGIN];
  const meterWebhookSecret = env.STRIPE_METER_WEBHOOK_SECRET;
  if (configured(meterWebhookSecret) && !configured(env.STRIPE_SECRET_KEY)) {
    throw new TypeError("meter webhook requires the complete Stripe sandbox configuration");
  }
  const billingConfigured = billingSettings.every(configured);
  const billingMode = env.BESA_STRIPE_MODE ?? "test";
  const liveBillingAuthorized = env.BESA_LIVE_BILLING_AUTHORIZED === "1";
  if (!["test", "live"].includes(billingMode) ||
      (billingMode === "live" && (!billingConfigured || !liveBillingAuthorized)) ||
      (billingConfigured && stripeBillingMode(env.STRIPE_SECRET_KEY, {
        mode: billingMode, liveAuthorized: liveBillingAuthorized,
      }) !== billingMode)) throw new TypeError("invalid Stripe billing configuration");
  const tenantsPath = env.BESA_TENANTS_PATH;
  const port = Number(env.PORT ?? 8788);
  const databaseUrl = env.DATABASE_URL;
  if (env.BESA_RENDER_MODE === "1" && !verifiedDatabaseUrl(databaseUrl)) {
    throw new TypeError("Render database connection requires sslmode=verify-full");
  }
  const benchmarkMode = env.BESA_BENCHMARK_MODE === "1";
  const benchmarkPoolMax = Number(env.BESA_BENCHMARK_POOL_MAX ?? 10);
  if ((configured(env.BESA_BENCHMARK_MODE) && !benchmarkMode) ||
      (benchmarkMode && env.NODE_ENV !== "test") ||
      (benchmarkMode && (!configured(tenantsPath) || accountMode || !localBenchmarkDatabase(databaseUrl) ||
        !Number.isSafeInteger(benchmarkPoolMax) || benchmarkPoolMax < 1 || benchmarkPoolMax > 64)) ||
      !Number.isSafeInteger(port) || (benchmarkMode ? port !== 0 : port < 1) || port > 65_535 || !configured(databaseUrl) ||
      (!configured(tenantsPath) && !accountMode) || (configured(tenantsPath) && accountMode) ||
      (!accountMode && !billingConfigured) || (billingSettings.some(configured) && !billingConfigured)) {
    throw new TypeError("configure BESA_TENANTS_PATH or complete OIDC account mode, DATABASE_URL, and either no Stripe settings or a complete sandbox configuration");
  }

  let billingOrigin;
  if (billingConfigured) billingOrigin = httpsOrigin(env.BESA_BILLING_RETURN_ORIGIN, "BESA_BILLING_RETURN_ORIGIN");
  if (accountMode) {
    const publicOrigin = httpsOrigin(oidc.publicOrigin, "BESA_PUBLIC_ORIGIN");
    const redirect = new URL(oidc.redirectUri);
    if (redirect.protocol !== "https:" || redirect.origin !== publicOrigin.origin ||
        redirect.pathname !== "/v1/account/callback" || redirect.search || redirect.hash ||
        redirect.username || redirect.password) {
      throw new TypeError("OIDC redirect URI must be the fixed same-origin HTTPS account callback");
    }
  }

  return Object.freeze({ port, tenantsPath, accountMode, databaseUrl, oidc: Object.freeze(oidc),
    billingConfigured, billingOrigin, billingMode, liveBillingAuthorized, meterWebhookConfigured: configured(meterWebhookSecret),
    meterWebhookSecret, benchmarkMode, benchmarkPoolMax,
    priceIds: Object.freeze({ production: env.STRIPE_PRICE_PRODUCTION,
      business: env.STRIPE_PRICE_BUSINESS, infrastructure: env.STRIPE_PRICE_INFRASTRUCTURE }) });
}
