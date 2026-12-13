import { isIP } from "node:net";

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
  const managedPaymentsSetting = env.STRIPE_MANAGED_PAYMENTS_ENABLED;
  if (managedPaymentsSetting !== undefined && !["0", "1"].includes(managedPaymentsSetting)) {
    throw new TypeError("STRIPE_MANAGED_PAYMENTS_ENABLED must be 0 or 1");
  }
  const managedPayments = managedPaymentsSetting === "1";
  if (configured(meterWebhookSecret) && !configured(env.STRIPE_SECRET_KEY)) {
    throw new TypeError("meter webhook requires the complete Stripe sandbox configuration");
  }
  const billingConfigured = billingSettings.every(configured);
  const tenantsPath = env.BESA_TENANTS_PATH;
  const port = Number(env.PORT ?? 8788);
  const databaseUrl = env.DATABASE_URL;
  const benchmarkMode = env.BESA_BENCHMARK_MODE === "1";
  const benchmarkPoolMax = Number(env.BESA_BENCHMARK_POOL_MAX ?? 10);
  const apiKeyTtlSeconds = Number(env.BESA_API_KEY_TTL_SECONDS ?? 7_776_000);
  const trustedProxyAddresses = env.BESA_TRUSTED_PROXY_ADDRESSES === undefined || env.BESA_TRUSTED_PROXY_ADDRESSES === ""
    ? [] : env.BESA_TRUSTED_PROXY_ADDRESSES.split(",").map((address) => address.trim());
  if ((configured(env.BESA_BENCHMARK_MODE) && !benchmarkMode) ||
      (benchmarkMode && env.NODE_ENV !== "test") ||
      (benchmarkMode && (!configured(tenantsPath) || accountMode || !localBenchmarkDatabase(databaseUrl) ||
        !Number.isSafeInteger(benchmarkPoolMax) || benchmarkPoolMax < 1 || benchmarkPoolMax > 64)) ||
      !Number.isSafeInteger(port) || (benchmarkMode ? port !== 0 : port < 1) || port > 65_535 || !configured(databaseUrl) ||
      (!configured(tenantsPath) && !accountMode) || (configured(tenantsPath) && accountMode) ||
      (!accountMode && !billingConfigured) || (billingSettings.some(configured) && !billingConfigured) ||
      (managedPayments && !billingConfigured)) {
    throw new TypeError("configure BESA_TENANTS_PATH or complete OIDC account mode, DATABASE_URL, and either no Stripe settings or a complete sandbox configuration");
  }
  if (trustedProxyAddresses.length > 64 || trustedProxyAddresses.some((address) => isIP(address) === 0) ||
      new Set(trustedProxyAddresses).size !== trustedProxyAddresses.length) {
    throw new TypeError("BESA_TRUSTED_PROXY_ADDRESSES must contain up to 64 unique literal IP addresses");
  }
  if (!Number.isSafeInteger(apiKeyTtlSeconds) || apiKeyTtlSeconds < 300 || apiKeyTtlSeconds > 31_536_000) {
    throw new TypeError("BESA_API_KEY_TTL_SECONDS must be an integer from 300 through 31536000");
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

  return Object.freeze({ port, tenantsPath, accountMode, databaseUrl, apiKeyTtlSeconds, oidc: Object.freeze(oidc),
    billingConfigured, billingOrigin, managedPayments, trustedProxyAddresses: Object.freeze(trustedProxyAddresses),
    meterWebhookConfigured: configured(meterWebhookSecret),
    meterWebhookSecret, benchmarkMode, benchmarkPoolMax,
    priceIds: Object.freeze({ production: env.STRIPE_PRICE_PRODUCTION,
      business: env.STRIPE_PRICE_BUSINESS, infrastructure: env.STRIPE_PRICE_INFRASTRUCTURE }) });
}
