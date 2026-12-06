import assert from "node:assert/strict";
import { test } from "node:test";
import { loadCommercialVerifierConfig } from "../src/server-config.mjs";

const account = {
  DATABASE_URL: "postgres://localhost/besa",
  BESA_OIDC_ISSUER: "https://identity.example.test/",
  BESA_OIDC_CLIENT_ID: "client",
  BESA_OIDC_CLIENT_SECRET: "synthetic-client-secret",
  BESA_OIDC_REDIRECT_URI: "https://verifier.example.test/v1/account/callback",
  BESA_PUBLIC_ORIGIN: "https://verifier.example.test",
};

test("OIDC account mode starts without billing credentials and leaves billing disabled", () => {
  const config = loadCommercialVerifierConfig(account);
  assert.equal(config.accountMode, true);
  assert.equal(config.billingConfigured, false);
  assert.equal(config.billingOrigin, undefined);
});

test("billing requires a complete sandbox credential and callback configuration", () => {
  assert.throws(() => loadCommercialVerifierConfig({ ...account, STRIPE_SECRET_KEY: "sk_test_only" }),
    /either no Stripe settings or a complete sandbox configuration/);
  const config = loadCommercialVerifierConfig({ ...account, STRIPE_SECRET_KEY: "sk_test_synthetic",
    STRIPE_WEBHOOK_SECRET: "whsec_synthetic", BESA_BILLING_RETURN_ORIGIN: "https://billing.example.test" });
  assert.equal(config.billingConfigured, true);
  assert.equal(config.billingOrigin.origin, "https://billing.example.test");
});

test("legacy operator mode still requires complete Stripe sandbox settings", () => {
  assert.throws(() => loadCommercialVerifierConfig({ DATABASE_URL: account.DATABASE_URL,
    BESA_TENANTS_PATH: "tenants.json" }), /DATABASE_URL, and either no Stripe settings/);
});

test("partial OIDC configuration and callback substitution fail during startup validation", () => {
  assert.throws(() => loadCommercialVerifierConfig({ ...account, BESA_OIDC_CLIENT_SECRET: "" }),
    /all OIDC account settings are required together/);
  assert.throws(() => loadCommercialVerifierConfig({ ...account,
    BESA_OIDC_REDIRECT_URI: "https://attacker.example/v1/account/callback" }), /same-origin HTTPS/);
  assert.throws(() => loadCommercialVerifierConfig({ ...account,
    BESA_PUBLIC_ORIGIN: "http://verifier.example.test" }), /HTTPS origin/);
});
