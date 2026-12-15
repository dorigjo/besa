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

test("Render requires unambiguous certificate-verified PostgreSQL transport", () => {
  const env = { ...account, BESA_RENDER_MODE: "1" };
  for (const DATABASE_URL of ["postgres://db/besa", "postgres://db/besa?sslmode=require",
    "postgres://db/besa?sslmode=verify-full&sslmode=disable",
    "postgres://db/besa?sslmode=verify-full&uselibpqcompat=true"]) {
    assert.throws(() => loadCommercialVerifierConfig({ ...env, DATABASE_URL }), /sslmode=verify-full/);
  }
  assert.equal(loadCommercialVerifierConfig({ ...env,
    DATABASE_URL: "postgres://db/besa?sslmode=verify-full" }).accountMode, true);
});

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

test("thin meter-event webhook secret requires complete sandbox billing settings", () => {
  assert.throws(() => loadCommercialVerifierConfig({
    DATABASE_URL: "postgres://localhost/besa", BESA_TENANTS_PATH: "tenants.json",
    PORT: "8788", STRIPE_METER_WEBHOOK_SECRET: "whsec_meter_test",
  }), /meter webhook requires the complete Stripe sandbox configuration/);
});

test("legacy operator mode still requires complete Stripe sandbox settings", () => {
  assert.throws(() => loadCommercialVerifierConfig({ DATABASE_URL: account.DATABASE_URL,
    BESA_TENANTS_PATH: "tenants.json" }), /DATABASE_URL, and either no Stripe settings/);
});

test("ephemeral listener ports are restricted to explicit static-tenant benchmark mode", () => {
  const benchmark = {
    NODE_ENV: "test",
    PORT: "0", BESA_BENCHMARK_MODE: "1", DATABASE_URL: "postgres://besa:test@127.0.0.1:54321/besa_benchmark",
    BESA_TENANTS_PATH: "tenants.json", STRIPE_SECRET_KEY: "sk_test_synthetic_only",
    STRIPE_WEBHOOK_SECRET: "whsec_test_only", BESA_BILLING_RETURN_ORIGIN: "https://billing.example.test",
  };
  assert.equal(loadCommercialVerifierConfig(benchmark).benchmarkMode, true);
  assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, NODE_ENV: "production" }), /configure/);
  const { NODE_ENV: _ignored, ...benchmarkWithoutNodeEnv } = benchmark;
  assert.throws(() => loadCommercialVerifierConfig(benchmarkWithoutNodeEnv), /configure/);
  assert.equal(loadCommercialVerifierConfig(benchmark).benchmarkPoolMax, 10);
  assert.equal(loadCommercialVerifierConfig({ ...benchmark, BESA_BENCHMARK_POOL_MAX: "20" }).benchmarkPoolMax, 20);
  for (const BESA_BENCHMARK_POOL_MAX of ["0", "65", "1.5", "invalid"]) {
    assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, BESA_BENCHMARK_POOL_MAX }), /configure/);
  }
  assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, BESA_BENCHMARK_MODE: "" }), /configure/);
  assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, BESA_BENCHMARK_MODE: "true" }), /configure/);
  assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, PORT: "8788" }), /configure/);
  for (const DATABASE_URL of ["postgres://besa:test@localhost:54321/besa_benchmark",
    "postgres://besa:test@db.example/besa_benchmark", "postgres://besa:test@127.0.0.1:54321/besa",
    "postgres://besa:test@127.0.0.1:54321/besa_benchmark?sslmode=require"]) {
    assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, DATABASE_URL }), /configure/);
  }
  assert.throws(() => loadCommercialVerifierConfig({ ...benchmark, BESA_OIDC_ISSUER: account.BESA_OIDC_ISSUER,
    BESA_OIDC_CLIENT_ID: account.BESA_OIDC_CLIENT_ID, BESA_OIDC_CLIENT_SECRET: account.BESA_OIDC_CLIENT_SECRET,
    BESA_OIDC_REDIRECT_URI: account.BESA_OIDC_REDIRECT_URI, BESA_PUBLIC_ORIGIN: account.BESA_PUBLIC_ORIGIN }), /configure/);
});

test("partial OIDC configuration and callback substitution fail during startup validation", () => {
  assert.throws(() => loadCommercialVerifierConfig({ ...account, BESA_OIDC_CLIENT_SECRET: "" }),
    /all OIDC account settings are required together/);
  assert.throws(() => loadCommercialVerifierConfig({ ...account,
    BESA_OIDC_REDIRECT_URI: "https://attacker.example/v1/account/callback" }), /same-origin HTTPS/);
  assert.throws(() => loadCommercialVerifierConfig({ ...account,
    BESA_PUBLIC_ORIGIN: "http://verifier.example.test" }), /HTTPS origin/);
});
