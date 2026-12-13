import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import test from "node:test";
import { isStripeSandboxKey, sanitizedStripeFailure, safeStripeProviderDetails, resolveQualificationOutcome, cleanupStaleQualificationCustomers, verifyPinnedSandboxObjects,
  stopChild, waitForReady, STRIPE_QUALIFICATION_FIXTURES } from "../scripts/stripe-sandbox-e2e.mjs";

test("sandbox harness accepts only secret and restricted test-key prefixes", () => {
  assert.equal(isStripeSandboxKey("sk_test_reference_only_12345678"), true);
  assert.equal(isStripeSandboxKey("rk_test_reference_only_12345678"), true);
  for (const key of ["sk_live_reference_only_12345678", "rk_live_reference_only_12345678", "pk_test_public_only",
    "sk_test_short", "sk_test_reference only 12345678", undefined]) {
    assert.equal(isStripeSandboxKey(key), false);
  }
});

test("sandbox failure preserves the exact failed step when cleanup also fails", () => {
  const original = Object.assign(new Error("internal detail must not be emitted"), {
    qualificationCode: "SUBSCRIPTION_WEBHOOK_NOT_APPLIED",
  });
  const outcome = resolveQualificationOutcome({ error: original, completed: false, cleanupOk: false });
  assert.equal(outcome.error, original);
  assert.equal(outcome.error.qualificationCode, "SUBSCRIPTION_WEBHOOK_NOT_APPLIED");
  assert.equal(outcome.error.cleanupOk, false);
  assert.doesNotMatch(JSON.stringify({ reasonCode: outcome.error.qualificationCode }), /internal detail/u);
});

test("sandbox cleanup failure is reported when qualification itself succeeded", () => {
  const outcome = resolveQualificationOutcome({ completed: true, cleanupOk: false, result: { status: "PASS" } });
  assert.equal(outcome.error.qualificationCode, "STRIPE_SANDBOX_CLEANUP_INCOMPLETE");
  assert.equal(outcome.error.cleanupOk, false);
});

test("Stripe API diagnostics classify auth, permission and transient failures without messages", () => {
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 401, message: "secret-bearing provider text" }),
    { reasonCode: "STRIPE_API_KEY_REJECTED", httpStatus: 401 });
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 403 }),
    { reasonCode: "STRIPE_SANDBOX_PERMISSION_DENIED", httpStatus: 403 });
  assert.deepEqual(sanitizedStripeFailure({ statusCode: 429 }),
    { reasonCode: "STRIPE_API_RATE_LIMITED", httpStatus: 429 });
});

test("sandbox distinguishes BESA 503 from allowlisted Stripe upstream diagnostics", () => {
  assert.deepEqual(safeStripeProviderDetails({ name: "stripe", category: "permission", httpStatus: 403,
    requestId: "req_ABC123", networkFailure: "tls_hostname_mismatch", message: "do not emit" }), {
    name: "stripe", category: "permission", httpStatus: 403, requestId: "req_ABC123",
    networkFailure: "tls_hostname_mismatch",
  });
  assert.deepEqual(safeStripeProviderDetails({ name: "stripe", category: "permission", httpStatus: 403,
    requestId: "sk_test_private", authorization: "Bearer private" }), {
    name: "stripe", category: "permission", httpStatus: 403,
  });
  assert.equal(safeStripeProviderDetails({ name: "other", message: "private" }), undefined);
});

test("sandbox harness requires the exact known account and test-mode fixture bindings", () => {
  const fixtures = {
    account: { id: STRIPE_QUALIFICATION_FIXTURES.accountId },
    product: { id: STRIPE_QUALIFICATION_FIXTURES.productId, livemode: false,
      metadata: { purpose: "sandbox_qualification" } },
    meter: { id: STRIPE_QUALIFICATION_FIXTURES.meterId,
      event_name: STRIPE_QUALIFICATION_FIXTURES.meterEventName, livemode: false },
    meteredPrice: { id: STRIPE_QUALIFICATION_FIXTURES.meteredPriceId,
      product: STRIPE_QUALIFICATION_FIXTURES.productId, livemode: false, currency: "eur",
      recurring: { meter: STRIPE_QUALIFICATION_FIXTURES.meterId } },
  };
  assert.equal(verifyPinnedSandboxObjects(fixtures), true);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    product: { ...fixtures.product, livemode: true } }), false);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    account: { id: "acct_wrong_test_account" } }), false);
  assert.equal(verifyPinnedSandboxObjects({ ...fixtures,
    meteredPrice: { ...fixtures.meteredPrice, recurring: { meter: "mtr_wrong" } } }), false);
});

test("sandbox failure output never contains provider message or request credentials", () => {
  const error = Object.assign(new Error("request used sk_test_do_not_print"), {
    type: "StripePermissionError", code: "sk_test_code_must_not_escape_12345678", statusCode: 403,
    headers: { authorization: "Bearer rk_test_do_not_print" },
  });
  const safe = JSON.stringify(sanitizedStripeFailure(error));
  assert.match(safe, /STRIPE_SANDBOX_PERMISSION_DENIED/u);
  assert.match(safe, /httpStatus/u);
  assert.doesNotMatch(safe, /providerErrorCode|providerErrorType/u);
  assert.doesNotMatch(safe, /do_not_print|Bearer|request used/u);
  assert.doesNotMatch(safe, /sk_test_code_must_not_escape/u);
});

test("stale cleanup removes only aged harness-owned sandbox customers", async () => {
  const oldRunId = "12345678-1234-4234-9234-123456789abc";
  const oldCustomer = { id: "cus_test_harness_only", name: "BESA sandbox qualification (not a customer)",
    livemode: false, created: Math.floor(Date.now() / 1000) - 7200,
    metadata: { besa_sandbox_qualification: oldRunId, not_for_sale: "true" } };
  const lookalike = { ...oldCustomer, id: "cus_not_harness_owned", metadata: { ...oldCustomer.metadata, not_for_sale: "false" } };
  const deleted = [];
  const stripe = {
    customers: {
      async list() { return { data: [oldCustomer, lookalike], has_more: false }; },
      async del(id) { deleted.push(id); return { id, deleted: true }; },
    },
    subscriptions: { async list() { return { data: [] }; } },
    checkout: { sessions: { async list() { return { data: [] }; } } },
  };
  const result = await cleanupStaleQualificationCustomers(stripe);
  assert.deepEqual(result, { inspected: 2, deleted: 1 });
  assert.deepEqual(deleted, [oldCustomer.id]);
});

test("sandbox cleanup waits until a credential-bearing child process has exited", async () => {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  await new Promise((resolve, reject) => {
    child.once("spawn", resolve);
    child.once("error", reject);
  });
  assert.equal(await stopChild(child), true);
  assert.ok(child.exitCode !== null || child.signalCode !== null);
});

test("Stripe CLI webhook readiness is detected on stderr without forwarding the signing secret", async () => {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  const ready = waitForReady(child, (line) => /webhook signing secret is (whsec_[A-Za-z0-9_]+)/u.exec(line)?.[1],
    1_000, "STRIPE_WEBHOOK_LISTENER_NOT_READY");
  child.stderr.write("Ready! Your webhook signing secret is whsec_redaction_test_12345\n");
  assert.equal(await ready, "whsec_redaction_test_12345");
  assert.equal(child.stdout.listenerCount("data"), 0);
  assert.equal(child.stderr.listenerCount("data"), 0);
  child.stdout.destroy();
  child.stderr.destroy();
});
