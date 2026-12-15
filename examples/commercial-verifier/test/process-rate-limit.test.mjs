import assert from "node:assert/strict";
import { test } from "node:test";
import { createProcessRateLimiter } from "../src/process-rate-limit.mjs";

test("the request cap is fixed independently of benchmark configuration", () => {
  let now = 0;
  const allow = createProcessRateLimiter({ clock: () => now, benchmarkMode: true });
  for (let request = 0; request < 120; request++) assert.equal(allow("loopback"), true);
  assert.equal(allow("loopback"), false);
  assert.equal(allow("another-client"), true);
  now = 60_000;
  assert.equal(allow("loopback"), true);
});

test("process rate limiter rejects invalid keys and invalid configuration", () => {
  const allow = createProcessRateLimiter();
  assert.equal(allow(123), false);
  assert.equal(allow(""), false);
  assert.throws(() => createProcessRateLimiter({ limit: 0 }), /valid process rate-limit settings/);
});

test("client-key churn cannot evict active windows to reset another client's limit", () => {
  let now = 0;
  const allow = createProcessRateLimiter({ limit: 1, windowMs: 1_000, maxKeys: 2, clock: () => now });
  assert.equal(allow("client-a"), true);
  assert.equal(allow("client-b"), true);
  assert.equal(allow("client-c"), false);
  assert.equal(allow("client-a"), false);

  now = 1_000;
  assert.equal(allow("client-c"), true);
  assert.equal(allow("client-d"), true);
  assert.equal(allow("client-a"), false);
});

test("expired windows are pruned before rejecting a new key at capacity", () => {
  let now = 0;
  const allow = createProcessRateLimiter({ limit: 1, windowMs: 100, maxKeys: 1, clock: () => now });
  assert.equal(allow("client-a"), true);
  now = 99;
  assert.equal(allow("client-b"), false);
  now = 100;
  assert.equal(allow("client-b"), true);
});
