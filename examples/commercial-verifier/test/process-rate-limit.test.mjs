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
