import assert from "node:assert/strict";
import test from "node:test";
import { admitSourceRequest, createClientAddressResolver, sourceRateLimitHash } from "../src/source-admission.mjs";

const request = (remoteAddress, forwarded) => ({ socket: { remoteAddress },
  headers: { "x-forwarded-for": forwarded }, resume() {} });

test("source bucket identity is stable and isolated by address and database key", () => {
  const hash = sourceRateLimitHash("test-database", "127.0.0.1");
  assert.match(hash, /^[a-f0-9]{64}$/);
  assert.equal(hash, sourceRateLimitHash("test-database", "127.0.0.1"));
  assert.notEqual(hash, sourceRateLimitHash("test-database", "127.0.0.2"));
  assert.notEqual(hash, sourceRateLimitHash("other-database", "127.0.0.1"));
});

test("forwarded addresses are trusted only behind explicitly configured proxies", () => {
  const resolve = createClientAddressResolver(["10.0.0.1", "10.0.0.2"]);
  assert.equal(resolve(request("::ffff:192.0.2.1", "203.0.113.1")), "192.0.2.1");
  assert.equal(resolve(request("10.0.0.1", "203.0.113.9, 192.0.2.1, 10.0.0.2")), "192.0.2.1");
  assert.throws(() => resolve(request("10.0.0.1", "invalid")));
  assert.throws(() => resolve(request("10.0.0.1", undefined)));
  assert.throws(() => createClientAddressResolver(["not-an-ip"]));
});

test("source admission fails closed on unavailable or invalid shared state", async () => {
  for (const [consumeSourceRateLimit, status] of [[async () => false, 429], [async () => undefined, 429],
    [async () => { throw new Error("unavailable"); }, 503]]) {
    let response;
    assert.equal(await admitSourceRequest(request("192.0.2.1"), { resolveClientAddress: createClientAddressResolver(),
      consumeSourceRateLimit, send: code => { response = code; } }), false);
    assert.equal(response, status);
  }
});

test("equivalent IPv6 and mapped IPv4 addresses share one rate-limit identity", () => {
  const resolve = createClientAddressResolver(["2001:db8::1"]);
  assert.equal(resolve(request("2001:0db8:0:0:0:0:0:1", "2001:0db8:0:0::2")), "2001:db8::2");
  assert.equal(resolve(request("2001:db8::2")), "2001:db8::2");
  assert.equal(resolve(request("::ffff:c000:201")), "192.0.2.1");
  assert.throws(() => createClientAddressResolver(["2001:db8::1", "2001:0db8::1"]));
  assert.throws(() => resolve(request("fe80::1%eth0")));
});
