import assert from "node:assert/strict";
import test from "node:test";
import { createClientAddressResolver } from "../src/client-address.mjs";

test("client address resolver ignores forwarded headers from untrusted peers", () => {
  const resolve = createClientAddressResolver(["10.0.0.2"]);
  assert.equal(resolve({ socket: { remoteAddress: "198.51.100.8" },
    headers: { "x-forwarded-for": "203.0.113.7" } }), "198.51.100.8");
});

test("client address resolver walks only an explicitly trusted proxy chain", () => {
  const resolve = createClientAddressResolver(["10.0.0.1", "10.0.0.2"]);
  assert.equal(resolve({ socket: { remoteAddress: "10.0.0.2" },
    headers: { "x-forwarded-for": "203.0.113.7, 10.0.0.1" } }), "203.0.113.7");
});

test("client address resolver fails closed on malformed or unbounded trusted chains", () => {
  const resolve = createClientAddressResolver(["10.0.0.2"]);
  for (const forwarded of [undefined, "203.0.113.1, invalid", Array(18).fill("203.0.113.1").join(", ")]) {
    assert.throws(() => resolve({ socket: { remoteAddress: "10.0.0.2" },
      headers: { "x-forwarded-for": forwarded } }), /trusted proxy/u);
  }
  assert.throws(() => createClientAddressResolver(["10.0.0.2/32"]), /literal IP/u);
});

test("client address resolver normalizes IPv4-mapped peer addresses", () => {
  const resolve = createClientAddressResolver([]);
  assert.equal(resolve({ socket: { remoteAddress: "::ffff:198.51.100.8" }, headers: {} }), "198.51.100.8");
});
