import assert from "node:assert/strict";
import { test } from "node:test";
import { admitSourceRequest } from "../src/source-admission.mjs";

function request(contentType) {
  let resumed = false;
  return { headers: { "content-type": contentType }, resume() { resumed = true; }, resumed: () => resumed };
}

test("source bucket is charged before unsupported content type is rejected", async () => {
  let claims = 0;
  const responses = [];
  const options = { resolveClientAddress: () => "192.0.2.1",
    consumeSourceRateLimit: async () => ++claims <= 1,
    send: (status, body) => responses.push({ status, body }), requireJson: true };
  const first = request("text/plain");
  assert.equal(await admitSourceRequest(first, options), false);
  assert.equal(first.resumed(), true);
  assert.deepEqual(responses[0], { status: 415, body: { valid: false, reasonCode: "CONTENT_TYPE_UNSUPPORTED" } });
  const second = request("text/plain");
  assert.equal(await admitSourceRequest(second, options), false);
  assert.equal(second.resumed(), true);
  assert.deepEqual(responses[1], { status: 429, body: { valid: false, reasonCode: "RATE_LIMITED" } });
  assert.equal(claims, 2);
});

test("source admission fails closed on invalid addresses and unavailable shared state", async () => {
  const responses = [];
  const send = (status, body) => responses.push({ status, body });
  assert.equal(await admitSourceRequest(request("application/json"), {
    resolveClientAddress: () => { throw new Error("bad proxy chain"); },
    consumeSourceRateLimit: async () => true, send,
  }), false);
  assert.equal(await admitSourceRequest(request("application/json"), {
    resolveClientAddress: () => "192.0.2.1",
    consumeSourceRateLimit: async () => { throw new Error("database unavailable"); }, send,
  }), false);
  assert.deepEqual(responses.map((response) => response.status), [400, 503]);
});
