import test from "node:test";
import assert from "node:assert/strict";
import { createEdgeIngress } from "../src/edge-ingress.mjs";
import worker from "../../../infra/render/edge-worker.mjs";

const secret = "a".repeat(43);
test("origin rejects spoofed credentials and invalid IPs", () => {
  assert.throws(() => createEdgeIngress("short"));
  const resolve = createEdgeIngress(secret);
  const req = (auth, ip) => ({ headers: { "x-besa-edge-auth": auth, "x-besa-edge-client": ip } });
  assert.equal(resolve(req("b".repeat(43), "192.0.2.1")), undefined);
  assert.equal(resolve(req(secret, "fe80::1%eth0")), undefined);
  assert.equal(resolve(req(secret, "::ffff:192.0.2.1")), "192.0.2.1");
  assert.equal(resolve(req(secret, "2001:db8::1")), "2001:db8::1");
});

test("edge rejects missing configuration and untrusted origin", async () => {
  const request = new Request("https://api.withbesa.com/v1/verify/pre-execution");
  assert.equal((await worker.fetch(request, { BESA_RENDER_ORIGIN: "https://evil.example",
    BESA_EDGE_INGRESS_SECRET: secret })).status, 503);
  assert.equal((await worker.fetch(request, { BESA_RENDER_ORIGIN: "https://besa-test.onrender.com",
    BESA_EDGE_INGRESS_SECRET: secret })).status, 403);
});

test("edge replaces attacker forwarding headers and prevents redirect following", async () => {
  const original = globalThis.fetch;
  let observed;
  globalThis.fetch = async (request, options) => {
    observed = { url: request.url, ...options };
    return new Response("ok", { status: 200 });
  };
  try {
    const request = new Request("https://api.withbesa.com/v1/verify/pre-execution?x=1", {
      method: "POST", body: "{}", headers: { "CF-Connecting-IP": "2001:db8::1",
        "x-besa-edge-auth": "spoof", "x-besa-edge-client": "192.0.2.9", "x-forwarded-for": "192.0.2.9" },
    });
    const response = await worker.fetch(request, { BESA_RENDER_ORIGIN: "https://besa-test.onrender.com",
      BESA_EDGE_INGRESS_SECRET: secret });
    assert.equal(observed.url, "https://besa-test.onrender.com/v1/verify/pre-execution?x=1");
    assert.equal(observed.headers.get("x-besa-edge-auth"), secret);
    assert.equal(observed.headers.get("x-besa-edge-client"), "2001:db8::1");
    assert.equal(observed.headers.get("x-forwarded-for"), null);
    assert.equal(observed.redirect, "manual");
    assert.equal(response.headers.get("cache-control"), "no-store");
  } finally { globalThis.fetch = original; }
});
