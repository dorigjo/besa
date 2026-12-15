import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { benchmarkEndpoint } from "../src/benchmark-network.mjs";
import { measureInvalidEvidence, measureRejectedInputs } from "../src/benchmark-rejections.mjs";

test("rejection measurement requires the exact failure response", async () => {
  let status = 400;
  const server = createServer((req, res) => {
    req.resume();
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify({ reasonCode: status === 400 ? "JSON_INVALID" : "OTHER" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const endpoint = benchmarkEndpoint(server.address().port);
    const result = await measureRejectedInputs(endpoint, "synthetic", 4, 2);
    assert.equal(result.rejected, 4);
    assert.ok(result.latencyMs.p99 >= result.latencyMs.p50);
    status = 200;
    await assert.rejects(measureRejectedInputs(endpoint, "synthetic", 1, 1), /not rejected/);
    await assert.rejects(measureRejectedInputs(endpoint, "synthetic", 101, 1), RangeError);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("invalid proof measurement rejects accidental acceptance", async () => {
  let valid = false;
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", chunk => { raw += chunk; });
    req.on("end", () => {
      assert.notEqual(JSON.parse(raw).receipt.signature, "AQID");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ valid, admissionValid: valid, authorizedNow: false, usage: { idempotent: false } }));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const endpoint = benchmarkEndpoint(server.address().port);
    const body = { receipt: { signature: "AQID" } };
    assert.equal((await measureInvalidEvidence(endpoint, "synthetic", body, 2)).rejected, 2);
    assert.equal(body.receipt.signature, "AQID");
    valid = true;
    await assert.rejects(measureInvalidEvidence(endpoint, "synthetic", body, 1), /not rejected/);
    await assert.rejects(measureInvalidEvidence(endpoint, "synthetic", {}, 1), TypeError);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
