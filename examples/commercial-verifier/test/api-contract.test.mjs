import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

test("reference API contract preserves historical-only and tenant boundaries", async () => {
  const api = JSON.parse(await readFile(new URL("../openapi.json", import.meta.url), "utf8"));
  const post = api.paths["/v1/verify/pre-execution"].post;
  assert.equal(api.openapi, "3.1.0");
  assert.deepEqual(post.security, [{ tenantBearer: [] }]);
  assert.equal(post.parameters[0].name, "Idempotency-Key");
  assert.equal(post.parameters[0].required, true);
  const response = post.responses["200"].content["application/json"].schema.properties;
  assert.equal(response.authorizedNow.const, false);
  assert.equal(response.externalEffectVerified.const, false);
  assert.equal(response.verification.const, "historical");
});
