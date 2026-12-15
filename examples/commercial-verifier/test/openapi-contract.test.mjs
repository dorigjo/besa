import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const contract = JSON.parse(await readFile(new URL("../openapi.json", import.meta.url), "utf8"));

const routeInventory = new Map([
  ["/health", ["get"]],
  ["/ready", ["get"]],
  ["/v1/verify/pre-execution", ["post"]],
  ["/v1/account/login", ["get"]],
  ["/v1/account/callback", ["get"]],
  ["/v1/account/session", ["get"]],
  ["/v1/account/logout", ["post"]],
  ["/v1/tenants", ["post"]],
  ["/v1/tenants/{tenantId}/api-keys", ["post"]],
  ["/v1/tenants/{tenantId}/api-keys/{keyId}", ["delete"]],
  ["/v1/tenants/{tenantId}/api-keys/{keyId}/rotate", ["post"]],
  ["/v1/tenants/{tenantId}/trust-challenges", ["post"]],
  ["/v1/tenants/{tenantId}/trust-challenges/{challengeId}/confirm", ["post"]],
  ["/v1/tenants/{tenantId}/trust-anchors/{purpose}/{keyId}", ["delete"]],
  ["/v1/tenants/{tenantId}/trust-anchors/regulatory/{keyId}/activate", ["post"]],
  ["/v1/tenants/{tenantId}/audit", ["get"]],
  ["/v1/billing/checkout", ["post"]],
  ["/v1/billing/portal", ["post"]],
  ["/v1/stripe/webhook", ["post"]],
  ["/v1/stripe/meter-errors", ["post"]],
]);

test("OpenAPI contract describes every commercial verifier route and no extras", () => {
  assert.equal(contract.openapi, "3.1.0");
  assert.deepEqual(Object.keys(contract.paths).sort(), [...routeInventory.keys()].sort());

  const operationIds = new Set();
  for (const [path, methods] of routeInventory) {
    assert.deepEqual(Object.keys(contract.paths[path]).sort(), [...methods].sort(), path);
    for (const method of methods) {
      const operation = contract.paths[path][method];
      assert.equal(typeof operation.operationId, "string");
      assert.equal(operationIds.has(operation.operationId), false, operation.operationId);
      operationIds.add(operation.operationId);
      assert.ok(operation.responses && Object.keys(operation.responses).length > 0, operation.operationId);
    }
  }
});

test("OpenAPI local references resolve to declared components", () => {
  const visit = (value) => {
    if (Array.isArray(value)) {
      for (const child of value) visit(child);
      return;
    }
    if (!value || typeof value !== "object") return;
    if (typeof value.$ref === "string") {
      assert.match(value.$ref, /^#\/components\/(parameters|requestBodies|schemas|responses)\//);
      const target = value.$ref.slice(2).split("/");
      let resolved = contract;
      for (const rawPart of target) {
        const part = rawPart.replaceAll("~1", "/").replaceAll("~0", "~");
        resolved = resolved?.[part];
      }
      assert.ok(resolved && typeof resolved === "object", `unresolved reference: ${value.$ref}`);
      return;
    }
    for (const child of Object.values(value)) visit(child);
  };
  visit(contract);
});

test("operational probes distinguish liveness from dependency readiness", () => {
  assert.match(contract.paths["/health"].get.description, /reports only that the HTTP process is serving requests/i);
  assert.match(contract.paths["/ready"].get.description, /shared source rate limit/i);
  assert.match(contract.paths["/ready"].get.description, /postgresql connectivity/i);
  assert.ok(contract.paths["/ready"].get.responses["503"]);
});

test("verification contract cannot imply current authorization or execution", () => {
  const operation = contract.paths["/v1/verify/pre-execution"].post;
  const result = contract.components.schemas.VerificationResult;
  assert.deepEqual(operation.security, [{ tenantApiKey: [] }]);
  assert.ok(operation.parameters.some((parameter) => parameter.$ref === "#/components/parameters/IdempotencyKey"));
  assert.equal(result.properties.authorizedNow.const, false);
  assert.match(operation.description, /does not execute the action/i);
});

test("unsafe account operations specify owner-session, CSRF, and exact-origin requirements", () => {
  for (const [path, method] of [
    ["/v1/account/logout", "post"],
    ["/v1/tenants", "post"],
    ["/v1/tenants/{tenantId}/api-keys", "post"],
    ["/v1/tenants/{tenantId}/api-keys/{keyId}", "delete"],
    ["/v1/tenants/{tenantId}/api-keys/{keyId}/rotate", "post"],
    ["/v1/tenants/{tenantId}/trust-challenges", "post"],
    ["/v1/tenants/{tenantId}/trust-challenges/{challengeId}/confirm", "post"],
    ["/v1/tenants/{tenantId}/trust-anchors/{purpose}/{keyId}", "delete"],
    ["/v1/tenants/{tenantId}/trust-anchors/regulatory/{keyId}/activate", "post"],
  ]) {
    const operation = contract.paths[path][method];
    assert.deepEqual(operation.security, [{ accountSession: [], csrfToken: [] }], `${method} ${path}`);
    assert.ok(operation.parameters.some((parameter) => parameter.$ref === "#/components/parameters/ExactOrigin"),
      `${method} ${path} requires exact Origin`);
  }
});
