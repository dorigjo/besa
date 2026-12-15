import assert from "node:assert/strict";
import test from "node:test";
import { PostgresCommercialStore } from "../src/postgres-usage-store.mjs";

const operations = [
  ["usageConsent", { tenantId: "tenant:a", issuer: "issuer", subject: "owner" }],
  ["createOwnedTenant", { name: "test", issuer: "issuer", subject: "owner" }],
  ["createTenantApiKey", { tenantId: "tenant:a", issuer: "issuer", subject: "owner" }],
  ["rotateTenantApiKey", { tenantId: "tenant:a", keyId: "key", issuer: "issuer", subject: "owner" }],
  ["revokeTenantApiKey", { tenantId: "tenant:a", keyId: "key", issuer: "issuer", subject: "owner" }],
  ["claimStripeMeterEvents", {}],
  ["reserveStripeCheckout", { tenantId: "tenant:a", idempotencyKey: "test-key", priceId: "price_test" }],
];

for (const [method, args] of operations) {
  test(`${method} discards a client when rollback cannot be confirmed`, async () => {
    let released;
    const failure = new Error("query failed");
    const client = {
      async query(sql) {
        if (sql === "BEGIN") return {};
        if (sql === "ROLLBACK") throw new Error("rollback failed");
        throw failure;
      },
      release(error) { released = error; },
    };
    const store = new PostgresCommercialStore({ async connect() { return client; } });
    await assert.rejects(store[method](args), error => error === failure);
    assert.ok(released instanceof Error, "an uncertain transaction must not re-enter the pool");
  });
}
