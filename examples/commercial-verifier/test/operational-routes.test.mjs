import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import { handleOperationalRoute } from "../src/operational-routes.mjs";

async function requestRoute(path, pool) {
  const server = createServer(async (req, res) => {
    const handled = await handleOperationalRoute(req, {
      pool,
      send(status, body) {
        const raw = JSON.stringify(body);
        res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(raw);
      },
    });
    if (!handled) { res.writeHead(404); res.end(); }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`);
    return { status: response.status, body: await response.json() };
  } finally {
    server.close();
    await once(server, "close");
  }
}

test("liveness is independent of database readiness", async () => {
  let queries = 0;
  assert.deepEqual(await requestRoute("/health", { async query() { queries++; throw new Error("offline"); } }), {
    status: 200, body: { status: "ok" },
  });
  assert.equal(queries, 0);
});

test("readiness returns ready only after the database probe succeeds", async () => {
  const statements = [];
  assert.deepEqual(await requestRoute("/ready", { async query(statement) { statements.push(statement); return { rows: [{ "?column?": 1 }] }; } }), {
    status: 200, body: { status: "ready" },
  });
  assert.deepEqual(statements, ["SELECT 1"]);
});

test("readiness fails closed without leaking database errors", async () => {
  assert.deepEqual(await requestRoute("/ready", { async query() {
    throw new Error("postgres://secret-user:secret-password@db.internal/private");
  } }), {
    status: 503, body: { status: "not_ready", reasonCode: "DATABASE_UNAVAILABLE" },
  });
});
