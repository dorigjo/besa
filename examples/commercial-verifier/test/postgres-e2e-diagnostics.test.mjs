import assert from "node:assert/strict";
import test from "node:test";
import { postgresE2EDiagnostic } from "./postgres-e2e-diagnostics.mjs";

test("PostgreSQL E2E diagnostics identify Docker port conflicts without returning raw output", () => {
  const diagnostic = postgresE2EDiagnostic({
    phase: "container-start",
    error: { stderr: "Error: bind: address already in use; password=do-not-leak", operation: "run", exitCode: 125 },
  });
  assert.deepEqual(diagnostic, {
    format: "besa-commercial-postgres-e2e-v1",
    status: "FAIL",
    phase: "container-start",
    reasonCode: "DOCKER_PORT_ALLOCATION_FAILED",
    operation: "run",
    exitCode: 125,
  });
  assert.equal(JSON.stringify(diagnostic).includes("do-not-leak"), false);
});

test("PostgreSQL readiness diagnostics distinguish refused connections and timeouts", () => {
  assert.equal(postgresE2EDiagnostic({ phase: "postgres-readiness", error: { code: "ECONNREFUSED" } }).reasonCode,
    "POSTGRES_CONNECTION_REFUSED");
  assert.equal(postgresE2EDiagnostic({ phase: "postgres-readiness", error: {
    code: "POSTGRES_READINESS_TIMEOUT", cause: { code: "ECONNREFUSED" },
  } }).causeCode, "ECONNREFUSED");
  assert.equal(postgresE2EDiagnostic({ phase: "postgres-readiness", error: { code: "ETIMEDOUT" } }).reasonCode,
    "POSTGRES_CONNECTION_TIMEOUT");
  assert.equal(postgresE2EDiagnostic({ phase: "commercial-postgres-assertions", error: { name: "AssertionError" } }).reasonCode,
    "ASSERTION_FAILED");
});

test("assertion diagnostics expose only the source line, never assertion values", () => {
  const error = Object.assign(new Error("synthetic secret must not appear"), {
    name: "AssertionError",
    stack: "AssertionError: synthetic secret must not appear\n    at file:///repo/test/postgres-e2e.mjs:321:9",
  });
  const diagnostic = postgresE2EDiagnostic({ phase: "commercial-postgres-assertions", error });
  assert.equal(diagnostic.sourceLine, 321);
  assert.equal(JSON.stringify(diagnostic).includes("synthetic secret"), false);
});

test("PostgreSQL E2E diagnostic phases are allowlisted", () => {
  assert.throws(() => postgresE2EDiagnostic({ phase: "arbitrary-input", error: new Error("x") }),
    /not allowlisted/u);
});

test("non-assertion errors in the exercise phase retain only the source line", () => {
  const error = { message: "secret detail", stack: "Error: secret detail\n at file:///repo/test/postgres-e2e.mjs:553:9" };
  const diagnostic = postgresE2EDiagnostic({ phase: "commercial-postgres-assertions", error });
  assert.equal(diagnostic.reasonCode, "POSTGRES_E2E_FAILED");
  assert.equal(diagnostic.sourceLine, 553);
  assert.equal(JSON.stringify(diagnostic).includes("secret detail"), false);
});
