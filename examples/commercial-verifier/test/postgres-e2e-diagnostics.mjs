const SAFE_PHASES = new Set([
  "schema-sync",
  "postgres-image-pull",
  "container-start",
  "host-port-discovery",
  "postgres-readiness",
  "schema-migration",
  "commercial-postgres-assertions",
  "postgres-client-cleanup",
  "postgres-container-cleanup",
]);

const SAFE_CODES = new Set([
  "ASSERTION_FAILED",
  "DOCKER_COMMAND_FAILED",
  "DOCKER_CLEANUP_FAILED",
  "DOCKER_ENGINE_UNAVAILABLE",
  "DOCKER_IMAGE_UNAVAILABLE",
  "DOCKER_PORT_ALLOCATION_FAILED",
  "DOCKER_PROCESS_TIMEOUT",
  "POSTGRES_CONNECTION_REFUSED",
  "POSTGRES_CONNECTION_TIMEOUT",
  "POSTGRES_CLIENT_CLEANUP_FAILED",
  "POSTGRES_E2E_FAILED",
  "POSTGRES_READINESS_TIMEOUT",
  "POSTGRES_SERVER_UNAVAILABLE",
  "RESOURCE_EXHAUSTED",
]);

export function postgresE2EDiagnostic({ phase, error }) {
  if (!SAFE_PHASES.has(phase)) throw new TypeError("PostgreSQL E2E phase is not allowlisted");
  const detail = error?.stderr ?? error?.message ?? "";
  const code = error?.code;
  let reasonCode;

  if (phase === "postgres-readiness" && (code === "ETIMEDOUT" || code === "POSTGRES_READINESS_TIMEOUT")) reasonCode = "POSTGRES_CONNECTION_TIMEOUT";
  else if (code === "ETIMEDOUT" || error?.name === "TimeoutError") reasonCode = "DOCKER_PROCESS_TIMEOUT";
  else if (code === "ECONNREFUSED") reasonCode = "POSTGRES_CONNECTION_REFUSED";
  else if (code === "57P01" || code === "57P02" || code === "57P03") reasonCode = "POSTGRES_SERVER_UNAVAILABLE";
  else if (phase === "postgres-client-cleanup") reasonCode = "POSTGRES_CLIENT_CLEANUP_FAILED";
  else if (error?.name === "AssertionError") reasonCode = "ASSERTION_FAILED";
  else if (/port is already allocated|address already in use/iu.test(detail) || code === "DOCKER_PORT_INVALID") reasonCode = "DOCKER_PORT_ALLOCATION_FAILED";
  else if (/cannot connect to the docker daemon|docker daemon is not running/iu.test(detail)) reasonCode = "DOCKER_ENGINE_UNAVAILABLE";
  else if (/manifest unknown|no such image|image not found/iu.test(detail)) reasonCode = "DOCKER_IMAGE_UNAVAILABLE";
  else if (/no space left on device|not enough disk space|out of memory/iu.test(detail)) reasonCode = "RESOURCE_EXHAUSTED";
  else if (phase === "postgres-container-cleanup") reasonCode = "DOCKER_CLEANUP_FAILED";
  else if (phase === "postgres-readiness") reasonCode = "POSTGRES_READINESS_TIMEOUT";
  else if (phase === "commercial-postgres-assertions") reasonCode = "POSTGRES_E2E_FAILED";
  else if (phase.startsWith("postgres-") || phase === "schema-migration") reasonCode = "POSTGRES_E2E_FAILED";
  else reasonCode = "DOCKER_COMMAND_FAILED";

  if (!SAFE_CODES.has(reasonCode)) reasonCode = "POSTGRES_E2E_FAILED";
  const diagnostic = {
    format: "besa-commercial-postgres-e2e-v1",
    status: "FAIL",
    phase,
    reasonCode,
  };
  if (typeof error?.operation === "string" && /^[a-z-]{1,24}$/u.test(error.operation)) {
    diagnostic.operation = error.operation;
  }
  if (typeof error?.cause?.code === "string" && /^[A-Z0-9_]{2,16}$/u.test(error.cause.code)) {
    diagnostic.causeCode = error.cause.code;
  }
  if ((error?.name === "AssertionError" || phase === "commercial-postgres-assertions") && typeof error?.stack === "string") {
    const sourceFrame = error.stack.split("\n").find((line) => /postgres-e2e\.mjs:\d+:\d+/u.test(line));
    const lineNumber = sourceFrame?.match(/postgres-e2e\.mjs:(\d+):\d+/u)?.[1];
    if (lineNumber && Number.isSafeInteger(Number(lineNumber))) diagnostic.sourceLine = Number(lineNumber);
  }
  if (Number.isInteger(error?.exitCode)) diagnostic.exitCode = error.exitCode;
  return diagnostic;
}
