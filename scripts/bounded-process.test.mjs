import assert from "node:assert/strict";
import { test } from "node:test";
import { runBoundedProcess } from "./bounded-process.mjs";

test("bounded subprocess reports timeout even when a nonzero exit is expected", () => {
  assert.throws(() => runBoundedProcess(
    "stalled install", process.execPath, ["-e", "setTimeout(() => {}, 60000)"], process.cwd(),
    { expectedCode: 1, timeoutMs: 100 },
  ), /stalled install exceeded 100ms and was terminated/);
});

test("bounded subprocess preserves expected command exit handling", () => {
  const result = runBoundedProcess(
    "expected rejection", process.execPath, ["-e", "process.exit(1)"], process.cwd(),
    { expectedCode: 1, timeoutMs: 5_000 },
  );
  assert.equal(result.stdout, "");
});
