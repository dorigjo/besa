import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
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

test("a missing executable cannot satisfy an expected rejection", () => {
  assert.throws(() => runBoundedProcess(
    "missing command", "besa-nonexistent-executable-7f38c9", [], process.cwd(),
    { expectedCode: 1, timeoutMs: 5_000 },
  ), /missing command could not complete: ENOENT/);
});

test("an invalid working directory cannot satisfy an expected rejection", () => {
  assert.throws(() => runBoundedProcess(
    "invalid cwd", process.execPath, ["-e", "process.exit(1)"],
    fileURLToPath(new URL("./nonexistent-besa-directory-7f38c9/", import.meta.url)),
    { expectedCode: 1, timeoutMs: 5_000 },
  ), /invalid cwd could not complete: ENOENT/);
});
