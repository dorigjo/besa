import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runBoundedProcess, withWindowsSystemCa } from "./bounded-process.mjs";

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

test("Windows package children use supported system CA options without weakening TLS", () => {
  const env = { NODE_OPTIONS: "--trace-warnings" };
  assert.equal(withWindowsSystemCa(env, "win32", "24.0.0").NODE_OPTIONS,
    "--trace-warnings --use-system-ca");
  assert.equal(withWindowsSystemCa({ NODE_OPTIONS: "--use-system-ca" }, "win32", "22.15.0").NODE_OPTIONS,
    "--use-system-ca");
  assert.equal(withWindowsSystemCa(env, "win32", "20.19.0").NODE_USE_SYSTEM_CA, "1");
  assert.equal(withWindowsSystemCa(env, "win32", "20.18.0"), env);
  assert.equal(withWindowsSystemCa(env, "linux", "24.0.0"), env);
  assert.throws(() => withWindowsSystemCa({ NODE_TLS_REJECT_UNAUTHORIZED: "0" }), /verification/);
});
