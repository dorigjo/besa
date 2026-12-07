import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("credential isolation comparison keeps privileged writes behind exact-action admission", () => {
  const output = execFileSync(process.execPath, ["examples/credential-isolation-proof.mjs"], {
    cwd: root,
    encoding: "utf8",
    timeout: 15_000,
    maxBuffer: 8_192,
  });
  const result = JSON.parse(output);
  assert.equal(result.format, "besa-credential-boundary-proof-v1");
  assert.equal(result.resourceBindAddress, "127.0.0.1");
  assert.deepEqual(result.broadCredential, { directWriteStatus: 200, writes: 1 });
  assert.deepEqual(result.restrictedCredential, {
    permittedReadStatus: 200, directWriteStatus: 403, writes: 0,
  });
  assert.deepEqual(result.conditionalBesa, {
    agentHasPrivilegedCredential: false,
    directWriteStatus: 401,
    decision: "allow",
    protectedHandlerCalls: 1,
    modifiedRequestRejected: true,
    replayRejected: true,
    admissionRecorded: true,
    admissionRecordCount: 2,
    evidenceRecorded: true,
    resourceWriteCalls: 1,
  });
  assert.equal(result.osSandboxClaimed, false);
  assert.equal(result.externalServiceUsed, false);
  assert.equal(result.realPaymentAttempted, false);
});
