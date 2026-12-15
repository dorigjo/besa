import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { FileReplayStore } from "../file-replay-store.js";
import type { HumanApprovalV2 } from "../regulatory.js";
import { REGULATORY_APPROVAL_NONCE_REASON, claimRegulatoryApprovalNoncesV2 } from "../regulatory-approval-nonce.js";
import { InMemoryReplayStore } from "../replay.js";

const NOW = new Date("2026-10-03T12:00:00.000Z");
const EXPIRES_AT = "2026-10-03T12:05:00.000Z";
const execFileAsync = promisify(execFile);

// Only the fields read by the nonce claim are populated.
function approval(id: string, nonce: string): HumanApprovalV2 {
  return { approvalId: `apv_${id}`, nonce, expiresAt: EXPIRES_AT } as unknown as HumanApprovalV2;
}

test("partial consumption: earlier claims stay spent when a later approval is a replay", async () => {
  const store = new InMemoryReplayStore();
  const first = await claimRegulatoryApprovalNoncesV2([approval("p2", "nonce_0000000000000012")], store, NOW);
  assert.equal(first.allowed, true);
  const mixed = await claimRegulatoryApprovalNoncesV2(
    [approval("p1", "nonce_0000000000000011"), approval("p2", "nonce_0000000000000012")], store, NOW);
  assert.equal(mixed.allowed, false);
  assert.equal(mixed.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.REPLAY);
  // p1 was claimed before the failure and stays spent: a retry needs fresh approvals.
  const retry = await claimRegulatoryApprovalNoncesV2([approval("p1", "nonce_0000000000000011")], store, NOW);
  assert.equal(retry.allowed, false);
  assert.equal(retry.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.REPLAY);
});

// The default power-loss durability is unavailable on Windows (fails closed by design), so the
// cross-process check uses process durability, which is the documented local mode on that platform.
test("file store: concurrent processes claim one key exactly once", async () => {
  const dir = mkdtempSync(join(tmpdir(), "besa-approval-nonce-"));
  const moduleUrl = pathToFileURL(join(process.cwd(), "dist", "file-replay-store.js")).href;
  const script = [
    `import { FileReplayStore } from ${JSON.stringify(moduleUrl)};`,
    `const store = new FileReplayStore(${JSON.stringify(dir)}, { durability: "process" });`,
    `const result = await store.consume("approval-key-concurrent", ${JSON.stringify(EXPIRES_AT)}, new Date(${JSON.stringify(NOW.toISOString())}));`,
    "process.stdout.write(result.status);",
  ].join("\n");
  const runs = await Promise.all(Array.from({ length: 6 }, () =>
    execFileAsync(process.execPath, ["--input-type=module", "-e", script])));
  const statuses = runs.map((run) => run.stdout.trim());
  assert.equal(statuses.filter((status) => status === "consumed").length, 1);
  assert.equal(statuses.filter((status) => status === "replay").length, 5);
  const local = await new FileReplayStore(dir, { durability: "process" }).consume("approval-key-concurrent", EXPIRES_AT, NOW);
  assert.equal(local.status, "replay");
});
