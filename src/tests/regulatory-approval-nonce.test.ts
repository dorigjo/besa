import { test } from "node:test";
import assert from "node:assert/strict";
import {
  REGULATORY_APPROVAL_NONCE_REASON,
  approvalNonceKeyV2,
  claimRegulatoryApprovalNoncesV2,
} from "../regulatory-approval-nonce.js";
import type { HumanApprovalV2 } from "../regulatory.js";
import {
  InMemoryReplayStore,
  VerificationOnlyReplayStore,
  type ReplayConsumeResult,
  type ReplayStore,
} from "../replay.js";

const NOW = new Date("2026-09-21T12:00:00.000Z");
const EXPIRES_AT = "2026-09-21T12:05:00.000Z";

// Only the fields read by the nonce claim are populated; signature verification is covered elsewhere.
function approval(id: string, nonce: string): HumanApprovalV2 {
  return { approvalId: `apv_${id}`, nonce, expiresAt: EXPIRES_AT } as unknown as HumanApprovalV2;
}

test("approval nonce keys bind both approval id and nonce", () => {
  const base = approvalNonceKeyV2("apv_a", "nonce_0123456789abcdef");
  assert.match(base, /^[a-f0-9]{64}$/);
  assert.notEqual(base, approvalNonceKeyV2("apv_b", "nonce_0123456789abcdef"));
  assert.notEqual(base, approvalNonceKeyV2("apv_a", "nonce_abcdef0123456789"));
});

test("distinct approvals are each consumed once and the claim succeeds", async () => {
  const store = new InMemoryReplayStore();
  const result = await claimRegulatoryApprovalNoncesV2(
    [approval("one", "nonce_0000000000000001"), approval("two", "nonce_0000000000000002")], store, NOW);
  assert.equal(result.allowed, true);
});

test("the same approval presented twice is rejected as replay", async () => {
  const store = new InMemoryReplayStore();
  const first = await claimRegulatoryApprovalNoncesV2([approval("x", "nonce_0000000000000003")], store, NOW);
  assert.equal(first.allowed, true);
  const second = await claimRegulatoryApprovalNoncesV2([approval("x", "nonce_0000000000000003")], store, NOW);
  assert.equal(second.allowed, false);
  assert.equal(second.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.REPLAY);
});

test("the same approval repeated within one request is rejected as replay", async () => {
  const store = new InMemoryReplayStore();
  const dup = approval("d", "nonce_0000000000000004");
  const result = await claimRegulatoryApprovalNoncesV2([dup, dup], store, NOW);
  assert.equal(result.allowed, false);
  assert.equal(result.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.REPLAY);
});

test("verification-only store fails closed because one-time use is not enforced", async () => {
  const result = await claimRegulatoryApprovalNoncesV2(
    [approval("v", "nonce_0000000000000005")], new VerificationOnlyReplayStore(), NOW);
  assert.equal(result.allowed, false);
  assert.equal(result.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.NOT_ENFORCED);
});

test("a store that throws fails closed", async () => {
  const broken: ReplayStore = {
    mode: "enforced",
    consume: async (): Promise<ReplayConsumeResult> => { throw new Error("store down"); },
  };
  const result = await claimRegulatoryApprovalNoncesV2([approval("b", "nonce_0000000000000006")], broken, NOW);
  assert.equal(result.allowed, false);
  assert.equal(result.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.UNAVAILABLE);
});

test("an unavailable status from the store fails closed", async () => {
  const unavailable: ReplayStore = {
    mode: "enforced",
    consume: async (): Promise<ReplayConsumeResult> => ({
      status: "unavailable", reasonCode: "REPLAY_STORE_UNAVAILABLE", detail: "down", enforced: true,
    }),
  };
  const result = await claimRegulatoryApprovalNoncesV2([approval("u", "nonce_0000000000000007")], unavailable, NOW);
  assert.equal(result.allowed, false);
  assert.equal(result.reasonCode, REGULATORY_APPROVAL_NONCE_REASON.UNAVAILABLE);
});
