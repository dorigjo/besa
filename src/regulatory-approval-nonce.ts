// Internal approval-nonce claim for regulatory admission. Not re-exported by sdk.ts, so the public
// SDK surface stays frozen. Uses the same atomic ReplayStore contract as action replay, under a distinct key domain.
import { canonicalize, sha256Hex } from "./crypto.js";
import type { HumanApprovalV2 } from "./regulatory.js";
import type { ReplayStore } from "./replay.js";

export const REGULATORY_APPROVAL_NONCE_REASON = {
  REPLAY: "REGULATORY_APPROVAL_NONCE_REPLAY",
  NOT_ENFORCED: "REGULATORY_APPROVAL_NONCE_NOT_ENFORCED",
  UNAVAILABLE: "REGULATORY_APPROVAL_NONCE_STORE_UNAVAILABLE",
} as const;

export function approvalNonceKeyV2(approvalId: string, nonce: string): string {
  return sha256Hex(`besa:regulatory-approval-nonce:v2\0${canonicalize({ approvalId, nonce })}`);
}

export async function claimRegulatoryApprovalNoncesV2(
  approvals: readonly HumanApprovalV2[], store: ReplayStore, now = new Date(),
): Promise<{ allowed: boolean; reasonCode: string }> {
  for (const approval of approvals) {
    let result;
    try {
      result = await store.consume(approvalNonceKeyV2(approval.approvalId, approval.nonce), approval.expiresAt, now);
    } catch {
      return { allowed: false, reasonCode: REGULATORY_APPROVAL_NONCE_REASON.UNAVAILABLE };
    }
    if (result.status === "replay") return { allowed: false, reasonCode: REGULATORY_APPROVAL_NONCE_REASON.REPLAY };
    if (result.status === "not-enforced") return { allowed: false, reasonCode: REGULATORY_APPROVAL_NONCE_REASON.NOT_ENFORCED };
    if (result.status !== "consumed") return { allowed: false, reasonCode: REGULATORY_APPROVAL_NONCE_REASON.UNAVAILABLE };
  }
  return { allowed: true, reasonCode: "REGULATORY_APPROVAL_NONCES_CLAIMED" };
}
