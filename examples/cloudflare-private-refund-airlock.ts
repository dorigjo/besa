import {
  REPLAY_REASON,
  withBesaExecutor,
  type AuthenticatedExecutorCaller,
  type BesaExecutionResult,
  type BesaExecutorConfig,
  type JsonObject,
  type PreExecutionAdmissionInput,
  type PreExecutionAdmissionReceiptV1,
  type ReplayConsumeResult,
  type ReplayStore,
} from "@dorigjo/besa";

export interface AtomicReplayClaimRequest {
  key: string;
  expiresAt: string;
  now: string;
}

export interface AtomicReplayClaimClient {
  claim(request: AtomicReplayClaimRequest): Promise<"consumed" | "replay">;
}

/**
 * Adapter for an atomic replay-claim service, such as a Durable Object RPC.
 * The service must atomically create-or-reject a key. Cloudflare KV does not
 * satisfy that contract because a read followed by a write is not atomic.
 */
export class CloudflareAtomicReplayStore implements ReplayStore {
  readonly mode = "enforced" as const;
  private readonly client: AtomicReplayClaimClient;

  constructor(client: AtomicReplayClaimClient) {
    if (!client || typeof client.claim !== "function") {
      throw new TypeError("atomic replay claim client required");
    }
    this.client = client;
  }

  async consume(
    key: string,
    expiresAt: string,
    now = new Date(),
  ): Promise<ReplayConsumeResult> {
    try {
      const status = await this.client.claim({
        key,
        expiresAt,
        now: now.toISOString(),
      });
      if (status === "consumed") {
        return {
          status,
          reasonCode: REPLAY_REASON.CONSUMED,
          detail: "replay key was atomically consumed",
          enforced: true,
        };
      }
      if (status === "replay") {
        return {
          status,
          reasonCode: REPLAY_REASON.DETECTED,
          detail: "replay key has already been consumed",
          enforced: true,
        };
      }
    } catch {
      // The execution boundary must not fall back to a weaker replay mode.
    }
    return {
      status: "unavailable",
      reasonCode: REPLAY_REASON.UNAVAILABLE,
      detail: "atomic replay claim service is unavailable",
      enforced: true,
    };
  }
}

export interface RefundCommand {
  tenantId: string;
  customerId: string;
  recipientAccount: string;
  amountCents: number;
  currency: string;
}

export interface RefundResult extends JsonObject {
  refundId: string;
  status: "accepted";
}

export interface PrivateRefundExecutorConfig extends BesaExecutorConfig {
  tenantId: string;
}

function refundCommand(input: PreExecutionAdmissionInput, tenantId: string): RefundCommand {
  const { action, context, parameters } = input.request;
  const customerId = parameters.customerId;
  const recipientAccount = parameters.recipientAccount;
  const amountCents = parameters.amountCents;
  const currency = parameters.currency;
  if (
    action.tool !== "payments.refund" ||
    action.operation !== "refund" ||
    context.tenantId !== tenantId ||
    typeof customerId !== "string" || customerId.length === 0 ||
    typeof recipientAccount !== "string" || recipientAccount.length === 0 ||
    !Number.isSafeInteger(amountCents) ||
    (amountCents as number) <= 0 ||
    typeof currency !== "string" || !/^[A-Z]{3}$/.test(currency) ||
    action.resource !== `refund:${tenantId}:${customerId}`
  ) {
    throw new Error("REFUND_CONTRACT_MISMATCH");
  }
  return Object.freeze({
    tenantId,
    customerId,
    recipientAccount,
    amountCents: amountCents as number,
    currency,
  });
}

/**
 * Place this wrapper at the private refund service's final mutation boundary.
 * Cloudflare controls network reachability; Besa independently verifies the
 * exact signed admission before the supplied refund handler can run.
 */
export function createPrivateRefundExecutor(
  config: PrivateRefundExecutorConfig,
  executeRefund: (command: Readonly<RefundCommand>) => RefundResult | Promise<RefundResult>,
): (
  input: PreExecutionAdmissionInput,
  receipt: unknown,
  caller: AuthenticatedExecutorCaller,
) => Promise<BesaExecutionResult<RefundResult> & {
  receipt: PreExecutionAdmissionReceiptV1;
}> {
  const tenantId = config.tenantId;
  if (typeof tenantId !== "string" || tenantId.length === 0 || tenantId !== tenantId.trim()) {
    throw new TypeError("trusted tenantId required");
  }
  if (typeof executeRefund !== "function") throw new TypeError("refund handler required");
  return withBesaExecutor(config, (input) => executeRefund(refundCommand(input, tenantId)));
}
