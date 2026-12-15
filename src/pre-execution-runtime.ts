import { checkActionEnvelope } from "./action.js";
import {
  hashActionPolicy, hashPreExecutionReceipt, validatePreExecutionRequest,
  verifyPreExecutionAdmission, type PreExecutionAdmissionInput,
  type PreExecutionAdmissionReceiptV1, type PreExecutionVerificationConfig,
} from "./pre-execution.js";
import {
  classifyAction, hashActionClassificationPolicy, validateActionClassificationPolicy,
  type ActionClassificationPolicyV1,
} from "./action-classification.js";
import {
  BesaRuntimeError, withBesa, type BesaExecutionResult, type BesaRuntimeConfig,
} from "./runtime.js";
import { snapshotJson } from "./snapshot.js";

export interface AdmissionReceiptSink {
  append(receipt: PreExecutionAdmissionReceiptV1): Promise<void>;
}

export interface PreExecutionRuntimeConfig extends PreExecutionVerificationConfig,
  Omit<BesaRuntimeConfig, "capability" | "replayRequirement" | "receiptHash" |
    "delegationChain" | "requireDelegation" | "delegationTrustStore"> {
  classificationPolicy?: ActionClassificationPolicyV1;
  resolveAdmission(input: PreExecutionAdmissionInput):
    PreExecutionAdmissionReceiptV1 | Promise<PreExecutionAdmissionReceiptV1>;
  admissionSink: AdmissionReceiptSink;
}

export class BesaAdmissionError extends Error {
  constructor(
    readonly reasonCode: string,
    readonly receipt?: PreExecutionAdmissionReceiptV1,
  ) {
    super(reasonCode);
    this.name = "BesaAdmissionError";
  }
}

function time(clock: () => Date): Date {
  const at = clock();
  if (!(at instanceof Date) || !Number.isFinite(at.getTime())) {
    throw new BesaAdmissionError("RUNTIME_CLOCK_INVALID");
  }
  return new Date(at);
}

function classificationPolicyBound(input: PreExecutionAdmissionInput, policy: ActionClassificationPolicyV1): boolean {
  const binding = input.request.context.besaClassificationPolicy;
  if (!binding || typeof binding !== "object" || Array.isArray(binding)) return false;
  const keys = Object.keys(binding);
  return keys.length === 3 && keys.every((key) =>
      key === "version" || key === "policyId" || key === "policyHash") &&
    binding.version === 1 && binding.policyId === policy.policyId &&
    binding.policyHash === hashActionClassificationPolicy(policy);
}

export function withPreExecutionAdmission<TResult>(
  config: PreExecutionRuntimeConfig,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
): (input: PreExecutionAdmissionInput) => Promise<BesaExecutionResult<TResult> & {
  receipt: PreExecutionAdmissionReceiptV1;
}> {
  if (!config || typeof config.resolveAdmission !== "function" ||
      !config.admissionSink || typeof config.admissionSink.append !== "function" ||
      typeof execute !== "function") throw new TypeError("invalid pre-execution runtime config");
  hashActionPolicy(config.policy);
  const classificationPolicy = config.classificationPolicy === undefined
    ? undefined : snapshotJson(config.classificationPolicy);
  const verificationConfig = classificationPolicy === undefined ? config :
    Object.assign(Object.create(config) as PreExecutionVerificationConfig, { classificationPolicy });
  if (classificationPolicy !== undefined &&
      !validateActionClassificationPolicy(classificationPolicy)) {
    throw new TypeError("classification policy is invalid");
  }
  const clock = config.clock ?? (() => new Date());
  if (typeof clock !== "function") throw new TypeError("clock must be a function");
  if (config.replayStore?.mode !== "enforced") {
    throw new TypeError("pre-execution admission requires an enforced replay store");
  }

  return async (inputValue) => {
    let input: PreExecutionAdmissionInput;
    try {
      input = snapshotJson(inputValue);
      if (!input || typeof input !== "object" || Array.isArray(input) ||
          Object.keys(input).some((key) => !["request", "authority", "delegationChain"].includes(key))) {
        throw new TypeError("invalid admission input");
      }
      const check = validatePreExecutionRequest(input.request);
      if (!check.ok) throw new TypeError(check.reasonCode);
      if (classificationPolicy) {
        const actionCheck = checkActionEnvelope(input.request.action, time(clock));
        if (!actionCheck.valid) throw new BesaAdmissionError(actionCheck.reasonCode);
        if (!classificationPolicyBound(input, classificationPolicy)) {
          throw new BesaAdmissionError("CLASSIFICATION_POLICY_BINDING_MISMATCH");
        }
        const result = classifyAction(input.request.action, classificationPolicy, time(clock));
        if (result.classification !== "ALLOW") throw new BesaAdmissionError(result.reasonCode);
      }
    } catch (error) {
      if (error instanceof BesaAdmissionError) throw error;
      throw new BesaAdmissionError("SCHEMA_PRE_EXECUTION_REQUEST_INVALID");
    }

    let candidate: unknown;
    try {
      candidate = await config.resolveAdmission(input);
    } catch {
      throw new BesaAdmissionError("ADMISSION_VERIFIER_UNAVAILABLE");
    }
    const verified = verifyPreExecutionAdmission(candidate, input, verificationConfig, time(clock));
    if (!verified.valid || !verified.receipt) throw new BesaAdmissionError(verified.reasonCode);
    const receipt = snapshotJson(verified.receipt);
    try {
      await config.admissionSink.append(receipt);
    } catch {
      throw new BesaAdmissionError("ADMISSION_RECORD_FAILED", receipt);
    }
    if (!verified.authorized || !receipt.capability) {
      throw new BesaAdmissionError(receipt.reasonCode, receipt);
    }

    const receiptHash = hashPreExecutionReceipt(receipt);
    const guarded = withBesa({
      ...config, capability: receipt.capability, replayRequirement: "enforce", receiptHash,
      delegationChain: input.delegationChain,
      delegationTrustStore: config.delegationTrustStore ?? config.authorityTrustStore,
      requireDelegation: config.policy.delegationRequired,
    }, () => {
      // Recheck local classification immediately before protected execution.
      const finalAt = time(clock);
      if (classificationPolicy) {
        if (!classificationPolicyBound(input, classificationPolicy)) {
          throw new BesaAdmissionError("CLASSIFICATION_POLICY_BINDING_MISMATCH", receipt);
        }
        const classification = classifyAction(input.request.action, classificationPolicy, finalAt);
        if (classification.classification !== "ALLOW") {
          throw new BesaAdmissionError(classification.reasonCode, receipt);
        }
      }
      const final = verifyPreExecutionAdmission(receipt, input, verificationConfig, finalAt);
      if (!final.valid || !final.authorized) {
        throw new BesaAdmissionError(final.reasonCode, receipt);
      }
      return execute(input);
    });
    try {
      const result = await guarded(input.request.action);
      return { ...result, receipt };
    } catch (error) {
      if (error instanceof BesaRuntimeError && error.cause instanceof BesaAdmissionError) {
        throw error.cause;
      }
      throw error;
    }
  };
}
