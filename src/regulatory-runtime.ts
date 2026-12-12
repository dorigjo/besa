import { canonicalize } from "./crypto.js";
import { hashRequest } from "./signing.js";
import { snapshotJson } from "./snapshot.js";
import { hashPreExecutionRequest, type PreExecutionAdmissionInput } from "./pre-execution.js";
import { BesaAdmissionError, withPreExecutionAdmission, type PreExecutionRuntimeConfig } from "./pre-execution-runtime.js";
import {
  hashRegulatoryPolicyBundleV2,
  evaluateRegulatoryPolicyV2,
  verifyRegulatoryEvidenceV2,
  validateRegulatoryPolicyBundleV2,
  type HumanApprovalV2, type RegulatoryEvidenceV2, type RegulatoryPolicyBundleV2,
  type TrustedApproverBindingV2,
} from "./regulatory.js";
import type { TrustStore } from "./types.js";
import type { ReplayStore } from "./replay.js";
import { REGULATORY_APPROVAL_NONCE_REASON, claimRegulatoryApprovalNoncesV2 } from "./regulatory-approval-nonce.js";
import type { BesaExecutionResult } from "./runtime.js";
import type { PreExecutionAdmissionReceiptV1 } from "./pre-execution.js";
import { checkTrustedKey, validateTrustStore } from "./trust.js";
import {
  hashPaymentIntentV2, hashPaymentProviderEvidenceV2, validateTrustedPaymentProvidersV2,
  verifyPaymentAuthorizationV2, type PaymentAuthorizationV2, type TrustedPaymentProviderV2,
} from "./regulatory-payment.js";
import { hashPrivacyReferencePolicyV2, matchesPrivacyReferencePolicyV2, validatePrivacyActionContextV2,
  validatePrivacyReferencePolicyV2, type PrivacyReferencePolicyV2 } from "./regulatory-privacy.js";

const BINDING_KEY = "besaRegulatoryV2";

export interface RegulatoryPreExecutionConfig extends PreExecutionRuntimeConfig {
  regulatoryPolicy: RegulatoryPolicyBundleV2;
  regulatoryTrustStore: TrustStore;
  regulatoryTenantId: string;
  regulatoryIssuerId: string;
  regulatoryIssuerPublicKeyId: string;
  trustedApprovers: TrustedApproverBindingV2[];
  paymentProviderTrustStore?: TrustStore;
  trustedPaymentProviders?: TrustedPaymentProviderV2[];
  privacyReferencePolicy?: PrivacyReferencePolicyV2;
  approvalNonceStore?: ReplayStore;
}

export interface RegulatoryPreExecutionInput extends PreExecutionAdmissionInput {
  regulatoryEvidence: RegulatoryEvidenceV2;
  approvals: HumanApprovalV2[];
  paymentAuthorization?: PaymentAuthorizationV2;
}

function expectedBinding(config: RegulatoryPreExecutionConfig): Record<string, unknown> {
  return {
    version: 2,
    policyDigest: hashRegulatoryPolicyBundleV2(config.regulatoryPolicy),
    ...(config.privacyReferencePolicy === undefined ? {} : {
      privacyReferencePolicyDigest: hashPrivacyReferencePolicyV2(config.privacyReferencePolicy),
    }),
  };
}

function requiresPaymentProviderEvidence(config: RegulatoryPreExecutionConfig, action: PreExecutionAdmissionInput["request"]["action"]): boolean {
  const selected = new Set(config.regulatoryPolicy.profiles
    .filter((profile) => profile.framework === "PSD2").flatMap((profile) => profile.controlIds));
  return config.regulatoryPolicy.rules.some((rule) => selected.has(rule.controlId) &&
    rule.outcome !== "DENY" && rule.outcome !== "NOT_APPLICABLE" &&
    rule.tools.includes(action.tool) && rule.operations.includes(action.operation) && rule.resources.includes(action.resource));
}

const PRIVACY_CONTEXT_CONTROLS = new Set([
  "GDPR-2016-679-ART5", "GDPR-2016-679-ART6", "GDPR-2016-679-ART9",
  "GDPR-2016-679-ART17", "GDPR-2016-679-ART22", "GDPR-2016-679-ART25",
]);

function requiredPrivacyControls(config: RegulatoryPreExecutionConfig, action: PreExecutionAdmissionInput["request"]["action"]): string[] {
  const selected = new Set(config.regulatoryPolicy.profiles
    .filter((profile) => profile.framework === "GDPR").flatMap((profile) => profile.controlIds));
  return [...new Set(config.regulatoryPolicy.rules.filter((rule) => selected.has(rule.controlId) &&
    PRIVACY_CONTEXT_CONTROLS.has(rule.controlId) && rule.outcome !== "DENY" && rule.outcome !== "NOT_APPLICABLE" &&
    rule.tools.includes(action.tool) && rule.operations.includes(action.operation) && rule.resources.includes(action.resource)
  ).map((rule) => rule.controlId))];
}

function assertRegulatory(input: RegulatoryPreExecutionInput, config: RegulatoryPreExecutionConfig, at: Date): void {
  const binding = input.request.context[BINDING_KEY];
  if (!binding || typeof binding !== "object" || Array.isArray(binding) ||
      canonicalize(binding) !== canonicalize(expectedBinding(config))) {
    throw new BesaAdmissionError("REGULATORY_POLICY_BINDING_MISMATCH");
  }
  const privacyContext = input.request.parameters.besaGdprContextV2;
  const privacyControls = requiredPrivacyControls(config, input.request.action);
  if (privacyControls.length > 0 && !validatePrivacyActionContextV2(privacyContext, {
    action: input.request.action, tenantId: config.regulatoryTenantId, controlIds: privacyControls,
  })) throw new BesaAdmissionError("PRIVACY_ACTION_CONTEXT_REQUIRED_OR_INVALID");
  if (privacyControls.length > 0 && !config.privacyReferencePolicy) {
    throw new BesaAdmissionError("PRIVACY_REFERENCE_POLICY_REQUIRED");
  }
  if (privacyControls.length > 0 && config.privacyReferencePolicy &&
      !matchesPrivacyReferencePolicyV2(privacyContext, input.request.action, config.privacyReferencePolicy, {
        tenantId: config.regulatoryTenantId, controlIds: privacyControls,
      })) throw new BesaAdmissionError("PRIVACY_REFERENCE_POLICY_REJECTED");
  if (privacyControls.length === 0 && privacyContext !== undefined) {
    throw new BesaAdmissionError("PRIVACY_ACTION_CONTEXT_WITHOUT_GDPR_RULE");
  }
  const paymentRequired = requiresPaymentProviderEvidence(config, input.request.action);
  if (paymentRequired) {
    const paymentBinding = input.request.context.besaPaymentAuthorizationV2;
    const paymentAuthorization = input.paymentAuthorization;
    if (!paymentAuthorization || !config.paymentProviderTrustStore || !config.trustedPaymentProviders ||
        !paymentBinding || typeof paymentBinding !== "object" || Array.isArray(paymentBinding) ||
        canonicalize(paymentBinding) !== canonicalize({ version: 2,
          intentDigest: hashPaymentIntentV2(paymentAuthorization.intent),
          providerEvidenceDigest: hashPaymentProviderEvidenceV2(paymentAuthorization.evidence) })) {
      throw new BesaAdmissionError("PAYMENT_AUTHORIZATION_BINDING_REQUIRED");
    }
    const payment = verifyPaymentAuthorizationV2(paymentAuthorization, {
      action: input.request.action,
      parameters: input.request.parameters,
      tenantId: config.regulatoryTenantId,
      audience: config.audience,
      trustedProviders: config.trustedPaymentProviders,
    }, config.paymentProviderTrustStore, at, "admit");
    if (!payment.valid) throw new BesaAdmissionError(payment.reasonCode);
  } else if (input.paymentAuthorization !== undefined) {
    throw new BesaAdmissionError("PAYMENT_AUTHORIZATION_WITHOUT_PSD2_PROFILE");
  }
  const verified = verifyRegulatoryEvidenceV2(input.regulatoryEvidence, {
    action: input.request.action,
    requestDigest: hashPreExecutionRequest(input.request),
    tenantId: config.regulatoryTenantId,
    audience: config.audience,
    executorId: config.executorId,
    issuerId: config.regulatoryIssuerId,
    issuerPublicKeyId: config.regulatoryIssuerPublicKeyId,
    policy: config.regulatoryPolicy,
    approvals: input.approvals,
    trustedApprovers: config.trustedApprovers,
  }, config.regulatoryTrustStore, at, "admit");
  if (!verified.valid || !verified.evidence) throw new BesaAdmissionError(verified.reasonCode);
  const currentEvaluation = evaluateRegulatoryPolicyV2(input.request.action, config.regulatoryPolicy, at);
  if (currentEvaluation.outcome === "DENY" || currentEvaluation.outcome === "INDETERMINATE" ||
      currentEvaluation.outcome !== verified.evidence.evaluation.outcome ||
      canonicalize(currentEvaluation.controls) !== canonicalize(verified.evidence.evaluation.controls)) {
    throw new BesaAdmissionError("REGULATORY_CURRENT_POLICY_STATE_MISMATCH");
  }
}

export function withRegulatoryPreExecutionAdmission<TResult>(
  config: RegulatoryPreExecutionConfig,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
): (input: RegulatoryPreExecutionInput) => Promise<BesaExecutionResult<TResult> & { receipt: PreExecutionAdmissionReceiptV1 }> {
  if (!config || !validateRegulatoryPolicyBundleV2(config.regulatoryPolicy) ||
      !validateTrustStore(config.regulatoryTrustStore).ok || !Array.isArray(config.trustedApprovers) ||
      (config.privacyReferencePolicy !== undefined && !validatePrivacyReferencePolicyV2(config.privacyReferencePolicy)) ||
      typeof config.regulatoryTenantId !== "string" || config.regulatoryTenantId.length === 0 ||
      typeof config.regulatoryIssuerId !== "string" || config.regulatoryIssuerId.length === 0 ||
      !/^[a-f0-9]{64}$/.test(config.regulatoryIssuerPublicKeyId) ||
      new Set(config.trustedApprovers.map((item) => item?.publicKeyId)).size !== config.trustedApprovers.length ||
      config.trustedApprovers.some((item) => !item || !/^[a-f0-9]{64}$/.test(item.publicKeyId) ||
        !item.approverId || !item.authorityReference || !Array.isArray(item.roles) || item.roles.length === 0 ||
        item.roles.some((role) => typeof role !== "string" || role.length === 0) ||
        new Set(item.roles).size !== item.roles.length)) {
    throw new TypeError("regulatory receiver configuration is invalid");
  }
  const paymentRequired = config.regulatoryPolicy.profiles.some((profile) => profile.framework === "PSD2") &&
    config.regulatoryPolicy.rules.some((rule) => rule.outcome !== "DENY" && rule.outcome !== "NOT_APPLICABLE" &&
      config.regulatoryPolicy.profiles.some((profile) => profile.framework === "PSD2" && profile.controlIds.includes(rule.controlId)));
  const hasPaymentConfiguration = config.paymentProviderTrustStore !== undefined || config.trustedPaymentProviders !== undefined;
  if ((paymentRequired || hasPaymentConfiguration) && (!config.paymentProviderTrustStore ||
      !validateTrustStore(config.paymentProviderTrustStore).ok ||
      !validateTrustedPaymentProvidersV2(config.trustedPaymentProviders, config.paymentProviderTrustStore))) {
    throw new TypeError("PSD2 receiver trust configuration is invalid");
  }
  const receiverNow = (config.clock ?? (() => new Date()))();
  const issuerAnchor = config.regulatoryTrustStore.keys.find((key) => key.publicKeyId === config.regulatoryIssuerPublicKeyId);
  if (!Number.isFinite(receiverNow.getTime()) || !issuerAnchor ||
      !checkTrustedKey(config.regulatoryTrustStore, issuerAnchor.publicKey, receiverNow.toISOString(), "admit", receiverNow).valid ||
      config.trustedApprovers.some((item) => !config.regulatoryTrustStore.keys.some((key) =>
        key.publicKeyId === item.publicKeyId && key.status === "active"))) {
    throw new TypeError("regulatory issuer and approver keys must be active receiver trust anchors");
  }
  const receiverConfig: RegulatoryPreExecutionConfig = {
    ...config,
    regulatoryPolicy: snapshotJson(config.regulatoryPolicy),
    regulatoryTrustStore: snapshotJson(config.regulatoryTrustStore),
    trustedApprovers: snapshotJson(config.trustedApprovers),
    ...(config.privacyReferencePolicy ? { privacyReferencePolicy: snapshotJson(config.privacyReferencePolicy) } : {}),
    ...(config.paymentProviderTrustStore ? { paymentProviderTrustStore: snapshotJson(config.paymentProviderTrustStore) } : {}),
    ...(config.trustedPaymentProviders ? { trustedPaymentProviders: snapshotJson(config.trustedPaymentProviders) } : {}),
  };
  return async (input) => {
    const captured = snapshotJson(input);
    if (!captured || typeof captured !== "object" || Array.isArray(captured) ||
        Object.keys(captured).some((key) => !["request", "authority", "delegationChain", "regulatoryEvidence", "approvals", "paymentAuthorization"].includes(key)) ||
        !Array.isArray(captured.approvals) || captured.approvals.length > 32) {
      throw new BesaAdmissionError("SCHEMA_REGULATORY_ADMISSION_INVALID");
    }
    if (captured.approvals.length > 0 && !receiverConfig.approvalNonceStore) {
      throw new BesaAdmissionError(REGULATORY_APPROVAL_NONCE_REASON.STORE_REQUIRED);
    }
    assertRegulatory(captured, receiverConfig, (receiverConfig.clock ?? (() => new Date()))());
    const runAdmission = withPreExecutionAdmission(receiverConfig, async (admissionInput) => {
      const admittedAt = (receiverConfig.clock ?? (() => new Date()))();
      assertRegulatory(captured, receiverConfig, admittedAt);
      await consumeApprovalNoncesOrFail(captured.approvals, receiverConfig, admittedAt);
      // The nonce store may be slow. Revalidate expiry and receiver policy after its await,
      // immediately before handing control to the protected executor.
      const executionAt = (receiverConfig.clock ?? (() => new Date()))();
      assertRegulatory(captured, receiverConfig, executionAt);
      return execute(admissionInput);
    });
    return runAdmission({ request: captured.request, authority: captured.authority,
      ...(captured.delegationChain === undefined ? {} : { delegationChain: captured.delegationChain }) });
  };
}

export function bindRegulatoryPolicyToRequest(
  input: PreExecutionAdmissionInput, config: RegulatoryPreExecutionConfig,
): PreExecutionAdmissionInput {
  const binding = expectedBinding(config);
  const context = { ...input.request.context,
    [BINDING_KEY]: binding as unknown as import("./action.js").JsonObject };
  return { ...input, request: { ...input.request, context,
    action: { ...input.request.action, contextHash: hashRequest(context) } } };
}

export function bindPaymentAuthorizationToRequest(
  input: PreExecutionAdmissionInput, authorization: PaymentAuthorizationV2,
): PreExecutionAdmissionInput {
  const binding = { version: 2, intentDigest: hashPaymentIntentV2(authorization.intent),
    providerEvidenceDigest: hashPaymentProviderEvidenceV2(authorization.evidence) };
  const context = { ...input.request.context,
    besaPaymentAuthorizationV2: binding as unknown as import("./action.js").JsonObject };
  return { ...input, request: { ...input.request, context,
    action: { ...input.request.action, contextHash: hashRequest(context) } } };
}

// Atomically consumes each approval nonce before the protected handler runs. Fails closed on replay,
// on a store that is not enforced, on store errors and on a missing store when approvals are present.
async function consumeApprovalNoncesOrFail(approvals: HumanApprovalV2[], config: RegulatoryPreExecutionConfig, at: Date): Promise<void> {
  if (approvals.length === 0) return;
  if (!config.approvalNonceStore) throw new BesaAdmissionError(REGULATORY_APPROVAL_NONCE_REASON.STORE_REQUIRED);
  const claim = await claimRegulatoryApprovalNoncesV2(approvals, config.approvalNonceStore, at);
  if (!claim.allowed) throw new BesaAdmissionError(claim.reasonCode);
}
