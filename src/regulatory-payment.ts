import { sign as ed25519Sign, verify as ed25519Verify } from "node:crypto";
import {
  canonicalize, privateKeyFromDer, publicKeyFromDer, publicKeyId, sha256Hex, type KeyPair,
  validateKeyPair,
} from "./crypto.js";
import { validateActionEnvelope, type ActionEnvelopeV1 } from "./action.js";
import { hashRequest } from "./signing.js";
import { checkTrustedKey } from "./trust.js";
import type { TrustStore } from "./types.js";

export type PaymentAuthorizationDispositionV2 = "AUTHENTICATED" | "EXEMPTION_VERIFIED";

export interface PaymentIntentV2 {
  artifactVersion: 2;
  paymentIntentId: string;
  payerReferenceDigest: string;
  payeeIdentityDigest: string;
  amountMinor: number;
  currency: string;
  providerId: string;
  receiverAudience: string;
  tenantId: string;
  authorizationReference: string;
  actionDigest: string;
  parametersDigest: string;
  expiresAt: string;
  nonce: string;
}

export interface PaymentProviderEvidenceV2 {
  artifactVersion: 2;
  paymentIntentDigest: string;
  providerId: string;
  authorizationReference: string;
  disposition: PaymentAuthorizationDispositionV2;
  issuedAt: string;
  validUntil: string;
  issuerPublicKey: string;
  issuerPublicKeyId: string;
  algorithm: "ed25519";
  signature: string;
}

export interface TrustedPaymentProviderV2 {
  providerId: string;
  publicKeyIds: string[];
}

export interface PaymentAuthorizationV2 {
  intent: PaymentIntentV2;
  evidence: PaymentProviderEvidenceV2;
}

const INTENT_DOMAIN = "besa:payment-intent:v2\0";
const PROVIDER_EVIDENCE_DOMAIN = "besa:payment-provider-evidence:v2\0";
const HASH = /^[a-f0-9]{64}$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const NONCE = /^[A-Za-z0-9_-]{16,128}$/;
const TEXT = /^[^\u0000-\u001f\u007f]{1,512}$/;

export function hashPaymentActionBindingV2(value: unknown): string {
  const check = validateActionEnvelope(value);
  if (!check.ok || !check.action) throw new TypeError("PAYMENT_ACTION_INVALID");
  const action = check.action;
  const binding = {
    artifactVersion: action.artifactVersion,
    principalId: action.principalId,
    agentId: action.agentId,
    authority: action.authority,
    tool: action.tool,
    operation: action.operation,
    resource: action.resource,
    scopes: action.scopes,
    constraints: action.constraints,
    expiresAt: action.expiresAt,
    nonce: action.nonce,
    riskClass: action.riskClass,
  };
  return sha256Hex(`besa:payment-action-binding:v2\0${canonicalize(binding)}`);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function iso(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function strictCopy<T>(value: unknown, limit = 65_536): T | undefined {
  try {
    const json = canonicalize(value);
    if (Buffer.byteLength(json, "utf8") > limit) return undefined;
    return JSON.parse(json) as T;
  } catch { return undefined; }
}

export function validatePaymentIntentV2(value: unknown): value is PaymentIntentV2 {
  const intent = strictCopy<PaymentIntentV2>(value);
  if (!intent || !isObject(intent)) return false;
  const keys = ["artifactVersion", "paymentIntentId", "payerReferenceDigest", "payeeIdentityDigest", "amountMinor",
    "currency", "providerId", "receiverAudience", "tenantId", "authorizationReference", "actionDigest", "parametersDigest", "expiresAt", "nonce"];
  try {
    return Object.keys(intent).length === keys.length && Object.keys(intent).every((key) => keys.includes(key)) &&
      intent.artifactVersion === 2 && SAFE_ID.test(intent.paymentIntentId) &&
      HASH.test(intent.payerReferenceDigest) && HASH.test(intent.payeeIdentityDigest) &&
      Number.isSafeInteger(intent.amountMinor) && intent.amountMinor > 0 && /^[A-Z]{3}$/.test(intent.currency) &&
      [intent.providerId, intent.receiverAudience, intent.tenantId, intent.authorizationReference].every((item) =>
        typeof item === "string" && TEXT.test(item)) && HASH.test(intent.actionDigest) && HASH.test(intent.parametersDigest) && iso(intent.expiresAt) &&
      NONCE.test(intent.nonce);
  } catch { return false; }
}

export function hashPaymentIntentV2(value: unknown): string {
  const intent = strictCopy<PaymentIntentV2>(value);
  if (!intent || !validatePaymentIntentV2(intent)) throw new TypeError("PAYMENT_INTENT_INVALID");
  return sha256Hex(`${INTENT_DOMAIN}${canonicalize(intent)}`);
}

export function createPaymentProviderEvidenceV2(input: {
  intent: PaymentIntentV2;
  disposition: PaymentAuthorizationDispositionV2;
  issuedAt: string;
  validUntil: string;
}, keyPair: KeyPair): PaymentProviderEvidenceV2 {
  if (!validatePaymentIntentV2(input.intent) || !["AUTHENTICATED", "EXEMPTION_VERIFIED"].includes(input.disposition) ||
      !iso(input.issuedAt) || !iso(input.validUntil) || !validateKeyPair(keyPair) ||
      Date.parse(input.validUntil) <= Date.parse(input.issuedAt) ||
      Date.parse(input.validUntil) > Date.parse(input.intent.expiresAt)) {
    throw new TypeError("PAYMENT_PROVIDER_EVIDENCE_INPUT_INVALID");
  }
  const body: Omit<PaymentProviderEvidenceV2, "signature"> = {
    artifactVersion: 2,
    paymentIntentDigest: hashPaymentIntentV2(input.intent),
    providerId: input.intent.providerId,
    authorizationReference: input.intent.authorizationReference,
    disposition: input.disposition,
    issuedAt: input.issuedAt,
    validUntil: input.validUntil,
    issuerPublicKey: keyPair.publicKeyDer,
    issuerPublicKeyId: publicKeyId(keyPair.publicKeyDer),
    algorithm: "ed25519",
  };
  return { ...body, signature: ed25519Sign(null,
    Buffer.from(`${PROVIDER_EVIDENCE_DOMAIN}${canonicalize(body)}`, "utf8"), privateKeyFromDer(keyPair.privateKeyDer)).toString("base64") };
}

function validateProviderEvidence(value: unknown): value is PaymentProviderEvidenceV2 {
  const evidence = strictCopy<PaymentProviderEvidenceV2>(value);
  if (!evidence || !isObject(evidence)) return false;
  const keys = ["artifactVersion", "paymentIntentDigest", "providerId", "authorizationReference", "disposition",
    "issuedAt", "validUntil", "issuerPublicKey", "issuerPublicKeyId", "algorithm", "signature"];
  try {
    return Object.keys(evidence).length === keys.length && Object.keys(evidence).every((key) => keys.includes(key)) &&
      evidence.artifactVersion === 2 && HASH.test(evidence.paymentIntentDigest) &&
      [evidence.providerId, evidence.authorizationReference].every((item) => typeof item === "string" && TEXT.test(item)) &&
      ["AUTHENTICATED", "EXEMPTION_VERIFIED"].includes(evidence.disposition) && iso(evidence.issuedAt) &&
      iso(evidence.validUntil) && Date.parse(evidence.validUntil) > Date.parse(evidence.issuedAt) &&
      typeof evidence.issuerPublicKey === "string" && publicKeyId(evidence.issuerPublicKey) === evidence.issuerPublicKeyId &&
      evidence.algorithm === "ed25519" && typeof evidence.signature === "string" &&
      Buffer.from(evidence.signature, "base64").length === 64 &&
      Buffer.from(evidence.signature, "base64").toString("base64") === evidence.signature;
  } catch { return false; }
}

export function hashPaymentProviderEvidenceV2(value: unknown): string {
  const evidence = strictCopy<PaymentProviderEvidenceV2>(value);
  if (!evidence || !validateProviderEvidence(evidence)) throw new TypeError("PAYMENT_PROVIDER_EVIDENCE_INVALID");
  return sha256Hex(`${PROVIDER_EVIDENCE_DOMAIN}digest\0${canonicalize(evidence)}`);
}

export function validateTrustedPaymentProvidersV2(value: unknown, trustStore?: TrustStore): value is TrustedPaymentProviderV2[] {
  if (!Array.isArray(value) || value.length > 64 || !trustStore) return false;
  const providers = strictCopy<TrustedPaymentProviderV2[]>(value);
  if (!providers) return false;
  const ids = new Set<string>();
  for (const provider of providers) {
    if (!isObject(provider) || Object.keys(provider).length !== 2 || !SAFE_ID.test(provider.providerId) ||
        ids.has(provider.providerId) || !Array.isArray(provider.publicKeyIds) || provider.publicKeyIds.length === 0 ||
        provider.publicKeyIds.length > 32 || provider.publicKeyIds.some((id) => typeof id !== "string" || !HASH.test(id)) ||
        new Set(provider.publicKeyIds).size !== provider.publicKeyIds.length ||
        provider.publicKeyIds.some((id) => !trustStore.keys.some((anchor) => anchor.publicKeyId === id && anchor.status === "active"))) {
      return false;
    }
    ids.add(provider.providerId);
  }
  return true;
}

export function verifyPaymentAuthorizationV2(value: unknown, expected: {
  action: ActionEnvelopeV1;
  parameters: Record<string, unknown>;
  tenantId: string;
  audience: string;
  trustedProviders: TrustedPaymentProviderV2[];
}, trustStore: TrustStore, at = new Date(), purpose: "admit" | "verify" = "verify"):
  { valid: boolean; reasonCode: string; disposition?: PaymentAuthorizationDispositionV2 } {
  const authorization = strictCopy<PaymentAuthorizationV2>(value, 131_072);
  const fail = (reasonCode: string) => ({ valid: false, reasonCode });
  if (!authorization || !isObject(authorization) || Object.keys(authorization).length !== 2 ||
      !validatePaymentIntentV2(authorization.intent) || !validateProviderEvidence(authorization.evidence)) {
    return fail("SCHEMA_PAYMENT_AUTHORIZATION_INVALID");
  }
  const { intent, evidence } = authorization;
  try {
    if (!Number.isFinite(at.getTime()) || intent.tenantId !== expected.tenantId ||
        intent.receiverAudience !== expected.audience || intent.actionDigest !== hashPaymentActionBindingV2(expected.action) ||
        intent.parametersDigest !== expected.action.requestHash || expected.action.requestHash !== hashRequest(expected.parameters) ||
        Date.parse(intent.expiresAt) <= at.getTime()) {
      return fail("PAYMENT_INTENT_BINDING_OR_EXPIRY_MISMATCH");
    }
    const parameterBindings: Record<string, unknown> = {
      paymentIntentId: intent.paymentIntentId,
      payerReferenceDigest: intent.payerReferenceDigest,
      payeeIdentityDigest: intent.payeeIdentityDigest,
      amountMinor: intent.amountMinor,
      currency: intent.currency,
      providerId: intent.providerId,
      authorizationReference: intent.authorizationReference,
    };
    if (Object.entries(parameterBindings).some(([key, value]) => expected.parameters[key] !== value)) {
      return fail("PAYMENT_PARAMETERS_MISMATCH");
    }
    const providerBinding = expected.trustedProviders.find((item) => item.providerId === intent.providerId);
    if (!providerBinding || evidence.providerId !== intent.providerId ||
        evidence.authorizationReference !== intent.authorizationReference ||
        evidence.paymentIntentDigest !== hashPaymentIntentV2(intent) ||
        !providerBinding.publicKeyIds.includes(evidence.issuerPublicKeyId)) {
      return fail("PAYMENT_PROVIDER_OR_INTENT_UNTRUSTED");
    }
    const { signature, ...body } = evidence;
    if (!ed25519Verify(null, Buffer.from(`${PROVIDER_EVIDENCE_DOMAIN}${canonicalize(body)}`, "utf8"),
      publicKeyFromDer(evidence.issuerPublicKey), Buffer.from(signature, "base64"))) {
      return fail("SIGNATURE_PAYMENT_PROVIDER_EVIDENCE_INVALID");
    }
    if (!checkTrustedKey(trustStore, evidence.issuerPublicKey, evidence.issuedAt, purpose, at).valid ||
        Date.parse(evidence.issuedAt) > at.getTime() || Date.parse(evidence.validUntil) <= at.getTime() ||
        Date.parse(evidence.validUntil) > Date.parse(intent.expiresAt)) {
      return fail("PAYMENT_PROVIDER_EVIDENCE_EXPIRED_OR_UNTRUSTED");
    }
    return { valid: true, reasonCode: evidence.disposition === "AUTHENTICATED"
      ? "PAYMENT_PROVIDER_AUTHORIZATION_VERIFIED" : "PAYMENT_PROVIDER_EXEMPTION_ATTESTATION_VERIFIED",
    disposition: evidence.disposition };
  } catch { return fail("PAYMENT_AUTHORIZATION_VERIFIER_ERROR"); }
}
