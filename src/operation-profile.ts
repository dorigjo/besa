import { verify as ed25519Verify } from "node:crypto";
import { canonicalize, isCanonicalBase64, publicKeyFromDer, publicKeyId, sha256Hex, signWithKeyPair,
  signatureMessage, type KeyPair } from "./crypto.js";
import type { PreExecutionAdmissionInput } from "./pre-execution.js";
import { hashRequest } from "./signing.js";
import { BesaAdmissionError, withPreExecutionAdmission, type PreExecutionRuntimeConfig } from "./pre-execution-runtime.js";
import { checkTrustedKey, validateTrustStore } from "./trust.js";
import type { TrustStore } from "./types.js";
import { snapshotJson } from "./snapshot.js";
import { STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2 } from "./regulatory-submission.js";
import { NCTS_LIFECYCLE_PROFILE_ADMISSION } from "./operation-profile-internal.js";

const PROFILE_DOMAIN = "operation-profile-v2";
const DIGEST = /^[a-f0-9]{64}$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const PROFILE_ID = /^urn:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

function exactMatch(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

export interface OperationProfileDefinitionBodyV2 {
  artifactVersion: 2;
  profileId: string;
  profileVersion: string;
  actionType: string;
  payloadParameter: string;
  requiredAttributes: string[];
  requiredEvidenceKinds: Array<{ kind: string; trustedIssuerIds: string[] }>;
  payloadSchema?: { schemaId: string; version: string; sha256: string };
}
export interface SignedOperationProfileV2 extends OperationProfileDefinitionBodyV2 {
  issuerId: string;
  issuerPublicKey: string;
  issuerPublicKeyId: string;
  issuedAt: string;
  expiresAt: string;
  algorithm: "ed25519";
  signature: string;
}

export interface ReceiverOperationProfilePinV2 {
  profile: SignedOperationProfileV2;
  tenantId: string;
  entityReference: string;
  destination: string;
  jurisdiction: string;
}

export interface OperationProfileEvidenceV2 {
  kind: string;
  issuerId: string;
  reference: string;
  digest: string;
}

export interface OperationProfileIntentV2 {
  version: 2;
  profileId: string;
  profileVersion: string;
  profileDigest: string;
  receiverConfigDigest: string;
  actionType: string;
  entityReference: string;
  destination: string;
  jurisdiction: string;
  payloadDigest: string;
  evidence: OperationProfileEvidenceV2[];
  attributes: Record<string, string>;
}

export interface OperationProfileReceiverConfigV2 {
  profiles: ReceiverOperationProfilePinV2[];
  /** Action types already governed by strict named profiles; custom profiles may not shadow them. */
  strictActionTypes: string[];
  profileTrustStore: TrustStore;
  validatePayload?: (pin: NonNullable<SignedOperationProfileV2["payloadSchema"]>, payload: unknown) => boolean | Promise<boolean>;
  /** Receiver-owned deterministic domain check. Must not fetch sender-selected schemas or trust sender claims. */
  validateOperation?: (profile: SignedOperationProfileV2, payload: unknown,
    intent: OperationProfileIntentV2, input: PreExecutionAdmissionInput) => boolean | Promise<boolean>;
  verifyEvidence?: (evidence: readonly OperationProfileEvidenceV2[],
    requirements: SignedOperationProfileV2["requiredEvidenceKinds"],
    input: PreExecutionAdmissionInput) => boolean | Promise<boolean>;
}

function profileBody(profile: SignedOperationProfileV2 | OperationProfileDefinitionBodyV2): OperationProfileDefinitionBodyV2 {
  return {
    artifactVersion: 2, profileId: profile.profileId, profileVersion: profile.profileVersion,
    actionType: profile.actionType, payloadParameter: profile.payloadParameter,
    requiredAttributes: [...profile.requiredAttributes],
    requiredEvidenceKinds: profile.requiredEvidenceKinds.map((entry) => ({
      kind: entry.kind, trustedIssuerIds: [...entry.trustedIssuerIds],
    })),
    ...(profile.payloadSchema ? { payloadSchema: { ...profile.payloadSchema } } : {}),
  };
}

function validBody(value: unknown): value is OperationProfileDefinitionBodyV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const body = value as Record<string, unknown>;
  const keys = Object.keys(body).sort().join(",");
  if (keys !== "actionType,artifactVersion,payloadParameter,profileId,profileVersion,requiredAttributes,requiredEvidenceKinds" &&
      keys !== "actionType,artifactVersion,payloadParameter,payloadSchema,profileId,profileVersion,requiredAttributes,requiredEvidenceKinds") return false;
  if (body.artifactVersion !== 2 || typeof body.profileId !== "string" || !exactMatch(PROFILE_ID, body.profileId) ||
      typeof body.profileVersion !== "string" || !/^\d+\.\d+\.\d+$/.test(body.profileVersion) ||
      typeof body.actionType !== "string" || !exactMatch(IDENTIFIER, body.actionType) ||
      typeof body.payloadParameter !== "string" || !exactMatch(IDENTIFIER, body.payloadParameter) ||
      !Array.isArray(body.requiredAttributes) || body.requiredAttributes.length > 32 ||
      body.requiredAttributes.some((name) => typeof name !== "string" || !exactMatch(IDENTIFIER, name)) ||
      new Set(body.requiredAttributes).size !== body.requiredAttributes.length ||
      !Array.isArray(body.requiredEvidenceKinds) || body.requiredEvidenceKinds.length > 16) return false;
  const kinds = new Set<string>();
  for (const requirement of body.requiredEvidenceKinds) {
    if (!requirement || typeof requirement !== "object" || Array.isArray(requirement) ||
        Object.keys(requirement).sort().join(",") !== "kind,trustedIssuerIds" ||
        typeof requirement.kind !== "string" || !exactMatch(IDENTIFIER, requirement.kind) || kinds.has(requirement.kind) ||
        !Array.isArray(requirement.trustedIssuerIds) || requirement.trustedIssuerIds.length === 0 ||
        requirement.trustedIssuerIds.some((issuer: unknown) => typeof issuer !== "string" || !exactMatch(IDENTIFIER, issuer)) ||
        new Set(requirement.trustedIssuerIds).size !== requirement.trustedIssuerIds.length) return false;
    kinds.add(requirement.kind);
  }
  if (body.payloadSchema !== undefined) {
    const schema = body.payloadSchema as Record<string, unknown> | null;
    if (!schema || typeof schema !== "object" || Array.isArray(schema) ||
        Object.keys(schema).sort().join(",") !== "schemaId,sha256,version" ||
        typeof schema.schemaId !== "string" || !exactMatch(IDENTIFIER, schema.schemaId) ||
        typeof schema.version !== "string" || !/^\d+(?:\.\d+){0,3}$/.test(schema.version) ||
        typeof schema.sha256 !== "string" || !exactMatch(DIGEST, schema.sha256)) return false;
  }
  return true;
}

export function createOperationProfileV2(
  definition: OperationProfileDefinitionBodyV2,
  issuerId: string,
  keyPair: KeyPair,
  issuedAt: string,
  expiresAt: string,
): SignedOperationProfileV2 {
  if (!validBody(definition) || !exactMatch(IDENTIFIER, issuerId) || !Number.isFinite(Date.parse(issuedAt)) ||
      !Number.isFinite(Date.parse(expiresAt)) || new Date(issuedAt).toISOString() !== issuedAt ||
      new Date(expiresAt).toISOString() !== expiresAt || Date.parse(expiresAt) <= Date.parse(issuedAt)) {
    throw new TypeError("operation profile definition is invalid");
  }
  const body = profileBody(definition);
  const signed = { ...body, issuerId, issuerPublicKey: keyPair.publicKeyDer,
    issuerPublicKeyId: publicKeyId(keyPair.publicKeyDer), issuedAt, expiresAt, algorithm: "ed25519" as const };
  return { ...signed, signature: signWithKeyPair(signatureMessage(PROFILE_DOMAIN, signed), keyPair).toString("base64") };
}

export function hashOperationProfileV2(profile: SignedOperationProfileV2): string {
  const { signature: _signature, ...signed } = profile;
  return sha256Hex(`${PROFILE_DOMAIN}:digest\0${canonicalize(signed)}`);
}

export function verifyOperationProfileV2(
  value: unknown, trustStore: TrustStore, at = new Date(),
): { valid: boolean; reasonCode: string; profileDigest?: string } {
  try {
    const profile = snapshotJson(value) as SignedOperationProfileV2;
    if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
      return { valid: false, reasonCode: "OP_PROFILE_SCHEMA_INVALID" };
    }
    const allowed = ["actionType", "algorithm", "artifactVersion", "expiresAt", "issuerId", "issuerPublicKey",
      "issuerPublicKeyId", "issuedAt", "payloadParameter", "payloadSchema", "profileId", "profileVersion",
      "requiredAttributes", "requiredEvidenceKinds", "signature"];
    if (Object.keys(profile).some((key) => !allowed.includes(key)) ||
        !validBody(profileBody(profile)) || typeof profile.issuerId !== "string" || !exactMatch(IDENTIFIER, profile.issuerId) ||
        typeof profile.issuerPublicKey !== "string" || typeof profile.issuerPublicKeyId !== "string" ||
        typeof profile.issuedAt !== "string" || typeof profile.expiresAt !== "string" || profile.algorithm !== "ed25519" ||
        typeof profile.signature !== "string" || profile.signature.length > 256 || !isCanonicalBase64(profile.signature) ||
        !Number.isFinite(at.getTime()) || !Number.isFinite(Date.parse(profile.issuedAt)) ||
        new Date(profile.issuedAt).toISOString() !== profile.issuedAt || !Number.isFinite(Date.parse(profile.expiresAt)) ||
        new Date(profile.expiresAt).toISOString() !== profile.expiresAt || Date.parse(profile.issuedAt) > at.getTime() ||
        Date.parse(profile.expiresAt) <= at.getTime() || !validateTrustStore(trustStore).ok) {
      return { valid: false, reasonCode: "OP_PROFILE_SCHEMA_INVALID" };
    }
    const trust = checkTrustedKey(trustStore, profile.issuerPublicKey, profile.issuedAt, "admit", at);
    if (!trust.valid || profile.issuerPublicKeyId !== publicKeyId(profile.issuerPublicKey)) {
      return { valid: false, reasonCode: "OP_PROFILE_ISSUER_UNTRUSTED" };
    }
    const { signature, ...signed } = profile;
    const valid = ed25519Verify(null, signatureMessage(PROFILE_DOMAIN, signed), publicKeyFromDer(profile.issuerPublicKey),
      Buffer.from(signature, "base64"));
    return valid ? { valid: true, reasonCode: "OP_PROFILE_VERIFIED", profileDigest: hashOperationProfileV2(profile) }
      : { valid: false, reasonCode: "OP_PROFILE_SIGNATURE_INVALID" };
  } catch {
    return { valid: false, reasonCode: "OP_PROFILE_SCHEMA_INVALID" };
  }
}

function receiverConfigBody(pin: ReceiverOperationProfilePinV2, profileDigest: string) {
  return { profileId: pin.profile.profileId, profileVersion: pin.profile.profileVersion, profileDigest,
    actionType: pin.profile.actionType, payloadParameter: pin.profile.payloadParameter,
    tenantId: pin.tenantId, entityReference: pin.entityReference, destination: pin.destination,
    jurisdiction: pin.jurisdiction };
}

export function createOperationProfileIntentV2(
  pin: ReceiverOperationProfilePinV2,
  payload: unknown,
  evidence: OperationProfileEvidenceV2[],
  attributes: Record<string, string>,
): OperationProfileIntentV2 {
  const digest = hashOperationProfileV2(pin.profile);
  return { version: 2, profileId: pin.profile.profileId, profileVersion: pin.profile.profileVersion,
    profileDigest: digest, receiverConfigDigest: sha256Hex(`${PROFILE_DOMAIN}:receiver\0${canonicalize(receiverConfigBody(pin, digest))}`),
    actionType: pin.profile.actionType, entityReference: pin.entityReference, destination: pin.destination,
    jurisdiction: pin.jurisdiction, payloadDigest: hashRequest(payload), evidence: structuredClone(evidence),
    attributes: structuredClone(attributes) };
}

function validIntent(value: unknown): value is OperationProfileIntentV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const intent = value as Record<string, unknown>;
  if (Object.keys(intent).sort().join(",") !== "actionType,attributes,destination,entityReference,evidence,jurisdiction,payloadDigest,profileDigest,profileId,profileVersion,receiverConfigDigest,version" ||
      intent.version !== 2 || typeof intent.profileId !== "string" || !exactMatch(PROFILE_ID, intent.profileId) ||
      typeof intent.profileVersion !== "string" || typeof intent.actionType !== "string" || !exactMatch(IDENTIFIER, intent.actionType) ||
      typeof intent.entityReference !== "string" || !exactMatch(IDENTIFIER, intent.entityReference) ||
      typeof intent.destination !== "string" || !exactMatch(IDENTIFIER, intent.destination) ||
      typeof intent.jurisdiction !== "string" || !exactMatch(IDENTIFIER, intent.jurisdiction) ||
      typeof intent.profileDigest !== "string" || !exactMatch(DIGEST, intent.profileDigest) ||
      typeof intent.receiverConfigDigest !== "string" || !exactMatch(DIGEST, intent.receiverConfigDigest) ||
      typeof intent.payloadDigest !== "string" || !exactMatch(DIGEST, intent.payloadDigest) ||
      !Array.isArray(intent.evidence) || intent.evidence.length > 32 ||
      !intent.attributes || typeof intent.attributes !== "object" || Array.isArray(intent.attributes)) return false;
  const evidenceKeys = new Set<string>();
  for (const item of intent.evidence) {
    if (!item || typeof item !== "object" || Array.isArray(item) ||
        Object.keys(item).sort().join(",") !== "digest,issuerId,kind,reference" ||
        typeof item.kind !== "string" || !exactMatch(IDENTIFIER, item.kind) ||
        typeof item.issuerId !== "string" || !exactMatch(IDENTIFIER, item.issuerId) ||
        typeof item.reference !== "string" || !exactMatch(IDENTIFIER, item.reference) ||
        typeof item.digest !== "string" || !exactMatch(DIGEST, item.digest) || evidenceKeys.has(item.kind)) return false;
    evidenceKeys.add(item.kind);
  }
  return Object.values(intent.attributes).every((item) => typeof item === "string" && exactMatch(IDENTIFIER, item));
}

export function withOperationProfileAdmissionV2<TResult>(
  runtime: PreExecutionRuntimeConfig,
  receiver: OperationProfileReceiverConfigV2,
  execute: (input: PreExecutionAdmissionInput) => TResult | Promise<TResult>,
): (input: PreExecutionAdmissionInput) => ReturnType<ReturnType<typeof withPreExecutionAdmission>> {
  if (!receiver || !Array.isArray(receiver.profiles) || receiver.profiles.length < 1 || receiver.profiles.length > 4096 ||
      !Array.isArray(receiver.strictActionTypes) || receiver.strictActionTypes.some((item) => typeof item !== "string" || !exactMatch(IDENTIFIER, item)) ||
      new Set(receiver.strictActionTypes).size !== receiver.strictActionTypes.length ||
      !validateTrustStore(receiver.profileTrustStore).ok) throw new TypeError("operation profile receiver config is invalid");
  const pins = new Map<string, ReceiverOperationProfilePinV2>();
  const actions = new Set([...STRICT_REGULATORY_SUBMISSION_ACTION_TYPES_V2, ...receiver.strictActionTypes]);
  const dedicatedNctsLifecycleAdmission = (receiver as OperationProfileReceiverConfigV2 &
    { [NCTS_LIFECYCLE_PROFILE_ADMISSION]?: true })[NCTS_LIFECYCLE_PROFILE_ADMISSION] === true;
  const nctsLifecycleActions = new Set(["ncts.transit.amend", "ncts.transit.invalidate"]);
  const at = runtime.clock?.() ?? new Date();
  if (!(at instanceof Date) || !Number.isFinite(at.getTime())) throw new TypeError("operation profile clock is invalid");
  for (const pinValue of receiver.profiles) {
    const pin = snapshotJson(pinValue);
    const verified = verifyOperationProfileV2(pin.profile, receiver.profileTrustStore, at);
    if (!verified.valid || !verified.profileDigest || !exactMatch(IDENTIFIER, pin.tenantId) ||
        !exactMatch(IDENTIFIER, pin.entityReference) || !exactMatch(IDENTIFIER, pin.destination) || !exactMatch(IDENTIFIER, pin.jurisdiction) ||
        (actions.has(pin.profile.actionType) &&
          !(dedicatedNctsLifecycleAdmission && nctsLifecycleActions.has(pin.profile.actionType))) ||
        pins.has(pin.profile.profileId)) {
      throw new TypeError("operation profile pin is invalid or conflicts with a strict profile");
    }
    actions.add(pin.profile.actionType);
    pins.set(pin.profile.profileId, pin);
  }
  const validateBinding = (input: PreExecutionAdmissionInput, at: Date) => {
    const intent = input.request.parameters.besaOperationProfileV2;
    if (!validIntent(intent)) throw new BesaAdmissionError("OP_PROFILE_INTENT_INVALID");
    const pin = pins.get(intent.profileId);
    if (!pin) throw new BesaAdmissionError("OP_PROFILE_UNKNOWN");
    const verified = verifyOperationProfileV2(pin.profile, receiver.profileTrustStore, at);
    const payload = input.request.parameters[pin.profile.payloadParameter];
    let payloadDigest: string;
    try { payloadDigest = hashRequest(payload); } catch { throw new BesaAdmissionError("OP_PROFILE_PAYLOAD_INVALID"); }
    const digest = verified.profileDigest;
    const expectedReceiverDigest = sha256Hex(`${PROFILE_DOMAIN}:receiver\0${canonicalize(receiverConfigBody(pin, digest ?? ""))}`);
    if (!verified.valid || !digest || intent.profileVersion !== pin.profile.profileVersion ||
        intent.profileDigest !== digest || intent.receiverConfigDigest !== expectedReceiverDigest ||
        intent.actionType !== pin.profile.actionType ||
        intent.actionType !== `${input.request.action.tool}.${input.request.action.operation}` ||
        intent.entityReference !== pin.entityReference || intent.destination !== pin.destination ||
        intent.jurisdiction !== pin.jurisdiction || input.request.audience !== pin.destination ||
        input.request.context.tenantId !== pin.tenantId || intent.payloadDigest !== payloadDigest ||
        !pin.profile.requiredAttributes.every((name) => Object.hasOwn(intent.attributes, name)) ||
        Object.keys(intent.attributes).some((name) => !pin.profile.requiredAttributes.includes(name))) {
      throw new BesaAdmissionError("OP_PROFILE_BINDING_INVALID");
    }
    const evidenceByKind = new Map(intent.evidence.map((entry) => [entry.kind, entry]));
    if (evidenceByKind.size !== pin.profile.requiredEvidenceKinds.length ||
        pin.profile.requiredEvidenceKinds.some((requirement) => {
          const item = evidenceByKind.get(requirement.kind);
          return !item || !requirement.trustedIssuerIds.includes(item.issuerId);
        })) throw new BesaAdmissionError("OP_PROFILE_EVIDENCE_REQUIRED");
    return { intent, pin, payload };
  };
  const protectedExecute = withPreExecutionAdmission(runtime, async (input) => {
    const at = runtime.clock?.() ?? new Date();
    const { intent, pin, payload } = validateBinding(input, at);
    if (pin.profile.requiredEvidenceKinds.length > 0) {
      if (typeof receiver.verifyEvidence !== "function" ||
          !(await receiver.verifyEvidence(intent.evidence, pin.profile.requiredEvidenceKinds, input))) {
        throw new BesaAdmissionError("OP_PROFILE_EVIDENCE_UNVERIFIED");
      }
    }
    if (pin.profile.payloadSchema) {
      if (typeof receiver.validatePayload !== "function" ||
          !(await receiver.validatePayload(pin.profile.payloadSchema, payload))) {
        throw new BesaAdmissionError("OP_PROFILE_PAYLOAD_SCHEMA_REJECTED");
      }
    }
    if (receiver.validateOperation) {
      let valid = false;
      try { valid = await receiver.validateOperation(pin.profile, payload, intent, input); } catch { /* fail closed */ }
      if (!valid) throw new BesaAdmissionError("OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
    }
    return execute(input);
  });
  return async (input) => {
    const at = runtime.clock?.() ?? new Date();
    const safeInput = snapshotJson(input);
    const { intent, pin, payload } = validateBinding(safeInput, at);
    if (receiver.validateOperation) {
      let valid = false;
      try { valid = await receiver.validateOperation(pin.profile, payload, intent, safeInput); } catch { /* fail closed */ }
      if (!valid) throw new BesaAdmissionError("OP_PROFILE_DOMAIN_VALIDATION_REJECTED");
    }
    return protectedExecute(safeInput) as ReturnType<ReturnType<typeof withPreExecutionAdmission>>;
  };
}
