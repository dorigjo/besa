import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";
import { validateCarfExchangePayloadBinding, validateEmirAarBundleV2, validateGermanIntrastatProfile,
  validateNctsP6SubmissionBindings } from "./official-schema.mjs";
import {
  canonicalize,
  classifyAction,
  hashActionClassificationPolicy,
  hashPreExecutionReceipt,
  parseArtifactJson,
  validateActionClassificationPolicy,
  verifyActionEvidence,
  verifyPreExecutionAdmission,
  hashPreExecutionRequest,
  validateRegulatoryPolicyBundleV2,
  validateTrustStore,
  verifyRegulatoryEvidenceV2,
  hashRequest,
  REGULATORY_SUBMISSION_PROFILES_V2,
  validateRegulatorySubmissionV2,
  validateReceiverSubmissionProfilesV2,
} from "@dorigjo/besa";
import { validateCpscEfilingApiV4Payload, validateOfficialRegulatoryPayload } from "./official-schema.mjs";

const KEY_HASH = /^[a-f0-9]{64}$/;
const IDEMPOTENCY_KEY = /^[A-Za-z0-9._:-]{16,128}$/;

function digest(value) {
  return createHash("sha256").update(canonicalize(value), "utf8").digest("hex");
}

function tokenDigest(value) {
  return createHash("sha256").update(value, "utf8").digest();
}

function meterIdentifier(tenantId, idempotencyKey) {
  return createHash("sha256")
    .update("besa:commercial-meter-event:v1\0", "utf8")
    .update(tenantId, "utf8")
    .update("\0", "utf8")
    .update(idempotencyKey, "utf8")
    .digest("hex");
}

function validateTenants(tenants) {
  if (!Array.isArray(tenants) || tenants.length < 1 || tenants.length > 10_000) {
    throw new TypeError("tenant configuration must contain 1-10000 entries");
  }
  const ids = new Set();
  const hashes = new Set();
  for (const tenant of tenants) {
    if (!tenant || typeof tenant.id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(tenant.id) ||
        !KEY_HASH.test(tenant.apiKeySha256) || ids.has(tenant.id) || hashes.has(tenant.apiKeySha256) ||
        !tenant.verification || !Number.isSafeInteger(tenant.monthlyLimit) || tenant.monthlyLimit < 1 ||
        (tenant.verification.classificationPolicy !== undefined &&
          !validateActionClassificationPolicy(tenant.verification.classificationPolicy)) ||
        (tenant.verification.regulatory !== undefined && !validRegulatoryVerifierConfig(tenant.verification.regulatory))) {
      throw new TypeError("tenant configuration is invalid");
    }
    ids.add(tenant.id);
    hashes.add(tenant.apiKeySha256);
  }
  return tenants;
}

function validRegulatoryVerifierConfig(config) {
  const allowedKeys = ["policy", "issuerId", "issuerPublicKeyId", "executorId", "trustedApprovers", "trustStore",
    "submissionProfiles"];
  return config !== null && typeof config === "object" && !Array.isArray(config) &&
    Object.keys(config).every((key) => allowedKeys.includes(key)) &&
    [6, 7].includes(Object.keys(config).length) &&
    validateRegulatoryPolicyBundleV2(config.policy) &&
    typeof config.issuerId === "string" && /^[\x21-\x7e]{1,256}$/.test(config.issuerId) &&
    KEY_HASH.test(config.issuerPublicKeyId) && typeof config.executorId === "string" &&
    /^[\x21-\x7e]{1,256}$/.test(config.executorId) && Array.isArray(config.trustedApprovers) &&
    config.trustedApprovers.length <= 128 && validateTrustStore(config.trustStore).ok &&
    config.trustedApprovers.every((approver) => approver && typeof approver === "object" && !Array.isArray(approver) &&
      Object.keys(approver).length === 4 && Object.keys(approver).every((key) =>
        ["publicKeyId", "approverId", "authorityReference", "roles"].includes(key)) &&
      KEY_HASH.test(approver.publicKeyId) && typeof approver.approverId === "string" &&
      /^[\x21-\x7e]{1,256}$/.test(approver.approverId) && typeof approver.authorityReference === "string" &&
      /^[\x21-\x7e]{1,256}$/.test(approver.authorityReference) && Array.isArray(approver.roles) &&
      approver.roles.length > 0 && approver.roles.length <= 32 &&
      approver.roles.every((role) => typeof role === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(role)) &&
      new Set(approver.roles).size === approver.roles.length) &&
    new Set(config.trustedApprovers.map((approver) => approver.publicKeyId)).size === config.trustedApprovers.length &&
    new Set(config.trustedApprovers.map((approver) => approver.approverId)).size === config.trustedApprovers.length &&
    (config.submissionProfiles === undefined ||
      validateReceiverSubmissionProfilesV2(config.submissionProfiles, config.policy));
}

export async function verifyTenantRegulatorySubmissionBinding(input, regulatoryConfig, audience, now = new Date()) {
  const parameters = input?.request?.parameters;
  const submitted = parameters?.besaRegulatorySubmissionV2;
  const pinnedProfiles = regulatoryConfig?.submissionProfiles;
  if (pinnedProfiles === undefined) {
    return submitted === undefined
      ? { valid: true, reasonCode: "REGULATORY_SUBMISSION_NOT_CONFIGURED" }
      : { valid: false, reasonCode: "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" };
  }
  if (!validateRegulatorySubmissionV2(submitted)) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_SCHEMA_INVALID" };
  }
  const pinned = pinnedProfiles[submitted.profileId];
  const profile = REGULATORY_SUBMISSION_PROFILES_V2[submitted.profileId];
  const action = input.request.action;
  const pinnedSchema = pinned?.officialPayloadSchemas?.[submitted.actionType] ?? pinned?.officialPayloadSchema;
  if (submitted.profileId === "ICS2_AIR" &&
      !["ics2.ens.submit", "ics2.ens.amend"].includes(submitted.actionType)) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" };
  }
  if (submitted.profileId === "ICS2_AIR" && submitted.actionType.startsWith("ics2.ens.") &&
      ((pinned?.payloadValidationMode === "OFFICIAL_SCHEMA" && pinnedSchema === undefined) ||
        (pinned?.payloadValidationMode === "ENVELOPE_ONLY" &&
          (pinnedSchema !== undefined || submitted.actionType === "ics2.ens.submit")) ||
        (pinned?.payloadValidationMode === "OFFICIAL_SCHEMA" && submitted.actionType !== "ics2.ens.submit") ||
        !["OFFICIAL_SCHEMA", "ENVELOPE_ONLY"].includes(pinned?.payloadValidationMode))) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" };
  }
  if (submitted.profileId === "ICS2_MARITIME" &&
      (submitted.actionType !== "ics2.ens.submit" || pinnedSchema?.schemaId !== "ICS2_MARITIME_IE3F10_V3_XSD")) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" };
  }
  if (submitted.profileId === "CARF_DAC8" &&
      pinnedSchema?.schemaId !== "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3") {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" };
  }
  const expectedPayloadValidation = pinnedSchema
    ? { kind: "schema", pin: pinnedSchema }
    : pinned?.officialPayloadContract
      ? { kind: "contract", pin: pinned.officialPayloadContract }
      : undefined;
  const requiredDoraSchema = submitted.profileId === "DORA_ROI" && submitted.actionType === "dora.roi.submit" &&
    expectedPayloadValidation === undefined;
  const validationPinMatches = expectedPayloadValidation === undefined
    ? submitted.payloadValidation === undefined
    : submitted.payloadValidation !== undefined &&
      canonicalize(submitted.payloadValidation) === canonicalize(expectedPayloadValidation);
  if (!pinned || submitted.entityReference !== pinned.entityReference || submitted.destination !== pinned.destination ||
      submitted.destination !== audience || !pinned.schemaVersions.includes(submitted.schemaVersion) ||
      !pinned.actionTypes.includes(submitted.actionType) ||
      !validationPinMatches || requiredDoraSchema ||
      (profile.jurisdictionAttribute !== null && submitted.attributes[profile.jurisdictionAttribute] !== pinned.jurisdiction) ||
      submitted.actionType !== `${action.tool}.${action.operation}`) {
    return { valid: false, reasonCode: requiredDoraSchema ? "REGULATORY_SUBMISSION_PROFILE_NOT_CONFIGURED" :
      validationPinMatches ? "REGULATORY_SUBMISSION_PROFILE_BINDING_MISMATCH" : "REGULATORY_SUBMISSION_VALIDATOR_PIN_MISMATCH" };
  }
  if (submitted.profileId === "ICS2_AIR" &&
      (action.principalId !== pinned.technicalSenderBinding?.principalId ||
        submitted.attributes.technicalSenderReference !== pinned.technicalSenderBinding?.senderReference)) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED" };
  }
  if (submitted.profileId === "ICS2_MARITIME" &&
      (action.principalId !== pinned.technicalSenderBinding?.principalId ||
        submitted.attributes.technicalSenderReference !== pinned.technicalSenderBinding?.senderReference)) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED" };
  }
  if (submitted.profileId === "EUDR" &&
      ((pinned.operatorAccessBinding &&
        (action.principalId !== pinned.operatorAccessBinding.principalId ||
          submitted.attributes.operatorAccessIdentifier !== pinned.operatorAccessBinding.operatorAccessIdentifier)) ||
        (submitted.attributes.operatorAccessIdentifier !== undefined && !pinned.operatorAccessBinding))) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_OPERATOR_ACCESS_NOT_ACCEPTED" };
  }
  if (submitted.profileId === "FDA_PRIOR_NOTICE" &&
      submitted.attributes.submissionMethod !== pinned.submissionMethod) {
    return { valid: false, reasonCode: "FDA_PRIOR_NOTICE_METHOD_NOT_ACCEPTED" };
  }
  const policyProfile = regulatoryConfig.policy.profiles.find((item) => item.framework === profile.framework &&
    item.jurisdiction === pinned.jurisdiction);
  if (!policyProfile || !Object.hasOwn(parameters, pinned.payloadParameter)) {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_POLICY_OR_PAYLOAD_MISSING" };
  }
  try {
    if (submitted.payloadDigest !== hashRequest(parameters[pinned.payloadParameter])) {
      return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PAYLOAD_DIGEST_MISMATCH" };
    }
  } catch {
    return { valid: false, reasonCode: "REGULATORY_SUBMISSION_PAYLOAD_INVALID" };
  }
  if (pinnedSchema !== undefined) {
    const schema = await validateOfficialRegulatoryPayload(pinnedSchema,
      parameters[pinned.payloadParameter], now, submitted.actionType);
    if (!schema.valid) return schema;
    if (submitted.profileId === "DORA_ROI" && submitted.actionType === "dora.roi.submit" &&
        (schema.reportingEntityReference !== pinned.entityReference ||
          submitted.attributes.reportingEntityReference !== schema.reportingEntityReference ||
          typeof schema.referenceDate !== "string" ||
          submitted.reportingPeriod !== schema.referenceDate.slice(0, 4) ||
          submitted.attributes.reportingPeriod !== submitted.reportingPeriod)) {
      return { valid: false, reasonCode: "DORA_REPORT_ENTITY_OR_PERIOD_MISMATCH" };
    }
    if (submitted.profileId === "CARF_DAC8" && submitted.actionType === "carf.report.submit") {
      const expected = pinned.officialPayloadBindings;
      if (!expected || submitted.reportingPeriod !== expected.reportingPeriod.slice(0, 4) ||
          submitted.attributes.reportingPeriod !== submitted.reportingPeriod) {
        return { valid: false, reasonCode: "CARF_RECEIVER_BINDING_MISMATCH" };
      }
      const binding = validateCarfExchangePayloadBinding(parameters[pinned.payloadParameter], expected);
      if (!binding.valid) return binding;
    }
    if (submitted.profileId === "INTRASTAT_DE") {
      const domain = validateGermanIntrastatProfile(parameters[pinned.payloadParameter], {
        entityReference: pinned.entityReference,
        reportingPeriod: submitted.reportingPeriod,
        flow: submitted.attributes.flow,
        jurisdiction: pinned.jurisdiction,
      });
      if (!domain.valid) return domain;
    }
    if (submitted.profileId === "EU_EMIR" && submitted.actionType === "emir.aar.submit") {
      const domain = validateEmirAarBundleV2(parameters[pinned.payloadParameter], {
        entityReference: pinned.entityReference,
        reportingDate: submitted.attributes.reportingDate,
        jurisdiction: pinned.jurisdiction,
        representativenessRequired: pinned.representativenessRequired,
      });
      if (!domain.valid) return domain;
    }
    if (submitted.profileId === "NCTS_P6_IE") {
      const domain = validateNctsP6SubmissionBindings(parameters[pinned.payloadParameter], pinned, submitted);
      if (!domain.valid) return domain;
    }
  }
  if (pinned.officialPayloadContract !== undefined) {
    if (submitted.profileId !== "CPSC" || submitted.actionType !== "cpsc.certificate.submit") {
      return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_ACTION_MISMATCH" };
    }
    const contract = validateCpscEfilingApiV4Payload(pinned.officialPayloadContract,
      parameters[pinned.payloadParameter]);
    if (!contract.valid) return contract;
  }
  return { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" };
}

export function authenticateTenant(header, tenants) {
  validateTenants(tenants);
  const match = /^Bearer ([A-Za-z0-9._~-]{32,512})$/.exec(header ?? "");
  if (!match) return undefined;
  const candidate = tokenDigest(match[1]);
  let selected;
  for (const tenant of tenants) {
    const expected = Buffer.from(tenant.apiKeySha256, "hex");
    if (timingSafeEqual(candidate, expected)) selected = tenant;
  }
  return selected;
}

function requestEnvelope(body) {
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      (Object.keys(body).length < 2 || Object.keys(body).length > 4) ||
      !Object.hasOwn(body, "input") || !Object.hasOwn(body, "receipt") ||
      Object.keys(body).some((key) => !["input", "receipt", "execution", "regulatory"].includes(key))) return false;
  const input = body.input;
  if (input === null || typeof input !== "object" || Array.isArray(input) ||
      !Object.hasOwn(input, "request") || !Object.hasOwn(input, "authority")) return false;
  const execution = body.execution;
  if (execution !== undefined && (execution === null || typeof execution !== "object" || Array.isArray(execution) ||
      Object.keys(execution).length !== 2 || !Object.hasOwn(execution, "result") || !Object.hasOwn(execution, "evidence"))) return false;
  if (body.regulatory !== undefined && (body.regulatory === null || typeof body.regulatory !== "object" ||
      Array.isArray(body.regulatory) || Object.keys(body.regulatory).length !== 2 ||
      !Object.hasOwn(body.regulatory, "evidence") || !Object.hasOwn(body.regulatory, "approvals") ||
      !Array.isArray(body.regulatory.approvals) || body.regulatory.approvals.length > 32)) return false;
  return true;
}

export function createVerificationEngine({ tenants, usageStore, resolveTenant, tenantRateLimiter,
  clock = () => new Date(), benchmarkMetrics }) {
  if (resolveTenant !== undefined && typeof resolveTenant !== "function") {
    throw new TypeError("resolveTenant must be a function");
  }
  if (tenantRateLimiter !== undefined && typeof tenantRateLimiter !== "function") {
    throw new TypeError("tenantRateLimiter must be a function");
  }
  const configuredTenants = resolveTenant ? [] : validateTenants(tenants);
  if (!usageStore || typeof usageStore.reserve !== "function" ||
      typeof usageStore.getVerificationResult !== "function" ||
      typeof usageStore.completeVerification !== "function") {
    throw new TypeError("usage store reservation and idempotent result methods are required");
  }
  if (benchmarkMetrics !== undefined && typeof benchmarkMetrics.observe !== "function") {
    throw new TypeError("benchmark metric observer is invalid");
  }

  return Object.freeze({
    async verify({ authorization, idempotencyKey, rawBody }) {
      let tenant;
      try {
        tenant = resolveTenant
          ? await resolveTenant(authorization)
          : authenticateTenant(authorization, configuredTenants);
      } catch {
        return { status: 503, body: { valid: false, reasonCode: "API_KEY_STORE_UNAVAILABLE" } };
      }
      if (!tenant) return { status: 401, body: { valid: false, reasonCode: "API_KEY_INVALID" } };
      if (tenantRateLimiter) {
        let allowed;
        try { allowed = await tenantRateLimiter({ tenantId: tenant.id }); }
        catch { return { status: 503, body: { valid: false, reasonCode: "TENANT_RATE_LIMIT_STORE_UNAVAILABLE" } }; }
        if (typeof allowed !== "boolean") {
          return { status: 503, body: { valid: false, reasonCode: "TENANT_RATE_LIMIT_STATE_INVALID" } };
        }
        if (!allowed) return { status: 429, body: { valid: false, reasonCode: "TENANT_RATE_LIMITED" } };
      }
      if (!IDEMPOTENCY_KEY.test(idempotencyKey ?? "")) {
        return { status: 400, body: { valid: false, reasonCode: "IDEMPOTENCY_KEY_INVALID" } };
      }

      let body;
      try {
        body = parseArtifactJson(rawBody);
      } catch {
        return { status: 400, body: { valid: false, reasonCode: "JSON_INVALID" } };
      }
      if (!requestEnvelope(body)) {
        return { status: 400, body: { valid: false, reasonCode: "SCHEMA_REQUEST_INVALID" } };
      }

      let requestDigest;
      try {
        requestDigest = digest(body);
      } catch {
        return { status: 400, body: { valid: false, reasonCode: "CANONICAL_INPUT_INVALID" } };
      }

      let reservation;
      const verificationLeaseToken = randomUUID();
      try {
        const reservationStarted = benchmarkMetrics ? performance.now() : 0;
        reservation = await usageStore.reserve({
          tenantId: tenant.id,
          idempotencyKey,
          requestDigest,
          meterIdentifier: meterIdentifier(tenant.id, idempotencyKey),
          monthlyLimit: tenant.monthlyLimit,
          at: clock(),
          verificationLeaseToken,
        });
        if (benchmarkMetrics) benchmarkMetrics.observe("app.usage_reservation", performance.now() - reservationStarted);
      } catch {
        return { status: 503, body: { valid: false, reasonCode: "USAGE_STORE_UNAVAILABLE" } };
      }
      if (reservation === "limit") {
        return { status: 429, body: { valid: false, reasonCode: "MONTHLY_LIMIT_REACHED" } };
      }
      if (reservation === "inactive") {
        return { status: 402, body: { valid: false, reasonCode: "BILLING_ENTITLEMENT_INACTIVE" } };
      }
      if (reservation === "conflict") {
        return { status: 409, body: { valid: false, reasonCode: "IDEMPOTENCY_CONFLICT" } };
      }
      if (reservation === "in-progress") {
        return { status: 409, body: { valid: false, reasonCode: "IDEMPOTENCY_IN_PROGRESS", retryable: true } };
      }
      if (reservation !== "recorded" && reservation !== "retry" && reservation !== "duplicate") {
        return { status: 503, body: { valid: false, reasonCode: "USAGE_RESERVATION_INVALID" } };
      }
      if (reservation === "duplicate") {
        try {
          const cached = await usageStore.getVerificationResult({ tenantId: tenant.id, idempotencyKey, requestDigest });
          if (!cached || cached.status !== 200 || cached.body?.tenantId !== tenant.id ||
              cached.body?.usage?.idempotent !== false) {
            return { status: 503, body: { valid: false, reasonCode: "IDEMPOTENCY_RESULT_UNAVAILABLE" } };
          }
          return { status: 200, body: { ...cached.body,
            usage: { ...cached.body.usage, idempotent: true } } };
        } catch {
          return { status: 503, body: { valid: false, reasonCode: "IDEMPOTENCY_RESULT_UNAVAILABLE" } };
        }
      }

      const checkedAt = clock();
      let response;
      try {
        const admissionStarted = benchmarkMetrics ? performance.now() : 0;
        const verification = verifyPreExecutionAdmission(
          body.receipt,
          body.input,
          tenant.verification,
          checkedAt,
          "audit",
        );
        if (benchmarkMetrics) benchmarkMetrics.observe("crypto.admission_verification", performance.now() - admissionStarted);
        const admissionValid = verification.valid;
        const configuredClassification = tenant.verification.classificationPolicy;
        const requestClassification = body.input.request.context.besaClassificationPolicy;
        let classification = { valid: true, status: "not-configured", reasonCode: undefined };
        if (configuredClassification !== undefined || requestClassification !== undefined) {
          const policyHash = configuredClassification === undefined
            ? undefined : hashActionClassificationPolicy(configuredClassification);
          const bindingMatches = configuredClassification !== undefined && requestClassification &&
            typeof requestClassification === "object" && !Array.isArray(requestClassification) &&
            Object.keys(requestClassification).length === 3 &&
            requestClassification.version === 1 &&
            requestClassification.policyId === configuredClassification.policyId &&
            requestClassification.policyHash === policyHash;
          if (!bindingMatches) {
            classification = { valid: false, status: "failed", reasonCode: "CLASSIFICATION_POLICY_BINDING_MISMATCH" };
          } else {
            const result = classifyAction(body.input.request.action, configuredClassification, checkedAt);
            const contradictsAllow = result.classification !== "ALLOW" &&
              verification.receipt?.decision === "allow";
            classification = {
              valid: !contradictsAllow,
              status: contradictsAllow ? "failed" : result.classification.toLowerCase(),
              reasonCode: contradictsAllow ? "CLASSIFICATION_ACTION_NOT_ALLOWED" : undefined,
            };
          }
        }
        let executionEvidence = { valid: false, reasonCode: "EXECUTION_EVIDENCE_NOT_SUPPLIED" };
        if (body.execution !== undefined) {
          const trust = tenant.verification;
          const evidence = body.execution.evidence;
          if (!admissionValid || verification.receipt?.decision !== "allow") {
            executionEvidence.reasonCode = "ADMISSION_NOT_VERIFIED_ALLOW";
          } else if (!trust.executionTrustStore || typeof trust.executorId !== "string" ||
              typeof trust.recorderPublicKeyId !== "string" ||
              body.input.request.context.executorId !== trust.executorId ||
              evidence?.executorId !== trust.executorId ||
              evidence?.recorderPublicKeyId !== trust.recorderPublicKeyId) {
            executionEvidence.reasonCode = "EXECUTOR_OR_RECORDER_MISMATCH";
          } else {
            const evidenceStarted = benchmarkMetrics ? performance.now() : 0;
            const evidenceResult = verifyActionEvidence(evidence, {
              action: body.input.request.action,
              capability: verification.receipt.capability,
              result: body.execution.result,
              receiptHash: hashPreExecutionReceipt(verification.receipt),
              trustStore: trust.executionTrustStore,
            }, checkedAt);
            if (benchmarkMetrics) benchmarkMetrics.observe("crypto.execution_evidence_verification", performance.now() - evidenceStarted);
            executionEvidence = { valid: evidenceResult.valid, reasonCode: evidenceResult.reasonCode };
          }
        }
        const configuredRegulatory = tenant.verification.regulatory;
        const regulatoryBinding = body.input.request.context?.besaRegulatoryV2 !== undefined ||
          configuredRegulatory?.submissionProfiles !== undefined;
        const regulatorySupplied = body.regulatory !== undefined;
        let regulatoryEvidence = { valid: true, reasonCode: "REGULATORY_EVIDENCE_NOT_REQUIRED" };
        if (regulatoryBinding || regulatorySupplied) {
          const configured = tenant.verification.regulatory;
          if (!regulatorySupplied) {
            regulatoryEvidence = { valid: false, reasonCode: "REGULATORY_EVIDENCE_REQUIRED" };
          } else if (!validRegulatoryVerifierConfig(configured) ||
              typeof tenant.verification.audience !== "string") {
            regulatoryEvidence = { valid: false, reasonCode: "REGULATORY_VERIFIER_NOT_CONFIGURED" };
          } else {
            const submission = await verifyTenantRegulatorySubmissionBinding(body.input, configured,
              tenant.verification.audience, clock());
            if (!submission.valid) {
              regulatoryEvidence = { valid: false, reasonCode: submission.reasonCode };
            } else {
              const result = verifyRegulatoryEvidenceV2(body.regulatory.evidence, {
                action: body.input.request.action,
                requestDigest: hashPreExecutionRequest(body.input.request),
                tenantId: tenant.id,
                audience: tenant.verification.audience,
                executorId: configured.executorId,
                issuerId: configured.issuerId,
                issuerPublicKeyId: configured.issuerPublicKeyId,
                historicalIssuerPublicKeyIds: configured.trustStore.keys
                  .filter((key) => key.status === "retired")
                  .map((key) => key.publicKeyId),
                policy: configured.policy,
                approvals: body.regulatory.approvals,
                trustedApprovers: configured.trustedApprovers,
              }, configured.trustStore, checkedAt, "verify");
              let submissionStatus = {};
              if (submission.reasonCode === "REGULATORY_SUBMISSION_BINDING_VERIFIED") {
                const submitted = body.input.request.parameters?.besaRegulatorySubmissionV2;
                const receiverProfile = configured.submissionProfiles?.[submitted?.profileId];
                const schemaPin = receiverProfile?.officialPayloadSchemas?.[submitted?.actionType] ??
                  receiverProfile?.officialPayloadSchema;
                submissionStatus = { submissionBinding: submission.reasonCode,
                  payloadValidationStatus: schemaPin ? "OFFICIAL_SCHEMA_VALIDATED" :
                    receiverProfile?.officialPayloadContract ? "DOCUMENTED_CONTRACT_VALIDATED" : "NOT_PERFORMED" };
              }
              regulatoryEvidence = { valid: result.valid, reasonCode: result.reasonCode,
                ...(result.evidence ? { outcome: result.evidence.outcome,
                  policyDigest: result.evidence.evaluation.policyDigest,
                  controls: result.evidence.evaluation.controls } : {}),
                ...submissionStatus };
            }
          }
        }
        response = {
          status: 200,
          body: {
            schemaVersion: 1,
            tenantId: tenant.id,
            verification: "historical",
            valid: verification.valid && classification.valid &&
              (body.execution === undefined || executionEvidence.valid) && regulatoryEvidence.valid,
            admissionValid,
            decision: verification.receipt?.decision ?? null,
            authorizedNow: false,
            reasonCode: !admissionValid
              ? verification.reasonCode
              : !classification.valid
                ? classification.reasonCode
              : !regulatoryEvidence.valid
                ? regulatoryEvidence.reasonCode
              : body.execution !== undefined && !executionEvidence.valid
                ? executionEvidence.reasonCode : verification.reasonCode,
            checks: {
              signatureAndTrust: verification.valid ? "verified" : "failed",
              exactRequestAndAuthorityBinding: verification.valid ? "verified" : "failed",
              policyAndDelegation: verification.valid && verification.receipt?.decision === "allow"
                ? "verified" : "not-established-for-denial",
              historicalValidity: verification.valid ? "verified" : "failed",
              executionEvidence: body.execution === undefined
                ? "not-supplied" : executionEvidence.valid ? "verified" : executionEvidence.reasonCode,
              regulatoryEvidence: regulatoryEvidence.reasonCode === "REGULATORY_EVIDENCE_NOT_REQUIRED"
                ? "not-supplied" : regulatoryEvidence.valid ? "verified" : regulatoryEvidence.reasonCode,
              ...(classification.status === "not-configured"
                ? {} : { classification: classification.status }),
            },
            externalEffectVerified: false,
            ...(regulatoryEvidence.reasonCode === "REGULATORY_EVIDENCE_NOT_REQUIRED" ? {} : { regulatoryEvidence }),
            checkedAt: checkedAt.toISOString(),
            usage: { idempotent: reservation !== "recorded" },
          },
        };
      } catch {
        response = { status: 200, body: {
          schemaVersion: 1, tenantId: tenant.id, verification: "historical", valid: false,
          admissionValid: false, decision: null, authorizedNow: false, reasonCode: "VERIFIER_FAILURE",
          checks: { signatureAndTrust: "failed", exactRequestAndAuthorityBinding: "failed",
            policyAndDelegation: "failed", historicalValidity: "failed", executionEvidence: "not-verified" },
          externalEffectVerified: false,
          checkedAt: checkedAt.toISOString(), usage: { idempotent: reservation !== "recorded" },
        } };
      }
      try {
        const persistedResponse = response.body.usage?.idempotent === false
          ? response
          : { ...response, body: { ...response.body, usage: { ...response.body.usage, idempotent: false } } };
        const stored = await usageStore.completeVerification({ tenantId: tenant.id, idempotencyKey, requestDigest,
          verificationLeaseToken, result: persistedResponse });
        if (stored) return response;
        const winner = await usageStore.getVerificationResult({ tenantId: tenant.id, idempotencyKey, requestDigest });
        if (winner?.status === 200 && winner.body?.tenantId === tenant.id && winner.body?.usage?.idempotent === false) {
          return { status: 200, body: { ...winner.body, usage: { ...winner.body.usage, idempotent: true } } };
        }
        return { status: 409, body: { valid: false, reasonCode: "IDEMPOTENCY_LEASE_LOST", retryable: true } };
      } catch {
        try {
          const stored = await usageStore.getVerificationResult({ tenantId: tenant.id, idempotencyKey, requestDigest });
          if (stored?.status === 200 && stored.body?.tenantId === tenant.id && stored.body?.usage?.idempotent === false) {
            return { status: 200, body: { ...stored.body, usage: { ...stored.body.usage, idempotent: true } } };
          }
        } catch { /* The lease remains active; a retry cannot re-run verification until recovery. */ }
        return { status: 503, body: { valid: false, reasonCode: "IDEMPOTENCY_RESULT_STORE_UNAVAILABLE", retryable: true } };
      }
    },
  });
}

export function tenantApiKeyHash(apiKey) {
  if (typeof apiKey !== "string" || !/^[A-Za-z0-9._~-]{32,512}$/.test(apiKey)) {
    throw new TypeError("API key must be 32-512 URL-safe characters");
  }
  return tokenDigest(apiKey).toString("hex");
}
