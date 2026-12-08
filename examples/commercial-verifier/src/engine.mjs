import { createHash, timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  canonicalize,
  classifyAction,
  hashActionClassificationPolicy,
  hashPreExecutionReceipt,
  parseArtifactJson,
  validateActionClassificationPolicy,
  verifyActionEvidence,
  verifyPreExecutionAdmission,
} from "@dorigjo/besa";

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
          !validateActionClassificationPolicy(tenant.verification.classificationPolicy))) {
      throw new TypeError("tenant configuration is invalid");
    }
    ids.add(tenant.id);
    hashes.add(tenant.apiKeySha256);
  }
  return tenants;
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
      (Object.keys(body).length !== 2 && Object.keys(body).length !== 3) ||
      !Object.hasOwn(body, "input") || !Object.hasOwn(body, "receipt") ||
      Object.keys(body).some((key) => !["input", "receipt", "execution"].includes(key))) return false;
  const input = body.input;
  if (input === null || typeof input !== "object" || Array.isArray(input) ||
      !Object.hasOwn(input, "request") || !Object.hasOwn(input, "authority")) return false;
  if (body.execution === undefined) return true;
  const execution = body.execution;
  return execution !== null && typeof execution === "object" && !Array.isArray(execution) &&
    Object.keys(execution).length === 2 && Object.hasOwn(execution, "result") &&
    Object.hasOwn(execution, "evidence");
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
  if (!usageStore || typeof usageStore.reserve !== "function") {
    throw new TypeError("usageStore.reserve is required");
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
      try {
        const reservationStarted = benchmarkMetrics ? performance.now() : 0;
        reservation = await usageStore.reserve({
          tenantId: tenant.id,
          idempotencyKey,
          requestDigest,
          meterIdentifier: meterIdentifier(tenant.id, idempotencyKey),
          monthlyLimit: tenant.monthlyLimit,
          at: clock(),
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
      if (reservation !== "recorded" && reservation !== "duplicate") {
        return { status: 503, body: { valid: false, reasonCode: "USAGE_RESERVATION_INVALID" } };
      }

      const checkedAt = clock();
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
        return {
          status: 200,
          body: {
            schemaVersion: 1,
            tenantId: tenant.id,
            verification: "historical",
            valid: verification.valid && classification.valid &&
              (body.execution === undefined || executionEvidence.valid),
            admissionValid,
            decision: verification.receipt?.decision ?? null,
            authorizedNow: false,
            reasonCode: !admissionValid
              ? verification.reasonCode
              : !classification.valid
                ? classification.reasonCode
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
              ...(classification.status === "not-configured"
                ? {} : { classification: classification.status }),
            },
            externalEffectVerified: false,
            checkedAt: checkedAt.toISOString(),
            usage: { idempotent: reservation === "duplicate" },
          },
        };
      } catch {
        return { status: 200, body: {
          schemaVersion: 1, tenantId: tenant.id, verification: "historical", valid: false,
          admissionValid: false, decision: null, authorizedNow: false, reasonCode: "VERIFIER_FAILURE",
          checks: { signatureAndTrust: "failed", exactRequestAndAuthorityBinding: "failed",
            policyAndDelegation: "failed", historicalValidity: "failed", executionEvidence: "not-verified" },
          externalEffectVerified: false,
          checkedAt: checkedAt.toISOString(), usage: { idempotent: reservation === "duplicate" },
        } };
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
