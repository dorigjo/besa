import { createHash, createPublicKey, randomBytes, randomUUID, verify as verifyEd25519 } from "node:crypto";
import { canonicalize, publicKeyId, signatureMessage, validateActionClassificationPolicy,
  validateActionPolicy, validateTrustStore, validateRegulatoryPolicyBundleV2,
  validateReceiverSubmissionProfilesV2 } from "@dorigjo/besa";
import { tenantApiKeyHash } from "./engine.mjs";

const PURPOSES = new Set(["admission", "authority", "delegation", "execution", "regulatory"]);
const CONTROL = /[\u0000-\u001f\u007f]/;

function identity(account) {
  if (!account || typeof account.issuer !== "string" || account.issuer.length > 512 ||
      typeof account.subject !== "string" || !/^[\x21-\x7e]{1,255}$/.test(account.subject)) {
    throw new TypeError("verified account identity required");
  }
  return { issuer: account.issuer, subject: account.subject };
}

function digest(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function trustPayload(row) {
  return {
    version: 1,
    challengeId: row.challengeId,
    tenantId: row.tenantId,
    purpose: row.purpose,
    publicKeyId: row.publicKeyId,
    publicKey: row.publicKey,
    challenge: row.challenge,
    expiresAt: row.expiresAt instanceof Date ? row.expiresAt.toISOString() : row.expiresAt,
  };
}

export function createTenantControlPlane({ store, clock = () => new Date(), apiKeyTtlSeconds = 7_776_000 }) {
  if (!store) throw new TypeError("commercial account store required");
  if (!Number.isSafeInteger(apiKeyTtlSeconds) || apiKeyTtlSeconds < 300 || apiKeyTtlSeconds > 31_536_000) {
    throw new TypeError("API_KEY_TTL_INVALID");
  }

  function keyExpiresAt(at) {
    const instant = at instanceof Date ? at.getTime() : Number.NaN;
    if (!Number.isFinite(instant)) throw new TypeError("API_KEY_CLOCK_INVALID");
    return new Date(instant + apiKeyTtlSeconds * 1000).toISOString();
  }

  return Object.freeze({
    async createTenant(account, { name, policy, classificationPolicy, regulatory, audience, executorId, recorderPublicKeyId }) {
      const owner = identity(account);
      if (typeof name !== "string" || name.length < 1 || name.length > 80 || name !== name.trim() ||
          name !== name.normalize("NFC") || CONTROL.test(name)) throw new TypeError("TENANT_NAME_INVALID");
      const policyCheck = validateActionPolicy(policy);
      if (!policyCheck.ok) throw new TypeError("TENANT_POLICY_INVALID");
      if (classificationPolicy !== undefined &&
          !validateActionClassificationPolicy(classificationPolicy)) {
        throw new TypeError("TENANT_CLASSIFICATION_POLICY_INVALID");
      }
      const classificationPolicySnapshot = classificationPolicy === undefined
        ? undefined : JSON.parse(canonicalize(classificationPolicy));
      if (regulatory !== undefined && (!regulatory || typeof regulatory !== "object" || Array.isArray(regulatory) ||
          ![5, 6].includes(Object.keys(regulatory).length) || Object.keys(regulatory).some((key) =>
            !["policy", "issuerId", "issuerPublicKeyId", "executorId", "trustedApprovers", "submissionProfiles"].includes(key)) ||
          !validateRegulatoryPolicyBundleV2(regulatory.policy) ||
          typeof regulatory.issuerId !== "string" || !/^[\x21-\x7e]{1,256}$/.test(regulatory.issuerId) ||
          typeof regulatory.issuerPublicKeyId !== "string" || !/^[a-f0-9]{64}$/.test(regulatory.issuerPublicKeyId) ||
          typeof regulatory.executorId !== "string" || !/^[\x21-\x7e]{1,256}$/.test(regulatory.executorId) ||
          !Array.isArray(regulatory.trustedApprovers) || regulatory.trustedApprovers.length > 128 ||
          (regulatory.submissionProfiles !== undefined &&
            !validateReceiverSubmissionProfilesV2(regulatory.submissionProfiles, regulatory.policy)) ||
          regulatory.trustedApprovers.some((approver) => !approver || typeof approver !== "object" ||
            !/^[a-f0-9]{64}$/.test(approver.publicKeyId) || typeof approver.approverId !== "string" ||
            !/^[\x21-\x7e]{1,256}$/.test(approver.approverId) ||
            typeof approver.authorityReference !== "string" || !/^[\x21-\x7e]{1,256}$/.test(approver.authorityReference) ||
            !Array.isArray(approver.roles) ||
            approver.roles.length < 1 || approver.roles.length > 32 ||
            approver.roles.some((role) => typeof role !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(role)) ||
            new Set(approver.roles).size !== approver.roles.length) ||
          new Set(regulatory.trustedApprovers.map((approver) => approver.publicKeyId)).size !== regulatory.trustedApprovers.length)) {
        throw new TypeError("TENANT_REGULATORY_CONFIGURATION_INVALID");
      }
      const url = new URL(audience);
      if (url.protocol !== "https:" || url.username || url.password || url.hash) {
        throw new TypeError("TENANT_AUDIENCE_INVALID");
      }
      if ((executorId === undefined) !== (recorderPublicKeyId === undefined) ||
          (executorId !== undefined && (typeof executorId !== "string" || typeof recorderPublicKeyId !== "string"))) {
        throw new TypeError("TENANT_EXECUTION_TRUST_INVALID");
      }
      const at = clock();
      const verification = {
        policy: policyCheck.policy,
        audience: url.href,
        trustStore: { version: 1, keys: [] },
        authorityTrustStore: { version: 1, keys: [] },
        delegationTrustStore: { version: 1, keys: [] },
        ...(classificationPolicySnapshot === undefined ? {} : {
          classificationPolicy: classificationPolicySnapshot,
        }),
        ...(regulatory === undefined ? {} : { regulatory: JSON.parse(canonicalize({ ...regulatory,
          trustStore: { version: 1, keys: [] } })) }),
        ...(executorId === undefined ? {} : { executorId, recorderPublicKeyId,
          executionTrustStore: { version: 1, keys: [] } }),
      };
      return store.createOwnedTenant({ name, ...owner, verification, at });
    },

    async issueApiKey(account, tenantId) {
      const owner = identity(account);
      const at = clock();
      const expiresAt = keyExpiresAt(at);
      const secret = randomBytes(32).toString("base64url");
      const created = await store.createTenantApiKey({ tenantId, ...owner,
        keyHash: tenantApiKeyHash(secret), expiresAt, at });
      return created ? { keyId: created.keyId, secret, expiresAt } : undefined;
    },

    async revokeApiKey(account, tenantId, keyId) {
      return store.revokeTenantApiKey({ tenantId, keyId, ...identity(account), at: clock() });
    },

    async rotateApiKey(account, tenantId, keyId) {
      const owner = identity(account);
      const at = clock();
      const expiresAt = keyExpiresAt(at);
      const secret = randomBytes(32).toString("base64url");
      const rotated = await store.rotateTenantApiKey({ tenantId, keyId, ...owner,
        keyHash: tenantApiKeyHash(secret), expiresAt, at });
      return rotated ? { keyId: rotated.keyId, secret, expiresAt } : undefined;
    },

    async createTrustChallenge(account, tenantId, { purpose, publicKey }) {
      const owner = identity(account);
      if (!PURPOSES.has(purpose) || typeof publicKey !== "string" || publicKey.length > 128) {
        throw new TypeError("TRUST_ENROLLMENT_REQUEST_INVALID");
      }
      const at = clock();
      const keyId = publicKeyId(publicKey);
      const anchor = { publicKeyId: keyId, publicKey, status: "active", addedAt: at.toISOString() };
      if (!validateTrustStore({ version: 1, keys: [anchor] }).ok) {
        throw new TypeError("TRUST_ENROLLMENT_KEY_INVALID");
      }
      const payload = {
        version: 1,
        challengeId: randomUUID(),
        tenantId,
        purpose,
        publicKeyId: keyId,
        publicKey,
        challenge: randomBytes(32).toString("base64url"),
        expiresAt: new Date(at.getTime() + 5 * 60_000).toISOString(),
      };
      const payloadDigest = digest(canonicalize(payload));
      const saved = await store.createTrustEnrollmentChallenge({ challengeId: payload.challengeId,
        tenantId, ...owner, purpose, publicKeyId: keyId, publicKey, challenge: payload.challenge,
        payloadDigest, expiresAt: payload.expiresAt, at });
      if (!saved) return undefined;
      return { payload, signingMessage: signatureMessage("tenant-trust-enrollment", payload).toString("base64url") };
    },

    async confirmTrustChallenge(account, tenantId, challengeId, signature) {
      const owner = identity(account);
      if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
      const at = clock();
      const row = await store.getTrustEnrollmentChallenge({ challengeId, tenantId, ...owner,
        at: at.toISOString() });
      if (!row) return false;
      const payload = trustPayload(row);
      const payloadDigest = digest(canonicalize(payload));
      if (payloadDigest !== row.payloadDigest) return false;
      let key;
      try {
        key = createPublicKey({ key: Buffer.from(row.publicKey, "base64"), format: "der", type: "spki" });
      } catch { return false; }
      if (key.asymmetricKeyType !== "ed25519") return false;
      const proof = Buffer.from(signature, "base64url");
      if (proof.length !== 64 || proof.toString("base64url") !== signature ||
          !verifyEd25519(null, Buffer.from(signatureMessage("tenant-trust-enrollment", payload)), key, proof)) {
        return false;
      }
      const anchor = { publicKeyId: row.publicKeyId, publicKey: row.publicKey,
        status: "active", addedAt: at.toISOString() };
      return store.activateTrustEnrollment({ challengeId, tenantId, ...owner,
        payloadDigest, anchor, at });
    },

    async revokeTrustAnchor(account, tenantId, purpose, keyId) {
      if (!PURPOSES.has(purpose)) return false;
      return store.revokeTrustAnchor({ tenantId, ...identity(account), purpose, keyId, at: clock() });
    },

    async activateTrustAnchor(account, tenantId, purpose, keyId) {
      if (purpose !== "regulatory" || typeof keyId !== "string" || !/^[a-f0-9]{64}$/.test(keyId)) return false;
      return store.activateTenantTrustAnchor({ tenantId, ...identity(account), purpose, keyId, at: clock() });
    },
  });
}
