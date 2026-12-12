import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair, publicKeyId, signWithKeyPair } from "@dorigjo/besa";
import { createTenantControlPlane } from "../src/tenant-control.mjs";

const owner = { issuer: "https://identity.example.test/", subject: "owner-1" };
const other = { issuer: "https://identity.example.test/", subject: "owner-2" };
const policy = {
  version: 1,
  policyId: "policy:pilot",
  delegationRequired: false,
  rules: [{
    ruleId: "read-only",
    principals: ["principal:pilot"],
    agents: ["agent:pilot"],
    tools: ["demo.read"],
    operations: ["read"],
    resources: ["resource:demo"],
    allowedScopes: ["demo:read"],
    maxRisk: "low",
    constraints: { exact: {}, maximums: {} },
  }],
};
const classificationPolicy = {
  version: 1,
  policyId: "classification:pilot-v1",
  defaultOutcome: "DENY",
  rules: [{
    ruleId: "read-only",
    tools: ["demo.read"],
    operations: ["read"],
    resources: ["resource:demo"],
    allowedScopes: ["demo:read"],
    maxRisk: "low",
    exactConstraints: {},
    maximumConstraints: {},
    outcome: "ALLOW",
  }],
};

class MemoryControlStore {
  tenants = [];
  challenges = new Map();
  anchors = [];
  apiKeys = [];

  async createOwnedTenant(input) {
    const tenant = { id: `tenant:${this.tenants.length + 1}`, ...input };
    this.tenants.push(tenant);
    return { id: tenant.id, name: tenant.name, monthlyLimit: 1000 };
  }
  async createTenantApiKey(input) {
    const tenant = this.tenants.find((item) => item.id === input.tenantId &&
      item.issuer === input.issuer && item.subject === input.subject);
    if (!tenant) return undefined;
    const keyId = `key-${this.apiKeys.length + 1}`;
    const expiresAt = new Date(input.at.getTime() + input.ttlSeconds * 1000).toISOString();
    this.apiKeys.push({ ...input, keyId, expiresAt });
    return { keyId, expiresAt };
  }
  async revokeTenantApiKey(input) {
    const key = this.apiKeys.find((item) => item.tenantId === input.tenantId &&
      item.issuer === input.issuer && item.subject === input.subject);
    if (!key) return false;
    key.revoked = true;
    return true;
  }
  async rotateTenantApiKey(input) {
    const tenant = this.tenants.find((item) => item.id === input.tenantId &&
      item.issuer === input.issuer && item.subject === input.subject);
    const key = this.apiKeys.find((item) => item.tenantId === input.tenantId &&
      item.keyId === input.keyId && !item.revoked);
    if (!tenant || !key) return undefined;
    key.revoked = true;
    const replacement = { ...input, keyId: `key-${this.apiKeys.length + 1}`,
      expiresAt: new Date(input.at.getTime() + input.ttlSeconds * 1000).toISOString() };
    this.apiKeys.push(replacement);
    return { keyId: replacement.keyId, expiresAt: replacement.expiresAt };
  }
  async createTrustEnrollmentChallenge(input) {
    if (!this.tenants.some((item) => item.id === input.tenantId &&
        item.issuer === input.issuer && item.subject === input.subject)) return false;
    this.challenges.set(input.challengeId, input);
    return true;
  }
  async getTrustEnrollmentChallenge(input) {
    const row = this.challenges.get(input.challengeId);
    if (!row || row.tenantId !== input.tenantId || row.issuer !== input.issuer ||
        row.subject !== input.subject || Date.parse(row.expiresAt) <= Date.parse(input.at)) return undefined;
    return { ...row };
  }
  async activateTrustEnrollment(input) {
    const row = this.challenges.get(input.challengeId);
    if (!row || row.tenantId !== input.tenantId || row.payloadDigest !== input.payloadDigest) return false;
    this.challenges.delete(input.challengeId);
    this.anchors.push({ tenantId: input.tenantId, issuer: input.issuer, subject: input.subject,
      anchor: input.anchor, purpose: row.purpose });
    if (row.purpose === "regulatory") {
      const tenant = this.tenants.find((item) => item.id === input.tenantId);
      tenant.verification.regulatory.trustStore.keys.push(input.anchor);
    }
    return true;
  }
  async revokeTrustAnchor(input) {
    const entry = this.anchors.find((item) => item.tenantId === input.tenantId &&
      item.issuer === input.issuer && item.subject === input.subject && item.anchor.publicKeyId === input.keyId);
    if (!entry || entry.anchor.status !== "active") return false;
    entry.anchor = { ...entry.anchor, status: "revoked", revokedAt: input.at.toISOString() };
    return true;
  }
}

test("tenant creation requires a verified owner and starts with no trusted issuers", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const tenant = await control.createTenant(owner, {
    name: "Pilot", policy, audience: "https://receiver.example.test",
  });
  assert.equal(tenant.id, "tenant:1");
  assert.equal(store.tenants[0].issuer, owner.issuer);
  assert.equal(store.tenants[0].subject, owner.subject);
  assert.deepEqual(store.tenants[0].verification.trustStore.keys, []);
  await assert.rejects(() => control.createTenant({ subject: owner.subject }, {
    name: "Forged", policy, audience: "https://receiver.example.test",
  }), /verified account identity/);
  await assert.rejects(() => control.createTenant(owner, {
    name: "Bad audience", policy, audience: "http://receiver.example.test",
  }), /TENANT_AUDIENCE_INVALID/);
});

test("tenant-owned classification policy is validated and persisted with receiver configuration", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const tenant = await control.createTenant(owner, {
    name: "Classified pilot", policy, classificationPolicy,
    audience: "https://receiver.example.test",
  });
  assert.deepEqual(store.tenants[0].verification.classificationPolicy, classificationPolicy);
  assert.equal(tenant.id, "tenant:1");
  await assert.rejects(() => control.createTenant(owner, {
    name: "Invalid classification", policy,
    classificationPolicy: { ...classificationPolicy, defaultOutcome: "ALLOW" },
    audience: "https://receiver.example.test",
  }), /TENANT_CLASSIFICATION_POLICY_INVALID/);
});

test("tenant-owned regulatory policy starts with an empty receiver trust anchor set", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const issuer = generateKeyPair();
  const regulatory = {
    policy: { version: 2, policyId: "regulatory:pilot", effectiveFrom: "2026-01-01T00:00:00.000Z",
      expiresAt: null, profiles: [{ profileId: "dora", framework: "DORA", jurisdiction: "EU",
        entityCategory: "financial-entity", controlIds: ["DORA-2022-2554-ART9-2"] }],
      rules: [{ ruleId: "release", controlId: "DORA-2022-2554-ART9-2", tools: ["deployment.release"],
        operations: ["deploy"], resources: ["environment:staging"], outcome: "ALLOW", required: true,
        approvalRoles: [], minApprovers: 0, separationFromAgent: false }] },
    issuerId: "regulatory:tenant", issuerPublicKeyId: publicKeyId(issuer.publicKeyDer),
    executorId: "executor:regulatory", trustedApprovers: [],
  };
  const tenant = await control.createTenant(owner, { name: "Regulated pilot", policy,
    regulatory, audience: "https://receiver.example.test", executorId: "executor:receiver",
    recorderPublicKeyId: "b".repeat(64) });
  assert.equal(tenant.id, "tenant:1");
  assert.deepEqual(store.tenants[0].verification.regulatory.policy, regulatory.policy);
  assert.deepEqual(store.tenants[0].verification.regulatory.trustStore, { version: 1, keys: [] });
  const challenge = await control.createTrustChallenge(owner, tenant.id, {
    purpose: "regulatory", publicKey: issuer.publicKeyDer,
  });
  const proof = signWithKeyPair(Buffer.from(challenge.signingMessage, "base64url"), issuer).toString("base64url");
  assert.equal(await control.confirmTrustChallenge(owner, tenant.id, challenge.payload.challengeId, proof), true);
  assert.equal(store.tenants[0].verification.regulatory.trustStore.keys[0].publicKeyId,
    regulatory.issuerPublicKeyId);
  await assert.rejects(() => control.createTenant(owner, { name: "Bad regulatory", policy,
    regulatory: { ...regulatory, policy: { ...regulatory.policy, policyId: "" } },
    audience: "https://receiver.example.test" }), /TENANT_REGULATORY_CONFIGURATION_INVALID/);
  const mismatchedEudr = { ...regulatory, policy: { ...regulatory.policy,
    profiles: [{ profileId: "eudr", framework: "EUDR", jurisdiction: "EU",
      entityCategory: "other-micro-small-operator", controlIds: ["EUDR-2023-1115-ART4"] }], rules: [] } };
  await assert.rejects(() => control.createTenant(owner, { name: "Mismatched EUDR lifecycle", policy,
    regulatory: mismatchedEudr, audience: "https://receiver.example.test" }),
  /TENANT_REGULATORY_CONFIGURATION_INVALID/);
});

test("tenant owner pins regulatory submission schema, entity, audience and action", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const issuer = generateKeyPair();
  const regulatory = { policy: { version: 2, policyId: "regulatory:cra", effectiveFrom: "2026-01-01T00:00:00.000Z",
    expiresAt: null, profiles: [{ profileId: "cra-eu", framework: "CRA", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["CRA-2024-2847-ART14"] }], rules: [] },
  issuerId: "regulatory:cra-receiver", issuerPublicKeyId: publicKeyId(issuer.publicKeyDer),
  executorId: "executor:cra-receiver", trustedApprovers: [],
  submissionProfiles: { CRA: { entityReference: "manufacturer:tenant-a",
    destination: "https://receiver.example.test", payloadParameter: "submissionPayload", jurisdiction: "EU",
    schemaVersions: ["v1"], actionTypes: ["cra.report.submit"] } } };
  const tenant = await control.createTenant(owner, { name: "CRA receiver", policy,
    regulatory, audience: "https://receiver.example.test" });
  assert.equal(tenant.id, "tenant:1");
  assert.deepEqual(store.tenants[0].verification.regulatory.submissionProfiles, regulatory.submissionProfiles);
  await assert.rejects(() => control.createTenant(owner, { name: "Mismatched pin", policy,
    regulatory: { ...regulatory, submissionProfiles: { CRA: { ...regulatory.submissionProfiles.CRA,
      jurisdiction: "US" } } }, audience: "https://receiver.example.test" }),
  /TENANT_REGULATORY_CONFIGURATION_INVALID/);
});

test("API-key secret is returned once and management remains tenant-owner scoped", async () => {
  const store = new MemoryControlStore();
  const at = new Date("2026-12-01T00:00:00.000Z");
  const control = createTenantControlPlane({ store, clock: () => at, apiKeyTtlSeconds: 3600 });
  const tenant = await control.createTenant(owner, { name: "Pilot", policy,
    audience: "https://receiver.example.test" });
  const issued = await control.issueApiKey(owner, tenant.id);
  assert.match(issued.secret, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(issued.expiresAt, "2026-12-01T01:00:00.000Z");
  assert.equal(store.apiKeys[0].expiresAt, issued.expiresAt);
  assert.equal(Date.parse(issued.expiresAt) - Date.parse(at), 3600_000);
  assert.equal(store.apiKeys[0].keyHash.length, 64);
  assert.equal(Object.hasOwn(store.apiKeys[0], "secret"), false);
  assert.equal(await control.revokeApiKey(other, tenant.id, issued.keyId), false);
  assert.equal(await control.revokeApiKey(owner, tenant.id, issued.keyId), true);
});

test("API-key rotation returns a one-time secret and delegates an owner-scoped atomic replacement", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const tenant = await control.createTenant(owner, { name: "Pilot", policy,
    audience: "https://receiver.example.test" });
  const original = await control.issueApiKey(owner, tenant.id);
  assert.ok(original);
  assert.equal(await control.rotateApiKey(other, tenant.id, original.keyId), undefined);
  const rotated = await control.rotateApiKey(owner, tenant.id, original.keyId);
  assert.match(rotated.secret, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(Number.isFinite(Date.parse(rotated.expiresAt)));
  assert.notEqual(rotated.keyId, original.keyId);
  assert.equal(store.apiKeys.find((key) => key.keyId === original.keyId).revoked, true);
  const current = store.apiKeys.find((key) => key.keyId === rotated.keyId);
  assert.equal(current.keyHash.length, 64);
  assert.equal(Object.hasOwn(current, "secret"), false);
});

test("API-key TTL is bounded and returned expiry comes from the store", async () => {
  const store = new MemoryControlStore();
  for (const apiKeyTtlSeconds of [299, 31_536_001, 1.5, Number.NaN]) {
    assert.throws(() => createTenantControlPlane({ store, apiKeyTtlSeconds }), /API_KEY_TTL_INVALID/u);
  }
  const expiresAt = "2027-01-01T00:00:00.000Z";
  store.createTenantApiKey = async () => ({ keyId: "key:db-clock", expiresAt });
  const control = createTenantControlPlane({ store, clock: () => new Date(Number.NaN) });
  assert.equal((await control.issueApiKey(owner, "tenant:db-clock")).expiresAt, expiresAt);
});

test("trust enrollment requires owner authorization and Ed25519 proof of possession exactly once", async () => {
  let now = new Date("2026-12-06T20:00:00.000Z");
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store, clock: () => new Date(now) });
  const tenant = await control.createTenant(owner, { name: "Pilot", policy,
    audience: "https://receiver.example.test" });
  const keyPair = generateKeyPair();
  const challenge = await control.createTrustChallenge(owner, tenant.id, {
    purpose: "authority", publicKey: keyPair.publicKeyDer,
  });
  assert.equal(challenge.payload.tenantId, tenant.id);
  assert.equal(await control.confirmTrustChallenge(other, tenant.id,
    challenge.payload.challengeId, "A".repeat(86)), false);
  assert.equal(await control.confirmTrustChallenge(owner, tenant.id,
    challenge.payload.challengeId, "A".repeat(86)), false);
  const signature = signWithKeyPair(Buffer.from(challenge.signingMessage, "base64url"), keyPair)
    .toString("base64url");
  assert.equal(await control.confirmTrustChallenge(owner, tenant.id,
    challenge.payload.challengeId, signature), true);
  assert.equal(store.anchors.length, 1);
  assert.equal(store.anchors[0].purpose, "authority");
  assert.equal(await control.confirmTrustChallenge(owner, tenant.id,
    challenge.payload.challengeId, signature), false);
  assert.equal(await control.revokeTrustAnchor(other, tenant.id, "authority",
    store.anchors[0].anchor.publicKeyId), false);
  assert.equal(await control.revokeTrustAnchor(owner, tenant.id, "authority",
    store.anchors[0].anchor.publicKeyId), true);
  assert.equal(store.anchors[0].anchor.status, "revoked");

  const expired = await control.createTrustChallenge(owner, tenant.id, {
    purpose: "admission", publicKey: generateKeyPair().publicKeyDer,
  });
  now = new Date(now.getTime() + 5 * 60_001);
  const expiredSignature = signWithKeyPair(Buffer.from(expired.signingMessage, "base64url"), keyPair)
    .toString("base64url");
  assert.equal(await control.confirmTrustChallenge(owner, tenant.id,
    expired.payload.challengeId, expiredSignature), false);
});

test("untrusted or malformed issuer keys are never enrolled", async () => {
  const store = new MemoryControlStore();
  const control = createTenantControlPlane({ store });
  const tenant = await control.createTenant(owner, { name: "Pilot", policy,
    audience: "https://receiver.example.test" });
  await assert.rejects(() => control.createTrustChallenge(owner, tenant.id, {
    purpose: "authority", publicKey: "attacker-chosen-key",
  }));
  assert.equal(store.challenges.size, 0);
  assert.equal(await control.createTrustChallenge(other, tenant.id, {
    purpose: "authority", publicKey: generateKeyPair().publicKeyDer,
  }), undefined);
});
