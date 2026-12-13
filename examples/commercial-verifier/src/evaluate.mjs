import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArtifactJson } from "@dorigjo/besa";
import { createVerificationEngine, tenantApiKeyHash } from "./engine.mjs";

const exampleRoot = dirname(fileURLToPath(import.meta.url));
const repositoryPackage = JSON.parse(readFileSync(resolve(exampleRoot, "../../../package.json"), "utf8"));
const proofScript = resolve(exampleRoot, "../../cross-operator-proof.mjs");
const apiKey = "local_evaluation_only_besa_verifier_key_0001";
const otherTenantKey = "local_evaluation_only_other_tenant_key_0002";
const temporaryRoot = resolve(tmpdir());

class MemoryUsageStore {
  #requests = new Map();
  #counts = new Map();

  async reserve({ tenantId, idempotencyKey, requestDigest, monthlyLimit, verificationLeaseToken }) {
    const key = `${tenantId}:${idempotencyKey}`;
    const previous = this.#requests.get(key);
    if (previous !== undefined) {
      if (previous.requestDigest !== requestDigest) return "conflict";
      if (previous.result) return "duplicate";
      return "in-progress";
    }
    const count = this.#counts.get(tenantId) ?? 0;
    if (count >= monthlyLimit) return "limit";
    this.#requests.set(key, { requestDigest, leaseToken: verificationLeaseToken, result: undefined });
    this.#counts.set(tenantId, count + 1);
    return "recorded";
  }

  async getVerificationResult({ tenantId, idempotencyKey, requestDigest }) {
    const stored = this.#requests.get(`${tenantId}:${idempotencyKey}`);
    return stored?.requestDigest === requestDigest ? stored.result : undefined;
  }

  async completeVerification({ tenantId, idempotencyKey, requestDigest, verificationLeaseToken, result }) {
    const stored = this.#requests.get(`${tenantId}:${idempotencyKey}`);
    if (!stored || stored.requestDigest !== requestDigest || stored.leaseToken !== verificationLeaseToken || stored.result) return false;
    stored.result = structuredClone(result);
    return true;
  }

  count(tenantId) {
    return this.#counts.get(tenantId) ?? 0;
  }
}

const output = execFileSync(process.execPath, [proofScript, "--keep"], {
  cwd: resolve(dirname(proofScript), ".."),
  encoding: "utf8",
  timeout: 30_000,
  maxBuffer: 1_048_576,
});
const fixture = parseArtifactJson(output);
const evidenceDirectory = resolve(dirname(fixture.proofBundle));
const relativeDirectory = relative(temporaryRoot, evidenceDirectory);
if (!isAbsolute(fixture.proofBundle) || relativeDirectory === "" || relativeDirectory.startsWith(`..${sep}`) ||
    relativeDirectory === ".." || !basename(evidenceDirectory).startsWith("besa-cross-operator-")) {
  throw new Error("proof generator returned an unexpected temporary path");
}

try {
  const bundle = parseArtifactJson(readFileSync(fixture.proofBundle));
  const admissionBundle = bundle.admission;
  const executionBundle = bundle.execution;
  if (!Array.isArray(admissionBundle.input.delegationChain) ||
      admissionBundle.input.delegationChain.length !== 2) {
    throw new Error("commercial evaluation requires the two-hop delegated proof fixture");
  }
  const trust = parseArtifactJson(readFileSync(fixture.verifierTrust));
  const usageStore = new MemoryUsageStore();
  const tenants = [
    { id: "evaluation-tenant", apiKeySha256: tenantApiKeyHash(apiKey), monthlyLimit: 10,
      verification: trust },
    { id: "isolated-tenant", apiKeySha256: tenantApiKeyHash(otherTenantKey), monthlyLimit: 10,
      verification: { ...trust, trustStore: { version: 1, keys: [] } } },
  ];
  const engine = createVerificationEngine({ tenants, usageStore });
  const rawBody = Buffer.from(JSON.stringify({
    input: admissionBundle.input,
    receipt: admissionBundle.receipt,
    execution: { result: executionBundle.result, evidence: executionBundle.evidence },
  }));
  const valid = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-valid-0001", rawBody });
  const duplicate = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-valid-0001", rawBody });

  const altered = structuredClone(admissionBundle.input);
  altered.request.parameters.content = "changed after admission";
  const modified = await engine.verify({ authorization: `Bearer ${apiKey}`,
    idempotencyKey: "evaluation-request-altered-0002",
    rawBody: Buffer.from(JSON.stringify({ input: altered, receipt: admissionBundle.receipt })) });
  const isolated = await engine.verify({ authorization: `Bearer ${otherTenantKey}`,
    idempotencyKey: "evaluation-request-tenant-0003",
    rawBody: Buffer.from(JSON.stringify({ input: admissionBundle.input, receipt: admissionBundle.receipt })) });

  const report = {
    format: "besa-commercial-evaluation-v1",
    sdk: `@dorigjo/besa@${repositoryPackage.version}`,
    evidenceFormat: "legacy-v1-admission-and-execution",
    mode: "local-fixture-backed",
    externalServicesUsed: false,
    validEvidence: {
      valid: valid.body.valid,
      admissionDecision: valid.body.decision,
      delegation: admissionBundle.receipt.delegationChainHash ? "bound" : "not-present",
      delegationHops: admissionBundle.input.delegationChain.length,
      executionEvidence: valid.body.checks.executionEvidence,
      authorizedNow: valid.body.authorizedNow,
      externalEffectVerified: valid.body.externalEffectVerified,
    },
    modifiedRequest: { valid: modified.body.valid, reasonCode: modified.body.reasonCode },
    tenantIsolation: { valid: isolated.body.valid, reasonCode: isolated.body.reasonCode },
    idempotency: { duplicate: duplicate.body.usage?.idempotent, reservations: usageStore.count("evaluation-tenant") },
  };
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);

  if (!report.validEvidence.valid || report.validEvidence.admissionDecision !== "allow" ||
      report.validEvidence.executionEvidence !== "verified" || report.validEvidence.authorizedNow !== false ||
      report.validEvidence.externalEffectVerified !== false || report.modifiedRequest.valid !== false ||
      report.modifiedRequest.reasonCode !== "ADMISSION_REQUEST_MISMATCH" ||
      report.tenantIsolation.valid !== false || report.tenantIsolation.reasonCode !== "TRUST_ADMISSION_ISSUER_UNTRUSTED" ||
      report.idempotency.duplicate !== true || report.idempotency.reservations !== 2) {
    process.exitCode = 1;
  }
} finally {
  rmSync(evidenceDirectory, { recursive: true, force: true });
}
