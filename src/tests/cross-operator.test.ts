import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const example = fileURLToPath(new URL("../../examples/cross-operator-proof.mjs", import.meta.url));

test("three local operators exchange admission and independently verify execution evidence", () => {
  const output = execFileSync(process.execPath, [example], {
    cwd: process.cwd(),
    encoding: "utf8",
    timeout: 30_000,
  });
  const report = JSON.parse(output.trim()) as Record<string, unknown>;
  assert.equal(report.verifier, "operator-c-offline-verifier");
  assert.equal(report.admissionValid, true);
  assert.equal(report.admissionDecision, "allow");
  assert.equal(report.executionEvidenceValid, true);
  assert.equal(report.delegationBound, true);
  assert.equal(report.executionAuthorizedNow, false);
  assert.equal(report.handlerCalls, 1);
  assert.equal(report.deniedHandlerCalls, 0);
  assert.equal(report.untrustedIssuerRejected, true);
  assert.equal(report.invalidAuthorityRejected, true);
  assert.equal(report.wrongAudienceRejected, true);
  assert.equal(report.wrongExecutorRejected, true);
  assert.equal(report.expiredRejected, true);
  assert.equal(report.mutationRejected, true);
  assert.equal(report.replayRejected, true);
  assert.equal(report.effectMatchesAuthorizedInput, true);
  assert.equal(report.privateKeysProvided, false);
  assert.equal(report.networkUsed, false);
});

test("offline proof takes pinned trust separately and rejects modified evidence", () => {
  const { proofBundle, verifierTrust } = JSON.parse(execFileSync(process.execPath, [example, "--keep"], {
    encoding: "utf8", timeout: 30_000,
  })) as { proofBundle: string; verifierTrust: string };
  const root = dirname(proofBundle);
  assert.equal(resolve(dirname(root)), resolve(tmpdir()));
  assert.match(basename(root), /^besa-cross-operator-[A-Za-z0-9]+$/);
  const run = (path: string) => spawnSync(process.execPath, [example, "verify", path, verifierTrust], {
    encoding: "utf8", timeout: 15_000,
  });
  try {
    const raw = readFileSync(proofBundle, "utf8");
    const proof = JSON.parse(raw);
    assert.doesNotMatch(raw, /"privateKeyDer"|"trustStore"|"authorityTrustStore"/);
    rmSync(join(root, "artifact.txt"));
    assert.equal(run(proofBundle).status, 0);
    const untrusted = join(root, "test-untrusted.json");
    writeFileSync(untrusted, JSON.stringify({
      ...proof, admission: { ...proof.admission, receipt: JSON.parse(readFileSync(join(root, "untrusted-admission.json"), "utf8")) },
      verification: { admissionValid: true, executionEvidenceValid: true },
    }));
    const rejected = run(untrusted);
    assert.equal(rejected.status, 1);
    assert.equal(JSON.parse(rejected.stdout).admissionReason, "TRUST_ADMISSION_ISSUER_UNTRUSTED");

    proof.execution.result = { stored: false };
    const altered = join(root, "test-altered.json");
    writeFileSync(altered, JSON.stringify(proof));
    const changed = run(altered);
    assert.equal(changed.status, 1);
    assert.equal(JSON.parse(changed.stdout).executionEvidenceValid, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
