import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const python = process.env.BESA_PYTHON || (process.platform === "win32" ? "py" : "python3");
const pythonPrefix = process.platform === "win32" && python === "py" ? ["-3"] : [];
function resolveOpenSsl() {
  const configured = process.env.BESA_OPENSSL;
  const candidates = configured ? [configured] : ["openssl"];
  if (!configured && process.platform === "win32") {
    candidates.push(join(process.env.ProgramFiles || "C:\\Program Files", "Git", "usr", "bin", "openssl.exe"));
  }
  for (const candidate of candidates) {
    try {
      const version = execFileSync(candidate, ["version"], { encoding: "utf8", timeout: 5_000 }).trim();
      if (/^OpenSSL 3\./.test(version)) return candidate;
    } catch {
      // Try the next known executable without echoing environment details.
    }
  }
  throw new Error("OpenSSL 3.x is required; add it to PATH or set BESA_OPENSSL to its executable path");
}

const openssl = resolveOpenSsl();
execFileSync(python, [...pythonPrefix, "-B", join(root, "conformance", "test_receiver_audit.py"),
  "--openssl", openssl], { cwd: root, stdio: "inherit", timeout: 30_000 });
const temporary = mkdtempSync(join(tmpdir(), "besa-multihop-audit-"));
let generatedDirectory;

function runPython(bundle, trust) {
  const args = [...pythonPrefix, "-B", join(root, "conformance", "verify_receiver_audit.py"), bundle, trust];
  args.push("--openssl", openssl);
  return execFileSync(python, args, { cwd: root, encoding: "utf8", timeout: 20_000 });
}

function assertRejected(bundle, trust, reason, label) {
  assert.throws(() => runPython(bundle, trust), (error) => {
    assert.notEqual(error?.status, 0, `${label} must exit nonzero`);
    assert.match(String(error?.stdout), new RegExp(`"reasonCode": "${reason}"`), label);
    return true;
  }, `${label} must be rejected`);
}

try {
  const generated = JSON.parse(execFileSync(process.execPath,
    [join(root, "examples", "cross-operator-proof.mjs"), "--keep"],
    { cwd: root, encoding: "utf8", timeout: 30_000 }));
  const sourceProof = resolve(generated.proofBundle);
  const sourceTrust = resolve(generated.verifierTrust);
  const sourceDirectory = dirname(sourceProof);
  generatedDirectory = sourceDirectory;
  const temporaryRoot = resolve(tmpdir());
  assert.ok(sourceDirectory.startsWith(temporaryRoot) &&
    sourceDirectory.split(/[\\/]/).at(-1).startsWith("besa-cross-operator-"),
  "generated proof must remain in the example's isolated temporary directory");

  const report = JSON.parse(runPython(sourceProof, sourceTrust));
  assert.deepEqual(report, {
    valid: true, scope: "historical-receiver-profile", outcome: "succeeded",
    authorizedNow: false, externalEffectVerified: false,
  });

  const proof = JSON.parse(readFileSync(sourceProof, "utf8"));
  assert.equal(proof.admission.input.delegationChain.length, 2);
  const boundedTrust = JSON.parse(readFileSync(sourceTrust, "utf8"));
  const changedClassification = structuredClone(boundedTrust);
  changedClassification.classificationPolicy.rules[0].outcome = "DENY";
  const changedClassificationPath = join(temporary, "changed-classification.json");
  writeFileSync(changedClassificationPath, `${JSON.stringify(changedClassification)}\n`, { flag: "wx" });
  assertRejected(sourceProof, changedClassificationPath, "CLASSIFICATION_POLICY_BINDING_MISMATCH",
    "substituted classification policy");
  boundedTrust.maxAdmissionTtlMs = 300_000;
  const boundedTrustPath = join(temporary, "bounded-trust.json");
  writeFileSync(boundedTrustPath, `${JSON.stringify(boundedTrust)}\n`, { flag: "wx" });
  assert.equal(JSON.parse(runPython(sourceProof, boundedTrustPath)).valid, true);
  boundedTrust.maxAdmissionTtlMs = 299_999;
  const shortTrustPath = join(temporary, "short-trust.json");
  writeFileSync(shortTrustPath, `${JSON.stringify(boundedTrust)}\n`, { flag: "wx" });
  assertRejected(sourceProof, shortTrustPath, "ADMISSION_TTL_EXCEEDED", "overlong admission lifetime");
  const revokedTrust = JSON.parse(readFileSync(sourceTrust, "utf8"));
  const rootDelegation = proof.admission.input.delegationChain[0];
  revokedTrust.delegationTrustStore.keys.push({
    publicKey: rootDelegation.subjectPublicKey,
    publicKeyId: rootDelegation.subjectPublicKeyId,
    addedAt: rootDelegation.issuedAt,
    status: "revoked",
  });
  const revokedTrustPath = join(temporary, "revoked-intermediate-trust.json");
  writeFileSync(revokedTrustPath, `${JSON.stringify(revokedTrust)}\n`, { flag: "wx" });
  assertRejected(sourceProof, revokedTrustPath, "DELEGATION_KEY_REVOKED", "revoked intermediate key");
  const signedWidening = structuredClone(proof);
  signedWidening.admission.input.delegationChain[1] = JSON.parse(
    readFileSync(join(sourceDirectory, "widened-child.json"), "utf8"));
  const wideningPath = join(temporary, "signed-widening.json");
  writeFileSync(wideningPath, `${JSON.stringify(signedWidening)}\n`, { flag: "wx" });
  assertRejected(wideningPath, sourceTrust, "DELEGATION_WIDENING", "validly signed scope widening");
  const wrongParent = structuredClone(proof);
  wrongParent.admission.input.delegationChain[1] = JSON.parse(
    readFileSync(join(sourceDirectory, "wrong-parent-child.json"), "utf8"));
  const wrongParentPath = join(temporary, "wrong-parent.json");
  writeFileSync(wrongParentPath, `${JSON.stringify(wrongParent)}\n`, { flag: "wx" });
  assertRejected(wrongParentPath, sourceTrust, "DELEGATION_PARENT_MISMATCH", "signed child with wrong parent");
  const predating = structuredClone(proof);
  predating.admission.input.delegationChain[1] = JSON.parse(readFileSync(join(sourceDirectory, "predating-child.json"), "utf8"));
  const predatingPath = join(temporary, "predating-child.json");
  writeFileSync(predatingPath, `${JSON.stringify(predating)}\n`, { flag: "wx" });
  assertRejected(predatingPath, sourceTrust, "DELEGATION_WIDENING", "signed child predating parent");
  const attacks = [
    ["missing intermediate", "DELEGATION_IDENTITY_MISMATCH",
      (copy) => { copy.admission.input.delegationChain = [copy.admission.input.delegationChain[0]]; }],
    ["reordered chain", "UNTRUSTED_SIGNER", (copy) => { copy.admission.input.delegationChain.reverse(); }],
    ["mutated child grant", "SIGNATURE_INVALID",
      (copy) => { copy.admission.input.delegationChain[1].allowedResources = ["artifact:production"]; }],
  ];
  for (const [label, reason, mutate] of attacks) {
    const candidate = structuredClone(proof);
    mutate(candidate);
    const candidatePath = join(temporary, `${label.replaceAll(" ", "-")}.json`);
    writeFileSync(candidatePath, `${JSON.stringify(candidate)}\n`, { flag: "wx" });
    assertRejected(candidatePath, sourceTrust, reason, label);
  }
  process.stdout.write(JSON.stringify({
    validMultiHop: true, chainLength: 2,
    rejectedMutations: ["revoked intermediate key", "validly signed scope widening",
      "signed child with wrong parent", "signed child predating parent", ...attacks.map(([label]) => label)],
    independentVerifier: "python-openssl", externalEffectVerified: false,
  }) + "\n");
} finally {
  if (generatedDirectory) {
    const safeGenerated = resolve(generatedDirectory);
    if (safeGenerated.startsWith(resolve(tmpdir())) &&
        safeGenerated.split(/[\\/]/).at(-1).startsWith("besa-cross-operator-")) {
      rmSync(safeGenerated, { recursive: true, force: true });
    }
  }
  const safeTemporary = resolve(temporary);
  if (safeTemporary.startsWith(resolve(tmpdir())) &&
      safeTemporary.split(/[\\/]/).at(-1).startsWith("besa-multihop-audit-")) {
    rmSync(safeTemporary, { recursive: true, force: true });
  }
}
