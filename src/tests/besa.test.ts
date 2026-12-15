import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  mkdtempSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import type { MeterWorkerResult } from "./meter-worker.js";
import {
REASON,
addTrustAnchor,
admit,
admitAndConsume,
applyKeyRotation,
canonicalize,
checkTrustedKey,
createReceipt,
createKeyRotation,
emptyTrustStore,
generateKeyPair,
getCount,
hashManifest,
hashRequest,
loadManifest,
loadMeter,
meterKey,
revokeTrustAnchor,
signManifest,
validateKeyPair,
validateManifest,
validateTrustStore,
verifyKeyRotation,
verifyReceipt,
verifyReceiptDetailed,
verifySignedManifest,
verifyTrustedSignedManifest,
type Manifest
} from "../sdk.js";

function sampleManifest(): Manifest {
return {
serverName: "acme-crm",
serverVersion: "1.0.0",
serverUrl: "https://tools.example.com/mcp",
createdAt: "2026-06-12T00:00:00Z",
tools: [
{
name: "crm.lookup",
description: "Look up a customer.",
capability: "read",
risk: "low",
scopes: ["crm:read"],
budgetLimit: 100,
inputSchema: {
type: "object",
properties: {
customerId: {
type: "string"
}
},
required: ["customerId"]
}
},
{
name: "crm.update",
description: "Update a customer.",
capability: "write",
risk: "medium",
scopes: ["crm:write"],
budgetLimit: 10,
inputSchema: {
type: "object"
}
},
{
name: "crm.delete",
description: "Delete a customer.",
capability: "destructive",
risk: "high",
scopes: ["crm:admin"],
budgetLimit: 5,
inputSchema: {
type: "object"
}
}
]
};
}

test("validateManifest accepts a well-formed manifest", () => {
const result = validateManifest(sampleManifest());

assert.equal(result.ok, true);
assert.deepEqual(result.errors, []);
});

test("validateManifest rejects missing fields and bad enums", () => {
const result = validateManifest({
serverName: "x",
tools: [
{
name: "bad-tool",
description: "Bad tool.",
capability: "explode",
risk: "nuclear",
scopes: ["x"],
budgetLimit: -1,
inputSchema: {}
}
]
});

assert.equal(result.ok, false);
assert.ok(result.errors.length > 0);
});

test("loadManifest reads the example manifest", () => {
const manifest = loadManifest("examples/manifest.yaml");

assert.ok(manifest.serverName.length > 0);
assert.ok(manifest.tools.length > 0);
});

test("hashManifest is stable for equivalent manifests", () => {
assert.equal(hashManifest(sampleManifest()), hashManifest(sampleManifest()));
});

test("signManifest then verifySignedManifest succeeds", () => {
const keypair = generateKeyPair();
const signed = signManifest(sampleManifest(), keypair);
const result = verifySignedManifest(signed);

assert.equal(result.valid, true);
assert.equal(result.reasonCode, "OK");
});

test("tampering with the manifest breaks verification", () => {
const keypair = generateKeyPair();
const signed = signManifest(sampleManifest(), keypair);

signed.manifest.serverName = "evil-corp";

const result = verifySignedManifest(signed);

assert.equal(result.valid, false);
assert.equal(result.reasonCode, "E_MANIFEST_HASH_MISMATCH");
});

test("tampering with the signature breaks verification", () => {
const keypair = generateKeyPair();
const signed = signManifest(sampleManifest(), keypair);

const signature = Buffer.from(signed.signature, "base64");
signature[0] = signature[0] ^ 0xff;
signed.signature = signature.toString("base64");

const result = verifySignedManifest(signed);

assert.equal(result.valid, false);
});

test("tampering with signedAt breaks the manifest envelope signature", () => {
  const keypair = generateKeyPair();
  const signed = signManifest(sampleManifest(), keypair);
  signed.signedAt = "2020-01-01T00:00:00.000Z";

  const result = verifySignedManifest(signed);

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_SIGNATURE_INVALID");
});

test("signed manifests reject unsigned extension fields", () => {
  const keypair = generateKeyPair();
  const signed = signManifest(sampleManifest(), keypair);
  const extended = { ...signed, trusted: true };

  const result = verifySignedManifest(extended);

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_SIGNED_MANIFEST_INVALID");
});

test("canonicalize rejects values outside the JSON data model", () => {
  assert.throws(() => canonicalize({ value: undefined }), /non-JSON/);
  assert.throws(() => canonicalize({ value: Number.NaN }), /finite JSON/);
  assert.throws(() => canonicalize({ value: new Date() }), /plain JSON/);

  const circular: Record<string, unknown> = {};
  circular.self = circular;
  assert.throws(() => canonicalize(circular), /circular reference/);
});

test("canonicalize preserves prototype-named JSON properties", () => {
  const value = JSON.parse('{"__proto__":{"polluted":true}}') as unknown;

  assert.equal(
    canonicalize(value),
    '{"__proto__":{"polluted":true}}',
  );
  assert.equal((Object.prototype as { polluted?: unknown }).polluted, undefined);
});

test("key pair validation rejects non-Ed25519 key material", () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const keypair = {
    publicKeyDer: publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64"),
    privateKeyDer: privateKey
      .export({ type: "pkcs8", format: "der" })
      .toString("base64"),
  };

  assert.equal(validateKeyPair(keypair), false);
});

test("admit allows a low-risk read tool under budget", () => {
const decision = admit(sampleManifest(), "crm.lookup", 0);

assert.equal(decision.decision, "allow");
assert.equal(decision.reasonCode, REASON.ALLOWED);
});

test("admit denies an unknown tool", () => {
const decision = admit(sampleManifest(), "unknown.tool", 0);

assert.equal(decision.decision, "deny");
assert.equal(decision.reasonCode, REASON.TOOL_NOT_FOUND);
});

test("admit denies a destructive high-risk tool by default", () => {
const decision = admit(sampleManifest(), "crm.delete", 0);

assert.equal(decision.decision, "deny");
assert.equal(decision.reasonCode, REASON.RISK_BLOCKED);
});

test("admit denies when the budget is exceeded", () => {
const decision = admit(sampleManifest(), "crm.lookup", 100);

assert.equal(decision.decision, "deny");
assert.equal(decision.reasonCode, REASON.BUDGET_EXCEEDED);
});

test("receipt is signed and tamper-evident", () => {
const keypair = generateKeyPair();

const receipt = createReceipt(
{
manifestHash: "a".repeat(64),
toolName: "crm.lookup",
decision: "allow",
reasonCode: REASON.ALLOWED,
request: {
tool: "crm.lookup",
customerId: "cus_123"
}
},
keypair
);

assert.ok(receipt.receiptId.startsWith("rcpt_"));
assert.equal(receipt.decision, "allow");
assert.equal(verifyReceipt(receipt, keypair.publicKeyDer), true);

receipt.decision = "deny";

assert.equal(verifyReceipt(receipt, keypair.publicKeyDer), false);
});

test("receipt hashing preserves an explicit null request", () => {
  const keypair = generateKeyPair();
  const receipt = createReceipt(
    {
      manifestHash: "a".repeat(64),
      toolName: "crm.lookup",
      decision: "allow",
      reasonCode: REASON.ALLOWED,
      request: null,
    },
    keypair,
  );

  assert.equal(receipt.requestHash, hashRequest(null));
  assert.notEqual(receipt.requestHash, hashRequest({}));
});

test("verifySignedManifest rejects malformed input without throwing", () => {
  const result = verifySignedManifest({
    algorithm: "ed25519",
    manifest: null,
  });

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_SIGNED_MANIFEST_INVALID");
});

test("signManifest rejects an invalid runtime manifest", () => {
  const keypair = generateKeyPair();
  const manifest = sampleManifest();
  manifest.tools = [];

  assert.throws(() => signManifest(manifest, keypair), /Invalid manifest/);
});

test("key pair validation rejects mismatched Ed25519 keys", () => {
  const first = generateKeyPair();
  const second = generateKeyPair();

  assert.equal(validateKeyPair(first), true);
  assert.equal(
    validateKeyPair({
      publicKeyDer: first.publicKeyDer,
      privateKeyDer: second.privateKeyDer,
    }),
    false,
  );
});

test("receipt verification returns a reason code for malformed input", () => {
  const keypair = generateKeyPair();
  const result = verifyReceiptDetailed({ algorithm: "ed25519" }, keypair.publicKeyDer);

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_RECEIPT_INVALID");
});

test("meter keys isolate usage by manifest hash", () => {
  assert.notEqual(
    meterKey("a".repeat(64), "crm.lookup"),
    meterKey("b".repeat(64), "crm.lookup"),
  );
});

test("loadMeter fails closed on corrupt state", () => {
  const directory = mkdtempSync(join(tmpdir(), "besa-meter-"));
  const path = join(directory, "meter.json");

  try {
    writeFileSync(path, "{not-json", "utf8");
    assert.throws(() => loadMeter(path), /invalid meter state/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("meter consumption recovers an abandoned stale lock", () => {
  const directory = mkdtempSync(join(tmpdir(), "besa-meter-stale-"));
  const path = join(directory, "meter.json");
  const lockPath = `${path}.lock`;
  const manifest = sampleManifest();
  const manifestHash = hashManifest(manifest);

  try {
    writeFileSync(lockPath, "abandoned", "utf8");
    const old = new Date(Date.now() - 60_000);
    utimesSync(lockPath, old, old);

    const decision = admitAndConsume(
      path,
      manifestHash,
      manifest,
      "crm.lookup",
      undefined,
      { staleMs: 1, timeoutMs: 500, retryMs: 1 },
    );

    assert.equal(decision.decision, "allow");
    assert.equal(
      getCount(loadMeter(path), meterKey(manifestHash, "crm.lookup")),
      1,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("meter lock rejects non-finite timing options", () => {
  const directory = mkdtempSync(join(tmpdir(), "besa-meter-timing-"));

  try {
    assert.throws(
      () =>
        admitAndConsume(
          join(directory, "meter.json"),
          "a".repeat(64),
          sampleManifest(),
          "crm.lookup",
          undefined,
          { timeoutMs: Number.NaN },
        ),
      /timings must be positive/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
test("validateManifest rejects an invalid serverUrl", () => {
  const manifest = sampleManifest();
  manifest.serverUrl = "not-a-url";

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("serverUrl")));
});

test("validateManifest rejects an invalid createdAt", () => {
  const manifest = sampleManifest();
  manifest.createdAt = "June 14 2026";

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("createdAt")));
});

test("validateManifest rejects duplicate tool names", () => {
  const manifest = sampleManifest();
  manifest.tools[1].name = manifest.tools[0].name;

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("duplicate")));
});

test("validateManifest rejects empty scope strings", () => {
  const manifest = sampleManifest();
  manifest.tools[0].scopes = ["crm:read", ""];

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("scopes")));
});

test("validateManifest rejects an unsafe budgetLimit", () => {
  const manifest = sampleManifest();
  manifest.tools[0].budgetLimit = Number.MAX_SAFE_INTEGER + 1;

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("budgetLimit")));
});

test("validateManifest rejects non-JSON input schema values", () => {
  const manifest = sampleManifest();
  manifest.tools[0].inputSchema = { invalid: undefined };

  const result = validateManifest(manifest);

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("only JSON values")));
});

test("verifySignedManifest fails on publicKeyId mismatch", () => {
  const keypair = generateKeyPair();
  const signed = signManifest(sampleManifest(), keypair);
  signed.publicKeyId = "0".repeat(64);

  const result = verifySignedManifest(signed);

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_PUBLIC_KEY_ID_MISMATCH");
});

test("verifySignedManifest fails on unsupported algorithm", () => {
  const keypair = generateKeyPair();
  const signed = signManifest(sampleManifest(), keypair);
  const tampered = {
    ...signed,
    algorithm: "rsa" as unknown as "ed25519",
  };

  const result = verifySignedManifest(tampered);

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_ALGORITHM_UNSUPPORTED");
});

test("a signed manifest must chain to an explicit trust anchor", () => {
  const keypair = generateKeyPair();
  const signed = signManifest(sampleManifest(), keypair);
  const untrusted = verifyTrustedSignedManifest(signed, emptyTrustStore());
  const store = addTrustAnchor(emptyTrustStore(), keypair.publicKeyDer, "2020-01-01T00:00:00.000Z");
  const trusted = verifyTrustedSignedManifest(signed, store);

  assert.equal(untrusted.valid, false);
  assert.equal(untrusted.reasonCode, "E_KEY_UNTRUSTED");
  assert.equal(trusted.valid, true);
});

test("a signed key rotation retires the previous key without breaking history", () => {
  const previous = generateKeyPair();
  const next = generateKeyPair();
  const signedBeforeRotation = signManifest(sampleManifest(), previous);
  const rotatedAt = new Date().toISOString();
  const rotation = createKeyRotation(previous, next, rotatedAt);
  const initial = addTrustAnchor(emptyTrustStore(), previous.publicKeyDer, "2020-01-01T00:00:00.000Z");
  const rotated = applyKeyRotation(initial, rotation);

  assert.equal(verifyKeyRotation(rotation).valid, true);
  assert.equal(
    verifyTrustedSignedManifest(signedBeforeRotation, rotated, "verify").valid,
    true,
  );
  assert.equal(
    verifyTrustedSignedManifest(signedBeforeRotation, rotated, "admit")
      .reasonCode,
    "E_KEY_RETIRED",
  );

  const signedWithNext = signManifest(sampleManifest(), next);
  assert.equal(
    verifyTrustedSignedManifest(signedWithNext, rotated, "admit").valid,
    true,
  );
});

test("tampered rotations and revoked keys are rejected", () => {
  const previous = generateKeyPair();
  const next = generateKeyPair();
  const rotation = createKeyRotation(previous, next);
  const tampered = { ...rotation, newPublicKey: previous.publicKeyDer };

  assert.equal(verifyKeyRotation(tampered).valid, false);

  const store = addTrustAnchor(emptyTrustStore(), previous.publicKeyDer);
  const revoked = revokeTrustAnchor(store, rotation.previousPublicKeyId);
  const result = checkTrustedKey(
    revoked,
    previous.publicKeyDer,
    new Date().toISOString(),
  );

  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "E_KEY_REVOKED");
});

test("trust rejects artifacts signed before enrollment for both verification purposes", () => {
  const keypair = generateKeyPair();
  const addedAt = "2026-01-02T00:00:00.000Z";
  const store = addTrustAnchor(emptyTrustStore(), keypair.publicKeyDer, addedAt);
  const before = "2026-01-01T23:59:59.999Z";
  const now = new Date("2026-01-03T00:00:00.000Z");
  for (const purpose of ["verify", "admit"] as const) {
    const result = checkTrustedKey(store, keypair.publicKeyDer, before, purpose, now);
    assert.equal(result.valid, false);
    assert.equal(result.reasonCode, "E_KEY_NOT_YET_TRUSTED");
    assert.equal(checkTrustedKey(store, keypair.publicKeyDer, addedAt, purpose, now).valid, true);
  }
});

test("trust store validation rejects duplicate key ids", () => {
  const keypair = generateKeyPair();
  const store = addTrustAnchor(emptyTrustStore(), keypair.publicKeyDer);
  const result = validateTrustStore({
    ...store,
    keys: [...store.keys, store.keys[0]],
  });

  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes("duplicate")));
});

test("contradictory trust lifecycle fields fail closed", () => {
  const keypair = generateKeyPair();
  const store = addTrustAnchor(emptyTrustStore(), keypair.publicKeyDer);
  const invalid = {
    ...store,
    keys: [{ ...store.keys[0], revokedAt: new Date().toISOString() }],
  };
  const validation = validateTrustStore(invalid);
  const trust = checkTrustedKey(
    invalid,
    keypair.publicKeyDer,
    new Date().toISOString(),
  );

  assert.equal(validation.ok, false);
  assert.equal(trust.valid, false);
  assert.equal(trust.reasonCode, "E_TRUST_STORE_INVALID");
});

interface MeterWorkerInput {
  path: string;
  manifestHash: string;
  manifest: Manifest;
  toolName: string;
  attempts: number;
}

function runMeterWorker(input: MeterWorkerInput): Promise<number> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./meter-worker.js", import.meta.url), {
      workerData: input,
      stdout: true,
      stderr: true,
    });

    let stdout = "";
    let stderr = "";
    worker.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    worker.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });

    const streams = (): string => {
      const parts: string[] = [];
      if (stdout.trim()) parts.push(`stdout: ${stdout.trim()}`);
      if (stderr.trim()) parts.push(`stderr: ${stderr.trim()}`);
      return parts.length > 0 ? ` (${parts.join("; ")})` : "";
    };

    let result: MeterWorkerResult | undefined;

    worker.once("message", (value: MeterWorkerResult) => {
      result = value;
    });
    worker.once("error", (error: Error) => {
      reject(new Error(`meter worker errored: ${error.message}${streams()}`));
    });
    // Resolve only after the worker has fully exited and released all file
    // handles. Resolving on "message" alone causes ENOTEMPTY / delete-pending
    // races on Windows when rmSync runs while the worker thread is still alive.
    worker.once("exit", (code) => {
      if (code !== 0) {
        reject(
          new Error(`meter worker exited with code ${String(code)}${streams()}`),
        );
        return;
      }
      if (result === undefined) {
        reject(new Error(`meter worker exited without a result${streams()}`));
        return;
      }
      if (!result.ok) {
        reject(new Error(`meter worker failed: ${result.error}${streams()}`));
        return;
      }
      resolve(result.allowed);
    });
  });
}

test("parallel meter consumers cannot exceed the manifest budget", async () => {
  const directory = mkdtempSync(join(tmpdir(), "besa-meter-parallel-"));
  const path = join(directory, "meter.json");
  const manifest = sampleManifest();
  const budgetLimit = 25;
  manifest.tools[0].budgetLimit = budgetLimit;
  const manifestHash = hashManifest(manifest);
  const input: MeterWorkerInput = {
    path,
    manifestHash,
    manifest,
    toolName: "crm.lookup",
    attempts: 10,
  };

  try {
    const allowed = await Promise.all(
      Array.from({ length: 6 }, () => runMeterWorker(input)),
    );
    const totalAdmitted = allowed.reduce((total, count) => total + count, 0);
    const state = loadMeter(path);
    const metered = getCount(state, meterKey(manifestHash, "crm.lookup"));
    const diagnostics =
      `per-worker allowed=${JSON.stringify(allowed)} ` +
      `totalAdmitted=${String(totalAdmitted)} metered=${String(metered)} ` +
      `budget=${String(budgetLimit)}`;

    // The invariant: 6 workers x 10 attempts = 60 requested admissions against a
    // budget of 25 must admit exactly 25 — never more — and the persisted meter
    // must agree. Exact equality both ways proves the check-and-increment stayed
    // atomic under contention; the diagnostics surface the real counts on any
    // regression instead of a bare "expected 25".
    assert.equal(
      totalAdmitted,
      budgetLimit,
      `parallel admissions must equal the budget: ${diagnostics}`,
    );
    assert.equal(
      metered,
      budgetLimit,
      `persisted meter must equal the budget: ${diagnostics}`,
    );
  } finally {
    // On Windows, the OS may release file handles slightly after the worker
    // "exit" event fires.  maxRetries lets Node.js retry on ENOTEMPTY.
    rmSync(directory, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  }
});
