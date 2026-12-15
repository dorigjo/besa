import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import {
  addTrustAnchor,
  admitPreExecution,
  BesaRuntimeError,
  createDelegation,
  emptyTrustStore,
  generateKeyPair,
  hashActionPolicy,
  hashPreExecutionReceipt,
  hashRequest,
  InMemoryReplayStore,
  normalizeDelegationAuthority,
  revokeTrustAnchor,
  publicKeyId,
  verifyActionEvidence,
  verifyPreExecutionAdmission,
  withBesaExecutor,
  type ActionPolicyV1,
  type BesaExecutorConfig,
  type PreExecutionAdmissionInput,
  type PreExecutionAdmissionReceiptV1,
  type RuntimeEvidenceRecordV1,
} from "../sdk.js";

const NOW = new Date("2026-11-01T12:00:00.000Z");
const BEFORE = "2026-11-01T11:00:00.000Z";
const EXPIRY = "2026-11-01T13:00:00.000Z";
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

test("agentgateway backend rejects direct calls with spoofed identity headers", () => {
  const output = execFileSync(process.execPath, [resolve("scripts/agentgateway-e2e.mjs"), "--test-backend-auth"], {
    cwd: process.cwd(),
    encoding: "utf8",
    timeout: 15_000,
  });
  const report = JSON.parse(output) as Record<string, unknown>;
  assert.equal(report.unauthenticatedDirectCallStatus, 401);
  assert.equal(report.forgedIdentityHeadersRejected, true);
  assert.equal(report.authorizedForwardedCallExecutedOnce, true);
  assert.equal(report.backendAuthRejections, 1);
  assert.equal(report.backendRequests, 2);
});

function fixture(maximumRefundCents = 480_000) {
  const principalKey = generateKeyPair();
  const agentKey = generateKeyPair();
  const normalizerKey = generateKeyPair();
  const issuerKey = generateKeyPair();
  const recorderKey = generateKeyPair();
  const caller = { principalId: "principal:support", agentId: "agent:refunds" };
  const tenantId = "tenant:eu-demo";
  const customerId = "customer_123";
  const recipientAccount = "account_original_payment";
  const resource = `refund:${tenantId}:${customerId}`;
  const policy: ActionPolicyV1 = {
    version: 1,
    policyId: `refund-airlock-${maximumRefundCents}`,
    delegationRequired: true,
    rules: [{
      ruleId: "refund-exact-recipient",
      principals: [caller.principalId],
      agents: [caller.agentId],
      tools: ["payments.refund"],
      operations: ["refund"],
      resources: [resource],
      allowedScopes: ["refund:write"],
      maxRisk: "high",
      constraints: {
        exact: { tenantId, recipientAccount, currency: "EUR" },
        maximums: { amountCents: maximumRefundCents },
      },
    }],
  };
  const parameters = {
    tenantId,
    customerId,
    recipientAccount,
    amountCents: 480_000,
    currency: "EUR",
  };
  const context = {
    executorId: "executor:private-refunds",
    tenantId,
    routeId: "cloudflare-access:refunds",
  };
  const action = {
    artifactVersion: 1 as const,
    ...caller,
    authority: "authority:support-platform",
    tool: "payments.refund",
    operation: "refund",
    resource,
    requestHash: hashRequest(parameters),
    contextHash: hashRequest(context),
    scopes: ["refund:write"],
    constraints: { tenantId, recipientAccount, currency: "EUR", amountCents: 480_000 },
    expiresAt: EXPIRY,
    nonce: "refund_0123456789abcdef",
    riskClass: "high" as const,
  };
  const delegationTrustStore = addTrustAnchor(
    emptyTrustStore(),
    principalKey.publicKeyDer,
    BEFORE,
  );
  const delegationChain = [createDelegation({
    issuerId: caller.principalId,
    subjectId: caller.agentId,
    subjectPublicKey: agentKey.publicKeyDer,
    allowedOperations: ["refund"],
    allowedResources: [resource],
    scopes: ["refund:write"],
    constraints: {
      exact: { tenantId, recipientAccount, currency: "EUR" },
      maximums: { amountCents: 500_000 },
    },
    issuedAt: BEFORE,
    notBefore: BEFORE,
    expiresAt: EXPIRY,
    parentDelegationHash: null,
  }, principalKey)];
  const request = {
    requestVersion: 1 as const,
    action,
    parameters,
    context,
    audience: "https://refunds.internal.example",
    policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
    requestedAt: NOW.toISOString(),
  };
  const authority = normalizeDelegationAuthority(delegationChain, action, {
    issuer: action.authority,
    audience: request.audience,
    normalizerId: "normalizer:support-platform",
    keyPair: normalizerKey,
    trustStore: delegationTrustStore,
    clock: () => new Date(NOW),
    authenticatedAgentId: caller.agentId,
  });
  const input: PreExecutionAdmissionInput = { request, authority, delegationChain };
  const trustStore = addTrustAnchor(
    addTrustAnchor(emptyTrustStore(), issuerKey.publicKeyDer, BEFORE),
    recorderKey.publicKeyDer,
    BEFORE,
  );
  const authorityTrustStore = addTrustAnchor(
    emptyTrustStore(),
    normalizerKey.publicKeyDer,
    BEFORE,
  );
  const admission = {
    policy,
    audience: request.audience,
    trustStore,
    authorityTrustStore,
    delegationTrustStore,
    issuerId: "admission:refund-airlock",
    keyPair: issuerKey,
  };
  const admissions: PreExecutionAdmissionReceiptV1[] = [];
  const evidence: RuntimeEvidenceRecordV1[] = [];
  const config: BesaExecutorConfig = {
    policy,
    audience: request.audience,
    trustStore,
    authorityTrustStore,
    delegationTrustStore,
    executorId: context.executorId,
    recorderId: "recorder:refund-service",
    evidenceKeyPair: recorderKey,
    replayStore: new InMemoryReplayStore(),
    admissionSink: { async append(receipt) { admissions.push(receipt); } },
    evidenceSink: { async append(record) { evidence.push(record); } },
    clock: () => new Date(NOW),
  };
  return {
    input,
    caller,
    config,
    admission,
    admissions,
    evidence,
    issuerKey,
    receipt: admitPreExecution(input, admission, NOW),
  };
}

test("private refund executor verifies exact admission and emits independent evidence", async () => {
  const f = fixture();
  let calls = 0;
  const run = withBesaExecutor(f.config, (input) => {
    calls++;
    assert.equal(input.request.parameters.amountCents, 480_000);
    return { refundId: "refund_demo_1", status: "accepted" };
  });
  const result = await run(f.input, f.receipt, f.caller);
  assert.equal(calls, 1);
  assert.equal(f.admissions.length, 1);
  assert.equal(f.evidence.length, 1);
  assert.equal(verifyPreExecutionAdmission(
    result.receipt,
    f.input,
    f.admission,
    NOW,
    "audit",
  ).valid, true);
  assert.equal(verifyActionEvidence(result.evidence, {
    action: f.input.request.action,
    capability: result.capability,
    result: result.result,
    trustStore: f.config.trustStore,
    receiptHash: hashPreExecutionReceipt(result.receipt),
  }, NOW).valid, true);
  const modifiedEvidence = copy(result.evidence);
  modifiedEvidence.resultHash = "0".repeat(64);
  assert.equal(verifyActionEvidence(modifiedEvidence, {
    action: f.input.request.action,
    capability: result.capability,
    result: result.result,
    trustStore: f.config.trustStore,
  }, NOW).valid, false);
});

test("refund admission verifies in a separate process with public trust only", () => {
  const f = fixture();
  const verificationConfig = {
    policy: f.config.policy,
    audience: f.config.audience,
    trustStore: f.config.trustStore,
    authorityTrustStore: f.config.authorityTrustStore,
    delegationTrustStore: f.config.delegationTrustStore,
  };
  const output = execFileSync(process.execPath, ["--input-type=module", "-e", `
    import { verifyPreExecutionAdmission } from "./dist/sdk.js";
    let raw = "";
    for await (const chunk of process.stdin) raw += chunk;
    const bundle = JSON.parse(raw);
    const at = new Date(bundle.at);
    const valid = verifyPreExecutionAdmission(
      bundle.receipt, bundle.input, bundle.config, at, "audit");
    const changed = structuredClone(bundle.input);
    changed.request.parameters.amountCents += 1;
    const tampered = verifyPreExecutionAdmission(
      bundle.receipt, changed, bundle.config, at, "audit");
    process.stdout.write(JSON.stringify({ valid: valid.valid, tampered: tampered.valid }));
  `], {
    cwd: process.cwd(),
    encoding: "utf8",
    input: JSON.stringify({
      receipt: f.receipt,
      input: f.input,
      config: verificationConfig,
      at: NOW.toISOString(),
    }),
  });
  assert.deepEqual(JSON.parse(output), { valid: true, tampered: false });
});

test("refund above the standard limit yields verifiable DENY and zero handler calls", async () => {
  const f = fixture(20_000);
  assert.equal(f.receipt.decision, "deny");
  assert.equal(verifyPreExecutionAdmission(f.receipt, f.input, f.admission, NOW, "audit").valid, true);
  let calls = 0;
  await assert.rejects(withBesaExecutor(f.config, () => { calls++; return {}; })(
    f.input,
    f.receipt,
    f.caller,
  ));
  assert.equal(calls, 0);
  assert.equal(f.admissions.length, 1);
  assert.equal(f.evidence.length, 0);
});

test("native refund limits and signed admission address different acceptance requirements", async () => {
  const f = fixture();
  // Synthetic native resource policy: enforce the same actor, recipient and limit.
  const nativeAllows = (amount: number, recipient: string) =>
    Number.isSafeInteger(amount) && amount > 0 && amount <= 480_000 &&
    recipient === "account_original_payment";
  assert.equal(nativeAllows(480_000, "account_original_payment"), true);
  assert.equal(nativeAllows(480_001, "account_original_payment"), false);
  assert.equal(nativeAllows(480_000, "account:attacker"), false);
  assert.equal(f.receipt.decision, "allow");
  const verificationConfig = { policy: f.config.policy, audience: f.config.audience,
    trustStore: f.config.trustStore, authorityTrustStore: f.config.authorityTrustStore,
    delegationTrustStore: f.config.delegationTrustStore };
  assert.equal(verifyPreExecutionAdmission(f.receipt, f.input, verificationConfig, NOW, "audit").valid, true);
  const changed = copy(f.input);
  changed.request.parameters.amountCents = 1;
  assert.equal(nativeAllows(1, "account_original_payment"), true);
  assert.equal(verifyPreExecutionAdmission(f.receipt, changed, verificationConfig, NOW, "audit").valid, false,
    "an otherwise permitted amount cannot reuse the original signed admission");
});

const attacks: Array<[
  string,
  (f: ReturnType<typeof fixture>) => unknown,
]> = [
  ["missing admission", () => undefined],
  ["invalid signature", (f) => ({ ...f.receipt, signature: "A".repeat(86) + "==" })],
  ["tampered amount", (f) => {
    f.input.request.parameters.amountCents = 1;
    return f.receipt;
  }],
  ["tampered recipient", (f) => {
    f.input.request.parameters.recipientAccount = "account:attacker";
    return f.receipt;
  }],
  ["different tool", (f) => {
    f.input.request.action.tool = "payments.transfer";
    return f.receipt;
  }],
  ["different target", (f) => {
    f.input.request.action.resource = "refund:tenant:other:customer_123";
    return f.receipt;
  }],
  ["wrong principal", (f) => {
    f.input.request.action.principalId = "principal:attacker";
    f.caller.principalId = "principal:attacker";
    return f.receipt;
  }],
  ["wrong delegation", (f) => {
    f.input.delegationChain![0]!.allowedResources = ["refund:other"];
    return f.receipt;
  }],
  ["tenant mismatch", (f) => {
    f.input.request.context.tenantId = "tenant:other";
    return f.receipt;
  }],
  ["wrong executor", (f) => {
    f.config.executorId = "executor:other";
    return f.receipt;
  }],
  ["expired admission", (f) => {
    f.config.clock = () => new Date(EXPIRY);
    return f.receipt;
  }],
  ["revoked admission signer", (f) => {
    f.config.trustStore = revokeTrustAnchor(
      f.config.trustStore,
      publicKeyId(f.issuerKey.publicKeyDer),
      NOW.toISOString(),
    );
    return f.receipt;
  }],
];

for (const [name, attack] of attacks) {
  test(`private refund executor rejects ${name} before the handler`, async () => {
    const f = fixture();
    let calls = 0;
    await assert.rejects(withBesaExecutor(f.config, () => { calls++; return {}; })(
      f.input,
      attack(f),
      f.caller,
    ));
    assert.equal(calls, 0);
    assert.equal(f.evidence.length, 0);
  });
}

test("private refund replay and concurrent replay execute at most once", async () => {
  const f = fixture();
  let calls = 0;
  const run = withBesaExecutor(f.config, async () => {
    calls++;
    await Promise.resolve();
    return { refundId: "refund_once", status: "accepted" };
  });
  const attempts = await Promise.allSettled(
    Array.from({ length: 12 }, () => run(f.input, f.receipt, f.caller)),
  );
  assert.equal(attempts.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(calls, 1);
  await assert.rejects(run(f.input, f.receipt, f.caller));
  assert.equal(calls, 1);
});

test("refund handler failure is separate signed execution evidence", async () => {
  const f = fixture();
  let calls = 0;
  let error: unknown;
  try {
    await withBesaExecutor(f.config, () => {
      calls++;
      throw new Error("processor unavailable");
    })(f.input, f.receipt, f.caller);
  } catch (caught) {
    error = caught;
  }
  assert.equal(calls, 1);
  assert.ok(error instanceof BesaRuntimeError);
  assert.equal(error.reasonCode, "ACTION_HANDLER_FAILED");
  assert.equal(error.evidence?.outcome, "failed");
  assert.equal(f.evidence.length, 1);
});

test("admission persistence and replay infrastructure failures stay fail closed", async () => {
  for (const failure of ["admission", "replay"] as const) {
    const f = fixture();
    let calls = 0;
    if (failure === "admission") {
      f.config.admissionSink = { async append() { throw new Error("unavailable"); } };
    } else {
      f.config.replayStore = {
        mode: "enforced",
        async consume() { throw new Error("unavailable"); },
      };
    }
    await assert.rejects(withBesaExecutor(f.config, () => { calls++; return {}; })(
      f.input,
      f.receipt,
      f.caller,
    ));
    assert.equal(calls, 0);
  }
});
