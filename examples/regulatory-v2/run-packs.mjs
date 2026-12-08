import { evaluateRegulatoryPolicyV2 } from "../../dist/sdk.js";
import { runRegulatoryDemo } from "./run.mjs";

const EVALUATION_TIME = new Date("2028-08-03T00:00:00.000Z");
const ACTION_EXPIRY = "2028-08-04T00:00:00.000Z";
const POLICY_START = "2028-08-02T00:00:00.000Z";
const APPROVAL_ROLE = "operator-approver";

const packs = [
  {
    profileId: "dora-reference", framework: "DORA", jurisdiction: "EU",
    entityCategory: "operator-configured-example", controlIds: ["DORA-2024-1774-ART17"],
    tool: "deployment.release", operation: "deploy", resource: "environment:production",
    parameters: { commit: "synthetic-commit-01", changeRef: "change:synthetic-01" },
  },
  {
    profileId: "psd2-reference", framework: "PSD2", jurisdiction: "EU",
    entityCategory: "operator-configured-example", controlIds: ["PSD2-2018-389-ART5"],
    tool: "payment.transfer", operation: "transfer", resource: "payment:synthetic-01",
    parameters: { paymentIntentId: "payment:synthetic-01", amountMinor: 1250, currency: "EUR",
      payeeReference: "payee:synthetic" },
  },
  {
    profileId: "ai-act-reference", framework: "EU_AI_ACT", jurisdiction: "EU",
    entityCategory: "operator-configured-high-risk-example", controlIds: ["AI-ACT-2024-1689-ART14-4-D"],
    tool: "decision.apply", operation: "apply", resource: "case:synthetic-01",
    parameters: { caseReference: "case:synthetic-01", reviewReference: "review:synthetic" },
  },
  {
    profileId: "nis2-bsig-reference", framework: "NIS2", jurisdiction: "DE",
    entityCategory: "operator-configured-example",
    controlIds: ["NIS2-2022-2555-ART21-2-I"],
    additionalProfiles: [{ profileId: "bsig-reference", framework: "BSIG", jurisdiction: "DE",
      entityCategory: "operator-configured-example", controlIds: ["BSIG-2025-30", "BSIG-2025-38"] }],
    tool: "network.policy", operation: "modify", resource: "network:synthetic-segment",
    parameters: { segment: "network:synthetic-segment", changeRef: "change:synthetic-network" },
  },
  {
    profileId: "gdpr-reference", framework: "GDPR", jurisdiction: "EU",
    entityCategory: "operator-configured-example", controlIds: ["GDPR-2016-679-ART25"],
    tool: "data.export", operation: "export", resource: "dataset:synthetic-01",
    parameters: { datasetReference: "dataset:synthetic-01", purposeReference: "purpose:synthetic" },
  },
];

function evaluationInput(pack) {
  const context = { workflow: "synthetic-regulatory-reference" };
  const action = {
    artifactVersion: 1,
    principalId: "principal:synthetic-operator",
    agentId: "agent:synthetic-writer",
    authority: "issuer:synthetic-reference",
    tool: pack.tool,
    operation: pack.operation,
    resource: pack.resource,
    requestHash: "a".repeat(64),
    scopes: ["synthetic:write"],
    constraints: { ...pack.parameters },
    expiresAt: ACTION_EXPIRY,
    nonce: `nonce_${pack.framework.toLowerCase()}_reference_01`,
    riskClass: "high",
  };
  const profiles = [
    { profileId: pack.profileId, framework: pack.framework, jurisdiction: pack.jurisdiction,
      entityCategory: pack.entityCategory, controlIds: pack.controlIds },
    ...(pack.additionalProfiles ?? []),
  ];
  const rules = [...new Set(profiles.flatMap((profile) => profile.controlIds))].map((controlId) => ({
    ruleId: `require-approval-${controlId.toLowerCase()}`,
    controlId,
    tools: [pack.tool],
    operations: [pack.operation],
    resources: [pack.resource],
    outcome: "REQUIRE_APPROVAL",
    required: true,
    approvalRoles: [APPROVAL_ROLE],
    minApprovers: 1,
    separationFromAgent: true,
  }));
  return {
    action,
    policy: { version: 2, policyId: `synthetic-${pack.framework.toLowerCase()}-policy`,
      effectiveFrom: POLICY_START, expiresAt: null, profiles, rules },
  };
}

export async function runRegulatoryReferencePacks() {
  const classifications = packs.map((pack) => {
    const { action, policy } = evaluationInput(pack);
    const evaluation = evaluateRegulatoryPolicyV2(action, policy, EVALUATION_TIME);
    if (evaluation.outcome !== "REQUIRE_APPROVAL" ||
        evaluation.controls.length !== new Set(policy.profiles.flatMap((profile) => profile.controlIds)).size ||
        evaluation.controls.some((control) => control.outcome !== "REQUIRE_APPROVAL")) {
      throw new Error(`REGULATORY_REFERENCE_FAILED:${pack.framework}`);
    }
    return { framework: pack.framework, profiles: policy.profiles.map((profile) => profile.profileId),
      controlIds: evaluation.controls.map((control) => control.controlId), outcome: evaluation.outcome,
      reasonCode: evaluation.reasonCode };
  });
  const admissionDemo = await runRegulatoryDemo();
  if (!admissionDemo.approvalRequiredAndVerified || !admissionDemo.deniedCasesRejected ||
      !admissionDemo.replayRejected || admissionDemo.protectedHandlerCalls !== 1) {
    throw new Error("REGULATORY_ADMISSION_REFERENCE_FAILED");
  }
  return {
    synthetic: true,
    evaluationTime: EVALUATION_TIME.toISOString(),
    legalApplicabilityVerified: false,
    classifications,
    admissionAndOfflineVerification: admissionDemo,
    limitations: [
      "Framework examples are receiver-configured policy classifications, not universal legal defaults or compliance determinations.",
      "Only the DORA sample runs the included full admission, approval, replay and offline-evidence demonstration.",
      "PSD2 provider evidence is synthetic; it is not SCA or a live payment-provider integration.",
      "NIS2/BSIG scope and all legal mappings require organization-specific legal review.",
    ],
  };
}

if (process.argv[1] && new URL(import.meta.url).pathname.toLowerCase().endsWith(
  process.argv[1].replaceAll("\\", "/").toLowerCase())) {
  try {
    process.stdout.write(`${JSON.stringify(await runRegulatoryReferencePacks(), null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ error: error instanceof Error ? error.message : "REFERENCE_PACK_FAILED" })}\n`);
    process.exitCode = 1;
  }
}
