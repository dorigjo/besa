#!/usr/bin/env node
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  REGULATORY_CONTROL_CATALOG_V2,
  createHumanApprovalV2,
  createRegulatoryEvidenceV2,
  evaluateRegulatoryPolicyV2,
  hashActionPolicy,
  hashHumanApprovalV2,
  hashPreExecutionRequest,
  hashRegulatoryPolicyBundleV2,
  hashRequest,
  publicKeyId,
  REGULATORY_SUBMISSION_PROFILES_V2,
} from "../dist/sdk.js";
import { canonicalize } from "../dist/crypto.js";

const OUTPUT = new URL("../conformance/regulatory-v2-frameworks.json", import.meta.url);
const EVALUATED = "2028-08-03T12:00:00.000Z";
const EXPIRES = "2028-08-04T12:00:00.000Z";
const ADDED = "2025-01-17T00:00:00.000Z";
const SIGNING_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const EVIDENCE_DOMAIN = "besa:regulatory-evidence-v2\0";

function fixedPair(seedHex) {
  const privateObject = createPrivateKey({
    key: Buffer.concat([SIGNING_PREFIX, Buffer.from(seedHex, "hex")]), type: "pkcs8", format: "der",
  });
  return {
    privateKeyDer: privateObject.export({ type: "pkcs8", format: "der" }).toString("base64"),
    publicKeyDer: createPublicKey(privateObject).export({ type: "spki", format: "der" }).toString("base64"),
  };
}

const issuer = fixedPair("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
const approver = fixedPair("6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80");
const CARF_SCHEMA_PIN = Object.freeze({ schemaId: "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3", version: "1.3",
  sha256: "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c" });
const CARF_SAMPLE = `<carf:CARF_OECD xmlns:carf="urn:oecd:ties:carf:v1" version="1.3"><carf:MessageSpec>` +
  `<carf:TransmittingCountry>DE</carf:TransmittingCountry><carf:ReceivingCountry>FR</carf:ReceivingCountry>` +
  `<carf:MessageType>CARF</carf:MessageType><carf:MessageRefId>synthetic-conformance-1</carf:MessageRefId>` +
  `<carf:MessageTypeIndic>CARF703</carf:MessageTypeIndic><carf:ReportingPeriod>2027-12-31</carf:ReportingPeriod>` +
  `<carf:Timestamp>2026-01-01T00:00:00Z</carf:Timestamp></carf:MessageSpec></carf:CARF_OECD>`;
const frameworks = [
  { framework: "DORA", jurisdiction: "EU", entityCategory: "synthetic-financial-entity",
    controls: ["DORA-2024-1774-ART17"], tool: "deployment.release", operation: "deploy",
    resource: "environment:production", parameters: { target: "environment:production", commit: "synthetic-a1", changeRef: "change:dora-01" }, scope: "deployment:write" },
  { framework: "PSD2", jurisdiction: "EU", entityCategory: "synthetic-payment-service-provider",
    controls: ["PSD2-2015-2366-ART97-2", "PSD2-2018-389-ART5"], tool: "payment.transfer", operation: "transfer",
    resource: "payment:synthetic-01", parameters: { paymentIntentId: "payment:synthetic-01", amountMinor: 1250,
      currency: "EUR", payeeReference: "payee:synthetic" }, scope: "payment:write" },
  { framework: "EU_AI_ACT", jurisdiction: "EU", entityCategory: "synthetic-high-risk-deployer",
    controls: ["AI-ACT-2024-1689-ART14-4-E-ANNEX-III", "AI-ACT-2024-1689-ART26-ANNEX-III"], tool: "decision.apply",
    operation: "automated-decision", resource: "case:synthetic-01",
    parameters: { caseReference: "case:synthetic-01", oversightReference: "oversight:synthetic" }, scope: "decision:write" },
  { framework: "NIS2_BSIG", jurisdiction: "DE", entityCategory: "synthetic-covered-entity",
    controls: ["NIS2-2022-2555-ART21-2-I", "BSIG-2025-30", "BSIG-2025-38"], tool: "network.policy",
    operation: "modify", resource: "network:synthetic-segment",
    parameters: { segment: "network:synthetic-segment", changeRef: "change:network-01" }, scope: "network:write" },
  { framework: "GDPR", jurisdiction: "EU", entityCategory: "synthetic-controller",
    controls: ["GDPR-2016-679-ART25"], tool: "data.export", operation: "export", resource: "dataset:synthetic-01",
    parameters: { dataset: "dataset:synthetic-01", purposeReference: "purpose:synthetic", recipientReference: "recipient:synthetic" }, scope: "personal-data:export" },
  { framework: "CRA", jurisdiction: "EU", entityCategory: "manufacturer-of-product-with-digital-elements",
    controls: ["CRA-2024-2847-ART14"], tool: "cra.report", operation: "submit", resource: "report:synthetic-cra",
    submissionProfile: "CRA", parameters: { reportReference: "report:synthetic-cra", payloadDigest: "a".repeat(64), destination: "csirt:synthetic" }, scope: "cra:report" },
  { framework: "CARF_DAC8", jurisdiction: "EU", entityCategory: "reporting-crypto-asset-service-provider",
    controls: ["CARF-DAC8-2023-2226-ART8AD"], tool: "tax-report.submit", operation: "submit", resource: "report:synthetic-carf",
    submissionProfile: "CARF_DAC8", submissionPayload: CARF_SAMPLE,
    payloadValidation: { kind: "schema", pin: CARF_SCHEMA_PIN },
    parameters: { reportReference: "report:synthetic-carf", payloadDigest: "b".repeat(64), reportingPeriod: "2027" }, scope: "tax-report:submit" },
  { framework: "EU_EMIR", jurisdiction: "EU", entityCategory: "EMIR-reporting-counterparty-or-entity",
    controls: ["EMIR-2012-648-ART9"], tool: "emir.report", operation: "submit", resource: "trade:synthetic-01",
    submissionProfile: "EU_EMIR", parameters: { transactionReference: "trade:synthetic-01", payloadDigest: "c".repeat(64), lifecycleEvent: "NEW" }, scope: "emir:report" },
  { framework: "ICS2_AIR", jurisdiction: "EU", entityCategory: "economic-operator-with-ENS-duty-or-authority",
    controls: ["ICS2-UCC-952-2013-ART127"], tool: "ics2.ens", operation: "submit", resource: "shipment:synthetic-01",
    submissionProfile: "ICS2_AIR", parameters: { shipmentReference: "shipment:synthetic-01", payloadDigest: "d".repeat(64), filingStage: "PRE_LOADING" }, scope: "ics2:submit" },
  { framework: "EUDR", jurisdiction: "EU", entityCategory: "large-medium-operator",
    controls: ["EUDR-2023-1115-ART4"], tool: "eudr.statement", operation: "submit", resource: "product:synthetic-01",
    submissionProfile: "EUDR", parameters: { productReference: "product:synthetic-01", payloadDigest: "e".repeat(64), statementReference: "dds:synthetic" }, scope: "eudr:submit" },
  { framework: "CPSC", jurisdiction: "US", entityCategory: "importer-or-domestic-certifier-as-applicable",
    controls: ["CPSC-CPSA-14"], tool: "cpsc.certificate", operation: "submit", resource: "product:synthetic-cpsc",
    submissionProfile: "CPSC", parameters: { productReference: "product:synthetic-cpsc", payloadDigest: "f".repeat(64), certificateReference: "cert:synthetic" }, scope: "cpsc:certificate" },
  { framework: "DAC7", jurisdiction: "EU", entityCategory: "reporting-platform-operator",
    controls: ["DAC7-2021-514-ART8AC"], tool: "dac7.report", operation: "submit", resource: "report:synthetic-dac7",
    submissionProfile: "DAC7", parameters: { reportReference: "report:synthetic-dac7", payloadDigest: "1".repeat(64), reportingPeriod: "2027" }, scope: "dac7:report" },
  { framework: "INTRASTAT_DE", jurisdiction: "DE", entityCategory: "Germany-Intrastat-reporting-entity",
    controls: ["INTRASTAT-2019-2152-ART5"], tool: "intrastat.report", operation: "submit", resource: "report:synthetic-intrastat",
    submissionProfile: "INTRASTAT_DE", parameters: { reportReference: "report:synthetic-intrastat", payloadDigest: "2".repeat(64), flow: "ARRIVAL" }, scope: "intrastat:report" },
  { framework: "FDA_PRIOR_NOTICE", jurisdiction: "US", entityCategory: "prior-notice-submitter",
    controls: ["FDA-21CFR-1-279"], tool: "fda.prior-notice", operation: "submit", resource: "shipment:synthetic-food",
    submissionProfile: "FDA_PRIOR_NOTICE", parameters: { shipmentReference: "shipment:synthetic-food", payloadDigest: "3".repeat(64), transportMode: "AIR" }, scope: "fda:prior-notice" },
  { framework: "POSTAL_CUSTOMS", jurisdiction: "DE", entityCategory: "designated-postal-operator-or-authorized-declarant",
    controls: ["UPU-EAD-ITMATT"], tool: "postal.customs-declaration", operation: "submit", resource: "item:synthetic-01",
    submissionProfile: "POSTAL_CUSTOMS", parameters: { itemReference: "item:synthetic-01", payloadDigest: "4".repeat(64), destination: "customs:synthetic" }, scope: "postal:declare" },
  { framework: "NCTS_P6_IE", jurisdiction: "IE", entityCategory: "holder-of-transit-procedure",
    controls: ["EU-UCC-952-2013-ART89-233"], tool: "ncts.transit", operation: "submit",
    resource: "transit-declaration:synthetic-01", submissionProfile: "NCTS_P6_IE",
    payloadValidation: { kind: "schema", pin: { schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C",
      version: "DDNTA-6.4.1-v1.00/XSD-60.4.16", sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083" } },
    parameters: { declarationReference: "SYNTHETIC-LRN-0001", payloadDigest: "5".repeat(64) }, scope: "ncts:transit:submit" },
];

function makeVector(spec, index) {
  const principalId = "principal:operator";
  const entityReference = `entity:${spec.framework.toLowerCase()}-reporting-unit`;
  const agentId = "agent:consequential-writer";
  const tenantId = `tenant:${spec.framework.toLowerCase()}`;
  const audience = "https://receiver.example/tools";
  const issuerId = "receiver:regulatory";
  const executorId = "executor:synthetic-protected-tool";
  const parameters = { ...spec.parameters };
  if (spec.submissionProfile) {
    const submissionProfile = REGULATORY_SUBMISSION_PROFILES_V2[spec.submissionProfile];
    const reportingPeriod = submissionProfile.requiredAttributes.includes("reportingPeriod") ? "2027" : null;
    const submissionPayload = spec.submissionPayload ?? { syntheticFixture: spec.submissionProfile, sequence: index + 1 };
    parameters.submissionPayload = submissionPayload;
    parameters.besaRegulatorySubmissionV2 = {
      version: 2,
      profileId: spec.submissionProfile,
      schemaVersion: "v1",
      actionType: `${spec.tool}.${spec.operation}`,
      entityReference,
      destination: audience,
      reportingPeriod,
      payloadDigest: hashRequest(submissionPayload),
      authorizationReference: `authorization:${spec.submissionProfile.toLowerCase()}`,
      evidenceReferences: [`evidence:${spec.submissionProfile.toLowerCase()}`],
      ...(spec.payloadValidation ? { payloadValidation: spec.payloadValidation } : {}),
      attributes: Object.fromEntries([...submissionProfile.requiredAttributes,
        ...(submissionProfile.optionalAttributes ?? []).filter((name) =>
          !(spec.submissionProfile === "FDA_PRIOR_NOTICE" && name === "shipmentSentAt"))].map((name) => [name,
        name === "technicalSenderReference" ? "sender:synthetic-ics2-itsp" :
          name === "operatorAccessIdentifier" ? "operator-access:synthetic-eudr" :
          name === submissionProfile.entityAttribute ? entityReference :
          name === submissionProfile.jurisdictionAttribute ? spec.jurisdiction :
            name === "reportingPeriod" ? reportingPeriod :
              submissionProfile.attributeFormats?.[name] === "sha256" ? "a".repeat(64) :
                submissionProfile.attributeFormats?.[name] === "iso3166-alpha2" ? "DE" :
                submissionProfile.attributeFormats?.[name] === "utc-iso8601"
                  ? name === "arrivalAt" ? "2027-01-15T12:00:00.000Z" : "2027-01-15T11:00:00.000Z" :
                  submissionProfile.attributeFormats?.[name] === "fda-arrival-mode" ? "AIR" :
                    submissionProfile.attributeFormats?.[name] === "fda-submission-method" ? "ACE" :
                      `reference:${name}`])),
    };
  }
  const executionPolicy = {
    version: 1,
    policyId: `execution-${spec.framework.toLowerCase()}-v1`,
    delegationRequired: false,
    rules: [{ ruleId: "exact-synthetic-action", principals: [principalId], agents: [agentId], tools: [spec.tool],
      operations: [spec.operation], resources: [spec.resource], allowedScopes: [spec.scope], maxRisk: "high",
      constraints: { exact: parameters, maximums: {} } }],
  };
  const policy = {
    version: 2,
    policyId: `regulatory-${spec.framework.toLowerCase()}-fixture-v1`,
    effectiveFrom: ADDED,
    expiresAt: null,
    profiles: [{ profileId: `${spec.framework.toLowerCase()}-fixture`, framework: spec.framework === "NIS2_BSIG" ? "NIS2" : spec.framework,
      jurisdiction: spec.jurisdiction, entityCategory: spec.entityCategory,
      controlIds: spec.framework === "NIS2_BSIG" ? ["NIS2-2022-2555-ART21-2-I"] : spec.controls.filter((id) =>
        REGULATORY_CONTROL_CATALOG_V2.find((entry) => entry.controlId === id)?.framework === spec.framework) }],
    rules: [],
  };
  if (spec.framework === "NIS2_BSIG") {
    policy.profiles.push({ profileId: "bsig-fixture", framework: "BSIG", jurisdiction: "DE",
      entityCategory: spec.entityCategory, controlIds: ["BSIG-2025-30", "BSIG-2025-38"] });
  }
  policy.rules = policy.profiles.flatMap((profile) => profile.controlIds.map((controlId) => ({
    ruleId: `approval-${controlId.toLowerCase()}`,
    controlId,
    tools: [spec.tool],
    operations: [spec.operation],
    resources: [spec.resource],
    outcome: "REQUIRE_APPROVAL",
    required: true,
    approvalRoles: ["operator-approver"],
    minApprovers: 1,
    separationFromAgent: true,
  })));
  const context = { workflow: `frozen-${spec.framework.toLowerCase()}-evidence`,
    besaRegulatoryV2: { version: 2, policyDigest: hashRegulatoryPolicyBundleV2(policy) } };
  const action = { artifactVersion: 1, principalId, agentId, authority: "https://identity.example",
    tool: spec.tool, operation: spec.operation, resource: spec.resource, requestHash: hashRequest(parameters),
    scopes: [spec.scope], constraints: parameters, expiresAt: EXPIRES,
    nonce: `framework_vector_nonce_${String(index + 1).padStart(6, "0")}`, riskClass: "high",
    contextHash: hashRequest(context) };
  const request = { requestVersion: 1, action, parameters, context, audience,
    policy: { id: executionPolicy.policyId, version: 1, hash: hashActionPolicy(executionPolicy) }, requestedAt: EVALUATED };
  const evaluation = evaluateRegulatoryPolicyV2(action, policy, new Date(EVALUATED));
  if (evaluation.outcome !== "REQUIRE_APPROVAL") throw new Error(`FIXTURE_OUTCOME_INVALID:${spec.framework}`);
  const approverId = "person:synthetic-reviewer";
  const authorityReference = "org:synthetic-approval-authority";
  const approval = createHumanApprovalV2({
    approvalId: `apv_00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
    actionDigest: evaluation.actionDigest,
    decision: "APPROVE",
    approverId,
    authorityReference,
    role: "operator-approver",
    tenantId,
    audience,
    policyDigest: evaluation.policyDigest,
    approvedAt: EVALUATED,
    expiresAt: EXPIRES,
    nonce: `approval_vector_nonce_${String(index + 1).padStart(6, "0")}`,
  }, approver);
  const rawEvidence = createRegulatoryEvidenceV2({ requestDigest: hashPreExecutionRequest(request), evaluation,
    approvalDigests: [hashHumanApprovalV2(approval)], tenantId, audience, executorId,
    issuedAt: EVALUATED, validUntil: EXPIRES, issuerId }, issuer);
  const evidence = { ...rawEvidence, evidenceId: `rge_00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}` };
  delete evidence.signature;
  evidence.signature = sign(null, Buffer.from(`${EVIDENCE_DOMAIN}${canonicalize(evidence)}`),
    createPrivateKey({ key: Buffer.from(issuer.privateKeyDer, "base64"), type: "pkcs8", format: "der" })).toString("base64");
  const vector = {
    format: "besa-regulatory-evidence-v2",
    verificationTime: EVALUATED,
    action,
    request,
    policy,
    catalog: REGULATORY_CONTROL_CATALOG_V2,
    evidence,
    trustStore: { version: 1, keys: [issuer, approver].map((pair) => ({ publicKeyId: publicKeyId(pair.publicKeyDer),
      publicKey: pair.publicKeyDer, status: "active", addedAt: ADDED })) },
    trustedApprovers: [{ publicKeyId: publicKeyId(approver.publicKeyDer), approverId, authorityReference,
      roles: ["operator-approver"] }],
    approvals: [approval],
    expected: { framework: spec.framework, tenantId, audience, executorId, issuerId,
      ...(spec.submissionProfile ? { entityReference } : {}),
      ...(spec.payloadValidation ? { payloadValidation: spec.payloadValidation } : {}),
      issuerPublicKeyId: publicKeyId(issuer.publicKeyDer) },
  };
  return vector;
}

const document = {
  format: "besa-regulatory-framework-vectors-v1",
  scope: "Synthetic signed regulatory-policy evidence only; not authority/delegation validation, legal applicability, SCA, execution, or external-effect proof.",
  cases: frameworks.map(makeVector),
};
const serialized = `${JSON.stringify(document, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUTPUT, "utf8") !== serialized) {
    process.stderr.write("framework vectors drift: regenerate and review the conformance fixtures\n");
    process.exitCode = 1;
  } else process.stdout.write("Regulatory framework vectors reproducible\n");
} else {
  writeFileSync(OUTPUT, serialized, { encoding: "utf8", flag: "w" });
  process.stdout.write(`Wrote ${OUTPUT.pathname}\n`);
}
