import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { runBoundedProcess } from "./bounded-process.mjs";
import { pathToFileURL } from "node:url";

process.env.BESA_KEY_PASSPHRASE ??= randomBytes(32).toString("base64url");

const repositoryRoot = resolve(".");
const expectedVersion = JSON.parse(readFileSync(join(repositoryRoot, "package.json"), "utf8")).version;
const [expectedMajor, expectedMinor] = expectedVersion.split(".").map(Number);
const expectsActionClassification = expectedMajor > 1 || (expectedMajor === 1 && expectedMinor >= 5);
const registryVersion = process.env.BESA_REGISTRY_VERSION;
if (registryVersion && registryVersion !== expectedVersion) {
  throw new Error("registry smoke version must match the release source");
}
const UPGRADE_BASE_COMMIT = "082157830006d8497bf2ba5c162e8503772b4a9b";
const PUBLISHED_V1_UPGRADE_BASE_VERSION = "1.6.0";
const DEFAULT_COMMAND_TIMEOUT_MS = 120_000;
const commandTimeoutMs = Number(process.env.BESA_PACKAGE_SMOKE_TIMEOUT_MS ?? DEFAULT_COMMAND_TIMEOUT_MS);
if (!Number.isSafeInteger(commandTimeoutMs) || commandTimeoutMs < 1_000 || commandTimeoutMs > 600_000) {
  throw new Error("BESA_PACKAGE_SMOKE_TIMEOUT_MS must be between 1000 and 600000 milliseconds");
}
const workspace = mkdtempSync(join(tmpdir(), "besa-package-smoke-"));
const installRoot = join(workspace, "consumer");
const executionRoot = join(installRoot, "run");
const npmCli = process.env.npm_execpath;
const childEnv = { ...process.env };

if (process.allowedNodeEnvironmentFlags.has("--use-system-ca")) {
  const options = childEnv.NODE_OPTIONS ?? "";
  if (!/(?:^|\s)--use-system-ca(?:\s|$)/u.test(options)) {
    childEnv.NODE_OPTIONS = [options.trim(), "--use-system-ca"].filter(Boolean).join(" ");
  }
}

if (!npmCli) {
  throw new Error("npm_execpath is unavailable; run this script through npm");
}

function run(label, command, args, cwd, expectedCode = 0) {
  console.log(`PACKAGE_SMOKE_STEP_START ${label} timeoutMs=${commandTimeoutMs}`);
  const startedAt = Date.now();
  const result = runBoundedProcess(label, command, args, cwd,
    { expectedCode, timeoutMs: commandTimeoutMs, env: childEnv });
  console.log(`PACKAGE_SMOKE_STEP_PASS ${label} durationMs=${Date.now() - startedAt}`);
  return result;
}

function runNpm(label, args, cwd) {
  run(label, process.execPath, [npmCli, ...args], cwd);
}

function runBesa(label, args, expectedCode = 0) {
  run(
    label,
    process.execPath,
    [npmCli, "exec", "--offline", "--", "besa", ...args],
    executionRoot,
    expectedCode,
  );
}

function latestReceipt() {
  const directory = join(executionRoot, ".besa", "receipts");
  const name = readdirSync(directory)
    .filter((entry) => entry.endsWith(".json"))
    .sort()
    .at(-1);

  if (!name) {
    throw new Error("installed CLI did not create a receipt");
  }

  return join(directory, name);
}

console.log("Besa installed-package smoke test");

try {
  mkdirSync(installRoot, { recursive: true });
  mkdirSync(join(executionRoot, "examples"), { recursive: true });
  writeFileSync(
    join(installRoot, "package.json"),
    JSON.stringify({ private: true, type: "module" }, null, 2) + "\n",
    "utf8",
  );

  let packageSource;
  if (registryVersion) {
    packageSource = `@dorigjo/besa@${registryVersion}`;
  } else {
    runNpm("pack", ["pack", "--silent", "--pack-destination", workspace], repositoryRoot);
    packageSource = readdirSync(workspace)
      .filter((entry) => entry === `dorigjo-besa-${expectedVersion}.tgz`)
      .map((entry) => join(workspace, entry))
      .at(0);
    if (!packageSource) throw new Error(`npm pack did not create the expected ${expectedVersion} tarball`);
  }

  runNpm(
    "install release package",
    ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", packageSource],
    installRoot,
  );

  const bin = join(
    installRoot,
    "node_modules",
    ".bin",
    process.platform === "win32" ? "besa.cmd" : "besa",
  );

  if (!existsSync(bin)) {
    throw new Error("installed package did not expose the besa binary");
  }

  runBesa("binary help", ["--help"]);
  runBesa("binary demo", ["demo"]);
  run(
    "SDK import",
    process.execPath,
    [
      "--input-type=module",
      "--eval",
      "const b = await import('@dorigjo/besa'); " +
        "if (typeof b.signManifest !== 'function' || " +
        "typeof b.verifyTrustedSignedManifest !== 'function' || " +
        "typeof b.withBesa !== 'function' || " +
        "typeof b.withBesaMcp !== 'function' || " +
        "typeof b.withPreExecutionAdmission !== 'function' || " +
        "typeof b.withBesaExecutor !== 'function' || " +
        "typeof b.PostgresReplayStore !== 'function' || " +
        "typeof b.POSTGRES_REPLAY_SCHEMA_SQL !== 'string' || " +
        "typeof b.FileReplayStore !== 'function' || " +
        "typeof b.admitPreExecution !== 'function' || " +
        "typeof b.verifyPreExecutionAdmission !== 'function' || " +
        "typeof b.parseArtifactJson !== 'function' || " +
        "typeof b.normalizeAccessTokenAuthority !== 'function' || " +
        "typeof b.normalizeWorkloadAuthority !== 'function' || " +
        "typeof b.verifyActionCapability !== 'function' || " +
        "typeof b.evaluateRegulatoryPolicyV2 !== 'function' || " +
        "typeof b.createHumanApprovalV2 !== 'function' || " +
        "typeof b.verifyRegulatoryEvidenceV2 !== 'function' || " +
        "typeof b.withRegulatoryPreExecutionAdmission !== 'function' || " +
        "typeof b.verifyPaymentAuthorizationV2 !== 'function' || " +
        "typeof b.bindPaymentAuthorizationToRequest !== 'function' || " +
        "typeof b.hashPrivacyResourceReferenceV2 !== 'function' || " +
        "typeof b.hashPrivacyReferencePolicyV2 !== 'function' || " +
        "typeof b.matchesPrivacyReferencePolicyV2 !== 'function' || " +
        "typeof b.validatePrivacyReferencePolicyV2 !== 'function' || " +
        "typeof b.validatePrivacyActionContextV2 !== 'function' || " +
        "typeof b.validateRegulatorySubmissionV2 !== 'function' || " +
        "typeof b.withRegulatorySubmissionAdmission !== 'function' || " +
        "typeof b.createOperationProfileV2 !== 'function' || " +
        "typeof b.verifyOperationProfileV2 !== 'function' || " +
        "typeof b.createOperationProfileIntentV2 !== 'function' || " +
        "typeof b.withOperationProfileAdmissionV2 !== 'function' || " +
        "typeof b.withChedPreNotificationAdmissionV2 !== 'function' || " +
        "typeof b.withEprelModelPublicationAdmissionV2 !== 'function' || " +
        "typeof b.withDiwassReceiptConfirmationAdmissionV2 !== 'function' || " +
        "typeof b.createNctsTransitProfileDefinitionV2 !== 'function' || " +
        "typeof b.validateNctsTransitSubmissionV2 !== 'function' || " +
        "typeof b.createNctsTransitLifecycleProfileDefinitionV2 !== 'function' || " +
        "typeof b.validateNctsTransitLifecycleV2 !== 'function' || " +
        "typeof b.withNctsTransitLifecycleAdmissionV2 !== 'function' || " +
        "typeof b.createDsaStatementReasonsProfileDefinitionV2 !== 'function' || " +
        "typeof b.hashDsaReasonTextV2 !== 'function' || " +
        "typeof b.validateDsaStatementReasonsV2 !== 'function' || " +
        "typeof b.createIcs2MaritimeProfileDefinitionV2 !== 'function' || " +
        "typeof b.validateIcs2MaritimeEnsV2 !== 'function' || " +
        (expectsActionClassification ? "typeof b.classifyAction !== 'function' || " : "") +
        "false) process.exit(1); " +
        "let rejected=false; try { b.parseArtifactJson('{\"a\":1,\"a\":2}'); } " +
        "catch { rejected=true; } if (!rejected) process.exit(1);",
    ],
    installRoot,
  );

  const installedExamples = join(
    installRoot,
    "node_modules",
    "@dorigjo",
    "besa",
    "examples",
  );
  const installedPackage = join(installRoot, "node_modules", "@dorigjo", "besa");
  if (JSON.parse(readFileSync(join(installedPackage, "package.json"), "utf8")).version !== expectedVersion) {
    throw new Error("installed package version does not match the release");
  }
  const forbidden = ["src", "dist/tests", ".besa", ".claude", "personal", "n8n-nodes-besa",
    "docs/adoption", "docs/launch"];
  for (const path of forbidden) {
    if (existsSync(join(installedPackage, path))) throw new Error(`private/test path installed: ${path}`);
  }
  const admissionExample = join(installedExamples, "pre-execution.ts");
  if (!existsSync(admissionExample)) throw new Error("installed package lacks pre-execution example");
  const crossOperatorExample = join(installedExamples, "cross-operator-proof.mjs");
  if (!existsSync(crossOperatorExample)) throw new Error("installed package lacks cross-operator proof");
  run("installed cross-operator proof", process.execPath, [crossOperatorExample], installRoot);
  const regulatoryPackExample = join(installedExamples, "regulatory-v2", "run-packs.mjs");
  if (!existsSync(regulatoryPackExample)) throw new Error("installed package lacks regulatory reference packs");
  const regulatoryPackOutput = run("installed regulatory reference packs", process.execPath,
    [regulatoryPackExample], installRoot).stdout;
  const regulatoryPackReport = JSON.parse(regulatoryPackOutput);
  if (regulatoryPackReport.legalApplicabilityVerified !== false ||
      regulatoryPackReport.externalEffectVerified !== false ||
      JSON.stringify(regulatoryPackReport.classifications?.map((item) => item.framework)) !==
        JSON.stringify(["DORA", "PSD2", "EU_AI_ACT", "NIS2_BSIG", "GDPR", "CRA", "CARF_DAC8", "EU_EMIR",
          "ICS2_AIR", "EUDR", "CPSC", "DAC7", "INTRASTAT_DE", "FDA_PRIOR_NOTICE", "POSTAL_CUSTOMS"]) ||
      !Array.isArray(regulatoryPackReport.executions) || regulatoryPackReport.executions.length !== 15 ||
      regulatoryPackReport.executions.some((item) => item.protectedHandlerCalls !== 1 ||
        item.missingApprovalRejected !== true || item.modifiedParametersRejected !== true ||
        item.replayRejected !== true || item.offlineEvidenceValid !== true ||
        item.legalApplicabilityVerified !== false || item.externalEffectVerified !== false ||
        Object.values(item.frameworkMutationsRejected ?? {}).some((rejected) => rejected !== true)) ||
      regulatoryPackReport.executions.find((item) => item.framework === "PSD2")?.missingPaymentEvidenceRejected !== true) {
    throw new Error("installed regulatory reference packs returned an invalid report");
  }
  const agentgatewayExample = join(installedExamples, "agentgateway-v1-7-mcp.ts");
  if (!existsSync(agentgatewayExample)) throw new Error("installed package lacks agentgateway v1.7 example");
  run("installed agentgateway integration types", process.execPath,
    [join(repositoryRoot, "node_modules/typescript/bin/tsc"), "--noEmit", "--strict",
      "--skipLibCheck", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext",
      "--typeRoots", join(repositoryRoot, "node_modules/@types"), agentgatewayExample], installRoot);
  if (process.allowedNodeEnvironmentFlags.has("--experimental-strip-types")) {
    const runnableExample = join(installRoot, "pre-execution.ts");
    copyFileSync(admissionExample, runnableExample);
    run("installed pre-execution example", process.execPath,
      ["--experimental-strip-types", runnableExample], installRoot);
  }
  const publisher = join(installRoot, "protected-artifact-publisher.ts");
  copyFileSync(join(installedExamples, "protected-artifact-publisher.ts"), publisher);
  const refundAirlock = join(installRoot, "cloudflare-private-refund-airlock.ts");
  copyFileSync(join(installedExamples, "cloudflare-private-refund-airlock.ts"), refundAirlock);
  run("installed SDK TypeScript definitions", process.execPath,
    [join(repositoryRoot, "node_modules/typescript/bin/tsc"), "--noEmit", "--strict",
      "--skipLibCheck", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext",
      "--typeRoots", join(repositoryRoot, "node_modules/@types"), publisher, refundAirlock], installRoot);
  if (process.allowedNodeEnvironmentFlags.has("--experimental-strip-types")) {
    run("installed protected artifact publisher", process.execPath,
      ["--experimental-strip-types", publisher, join(installRoot, "protected-artifacts")], installRoot);
    const refundModule = pathToFileURL(refundAirlock).href;
    const replayProof = `import { CloudflareAtomicReplayStore, createPrivateRefundExecutor } from ${JSON.stringify(refundModule)};
      if (typeof createPrivateRefundExecutor !== 'function') process.exit(1);
      const spent = new Set();
      const store = new CloudflareAtomicReplayStore({ async claim({key}) {
        if (spent.has(key)) return 'replay'; spent.add(key); return 'consumed';
      }});
      const expiry = new Date(Date.now() + 60000).toISOString();
      if ((await store.consume('claim', expiry)).status !== 'consumed') process.exit(1);
      if ((await store.consume('claim', expiry)).status !== 'replay') process.exit(1);
      const failed = new CloudflareAtomicReplayStore({ async claim() { throw new Error('down'); } });
      if ((await failed.consume('claim-2', expiry)).status !== 'unavailable') process.exit(1);`;
    run("installed Cloudflare replay adapter", process.execPath,
      ["--experimental-strip-types", "--input-type=module", "--eval", replayProof], installRoot);
  }
  for (const relativePath of [
    "Dockerfile",
    "ARCHITECTURE.md",
    "AUDIT_SCOPE.md",
    "SECURITY.md",
    "docs/AGENT_GATEWAY.md",
    "docs/AGENTGATEWAY_V1_7_E2E.md",
    "docs/BESA_VS_IAM.md",
    "docs/BESA_VS_MCP_AUTH.md",
    "docs/BESA_VS_OBSERVABILITY.md",
    "docs/BENCHMARKS.md",
    "docs/EVIDENCE_ENVELOPE.md",
    "docs/HOSTED_VERIFIER.md",
    "docs/RUNTIME_ADMISSION.md",
    "docs/REGULATORY_V2.md",
    "docs/SECURITY_CREDIBILITY.md",
    "docs/THREAT_MODEL.md",
    "docs/MIGRATION_V2.md",
    "docs/assets/besa-architecture.svg",
    "examples/action-policy.yaml",
    "examples/consequential-mcp-middleware.ts",
    "examples/agentgateway-v1-7-mcp.ts",
    "examples/cross-operator-proof.mjs",
    "examples/generic-tool-wrapper.ts",
    "examples/http-middleware.ts",
    "examples/hosted-verifier.env.example",
    "scripts/traction-report.mjs",
    "conformance/golden-v1.json",
    "conformance/consequential-action-v1.json",
    "conformance/consequential-action-negative-v1.json",
    "conformance/pre-execution-v1.json",
    "conformance/json-boundary-v1.json",
    "conformance/privacy-reference-v2.json",
    "docs/TRUST_CONTRACT.md",
    "dist/json.js",
    "dist/json.d.ts",
    "dist/server/dashboard.js",
    "dashboard/index.html",
    "dashboard/app.js",
    "dashboard/styles.css",
    "docs/DASHBOARD.md",
    "examples/regulatory-v2/policy.json",
    "examples/regulatory-v2/action.json",
    "examples/regulatory-v2/run.mjs",
    "scripts/regulatory-evaluate.mjs",
  ]) {
    if (!existsSync(join(installedPackage, relativePath))) {
      throw new Error(`installed package is missing ${relativePath}`);
    }
  }
  const regulatoryDemo = join(installedPackage, "examples", "regulatory-v2", "run.mjs");
  const regulatoryOutput = run("installed regulatory demo", process.execPath, [regulatoryDemo], installRoot);
  const regulatorySummary = JSON.parse(regulatoryOutput.stdout);
  if (regulatorySummary.synthetic !== true || regulatorySummary.offlineEvidenceVerification !== "REGULATORY_EVIDENCE_VALID" ||
      regulatorySummary.protectedHandlerCalls !== 1 || regulatorySummary.deniedCasesRejected !== true) {
    throw new Error("installed regulatory demo returned an unexpected result");
  }
  for (const name of ["manifest.yaml", "request.json"]) {
    copyFileSync(
      join(installedExamples, name),
      join(executionRoot, "examples", name),
    );
  }

  const manifest = join("examples", "manifest.yaml");
  const signed = join("examples", "manifest.signed.json");
  const request = join("examples", "request.json");

  runBesa("sign", ["sign", manifest]);
  runBesa("verify", ["verify", signed]);
  runBesa("reject unknown flag", ["verify", signed, "--bogus", "x"], 1);
  runBesa("reject missing flag value", ["verify", signed, "--trust"], 1);
  runBesa("reject extra argument", ["verify", signed, "extra"], 1);
  runBesa(
    "reject unsupported flag",
    ["load", manifest, "--trust", "unused.json"],
    1,
  );
  runBesa(
    "reject incomplete grant context",
    ["admit", signed, "crm.lookup", "--agent", "agent-alpha"],
    1,
  );
  runBesa("admit", ["admit", signed, "crm.lookup"]);
  runBesa(
    "receipt",
    ["receipt", "crm.lookup", signed, "--request", request],
  );
  runBesa(
    "verify receipt",
    ["verify-receipt", latestReceipt(), signed],
  );

  const upgradeRoot = join(workspace, "upgrade");
  const v1Source = join(workspace, "v1-source");
  const v1Archive = join(workspace, "v1-source.tar");
  mkdirSync(v1Source, { recursive: true });
  run(
    "archive immutable Besa 1.0.1 source",
    "git",
    ["archive", "--format=tar", `--output=${v1Archive}`, UPGRADE_BASE_COMMIT],
    repositoryRoot,
  );
  // Tar implementations may parse a Windows drive colon in an absolute
  // archive path as remote-host syntax. Relative POSIX paths are portable.
  const portableTarPath = (path) => relative(repositoryRoot, path).replaceAll("\\", "/");
  run("extract immutable Besa 1.0.1 source", "tar",
    ["-xf", portableTarPath(v1Archive), "-C", portableTarPath(v1Source)], repositoryRoot);
  runNpm(
    "install v1 build dependencies",
    ["ci", "--ignore-scripts", "--no-audit", "--no-fund"],
    v1Source,
  );
  runNpm("pack immutable Besa 1.0.1 source", ["pack", "--silent", "--pack-destination", workspace], v1Source);
  const v1Tarball = readdirSync(workspace)
    .filter((entry) => entry.endsWith("-1.0.1.tgz"))
    .map((entry) => join(workspace, entry))
    .at(0);
  if (!v1Tarball) {
    throw new Error("pinned upgrade base did not produce a Besa 1.0.1 tarball");
  }

  mkdirSync(upgradeRoot, { recursive: true });
  writeFileSync(
    join(upgradeRoot, "package.json"),
    JSON.stringify({ private: true, type: "module" }, null, 2) + "\n",
    "utf8",
  );
  runNpm(
    "install repository v1 tarball",
    ["install", "--ignore-scripts", "--no-audit", "--no-fund", v1Tarball],
    upgradeRoot,
  );
  const upgradePackageJson = join(
    upgradeRoot,
    "node_modules",
    "@dorigjo",
    "besa",
    "package.json",
  );
  if (JSON.parse(readFileSync(upgradePackageJson, "utf8")).version !== "1.0.1") {
    throw new Error("upgrade fixture did not install Besa 1.0.1");
  }
  runNpm(
    "upgrade v1 to release package",
    ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", packageSource],
    upgradeRoot,
  );
  if (JSON.parse(readFileSync(upgradePackageJson, "utf8")).version !== expectedVersion) {
    throw new Error(`release package did not upgrade Besa to ${expectedVersion}`);
  }

  const publishedUpgradeRoot = join(workspace, "published-upgrade");
  mkdirSync(publishedUpgradeRoot, { recursive: true });
  writeFileSync(
    join(publishedUpgradeRoot, "package.json"),
    JSON.stringify({ private: true, type: "module" }, null, 2) + "\n",
    "utf8",
  );
  runNpm(
    "install published Besa V1.6.0 baseline",
    ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org",
      `@dorigjo/besa@${PUBLISHED_V1_UPGRADE_BASE_VERSION}`],
    publishedUpgradeRoot,
  );
  const publishedUpgradePackageJson = join(
    publishedUpgradeRoot,
    "node_modules",
    "@dorigjo",
    "besa",
    "package.json",
  );
  if (JSON.parse(readFileSync(publishedUpgradePackageJson, "utf8")).version !== PUBLISHED_V1_UPGRADE_BASE_VERSION) {
    throw new Error(`published upgrade fixture did not install Besa ${PUBLISHED_V1_UPGRADE_BASE_VERSION}`);
  }
  runNpm(
    "upgrade published V1.6.0 baseline to release package",
    ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", packageSource],
    publishedUpgradeRoot,
  );
  if (JSON.parse(readFileSync(publishedUpgradePackageJson, "utf8")).version !== expectedVersion) {
    throw new Error(`release package did not upgrade published Besa ${PUBLISHED_V1_UPGRADE_BASE_VERSION} to ${expectedVersion}`);
  }

  console.log(`PACKAGE SMOKE OK: ${registryVersion ? "public registry" : "tarball"} ${expectedVersion} SDK/CLI/types/executor install, v1.0.1 upgrade, and published V1.6.0 upgrade passed`);
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
