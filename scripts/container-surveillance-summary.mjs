import { createHash } from "node:crypto";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const EXPECTED_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]);

function parseJsonFile(path, read) {
  return JSON.parse(read(path, "utf8"));
}

function validateSbom(path, read) {
  const document = parseJsonFile(path, read);
  if (document.bomFormat !== "CycloneDX" || !Array.isArray(document.components)) {
    throw new Error(`${path} is not a CycloneDX SBOM with a components array`);
  }
  return document.components.length;
}

function parseVulnerabilityReport(path, image, read) {
  const report = parseJsonFile(path, read);
  if (report.SchemaVersion < 2 || !Array.isArray(report.Results)) {
    throw new Error(`${path} is not a supported Trivy JSON image report`);
  }
  return report.Results.flatMap((result) => (result.Vulnerabilities ?? []).map((item) => {
    const severity = String(item.Severity ?? "UNKNOWN").toUpperCase();
    if (!EXPECTED_SEVERITIES.has(severity)) {
      throw new Error(`${path} contains unsupported severity ${severity}`);
    }
    return {
      image,
      target: result.Target ?? "unknown",
      id: item.VulnerabilityID ?? "unknown",
      package: item.PkgName ?? "unknown",
      installedVersion: item.InstalledVersion ?? "unknown",
      fixedVersion: item.FixedVersion ?? "",
      severity,
    };
  }));
}

export function analyzeSurveillance(input, read = readFileSync) {
  const failures = [];
  const vulnerabilities = [];
  const sboms = {};
  const requiredSuccess = (name, value) => {
    if (value !== "success") failures.push(`${name} step result: ${value ?? "missing"}`);
  };
  const load = (name, path, operation) => {
    try { return operation(path); }
    catch (error) {
      failures.push(`${name} report invalid or unavailable: ${error instanceof Error ? error.message : "unknown error"}`);
      return undefined;
    }
  };

  requiredSuccess("published image resolution", input.resolveOutcome);
  requiredSuccess("default-branch image build", input.currentBuildOutcome);
  requiredSuccess("default-branch SBOM scan", input.currentSbomOutcome);
  requiredSuccess("default-branch vulnerability scan", input.currentScanOutcome);

  if (["success", "failure"].includes(input.currentSbomOutcome)) {
    sboms.currentComponents = load("default-branch SBOM", "current-image.sbom.cdx.json",
      (path) => validateSbom(path, read));
  }
  if (["success", "failure"].includes(input.currentScanOutcome)) {
    const found = load("default-branch vulnerability", "current-image.trivy.json",
      (path) => parseVulnerabilityReport(path, input.currentImage, read));
    if (found) vulnerabilities.push(...found);
  }

  if (input.publishedAvailable) {
    requiredSuccess("published image SBOM scan", input.publishedSbomOutcome);
    requiredSuccess("published image vulnerability scan", input.publishedScanOutcome);
    if (["success", "failure"].includes(input.publishedSbomOutcome)) {
      sboms.publishedComponents = load("published image SBOM", "published-image.sbom.cdx.json",
        (path) => validateSbom(path, read));
    }
    if (["success", "failure"].includes(input.publishedScanOutcome)) {
      const found = load("published image vulnerability", "published-image.trivy.json",
        (path) => parseVulnerabilityReport(path, input.publishedImage, read));
      if (found) vulnerabilities.push(...found);
    }
  } else if (input.publishedSbomOutcome !== "skipped" || input.publishedScanOutcome !== "skipped") {
    failures.push("published-image scan ran although no immutable published image was resolved");
  }

  if (vulnerabilities.length > 0) failures.push(`${vulnerabilities.length} container vulnerabilities detected`);
  const normalized = {
    schemaVersion: 1,
    createdAt: new Date().toISOString(),
    defaultBranch: input.defaultBranch,
    defaultBranchCommit: input.defaultBranchCommit,
    currentImage: input.currentImage,
    publishedImage: input.publishedImage ?? null,
    publishedImageAvailable: Boolean(input.publishedAvailable),
    scannerOutcomes: {
      resolve: input.resolveOutcome,
      build: input.currentBuildOutcome,
      currentSbom: input.currentSbomOutcome,
      currentVulnerabilities: input.currentScanOutcome,
      publishedSbom: input.publishedSbomOutcome ?? "skipped",
      publishedVulnerabilities: input.publishedScanOutcome ?? "skipped",
    },
    sboms,
    vulnerabilities,
    failures,
    passed: failures.length === 0,
  };
  normalized.fingerprint = createHash("sha256")
    .update(JSON.stringify({
      scannerOutcomes: normalized.scannerOutcomes,
      vulnerabilities: normalized.vulnerabilities.map(({ target, id, package: packageName, installedVersion, fixedVersion, severity }) =>
        ({ target, id, package: packageName, installedVersion, fixedVersion, severity }))
        .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
      failures: normalized.failures,
    }))
    .digest("hex");
  return normalized;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const input = {
    defaultBranch: process.env.DEFAULT_BRANCH,
    defaultBranchCommit: process.env.DEFAULT_BRANCH_COMMIT,
    currentImage: process.env.CURRENT_IMAGE,
    currentBuildOutcome: process.env.CURRENT_BUILD_OUTCOME,
    currentSbomOutcome: process.env.CURRENT_SBOM_OUTCOME,
    currentScanOutcome: process.env.CURRENT_SCAN_OUTCOME,
    resolveOutcome: process.env.RESOLVE_OUTCOME,
    publishedAvailable: process.env.PUBLISHED_AVAILABLE === "true",
    publishedImage: process.env.PUBLISHED_IMAGE || undefined,
    publishedSbomOutcome: process.env.PUBLISHED_SBOM_OUTCOME,
    publishedScanOutcome: process.env.PUBLISHED_SCAN_OUTCOME,
  };
  const result = analyzeSurveillance(input);
  writeFileSync("container-surveillance-summary.json", `${JSON.stringify(result, null, 2)}\n`);
  writeFileSync("container-surveillance-summary.md", [
    `# Container security scan ${result.passed ? "passed" : "failed"}`,
    "",
    `Default branch: ${result.defaultBranch} (${result.defaultBranchCommit})`,
    `Current image: ${result.currentImage}`,
    `Published image: ${result.publishedImage ?? "not published / unavailable"}`,
    `SBOM component counts: ${JSON.stringify(result.sboms)}`,
    `Vulnerability findings: ${result.vulnerabilities.length}`,
    ...result.failures.map((failure) => `Failure: ${failure}`),
    "",
  ].join("\n"));
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT,
      `failed=${!result.passed}\npassed=${result.passed}\nfingerprint=${result.fingerprint}\n`);
  }
}
