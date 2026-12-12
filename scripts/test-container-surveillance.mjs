import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { fileURLToPath } from "node:url";
import { analyzeSurveillance } from "./container-surveillance-summary.mjs";
import { appendContainerVersionPage, resolveExpectedPublishedDigest, resolveLatestPublishedDigest }
  from "./container-image-resolver.mjs";

const sbom = { bomFormat: "CycloneDX", components: [{ name: "synthetic" }] };
const cleanReport = { SchemaVersion: 2, Results: [{ Target: "alpine", Vulnerabilities: [] }] };
const base = {
  defaultBranch: "main",
  defaultBranchCommit: "a".repeat(40),
  currentImage: "ghcr.io/dorigjo/besa:surveillance-test",
  currentBuildOutcome: "success",
  currentSbomOutcome: "success",
  currentScanOutcome: "success",
  resolveOutcome: "success",
  publishedAvailable: false,
  publishedSbomOutcome: "skipped",
  publishedScanOutcome: "skipped",
};
const fixtures = new Map([
  ["current-image.sbom.cdx.json", sbom],
  ["current-image.trivy.json", cleanReport],
]);
const read = (path) => {
  if (!fixtures.has(path)) throw new Error(`unexpected fixture path: ${path}`);
  return JSON.stringify(fixtures.get(path));
};

fixtures.set("current-image.sbom.cdx.json", sbom);
fixtures.set("current-image.trivy.json", cleanReport);
const clean = analyzeSurveillance(base, read);
assert.equal(clean.passed, true);
assert.equal(clean.sboms.currentComponents, 1);
assert.equal(clean.vulnerabilities.length, 0);
assert.equal(analyzeSurveillance({ ...base, defaultBranchCommit: "c".repeat(40), currentImage: "image:next" }, read).fingerprint,
  clean.fingerprint, "unchanged scan failures must not produce commit-specific duplicate notifications");

fixtures.set("current-image.trivy.json", {
  SchemaVersion: 2,
  Results: [{ Target: "synthetic", Vulnerabilities: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    .map((Severity, index) => ({
      VulnerabilityID: `CVE-2099-${String(index).padStart(4, "0")}`,
      PkgName: "fixture",
      Severity,
      FixedVersion: "",
    })) }],
});
const unfixedLow = analyzeSurveillance(base, read);
assert.equal(unfixedLow.passed, false, "unfixed findings at every severity must fail the gate");
assert.equal(unfixedLow.vulnerabilities.length, 5);
assert.match(unfixedLow.failures.join(" "), /vulnerabilities detected/);

fixtures.set("current-image.trivy.json", cleanReport);
const scannerFailure = analyzeSurveillance({ ...base, currentScanOutcome: "failure" }, read);
assert.equal(scannerFailure.passed, false, "scanner failures must fail closed");

const unavailableScanRan = analyzeSurveillance({ ...base, publishedScanOutcome: "success" }, read);
assert.equal(unavailableScanRan.passed, false, "unexpected published scan steps must fail");

fixtures.set("published-image.sbom.cdx.json", sbom);
fixtures.set("published-image.trivy.json", cleanReport);
const immutable = analyzeSurveillance({
  ...base,
  publishedAvailable: true,
  publishedImage: "ghcr.io/dorigjo/besa@sha256:" + "b".repeat(64),
  publishedSbomOutcome: "success",
  publishedScanOutcome: "success",
}, read);
assert.equal(immutable.passed, true);
assert.equal(immutable.publishedImageAvailable, true);

const oldDigest = `sha256:${"a".repeat(64)}`;
const currentDigest = `sha256:${"b".repeat(64)}`;
const resolverPath = fileURLToPath(new URL("./container-image-resolver.mjs", import.meta.url));
assert.equal(resolveLatestPublishedDigest([
  { name: currentDigest, created_at: "2026-12-11T00:00:00Z", metadata: { container: { tags: [] } } },
  { name: oldDigest, created_at: "2026-12-10T00:00:00Z", metadata: { container: { tags: ["1.6.0"] } } },
]), oldDigest, "a newer untagged digest must not replace the latest still-published image");
assert.equal(resolveLatestPublishedDigest([
  [{ name: currentDigest, created_at: "2026-12-11T00:00:00Z", metadata: { container: { tags: ["1.6.1"] } } }],
  [{ name: oldDigest, created_at: "2026-12-10T00:00:00Z", metadata: { container: { tags: ["1.6.0"] } } }],
]), currentDigest, "the latest digest must be selected across every fetched API page");
assert.deepEqual(appendContainerVersionPage([{ name: currentDigest }], [[{ name: oldDigest }]]),
  [[{ name: oldDigest }], [{ name: currentDigest }]], "page accumulation must preserve every returned package version");
assert.throws(() => appendContainerVersionPage("invalid-page", []), /pages must be arrays/,
  "invalid fetched pages must fail before resolver selection");
assert.throws(() => resolveLatestPublishedDigest([[{ name: oldDigest }], "invalid-page"]), /pages must be arrays/,
  "malformed paginated responses must fail closed");
assert.equal(resolveLatestPublishedDigest([
  { name: oldDigest, created_at: "2026-12-10T00:00:00Z", metadata: { container: { tags: [] } } },
]), undefined, "untagged historical versions are not published images");
assert.equal(resolveExpectedPublishedDigest([], false), undefined,
  "an explicitly unpublished container can be skipped");
assert.throws(() => resolveExpectedPublishedDigest([], true), /no tagged immutable digest/u,
  "an empty successful registry response fails when a published image is expected");
assert.throws(() => resolveExpectedPublishedDigest([
  { name: oldDigest, created_at: "2026-12-10T00:00:00Z", metadata: { container: { tags: [] } } },
], true), /no tagged immutable digest/u,
"an untagged registry response fails when a published image is expected");
assert.throws(() => resolveLatestPublishedDigest([{ name: "latest", created_at: "2026-12-11T00:00:00Z",
  metadata: { container: { tags: ["latest"] } } }]), /immutable sha256 digest/,
"tagged records without immutable digests must fail closed");
assert.throws(() => resolveLatestPublishedDigest([{ name: oldDigest, created_at: "invalid",
  metadata: { container: { tags: ["1.6.0"] } } }]), /invalid container version record/);
const resolverTemp = mkdtempSync(join(tmpdir(), "besa-container-resolver-"));
try {
  const pagesPath = join(resolverTemp, "pages.json");
  const pagePath = join(resolverTemp, "page.json");
  const outputPath = join(resolverTemp, "output.txt");
  const summaryPath = join(resolverTemp, "summary.txt");
  writeFileSync(pagesPath, "[]\n");
  writeFileSync(pagePath, JSON.stringify([{ name: oldDigest, created_at: "2026-12-10T00:00:00Z",
    metadata: { container: { tags: ["1.6.0"] } } }]));
  assert.equal(execFileSync(process.execPath, [resolverPath, "--append-page", pagePath, pagesPath], { encoding: "utf8" }), "1");
  writeFileSync(pagePath, JSON.stringify([{ name: currentDigest, created_at: "2026-12-11T00:00:00Z",
    metadata: { container: { tags: ["1.6.1"] } } }]));
  assert.equal(execFileSync(process.execPath, [resolverPath, "--append-page", pagePath, pagesPath], { encoding: "utf8" }), "1");
  execFileSync(process.execPath, [resolverPath, "resolve", pagesPath, outputPath], {
    encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: summaryPath,
      PUBLISHED_CONTAINER_EXPECTED: "true" },
  });
  assert.ok(readFileSync(outputPath, "utf8").includes(`image=ghcr.io/dorigjo/besa@${currentDigest}`),
    "the resolver CLI must emit the newest immutable digest from all pages");
  writeFileSync(pagesPath, "[]\n");
  assert.throws(() => execFileSync(process.execPath, [resolverPath, "resolve", pagesPath, outputPath], {
    encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: summaryPath,
      PUBLISHED_CONTAINER_EXPECTED: "true" }, stdio: ["ignore", "pipe", "pipe"],
  }), /no tagged immutable digest/u,
  "the resolver CLI must reject an empty successful response when a published image is expected");
  assert.throws(() => execFileSync(process.execPath, [resolverPath, "resolve", pagesPath, outputPath], {
    encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: summaryPath,
      PUBLISHED_CONTAINER_EXPECTED: "unknown" }, stdio: ["ignore", "pipe", "pipe"],
  }), /PUBLISHED_CONTAINER_EXPECTED must be true or false/u,
  "the resolver CLI must reject an unknown publication expectation");
} finally {
  rmSync(resolverTemp, { recursive: true, force: true });
}

const workflowPath = fileURLToPath(new URL("../.github/workflows/container-security-surveillance.yml", import.meta.url));
const dockerfile = readFileSync(fileURLToPath(new URL("../Dockerfile", import.meta.url)), "utf8");
assert.match(dockerfile, /^LABEL org\.opencontainers\.image\.source="https:\/\/github\.com\/dorigjo\/besa"$/m,
  "published container metadata must link GHCR package permissions to this repository");
const dockerIgnore = readFileSync(fileURLToPath(new URL("../.dockerignore", import.meta.url)), "utf8")
  .split(/\r?\n/).filter(Boolean);
for (const sensitivePattern of [".env", ".env.*", ".npmrc", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx",
  "**/*.crt", "**/*.cer", "**/*.jks", "**/*.keystore"]) {
  assert.ok(dockerIgnore.includes(sensitivePattern), `Docker build context must exclude ${sensitivePattern}`);
}
const workflowText = readFileSync(workflowPath, "utf8");
const workflow = parse(workflowText);
assert.equal(workflow.on.schedule[0].cron, "17 4 * * *", "daily schedule must include all weekdays and weekends");
assert.ok(workflow.on.workflow_dispatch, "manual workflow dispatch is required");
assert.deepEqual(workflow.on.workflow_dispatch, {},
  "manual dispatch must run the same latest-digest scan rather than accept a digest override");
assert.equal(workflow.permissions, undefined, "token permissions must not be inherited globally");
assert.equal(workflow.jobs.scan.permissions.contents, "read");
assert.equal(workflow.jobs.scan.permissions.packages, "read");
assert.equal(workflow.jobs.scan.permissions.issues, "write");
assert.deepEqual(Object.keys(workflow.jobs.scan.permissions).sort(), ["contents", "issues", "packages"]);
const steps = workflow.jobs.scan.steps;
assert.equal(workflow.jobs.scan.if,
  "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
  "the issue-writing surveillance job must only execute workflow code from the default branch");
const resolverStep = steps.find((step) => step.id === "resolve_published");
assert.ok(resolverStep?.run?.includes("scripts/container-image-resolver.mjs"),
  "workflow must use the tested immutable tagged-digest resolver");
assert.ok(!resolverStep?.env.MANUAL_DIGEST && !resolverStep?.run?.includes("MANUAL_DIGEST"),
  "every scheduled and manual run must resolve the latest published immutable digest");
assert.equal(resolverStep?.env.PUBLISHED_CONTAINER_EXPECTED, "${{ vars.BESA_GHCR_CONTAINER_EXPECTED }}",
  "published image scans must use an explicit trusted repository state, not infer absence from API 404");
assert.match(resolverStep?.run ?? "", /case "\$PUBLISHED_CONTAINER_EXPECTED" in[\s\S]*false\|true\)[\s\S]*Set the repository Actions variable/u,
  "GHCR absence must be explicitly configured and an unknown state must fail closed");
const resolverScript = resolverStep?.run ?? "";
assert.ok(resolverScript.indexOf("curl --silent") < resolverScript.indexOf("if [[ \"$status\" == '404' && \"$page\" == '1' ]]") ,
  "the registry must be queried even when no published container is currently expected");
assert.match(resolverScript, /if \[\[ "\$PUBLISHED_CONTAINER_EXPECTED" == 'false' \]\]; then[\s\S]*available=false[\s\S]*GHCR currently has no visible package[\s\S]*exit 0/u,
  "only a confirmed absent package may be skipped when absence is explicitly expected");
assert.match(resolverScript, /although a published container is expected; refusing to skip its scan[\s\S]*exit 1/u,
  "a missing expected or inaccessible GHCR package must fail, never silently skip the digest scan");
assert.match(resolverStep?.run ?? "", /per_page=100&page=\$\{page\}/,
  "published image lookup must paginate beyond the first 100 GHCR versions");
assert.ok((resolverStep?.run ?? "").includes("node scripts/container-image-resolver.mjs resolve"),
  "the workflow must use the resolver that enforces the published-image expectation");
assert.match(resolverStep?.run ?? "", /max_pages=100/,
  "registry pagination must have a finite API-cost bound");
const sourceStep = steps.find((step) => step.id === "source");
assert.match(sourceStep?.run ?? "", /git rev-parse --verify HEAD/,
  "the default-branch image must be bound to the exact checked-out commit");
assert.ok(steps.find((step) => step.id === "build_current")?.env.CURRENT_IMAGE.includes("${{ steps.source.outputs.commit }}"),
  "the build tag must use the explicitly resolved commit");
assert.ok(!workflowText.includes("steps.checkout.outputs.commit"),
  "actions/checkout does not provide a commit output");
const trivySteps = steps.filter((step) => step.uses?.startsWith("aquasecurity/trivy-action@"));
assert.equal(trivySteps.length, 4, "both images need an SBOM and vulnerability report");
assert.ok(trivySteps.every((step) => step.uses === "aquasecurity/trivy-action@a9c7b0f06e461e9d4b4d1711f154ee024b8d7ab8"));
const trivySetup = steps.filter((step) => step.uses?.startsWith("aquasecurity/setup-trivy@"));
assert.equal(trivySetup.length, 1, "install the pinned Trivy binary only once per workflow run");
assert.equal(trivySetup[0].uses, "aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514");
assert.equal(trivySetup[0].with.version, "v0.77.0", "the scanner binary version must be explicit and current");
assert.ok(trivySteps.every((step) => step.with["skip-setup-trivy"] === "true"),
  "all scans must reuse the one pinned scanner installation");
assert.ok(trivySteps.every((step) => step.with.cache === "false"),
  "scans must not restore a persisted vulnerability database cache");
assert.ok(trivySteps.every((step) => step.with["cache-dir"] === "${{ runner.temp }}/trivy-db-${{ github.run_id }}"),
  "all scans in one run must share an isolated database path that cannot be reused by later runs");
assert.equal(workflow.jobs.scan.env.TRIVY_SKIP_DB_UPDATE, "false",
  "the vulnerability database must not be allowed to skip its update");
assert.equal(workflow.jobs.scan.env.TRIVY_SKIP_JAVA_DB_UPDATE, "false",
  "the Java vulnerability database must not be allowed to skip its update");
assert.ok(trivySteps.every((step) => step.with.severity === "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN"));
assert.ok(trivySteps.every((step) => step.with["ignore-unfixed"] === false));
assert.equal(trivySteps.filter((step) => step.with.format === "json").length, 2);
assert.ok(trivySteps.filter((step) => step.with.format === "json").every((step) => step.with["exit-code"] === "1"));
assert.ok(steps.some((step) => step.uses?.startsWith("actions/upload-artifact@") && step.with["retention-days"] === 90));
const notificationStep = steps.find((step) => step.name?.includes("Notify repository owner once per distinct failure"));
assert.ok(notificationStep, "scan failures must notify the repository owner");
const notificationScript = notificationStep.with.script;
assert.equal(notificationStep.env.UPLOAD_OUTCOME, "${{ steps.upload.outcome }}",
  "failure notifications must use the actual artifact upload outcome");
assert.match(notificationScript, /assignees:\s*\['dorigjo'\]/u,
  "a newly opened failure alert must be assigned to the repository owner");
assert.match(notificationScript, /container-scan-fingerprint:\$\{fingerprint\}/u,
  "failure alerts must carry the fingerprint including workflow-step failures");
assert.match(notificationScript, /workflowFailures[\s\S]*workflowOutcomes\.upload/u,
  "alerts must include failing workflow steps and distinguish missing artifacts");
assert.match(notificationScript,
  /createHash\('sha256'\)\.update\(JSON\.stringify\(\{\s*scan: summary\.fingerprint[\s\S]*workflowFailures/u,
  "alert fingerprints must distinguish identical scan results with different workflow failures");
assert.match(notificationScript,
  /workflowOutcomes\.upload === 'success' \? ' \(artifact uploaded; inspect contents\)' : ' \(reports may not be retained\)'/u,
  "notifications must not claim report retention when the artifact upload failed");
assert.doesNotMatch(notificationScript, /Review the retained run artifacts/u,
  "notifications must not claim artifacts are retained unconditionally");
assert.match(notificationScript,
  /existing\.body\?\.includes\(marker\)\s*\|\|\s*comments\.some\(\(comment\) => comment\.body\?\.includes\(marker\)\)/u,
  "an existing issue or comment with the same fingerprint must suppress duplicate alerts");
assert.match(notificationScript, /no duplicate notification sent/u,
  "duplicate suppression must be observable in workflow logs");
assert.match(notificationScript,
  /createComment\([\s\S]*new container scan failure signature was observed[\s\S]*issues\.update\([\s\S]*body/u,
  "a distinct failure should be added to the existing alert and refresh its current body");

const recoveryStep = steps.find((step) => step.name?.includes("Close resolved surveillance alert"));
assert.ok(recoveryStep, "a passing scan must resolve an existing owner alert");
assert.match(recoveryStep.if, /steps\.summary\.outputs\.passed == 'true'/u);
assert.match(recoveryStep.with.script, /state:\s*'closed'/u,
  "a passing scan should close the open failure alert");

const ciWorkflow = parse(readFileSync(fileURLToPath(new URL("../.github/workflows/ci.yml", import.meta.url)), "utf8"));
const ciContainerScan = ciWorkflow.jobs.container.steps.find((step) =>
  step.uses === "aquasecurity/trivy-action@a9c7b0f06e461e9d4b4d1711f154ee024b8d7ab8");
assert.equal(ciContainerScan?.with.version, trivySetup[0].with.version,
  "scheduled surveillance and mandatory container CI must use the same Trivy engine version");
assert.ok(!/\b(?:npm publish|docker push|gh pr merge|kubectl apply)\b/i.test(workflowText),
  "surveillance must not publish, merge, or deploy");

process.stdout.write("Container surveillance tests passed (summary analysis, paginated digest selection, resolver CLI, and workflow contract).\n");
