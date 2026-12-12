import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { parse } from "yaml";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("credential isolation comparison keeps privileged writes behind exact-action admission", () => {
  const output = execFileSync(process.execPath, ["examples/credential-isolation-proof.mjs"], {
    cwd: root,
    encoding: "utf8",
    timeout: 15_000,
    maxBuffer: 8_192,
  });
  const result = JSON.parse(output);
  assert.equal(result.format, "besa-credential-boundary-proof-v1");
  assert.equal(result.resourceBindAddress, "127.0.0.1");
  assert.deepEqual(result.broadCredential, { directWriteStatus: 200, writes: 1 });
  assert.deepEqual(result.restrictedCredential, {
    permittedReadStatus: 200, directWriteStatus: 403, writes: 0,
  });
  assert.deepEqual(result.conditionalBesa, {
    agentHasPrivilegedCredential: false,
    directWriteStatus: 401,
    decision: "allow",
    protectedHandlerCalls: 1,
    modifiedRequestRejected: true,
    replayRejected: true,
    admissionRecorded: true,
    admissionRecordCount: 2,
    evidenceRecorded: true,
    resourceWriteCalls: 1,
  });
  assert.equal(result.osSandboxClaimed, false);
  assert.equal(result.externalServiceUsed, false);
  assert.equal(result.realPaymentAttempted, false);
});

test("container credential proof pins the product Node image and separates bounded pull, execution, and cleanup", () => {
  const dockerfile = readFileSync(resolve(root, "Dockerfile"), "utf8");
  const pinnedImages = [...dockerfile.matchAll(/^FROM (node:[^\s]+@sha256:[0-9a-f]{64}) AS (?:build|production-deps)$/gm)]
    .map((match) => match[1]);
  assert.equal(pinnedImages.length, 2);
  assert.equal(new Set(pinnedImages).size, 1);
  const proofImage = execFileSync(process.execPath,
    ["examples/credential-isolation-proof.mjs", "--print-proof-image"], { cwd: root, encoding: "utf8" }).trim();
  assert.equal(proofImage, pinnedImages[0]);
  assert.match(proofImage, /^node:24\.24\.0-alpine3\.25@sha256:[0-9a-f]{64}$/u);

  const source = readFileSync(resolve(root, "examples/credential-isolation-proof.mjs"), "utf8");
  assert.match(source, /"create", "--pull=never"/u,
    "execution must not perform an implicit image pull");
  assert.match(source, /timeout: 15_000/u,
    "container creation has a bounded timeout independent of image acquisition");
  assert.match(source, /timeout: 10_000/u,
    "inspection and successful-container cleanup have bounded timeouts");
  assert.match(source, /"--network", "none"/u);
  assert.match(source, /"--read-only"/u);
  assert.match(source, /"--cap-drop=ALL"/u);
  assert.match(source, /"--security-opt=no-new-privileges"/u);
  assert.match(source, /"--pids-limit=32"/u);
  assert.match(source, /"--memory=64m"/u);
  assert.match(source, /"--cpus=0\.5"/u);
  assert.match(source, /timeout: 30_000/u);
  assert.match(source, /"rm", "--force", "--volumes", containerName/u,
    "container must be forcibly removed after execution or timeout");
  assert.match(source, /ReadonlyRootfs, true/u);
  assert.match(source, /NetworkMode, "none"/u);
  assert.match(source, /CapDrop\?\.some\(\(capability\) => capability\.toUpperCase\(\) === "ALL"\)/u);
  assert.match(source, /Privileged, false/u);
  assert.match(source, /Object\.keys\(hostConfig\.Tmpfs \?\? \{\}\), \["\/tmp"\]/u);
  assert.match(source, /Binds\?\.length \?\? 0, 0/u);
  assert.match(source, /BESA_RESOURCE_TOKEN\|BESA_AGENT_TOKEN/u);
  assert.match(source, /containerCreateAttempted/u,
    "a create timeout must look for and remove a container that Docker may already have created");
  assert.match(source, /timeout: 5_000/u,
    "orphan-container discovery must be bounded");

  const workflow = parse(readFileSync(resolve(root, ".github/workflows/ci.yml"), "utf8"));
  const steps = workflow.jobs.container.steps;
  const build = steps.findIndex((step) => step.name === "Build SDK for credential-isolation proof");
  const pull = steps.findIndex((step) => step.name === "Acquire pinned credential-proof image on a cold cache");
  const coldRun = steps.findIndex((step) => step.name === "Run credential-isolation proof after cold pull");
  const warmRun = steps.findIndex((step) => step.name === "Repeat credential-isolation proof with warm image cache");
  const cleanup = steps.find((step) => step.name === "Remove credential-isolation proof containers");
  assert.ok(build >= 0 && build < pull && pull < coldRun && coldRun < warmRun);
  assert.equal(steps[build].run, "npm run build");
  assert.equal(steps[coldRun].run, "node examples/credential-isolation-proof.mjs --docker-agent");
  assert.equal(steps[warmRun].run, "node examples/credential-isolation-proof.mjs --docker-agent");
  assert.match(steps[pull].run, /timeout --foreground[\s\S]*180s[\s\S]*docker pull --platform linux\/amd64/u);
  assert.ok(steps[pull].run.includes("docker image rm --force --no-prune"),
    "cold-cache validation must evict a preloaded reference on the disposable CI runner");
  assert.equal(cleanup.if, "always()");
  assert.match(cleanup.run, /timeout --foreground[\s\S]*15s[\s\S]*docker ps[\s\S]*timeout --foreground[\s\S]*20s[\s\S]*docker rm --force --volumes/u);
});
