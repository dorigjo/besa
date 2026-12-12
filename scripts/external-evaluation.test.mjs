import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { EVALUATION_COMMANDS, parseNodeTestSummary, runExternalEvaluation } from "./external-evaluation.mjs";

test("independent evaluation runs the documented checks in order and fails closed", async () => {
  const invoked = [];
  let output = "";
  const result = await runExternalEvaluation({ npmCli: "npm-cli.js", root: process.cwd(),
    run: async (_npmCli, script) => { invoked.push(script); return 0; },
    write: (value) => { output += value; } });
  assert.deepEqual(invoked, EVALUATION_COMMANDS);
  assert.equal(result.status, "passed");
  assert.equal(typeof result.workingTreeClean, "boolean");
  assert.match(result.commit, /^[0-9a-f]{40}$/);
  assert.ok(result.steps.every((step) => step.exitCode === 0));

  const failed = await runExternalEvaluation({ npmCli: "npm-cli.js", root: process.cwd(),
    run: async (_npmCli, script) => script === EVALUATION_COMMANDS[1] ? 7 : 0,
    write: (value) => { output += value; } });
  assert.equal(failed.status, "failed");
  assert.deepEqual(failed.steps.map((step) => step.script), EVALUATION_COMMANDS.slice(0, 2));
  assert.equal(failed.steps[1].exitCode, 7);
  assert.equal((output.match(/"status":"passed"/g) ?? []).length, 1);
  assert.equal((output.match(/"status":"failed"/g) ?? []).length, 1);
});

test("independent evaluation preserves skipped Node test counts in machine-readable results", async () => {
  const result = await runExternalEvaluation({ npmCli: "npm-cli.js", root: process.cwd(),
    run: async (_npmCli, script) => script === "test:commercial-verifier"
      ? { exitCode: 0, testSummary: parseNodeTestSummary("\u2139 tests 103\n\u2139 pass 90\n\u2139 fail 0\n\u2139 skipped 13\n") }
      : 0,
    write: () => {} });
  assert.deepEqual(result.steps.find((step) => step.script === "test:commercial-verifier").testSummary,
    { tests: 103, pass: 90, fail: 0, skipped: 13 });
  assert.equal(result.status, "passed", "optional schema skips do not block the local adoption path");
});

test("Node test summary parser handles TAP and ANSI-decorated reporter output", () => {
  assert.deepEqual(parseNodeTestSummary("# tests 12\n# pass 10\n# fail 0\n# skipped 2\n"),
    { tests: 12, pass: 10, fail: 0, skipped: 2 });
  assert.deepEqual(parseNodeTestSummary("\u001b[36m\u2139 tests 8\u001b[0m\n\u2139 pass 8\n\u2139 fail 0\n"),
    { tests: 8, pass: 8, fail: 0 });
  assert.equal(parseNodeTestSummary("no test reporter summary"), undefined);
});

test("evaluation plan lists prerequisites and excludes live services", () => {
  const script = fileURLToPath(new URL("./external-evaluation.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [script, "--print-plan"], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const plan = JSON.parse(result.stdout);
  assert.deepEqual(plan.commands, EVALUATION_COMMANDS.map((name) => `npm run ${name}`));
  assert.equal(plan.dockerRequired, false);
  assert.equal(plan.stripeRequired, false);
  assert.equal(plan.cloudCredentialsRequired, false);
});
