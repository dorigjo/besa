import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { EVALUATION_COMMANDS, evaluationEnvironment, runExternalEvaluation } from "./external-evaluation.mjs";

test("offline evaluation strips credentials and unsafe runtime overrides", () => {
  const env = evaluationEnvironment({ Path: "system-path", SystemRoot: "windows",
    STRIPE_SECRET_KEY: "synthetic", DATABASE_URL: "synthetic", AWS_SECRET_ACCESS_KEY: "synthetic",
    NODE_OPTIONS: "--require=untrusted", NODE_TLS_REJECT_UNAUTHORIZED: "0" });
  assert.deepEqual(env, { Path: "system-path", SystemRoot: "windows" });
});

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
