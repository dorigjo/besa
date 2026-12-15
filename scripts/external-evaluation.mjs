import { execFileSync, spawn } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, resolve } from "node:path";

export const EVALUATION_COMMANDS = Object.freeze([
  "commercial:evaluate",
  "test:commercial-verifier",
  "test:receiver-audit",
  "demo:credential-isolation",
  "test:docs",
]);

function repositoryRoot() {
  return resolve(dirname(fileURLToPath(import.meta.url)), "..");
}

export async function runExternalEvaluation({
  npmCli = process.env.npm_execpath,
  root = repositoryRoot(),
  run = runNpmScript,
  write = (value) => process.stdout.write(value),
} = {}) {
  if (typeof npmCli !== "string" || npmCli.length === 0) {
    throw new TypeError("Run this command through npm so the configured npm CLI is reused");
  }

  const steps = [];
  const started = performance.now();
  for (const script of EVALUATION_COMMANDS) {
    write(`\n[adoption:evaluate] npm run ${script}\n`);
    const stepStarted = performance.now();
    const rawResult = await run(npmCli, script, root);
    const result = typeof rawResult === "number" ? { exitCode: rawResult } : rawResult;
    const step = { script, exitCode: result.exitCode, durationMs: Math.round(performance.now() - stepStarted) };
    if (result.testSummary) step.testSummary = result.testSummary;
    steps.push(step);
    if (result.exitCode !== 0) {
      return report({ root, steps, started, status: "failed", write });
    }
  }
  return report({ root, steps, started, status: "passed", write });
}

function report({ root, steps, started, status, write }) {
  let commit = null;
  let workingTreeClean = null;
  try {
    commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
    workingTreeClean = execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], {
      cwd: root,
      encoding: "utf8",
    }).trim().length === 0;
  } catch {
    // The evaluator may be copied outside a Git checkout.
  }
  const result = {
    format: "besa-independent-evaluation-v1",
    status,
    commit,
    workingTreeClean,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    durationMs: Math.round(performance.now() - started),
    steps,
    externalOperatorVerified: false,
    customerOrRevenueVerified: false,
  };
  write(`${JSON.stringify(result)}\n`);
  return result;
}

function runNpmScript(npmCli, script, cwd) {
  return new Promise((resolveExit) => {
    let output = "";
    const child = spawn(process.execPath, [npmCli, "run", script], {
      cwd,
      env: process.env,
      stdio: ["inherit", "pipe", "pipe"],
    });
    const relayStdout = (chunk) => {
      const text = chunk.toString();
      process.stdout.write(text);
      output = `${output}${text}`.slice(-1_000_000);
    };
    child.stdout.on("data", relayStdout);
    child.stderr.on("data", (chunk) => process.stderr.write(chunk));
    child.once("error", () => resolveExit({ exitCode: 1 }));
    child.once("close", (code) => resolveExit({
      exitCode: code ?? 1,
      testSummary: parseNodeTestSummary(output),
    }));
  });
}

export function parseNodeTestSummary(output) {
  const counts = {};
  for (const line of output.replace(/\u001b\[[0-9;]*m/g, "").split(/\r?\n/u)) {
    const match = line.match(/(?:^|[^A-Za-z])(?<name>tests|pass|fail|cancelled|skipped)\s+(?<count>\d+)\s*$/u);
    if (match?.groups) counts[match.groups.name] = Number(match.groups.count);
  }
  return Number.isSafeInteger(counts.tests) ? counts : undefined;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.includes("--print-plan")) {
    process.stdout.write(`${JSON.stringify({
      format: "besa-independent-evaluation-plan-v1",
      prerequisites: ["Node.js 20+", "npm", "Python 3", "OpenSSL 3.x"],
      commands: EVALUATION_COMMANDS.map((script) => `npm run ${script}`),
      dockerRequired: false,
      stripeRequired: false,
      cloudCredentialsRequired: false,
    })}\n`);
  } else {
    runExternalEvaluation().then((result) => {
      if (result.status !== "passed") process.exitCode = result.steps.at(-1)?.exitCode || 1;
    }).catch((error) => {
      process.stderr.write(`[adoption:evaluate] ${error.message}\n`);
      process.exitCode = 2;
    });
  }
}
