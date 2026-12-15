import { execFileSync } from "node:child_process";
import { runBoundedProcess, withWindowsSystemCa } from "./bounded-process.mjs";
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

// Evaluation is local and must not inherit application credentials.
export function evaluationEnvironment(source) {
  const allowed = new Set(["PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
    "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "LANG", "LC_ALL", "TERM", "NODE_USE_SYSTEM_CA"]);
  return Object.fromEntries(Object.entries(source).filter(([key, value]) =>
    allowed.has(key.toUpperCase()) && typeof value === "string"));
}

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
    const exitCode = await run(npmCli, script, root);
    steps.push({ script, exitCode, durationMs: Math.round(performance.now() - stepStarted) });
    if (exitCode !== 0) {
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
  try {
    const result = runBoundedProcess(script, process.execPath, [npmCli, "run", script], cwd, {
      env: withWindowsSystemCa(evaluationEnvironment(process.env)),
      timeoutMs: 180_000,
    });
    process.stdout.write(result.stdout ?? "");
    process.stderr.write(result.stderr ?? "");
    return 0;
  } catch {
    process.stderr.write(`[adoption:evaluate] ${script} failed or exceeded its time limit.\n`);
    return 1;
  }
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
