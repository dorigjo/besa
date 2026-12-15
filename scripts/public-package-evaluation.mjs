import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runBoundedProcess, withWindowsSystemCa } from "./bounded-process.mjs";
import { evaluationEnvironment } from "./external-evaluation.mjs";

const version = process.argv[2] ?? "1.6.0";
if (!/^\d+\.\d+\.\d+$/u.test(version) || !process.env.npm_execpath) {
  throw new Error("Run through npm with an explicit stable package version");
}
const root = mkdtempSync(join(tmpdir(), "besa-public-evaluation-"));
try {
  writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, type: "module" }));
  const env = withWindowsSystemCa(evaluationEnvironment(process.env));
  const run = (label, args) => runBoundedProcess(label, process.execPath,
    [process.env.npm_execpath, ...args], root, { env, timeoutMs: 180_000 });
  run("public package installation", ["install", "--ignore-scripts", "--no-audit", "--no-fund",
    "--registry=https://registry.npmjs.org", `@dorigjo/besa@${version}`]);
  const demo = run("public CLI demo", ["exec", "--offline", "--", "besa", "demo"]);
  if (!demo.stdout.includes("DENY") || !demo.stdout.includes("ALLOW")) {
    throw new Error("Public demo did not report both expected decisions");
  }
  process.stdout.write(JSON.stringify({ package: `@dorigjo/besa@${version}`, status: "PASS",
    scope: "public CLI demo only; not candidate feature qualification" }) + "\n");
} finally {
  rmSync(root, { recursive: true, force: true });
}
