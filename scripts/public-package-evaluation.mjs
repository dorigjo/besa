import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runBoundedProcess, withWindowsSystemCa } from "./bounded-process.mjs";
import { evaluationEnvironment } from "./external-evaluation.mjs";

const version = process.argv[2] ?? "1.6.0";
const reviewedIntegrity = new Map([
  ["1.6.0", "sha512-t1nLthpesZjbIXYXgxs4QOxXW+lp2FBpUKWCm+S1m9wsmdMgmiidLMuoAZKuckIuXB5YDihDOJJYDnRV2PknlA=="],
]);
if (!/^\d+\.\d+\.\d+$/u.test(version) || !process.env.npm_execpath) {
  throw new Error("Run through npm with an explicit stable package version");
}
if (!reviewedIntegrity.has(version)) throw new Error("Package version has no reviewed integrity pin");
const root = mkdtempSync(join(tmpdir(), "besa-public-evaluation-"));
try {
  writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, type: "module" }));
  const env = withWindowsSystemCa(evaluationEnvironment(process.env));
  const run = (label, args) => runBoundedProcess(label, process.execPath,
    [process.env.npm_execpath, ...args], root, { env, timeoutMs: 180_000 });
  run("public package installation", ["install", "--ignore-scripts", "--no-audit", "--no-fund",
    "--save-exact", "--registry=https://registry.npmjs.org", `@dorigjo/besa@${version}`]);
  const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
  const installed = lock.packages?.["node_modules/@dorigjo/besa"];
  if (installed?.version !== version || installed.integrity !== reviewedIntegrity.get(version)) {
    throw new Error("Public package does not match the reviewed registry artifact");
  }
  const demo = run("public CLI demo", ["exec", "--offline", "--", "besa", "demo"]);
  if (!demo.stdout.includes("DENY") || !demo.stdout.includes("ALLOW")) {
    throw new Error("Public demo did not report both expected decisions");
  }
  process.stdout.write(JSON.stringify({ package: `@dorigjo/besa@${version}`, status: "PASS",
    integrityVerified: true, scope: "public CLI demo only; not candidate feature qualification" }) + "\n");
} finally {
  rmSync(root, { recursive: true, force: true });
}
