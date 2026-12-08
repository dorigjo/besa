#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const MAX_FILE_BYTES = 262_144;
function readJson(path, parseArtifactJson) {
  const bytes = readFileSync(path);
  if (bytes.byteLength > MAX_FILE_BYTES) throw new Error("INPUT_TOO_LARGE");
  return parseArtifactJson(bytes);
}

async function main(args) {
  if (args.length !== 2 || args.includes("--help")) {
    console.error("Usage: node scripts/regulatory-evaluate.mjs <policy.json> <action.json>");
    process.exitCode = 64;
    return;
  }
  const sdk = await import(pathToFileURL(resolve("dist/sdk.js")).href);
  const policy = readJson(args[0], sdk.parseArtifactJson);
  const action = readJson(args[1], sdk.parseArtifactJson);
  const evaluation = sdk.evaluateRegulatoryPolicyV2(action, policy);
  console.log(JSON.stringify({ evaluation, note: "Classification only; not BESA admission or legal compliance." }, null, 2));
  process.exitCode = evaluation.outcome === "ALLOW" ? 0 :
    evaluation.outcome === "REQUIRE_APPROVAL" ? 2 : 1;
}

main(process.argv.slice(2)).catch((error) => {
  console.error(JSON.stringify({ error: error instanceof Error ? error.message : "EVALUATION_FAILED" }));
  process.exitCode = 1;
});
