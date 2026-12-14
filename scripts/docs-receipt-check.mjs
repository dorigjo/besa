/**
 * Installed-demo proof drift check.
 *
 * The README describes the published V1 package demo. The V2 website must not
 * present that install command as if it installed the unpublished candidate;
 * it instead links to a reproducible source-checkout quickstart.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const CANONICAL_DEMO_PROOF = [
  "npm install @dorigjo/besa",
  "npx besa demo",
  "DENY ACTION_NOT_GRANTED",
  "executor called: no",
  "ALLOW ACTION_ALLOWED",
  "evidence verification: EVIDENCE_VALID",
];

const PUBLISHED_V1_SURFACES = ["README.md"];
const CANDIDATE_HOME_SURFACES = ["site/index.html", "docs/index.html"];
const CANDIDATE_QUICKSTART_SURFACES = ["site/developers.html", "docs/developers.html"];
const CANDIDATE_HOME_MARKERS = ["V2.0.0 candidate", "founder-locked", "developers.html#quickstart"];
const CANDIDATE_QUICKSTART_MARKERS = ["CANDIDATE SOURCE", "NOT AN NPM RELEASE", "npm ci", "npm run demo"];

function normalize(text) {
  return text
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&")
    .replace(/\s+/g, "");
}

const failures = [];

const checks = [
  ...PUBLISHED_V1_SURFACES.map((surface) => [surface, CANONICAL_DEMO_PROOF]),
  ...CANDIDATE_HOME_SURFACES.map((surface) => [surface, CANDIDATE_HOME_MARKERS]),
  ...CANDIDATE_QUICKSTART_SURFACES.map((surface) => [surface, CANDIDATE_QUICKSTART_MARKERS]),
];

for (const [surface, markers] of checks) {
  const content = readFileSync(join(root, surface), "utf8");
  const normalized = normalize(content);
  const missing = markers.filter(
    (marker) => !normalized.includes(normalize(marker)),
  );
  if (missing.length > 0) {
    failures.push({ surface, missing });
  }
}

if (failures.length > 0) {
  console.error("DEMO PROOF DRIFT: required markers are missing:");
  for (const failure of failures) {
    console.error(`  - ${failure.surface}: ${failure.missing.join(", ")}`);
  }
  process.exit(1);
}

for (const surface of [...CANDIDATE_HOME_SURFACES, ...CANDIDATE_QUICKSTART_SURFACES]) {
  const content = normalize(readFileSync(join(root, surface), "utf8"));
  for (const publishedMarker of ["npm install @dorigjo/besa", "npx besa demo"]) {
    if (content.includes(normalize(publishedMarker))) {
      console.error(`CANDIDATE RELEASE MISREPRESENTATION: ${surface} advertises the published V1 install path`);
      process.exit(1);
    }
  }
}

console.log("DOCS PROOF OK: published V1 demo and unpublished V2 quickstart are distinguished");
