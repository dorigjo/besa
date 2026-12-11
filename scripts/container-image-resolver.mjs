import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function resolveLatestPublishedDigest(versions) {
  if (!Array.isArray(versions)) throw new TypeError("package versions response is not an array");
  if (versions.length === 0) return undefined;

  const tagged = versions.map((version) => {
    if (!version || typeof version !== "object" || typeof version.name !== "string" ||
        typeof version.created_at !== "string" || !Number.isFinite(Date.parse(version.created_at)) ||
        !Array.isArray(version.metadata?.container?.tags) ||
        version.metadata.container.tags.some((tag) => typeof tag !== "string" || tag.length === 0)) {
      throw new TypeError("package versions response has an invalid container version record");
    }
    if (version.metadata.container.tags.length === 0) return undefined;
    if (!DIGEST.test(version.name)) {
      throw new TypeError("tagged container version does not expose an immutable sha256 digest");
    }
    return { digest: version.name, createdAt: Date.parse(version.created_at) };
  }).filter(Boolean);

  tagged.sort((a, b) => b.createdAt - a.createdAt || a.digest.localeCompare(b.digest));
  return tagged[0]?.digest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [responsePath, outputPath] = process.argv.slice(2);
  if (!responsePath || !outputPath || !process.env.GITHUB_STEP_SUMMARY) {
    throw new Error("usage: node scripts/container-image-resolver.mjs <response.json> <GITHUB_OUTPUT>");
  }
  const versions = JSON.parse(readFileSync(responsePath, "utf8"));
  const digest = resolveLatestPublishedDigest(versions);
  if (!digest) {
    appendFileSync(outputPath, "available=false\n");
    appendFileSync(process.env.GITHUB_STEP_SUMMARY,
      "No tagged immutable ghcr.io/dorigjo/besa image exists; published-image scan is not applicable yet.\n");
  } else {
    appendFileSync(outputPath, `available=true\nimage=ghcr.io/dorigjo/besa@${digest}\ndigest=${digest}\n`);
  }
}
