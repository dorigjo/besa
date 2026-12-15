import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function resolveLatestPublishedDigest(versions) {
  if (!Array.isArray(versions)) throw new TypeError("package versions response is not an array");
  const paginated = versions.some(Array.isArray);
  if (paginated && versions.some((page) => !Array.isArray(page))) {
    throw new TypeError("package versions pages must be arrays");
  }
  const records = paginated ? versions.flat() : versions;
  if (records.length === 0) return undefined;

  const tagged = records.map((version) => {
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

export function resolveExpectedPublishedDigest(versions, expected) {
  if (typeof expected !== "boolean") throw new TypeError("published-container expectation must be boolean");
  const digest = resolveLatestPublishedDigest(versions);
  if (expected && !digest) {
    throw new Error("a published container is expected but no tagged immutable digest was found");
  }
  return digest;
}

export function appendContainerVersionPage(page, pages) {
  if (!Array.isArray(page) || !Array.isArray(pages) || pages.some((existing) => !Array.isArray(existing))) {
    throw new TypeError("package versions pages must be arrays");
  }
  return [...pages, page];
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, responsePath, outputPath] = process.argv.slice(2);
  if (!responsePath || !outputPath || (mode === "resolve" && !process.env.GITHUB_STEP_SUMMARY)) {
    throw new Error("usage: node scripts/container-image-resolver.mjs <resolve|--append-page> <input.json> <output>");
  }
  if (mode === "--append-page") {
    const page = JSON.parse(readFileSync(responsePath, "utf8"));
    const pages = JSON.parse(readFileSync(outputPath, "utf8"));
    const appended = appendContainerVersionPage(page, pages);
    writeFileSync(outputPath, `${JSON.stringify(appended)}\n`);
    process.stdout.write(String(page.length));
  } else if (mode === "resolve") {
    const versions = JSON.parse(readFileSync(responsePath, "utf8"));
    const expectedValue = process.env.PUBLISHED_CONTAINER_EXPECTED;
    if (expectedValue !== "true" && expectedValue !== "false") {
      throw new Error("PUBLISHED_CONTAINER_EXPECTED must be true or false");
    }
    const digest = resolveExpectedPublishedDigest(versions, expectedValue === "true");
    if (!digest) {
      appendFileSync(outputPath, "available=false\n");
      appendFileSync(process.env.GITHUB_STEP_SUMMARY,
        "No tagged immutable ghcr.io/dorigjo/besa image exists; published-image scan is not applicable yet.\n");
    } else {
      appendFileSync(outputPath, `available=true\nimage=ghcr.io/dorigjo/besa@${digest}\ndigest=${digest}\n`);
    }
  } else {
    throw new Error("unsupported container image resolver mode");
  }
}
