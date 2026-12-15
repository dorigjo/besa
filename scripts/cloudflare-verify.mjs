import { readFile, readdir } from "node:fs/promises";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = fileURLToPath(new URL("../", import.meta.url));
const out = resolve(root, "dist/cloudflare-site");
const manifest = JSON.parse(await readFile(resolve(root, "dist/cloudflare-site-manifest.json"), "utf8"));
const expected = ["index.html", "app.js", "styles.css", "logo.svg", "favicon.svg", "_headers", "robots.txt"];
assert.equal(manifest.format, "besa-cloudflare-site-v1");
assert.deepEqual((await readdir(out)).sort(), [...expected].sort());
assert.deepEqual(Object.keys(manifest.files).sort(), [...expected].sort());
for (const name of expected) {
  const hash = createHash("sha256").update(await readFile(resolve(out, name))).digest("hex");
  assert.equal(hash, manifest.files[name], `digest mismatch: ${name}`);
}
const html = await readFile(resolve(out, "index.html"), "utf8");
assert.ok(html.includes('rel="canonical" href="https://withbesa.com/"'));
// The static site must not silently acquire a third-party execution or tracking surface.
for (const match of html.matchAll(/<(?:script|img|iframe|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)) {
  const url = new URL(match[1], "https://withbesa.com/");
  assert.equal(url.origin, "https://withbesa.com", "unexpected external resource");
}
assert.doesNotMatch(html, /<iframe\b/i, "embedded content requires privacy review");
const app = await readFile(resolve(out, "app.js"), "utf8");
assert.doesNotMatch(app, /\b(?:localStorage|sessionStorage|document\s*\.\s*cookie|sendBeacon)\b/,
  "browser storage or telemetry requires privacy review");
const styles = await readFile(resolve(out, "styles.css"), "utf8");
assert.doesNotMatch(styles, /(?:@import|url\(\s*["']?\s*(?:https?:|\/\/))/i,
  "external styles or fonts require privacy review");
const headers = await readFile(resolve(out, "_headers"), "utf8");
for (const header of ["Content-Security-Policy:", "X-Content-Type-Options:", "Strict-Transport-Security:"]) {
  assert.ok(headers.includes(header), `missing ${header}`);
}
const plan = JSON.parse(await readFile(resolve(root, "infra/cloudflare/edge-plan.json"), "utf8"));
assert.equal(plan.launchStatus, "FOUNDER_LOCKED");
assert.equal(plan.apply, false);
assert.equal(plan.api.origin, "http://127.0.0.1:8788");
assert.equal(plan.api.cache, "bypass");
assert.equal(plan.api.interactiveChallenges, false);
assert.equal(plan.api.publicOriginIngress, false);
assert.equal(plan.hsts.includeSubDomains, false);
assert.equal(plan.hsts.preload, false);
process.stdout.write(JSON.stringify({ status: "LOCAL_ARTIFACT_VERIFIED", deployed: false }) + "\n");
