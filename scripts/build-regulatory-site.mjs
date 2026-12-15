import { lstat, mkdir, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "site");
export const profiles = JSON.parse(await readFile(path.join(root, "profiles.json"), "utf8"));

export const normalizeGeneratedText = (value) => value.replace(/\r\n?/gu, "\n");

const textFields = ["name", "jurisdiction", "buyer", "boundary", "controls", "schema", "alternatives", "evidence", "limitation", "price", "docs", "tests"];

export function validateProfile(profile) {
  if (!profile || typeof profile !== "object" || Array.isArray(profile)) throw new TypeError("Profile must be an object");
  if (typeof profile.slug !== "string" || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(profile.slug)) throw new TypeError("Invalid profile slug");
  for (const field of textFields) {
    if (typeof profile[field] !== "string" || profile[field].trim().length === 0 || profile[field].length > 4000) {
      throw new TypeError(`Invalid profile field: ${field}`);
    }
  }
  if (!/^docs\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+\.md$/u.test(profile.docs)) throw new TypeError("Invalid profile documentation path");
  if (!Array.isArray(profile.sources) || profile.sources.length === 0 || profile.sources.length > 12) throw new TypeError("Invalid profile sources");
  for (const source of profile.sources) {
    if (!source || typeof source.label !== "string" || source.label.trim().length === 0 || source.label.length > 300) {
      throw new TypeError("Invalid profile source label");
    }
    let url;
    try { url = new URL(source.url); } catch { throw new TypeError("Invalid profile source URL"); }
    if (url.protocol !== "https:" || url.username || url.password) throw new TypeError("Profile source URLs must use HTTPS without embedded credentials");
  }
  return profile;
}

for (const profile of profiles) validateProfile(profile);

const escapeHtml = (value) => String(value).replace(/[&<>"']/gu, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;",
}[character]));

function renderProfilePageRaw(profile) {
  validateProfile(profile);
  const sourceLinks = profile.sources.map((source) =>
    `<li><a href="${escapeHtml(source.url)}" rel="noreferrer">${escapeHtml(source.label)} ↗</a></li>`).join("\n");
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'self'; connect-src 'none'; font-src 'self'; form-action 'self'; img-src 'self'; object-src 'none'; script-src 'none'; style-src 'self'; upgrade-insecure-requests"><meta name="description" content="BESA ${escapeHtml(profile.name)}: receiver-side authorization scope, local evidence and external limitations."><title>${escapeHtml(profile.name)} — BESA</title><link rel="canonical" href="https://dorigjo.github.io/besa/profiles/${escapeHtml(profile.slug)}.html"><link rel="icon" href="../brand/besa-favicon.svg" type="image/svg+xml" media="(prefers-color-scheme: light)"><link rel="icon" href="../brand/besa-submark-on-dark.svg" type="image/svg+xml" media="(prefers-color-scheme: dark)"><link rel="stylesheet" href="../styles.css"></head>
<body><a class="skip-link" href="#main">Skip to content</a><header class="topbar"><a class="brand brand-logo" href="../index.html" aria-label="BESA home"><picture><source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="../brand/besa-simplified-on-dark.svg"><source media="(prefers-color-scheme: dark)" srcset="../brand/besa-primary-on-dark.svg"><source media="(max-width: 600px)" srcset="../brand/besa-simplified.svg"><img src="../brand/besa-primary.svg" alt="BESA" width="452" height="88"></picture></a><nav aria-label="Main navigation"><a href="../solutions.html">Solutions</a><a href="../protocol.html">Protocol</a><a href="../pricing.html">Pricing</a><a href="../security.html">Security</a><a class="nav-source" href="../developers.html">Developers</a></nav></header>
<main id="main"><section class="page-hero"><p class="eyebrow eyebrow-light">RECEIVER-ENFORCED PROFILE · PARTIAL</p><h1>${escapeHtml(profile.name)}</h1><p>${escapeHtml(profile.boundary)}</p></section><div class="page-content"><p class="profile-code">${escapeHtml(profile.jurisdiction)}</p><div class="notice"><strong>Scope status: PARTIAL.</strong> Local controls and tests are not legal applicability, regulator certification, official acceptance, or production interoperability. This profile does not mean that regulation requires BESA.</div>
<section><h2>Buyer and workflow</h2><p>${escapeHtml(profile.buyer)}</p><h3>Enforcement point</h3><p>${escapeHtml(profile.boundary)}</p><h3>Existing alternatives</h3><p>${escapeHtml(profile.alternatives)}</p></section>
<section><h2>What the receiver enforces</h2><p>${escapeHtml(profile.controls)}</p><h3>Schema and technical validation</h3><p>${escapeHtml(profile.schema)}</p><h3>Local evidence</h3><p>${escapeHtml(profile.evidence)}</p><p><strong>Tests:</strong> ${escapeHtml(profile.tests)}</p></section>
<section class="profile-boundary" aria-labelledby="profile-boundary-title"><h2 id="profile-boundary-title">The protected boundary</h2><p class="profile-boundary-intro">Illustrative flow for this profile. It is not an authority interface or official submission schema.</p><div class="profile-boundary-flow"><div><span>OPERATION PROFILE</span><strong>${escapeHtml(profile.name)}</strong></div><b aria-hidden="true">→</b><div><span>RECEIVER CHECKS</span><strong>Exact action · payload · trust</strong><small>${escapeHtml(profile.controls)}</small></div><b aria-hidden="true">→</b><div><span>PROTECTED HANDLER</span><strong>Submit only after admission</strong></div></div><p>A denial must prevent the configured handler from running. The receiver chooses the accepted profile, evidence requirements and trust anchors.</p></section>
<section><h2>Limitations</h2><p>${escapeHtml(profile.limitation)}</p><p>Cryptographic integrity proves only that configured keys signed specified bytes. It does not establish the truth of the underlying evidence or an external authority's decision.</p></section>
<section><h2>Commercial proposal</h2><p><span class="proposal-badge">FOUNDER-LOCKED · NOT FOR SALE</span></p><p>${escapeHtml(profile.price)}</p><p>Pricing is an unvalidated hypothesis, not a quotation or purchase offer. No Stripe product, checkout, paid entitlement or customer commitment is active.</p></section>
<section><h2>References and implementation</h2><ul>${sourceLinks}</ul><p><a href="../developers.html#source">Implementation record and reproducible commands</a></p><p><a href="../solutions.html">All profile categories</a> · <a href="../pricing.html">Proposed catalog</a></p></section>
</div></main><footer class="footer"><a class="brand brand-logo footer-brand" href="../index.html" aria-label="BESA home"><picture><source media="(prefers-color-scheme: dark)" srcset="../brand/besa-simplified-on-dark.svg"><img src="../brand/besa-simplified.svg" alt="BESA" width="240" height="64"></picture></a><p>Local authorization evidence is not external acceptance.</p><nav aria-label="Footer"><a href="../protocol.html">Protocol</a><a href="../security.html">Security</a><a href="https://github.com/dorigjo/besa/blob/main/LICENSE">MIT license</a></nav></footer></body></html>\n`;
}

export function renderProfilePage(profile) {
  return renderProfilePageRaw(profile).replaceAll(
    'href="https://github.com/dorigjo/besa/blob/main/LICENSE"',
    'href="../license.html"',
  );
}

const samePath = (left, right) => {
  const a = path.resolve(left);
  const b = path.resolve(right);
  return a === b;
};

export async function assertSiteRoot(repositoryRoot, siteRoot) {
  const expectedSite = path.join(await realpath(repositoryRoot), "site");
  const actualSite = await realpath(siteRoot);
  if (!samePath(actualSite, expectedSite)) throw new Error("Site root resolves outside the repository");
  return actualSite;
}

export async function assertOutputDirectory(repositoryRoot, siteRoot, outDir) {
  const actualSite = await assertSiteRoot(repositoryRoot, siteRoot);
  const expected = path.join(actualSite, "profiles");
  const entry = await lstat(outDir);
  if (!entry.isDirectory() || entry.isSymbolicLink()) throw new Error("Regulatory page output must be a real directory");
  if (!samePath(await realpath(outDir), expected)) throw new Error("Regulatory page output resolves outside the site root");
}

export async function prepareOutputDirectory(repositoryRoot, siteRoot, outDir) {
  const actualSite = await assertSiteRoot(repositoryRoot, siteRoot);
  if (!samePath(outDir, path.join(actualSite, "profiles"))) throw new Error("Regulatory page output path is not the expected site directory");
  await mkdir(outDir, { recursive: true });
  await assertOutputDirectory(repositoryRoot, siteRoot, outDir);
}

async function writeGeneratedPage(destination, content) {
  try {
    const entry = await lstat(destination);
    if (!entry.isFile() || entry.isSymbolicLink()) throw new Error("Refusing non-regular generated page target");
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  const temporary = `${destination}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, content, { encoding: "utf8", flag: "wx" });
    await rename(temporary, destination);
  } finally {
    await rm(temporary, { force: true }).catch(() => {});
  }
}

export async function build({ check = false } = {}) {
  const outDir = path.join(root, "profiles");
  if (check) await assertOutputDirectory(path.dirname(root), root, outDir);
  else await prepareOutputDirectory(path.dirname(root), root, outDir);
  for (const profile of profiles) {
    validateProfile(profile);
    const destination = path.join(outDir, `${profile.slug}.html`);
    const expected = renderProfilePage(profile);
    if (check) {
      let actual;
      try { actual = await readFile(destination, "utf8"); }
      catch { throw new Error(`Missing generated regulatory page: ${profile.slug}`); }
      if (normalizeGeneratedText(actual) !== normalizeGeneratedText(expected)) {
        throw new Error(`Generated regulatory page is stale: ${profile.slug}`);
      }
    } else {
      await writeGeneratedPage(destination, expected);
    }
  }
  return profiles.length;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const count = await build({ check: process.argv.includes("--check") });
  process.stdout.write(`${process.argv.includes("--check") ? "PASS" : "BUILT"}: ${count} deterministic regulatory profile pages.\n`);
}
