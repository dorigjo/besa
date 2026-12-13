import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "site");
export const profiles = JSON.parse(await readFile(path.join(root, "profiles.json"), "utf8"));

const escapeHtml = (value) => String(value).replace(/[&<>"']/gu, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;",
}[character]));

export function renderProfilePage(profile) {
  const sourceLinks = profile.sources.map((source) =>
    `<li><a href="${escapeHtml(source.url)}" rel="noreferrer">${escapeHtml(source.label)} ↗</a></li>`).join("\n");
  const docUrl = `https://github.com/dorigjo/besa/blob/codex/regulatory-v2/${profile.docs}`;
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="BESA ${escapeHtml(profile.name)}: receiver-side authorization scope, local evidence and external limitations."><title>${escapeHtml(profile.name)} — BESA</title><link rel="canonical" href="https://dorigjo.github.io/besa/profiles/${escapeHtml(profile.slug)}.html"><link rel="icon" href="../favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="../styles.css"></head>
<body><a class="skip-link" href="#main">Skip to content</a><header class="topbar"><a class="brand" href="../index.html"><img src="../logo.svg" alt="" width="34" height="34"><span>BESA</span></a><nav aria-label="Main navigation"><a href="../solutions.html" aria-current="page">Solutions</a><a href="../protocol.html">Protocol</a><a href="../pricing.html">Pricing</a><a href="../security.html">Security</a><a class="nav-source" href="https://github.com/dorigjo/besa">GitHub <span aria-hidden="true">↗</span></a></nav></header>
<main id="main"><section class="page-hero"><p class="eyebrow eyebrow-light">RECEIVER-ENFORCED PROFILE · PARTIAL</p><h1>${escapeHtml(profile.name)}</h1><p>${escapeHtml(profile.boundary)}</p></section><div class="page-content"><p class="profile-code">${escapeHtml(profile.jurisdiction)}</p><div class="notice"><strong>Scope status: PARTIAL.</strong> Local controls and tests are not legal applicability, regulator certification, official acceptance, or production interoperability. This profile does not mean that regulation requires BESA.</div>
<section><h2>Buyer and workflow</h2><p>${escapeHtml(profile.buyer)}</p><h3>Enforcement point</h3><p>${escapeHtml(profile.boundary)}</p><h3>Existing alternatives</h3><p>${escapeHtml(profile.alternatives)}</p></section>
<section><h2>What the receiver enforces</h2><p>${escapeHtml(profile.controls)}</p><h3>Schema and technical validation</h3><p>${escapeHtml(profile.schema)}</p><h3>Local evidence</h3><p>${escapeHtml(profile.evidence)}</p><p><strong>Tests:</strong> ${escapeHtml(profile.tests)}</p></section>
<section><h2>Integration outline</h2><p>The receiver binds the authenticated principal, tenant, audience, operation, exact payload digest, policy and any delegated evidence before invoking its protected submission handler. A denial must prevent that handler from running. The sender does not choose the accepted profile or weaken the receiver's trust configuration.</p><div class="notice"><strong>Illustrative flow, not an official submission schema.</strong> A trusted principal requests authorization for the exact operation and payload; the receiver evaluates its pinned policy and prerequisites; only an admitted action reaches the protected handler; BESA evidence records the local decision and execution result for later verification.</div></section>
<section><h2>Limitations</h2><p>${escapeHtml(profile.limitation)}</p><p>Cryptographic integrity proves only that configured keys signed specified bytes. It does not establish the truth of the underlying evidence or an external authority's decision.</p></section>
<section><h2>Commercial proposal</h2><p><span class="proposal-badge">FOUNDER-LOCKED · NOT FOR SALE</span></p><p>${escapeHtml(profile.price)}</p><p>Pricing is an unvalidated hypothesis, not a quotation or purchase offer. No Stripe product, checkout, paid entitlement or customer commitment is active.</p></section>
<section><h2>References and implementation</h2><ul>${sourceLinks}</ul><p><a href="${escapeHtml(docUrl)}">Repository implementation record ↗</a></p><p><a href="../solutions.html">All profile categories</a> · <a href="../pricing.html">Proposed catalog</a></p></section>
</div></main><footer class="footer"><a class="brand footer-brand" href="../index.html"><img src="../logo.svg" alt="" width="26" height="26"><span>BESA</span></a><p>Local authorization evidence is not external acceptance.</p><nav aria-label="Footer"><a href="../protocol.html">Protocol</a><a href="../security.html">Security</a><a href="https://github.com/dorigjo/besa/blob/main/LICENSE">MIT license</a></nav></footer></body></html>\n`;
}

export async function build({ check = false } = {}) {
  const outDir = path.join(root, "profiles");
  if (!check) await mkdir(outDir, { recursive: true });
  for (const profile of profiles) {
    const destination = path.join(outDir, `${profile.slug}.html`);
    const expected = renderProfilePage(profile);
    if (check) {
      let actual;
      try { actual = await readFile(destination, "utf8"); }
      catch { throw new Error(`Missing generated regulatory page: ${profile.slug}`); }
      if (actual !== expected) throw new Error(`Generated regulatory page is stale: ${profile.slug}`);
    } else {
      await writeFile(destination, expected, "utf8");
    }
  }
  return profiles.length;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const count = await build({ check: process.argv.includes("--check") });
  process.stdout.write(`${process.argv.includes("--check") ? "PASS" : "BUILT"}: ${count} deterministic regulatory profile pages.\n`);
}
