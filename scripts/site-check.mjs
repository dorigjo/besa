import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, stat, symlink } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { assertOutputDirectory, normalizeGeneratedText, prepareOutputDirectory, profiles, renderProfilePage, validateProfile } from "./build-regulatory-site.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "site");
const profilePages = profiles.map((profile) => `profiles/${profile.slug}.html`);
const pages = ["index.html", "solutions.html", "protocol.html", "pricing.html", "security.html", "developers.html", "license.html", ...profilePages];
const htmlByPage = new Map(await Promise.all(pages.map(async (page) => [page, await readFile(path.join(root, page), "utf8")])));
const idsByPage = new Map([...htmlByPage].map(([page, html]) => [page, new Set([...html.matchAll(/\bid="([^"]+)"/gu)].map((match) => match[1]))]));
const staticCsp = "default-src 'none'; base-uri 'self'; connect-src 'none'; font-src 'self'; form-action 'self'; img-src 'self'; object-src 'none'; script-src 'none'; style-src 'self'; upgrade-insecure-requests";

const publicSiteText = [
  ...htmlByPage.values(),
  await readFile(path.join(root, "profiles.json"), "utf8"),
  await readFile(path.join(root, "styles.css"), "utf8"),
  await readFile(path.join(root, "app.js"), "utf8"),
].join("\n");
for (const [pattern, description] of [
  [/\bBESA\s+(?:is\s+)?(?:legally\s+)?mandated\b/iu, "BESA is not claimed to be legally mandated"],
  [/\bBESA\s+(?:is\s+)?(?:government|regulator)[- ](?:approved|certified)\b/iu, "BESA has no government or regulator approval claim"],
  [/\bBESA\s+guarantees?\s+(?:legal|regulatory)\s+compliance\b/iu, "BESA does not guarantee legal or regulatory compliance"],
  [/\bguaranteed\s+protection\s+from\s+fines\b/iu, "BESA does not claim fine protection"],
  [/\bcomplete\s+regulatory\s+coverage\b/iu, "BESA does not claim complete regulatory coverage"],
]) assert.doesNotMatch(publicSiteText, pattern, description);
assert.doesNotMatch(publicSiteText, /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/u,
  "public site assets contain no PEM private key material");
assert.doesNotMatch(publicSiteText, /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/u,
  "public site assets contain no Stripe secret or restricted key");

for (const [page, html] of htmlByPage) {
  const generatedProfile = profiles.find((profile) => `profiles/${profile.slug}.html` === page);
  if (generatedProfile) {
    assert.equal(normalizeGeneratedText(html), renderProfilePage(generatedProfile), `${page}: generated page is current`);
    const crlfHtml = normalizeGeneratedText(html).replaceAll("\n", "\r\n");
    assert.equal(normalizeGeneratedText(crlfHtml), renderProfilePage(generatedProfile),
      `${page}: generated page check is line-ending independent`);
  }
  assert.match(html, /<!doctype html>/iu, `${page}: doctype`);
  assert.match(html, /<html lang="en">/u, `${page}: language`);
  assert.match(html, /<meta name="viewport"/u, `${page}: viewport`);
  assert.match(html, /<main\b/u, `${page}: main landmark`);
  assert.match(html, /class="skip-link"/u, `${page}: skip link`);
  assert.match(html, /<source media="\(prefers-color-scheme: dark\)"/u, `${page}: dark brand asset`);
  assert.match(html, /rel="icon"[^>]+media="\(prefers-color-scheme: dark\)"/u, `${page}: dark favicon`);
  assert.ok(html.includes(`http-equiv="Content-Security-Policy" content="${staticCsp}"`), `${page}: restrictive static CSP`);
  assert.doesNotMatch(html, /<script\b|\bon[a-z]+="|<form\b|<iframe\b/iu, `${page}: no script, inline handlers, form or frame`);
  assert.doesNotMatch(html, /google-analytics|googletagmanager|segment\.com|hotjar|mixpanel/iu, `${page}: no tracking code`);
  if (generatedProfile) assert.doesNotMatch(html, /<a href="\.\.\/solutions\.html" aria-current="page">/u,
    `${page}: parent category is not marked as the current page`);
  assert.doesNotMatch(html, /(?:src|href)="http:\/\//iu, `${page}: no insecure URL`);
  const linksToRepository = [...html.matchAll(/\bhref="([^"]+)"/giu)].some(([, href]) => {
    try {
      const url = new URL(href);
      return url.protocol === "https:" && url.hostname === "github.com" &&
        (url.pathname === "/dorigjo/besa" || url.pathname.startsWith("/dorigjo/besa/"));
    } catch {
      return false;
    }
  });
  assert.equal(linksToRepository, page === "developers.html",
    `${page}: repository discovery is kept on the developer resources route`);

  for (const [, href] of html.matchAll(/\bhref="([^"]+)"/giu)) {
    if (/^https:\/\//iu.test(href) || href.startsWith("mailto:")) continue;
    const [targetPath, targetFragment] = href.split("#", 2);
    const destination = targetPath ? path.resolve(root, path.dirname(page), targetPath) : path.join(root, page);
    assert.ok(destination === root || destination.startsWith(`${root}${path.sep}`), `${page}: link escapes site root: ${href}`);
    if (targetPath) await stat(destination);
    if (targetFragment) {
      const targetPage = targetPath ? path.relative(root, destination).replaceAll("\\", "/") : page;
      assert.ok(idsByPage.get(targetPage)?.has(decodeURIComponent(targetFragment)), `${page}: missing anchor ${href}`);
    }
  }

  for (const [, src] of html.matchAll(/\bsrc="([^"]+)"/giu)) {
    assert.ok(!/^https?:/iu.test(src), `${page}: remote asset ${src}`);
    await stat(path.resolve(root, path.dirname(page), src));
  }

  for (const [, rel, href] of html.matchAll(/<link\b([^>]*?)\bhref="([^"]+)"[^>]*>/giu)) {
    assert.doesNotMatch(rel, /\b(?:preconnect|dns-prefetch|prefetch|preload|modulepreload)\b/iu,
      `${page}: external resource hints are not allowed`);
    if (/\bstylesheet\b/iu.test(rel)) {
      assert.ok(!/^https?:/iu.test(href), `${page}: remote stylesheet ${href}`);
      const stylesheet = await readFile(path.resolve(root, path.dirname(page), href), "utf8");
      assert.doesNotMatch(stylesheet, /@import\s+(?:url\()?\s*["']?(?:https?:)?\/\/|url\(\s*["']?(?:https?:)?\/\//iu,
        `${page}: stylesheet contains a remotely loaded resource`);
    }
  }
}

const solutions = htmlByPage.get("solutions.html");
const css = await readFile(path.join(root, "styles.css"), "utf8");
assert.match(solutions, /href="profiles\.json"/u);
assert.match(solutions, /class="category-index" aria-label="Profile categories"/u,
  "solutions catalog has a dedicated domain-discovery index");
for (const [anchor, label] of [["financial", "Financial infrastructure"], ["digital", "AI & digital systems"], ["trade", "Trade & customs"], ["specialized", "Specialized reporting"]]) {
  assert.ok(solutions.includes(`<a href="#${anchor}">`) && solutions.toLowerCase().includes(label.toLowerCase()),
    `${label} discovery route is present and labeled`);
}
assert.match(css, /\.category-index\s*\{[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/u,
  "domain discovery uses a balanced two-column desktop grid");
assert.match(css, /@media\s*\(max-width:\s*600px\)[\s\S]*?\.category-index\s*\{\s*grid-template-columns:\s*1fr;/u,
  "domain discovery becomes a single-column mobile list");
for (const profile of profiles) {
  assert.ok(solutions.includes(`href="profiles/${profile.slug}.html"`),
    `solutions navigation must link to the ${profile.slug} detail page`);
}
for (const profile of ["PSD2 / SCA", "EMIR Article 9", "DORA", "EU AI Act", "GDPR", "NIS2 / BSIG",
  "Cyber Resilience Act", "DSA Article 17", "EUDR", "ICS2 Air", "ICS2 Maritime", "NCTS Phase 6",
  "CHED Part I", "German Intrastat", "Postal ITMATT", "DIWASS receipt", "CARF / DAC8", "DAC7",
  "CPSC eFiling", "FDA Prior Notice", "EudraVigilance ICSR", "FF-ICE", "EPREL"]) {
  assert.ok(solutions.includes(profile), `solutions catalog missing ${profile}`);
}
assert.match(solutions, /external acceptance|authority acceptance/i);

const profileFixture = structuredClone(profiles[0]);
assert.throws(() => validateProfile({ ...profileFixture, slug: "../outside" }), /slug/u);
assert.throws(() => validateProfile({ ...profileFixture, docs: "../../secret.md" }), /documentation path/u);
assert.throws(() => validateProfile({ ...profileFixture, sources: [{ label: "unsafe", url: "javascript:alert(1)" }] }), /HTTPS/u);
assert.throws(() => validateProfile({ ...profileFixture, sources: [{ label: "credentialed", url: "https://user:pass@example.com/" }] }), /credentials/u);
assert.throws(() => renderProfilePage({ ...profileFixture, slug: "x/../../outside" }), /slug/u);

const temporaryRoot = await mkdtemp(path.join(os.tmpdir(), "besa-site-output-test-"));
try {
  const siteRoot = path.join(temporaryRoot, "site");
  const redirected = path.join(temporaryRoot, "redirected");
  const linkedOutput = path.join(siteRoot, "profiles");
  const linkedSite = path.join(temporaryRoot, "site-link");
  const unexpectedOutput = path.join(temporaryRoot, "unexpected-output");
  await mkdir(siteRoot);
  await mkdir(redirected);
  await assert.rejects(() => prepareOutputDirectory(temporaryRoot, siteRoot, unexpectedOutput), /expected site directory/u);
  await assert.rejects(() => stat(unexpectedOutput), { code: "ENOENT" }, "unexpected output target is not created");
  await symlink(redirected, linkedSite, process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(() => assertOutputDirectory(temporaryRoot, linkedSite, path.join(linkedSite, "profiles")), /Site root resolves/u);
  await assert.rejects(() => prepareOutputDirectory(temporaryRoot, linkedSite, path.join(linkedSite, "profiles")), /Site root resolves/u);
  await assert.rejects(() => stat(path.join(redirected, "profiles")), { code: "ENOENT" }, "rejected site root is not created outside the repository");
  await symlink(redirected, linkedOutput, process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(() => assertOutputDirectory(temporaryRoot, siteRoot, linkedOutput), /real directory|outside the site root/u);
} finally {
  await rm(temporaryRoot, { recursive: true, force: true });
}

const pricing = htmlByPage.get("pricing.html");
assert.match(pricing, /NOT APPROVED FOR SALE/u);
assert.match(pricing, /not validated willingness to pay/u);
assert.match(pricing, /Price challenge: premium needs proof/u);
assert.match(pricing, /do not raise any profile price now/u);
assert.match(pricing, /do not meter customer-run authorization/u);
assert.match(pricing, /LSEG 2026 Trade Repository pricing/u);
const profilePricingRows = pricing.match(/PRICING_ROWS_BEGIN([\s\S]*?)PRICING_ROWS_END/u)?.[1];
assert.ok(profilePricingRows, "generated profile pricing table is present");
assert.equal([...profilePricingRows.matchAll(/<tr><td>/gu)].length, 23, "23 proposed profile entries");
assert.equal([...pricing.matchAll(/<tr><td>/gu)].length - 23, 6, "six separate commercial layers are presented");
assert.doesNotMatch(pricing, /<td>undefined|NaN/u, "pricing render has no missing profile values");

const security = htmlByPage.get("security.html");
assert.match(security, /founder-locked/iu);
assert.match(security, /does not put its side effect behind BESA can bypass BESA/u);

const developers = htmlByPage.get("developers.html");
assert.match(developers, /CANDIDATE SOURCE · NOT AN NPM RELEASE/u);
assert.match(developers, /git clone --depth 1 --branch codex\/regulatory-v2/u);
assert.match(developers, /npm run demo/u);
assert.doesNotMatch(developers, /npm install @dorigjo\/besa|npx besa demo/u,
  "unpublished candidate is not presented as an installable npm release");
assert.match(developers, /id="source"/u, "repository access lives on the developer resources route");
assert.match(htmlByPage.get("license.html"), /href="LICENSE"/u, "site license page links to the repository license artifact");
assert.match(css, /@media \(prefers-reduced-motion: no-preference\)/u, "execution diagram motion is opt-in by motion preference");
assert.match(css, /@keyframes boundary-arrive/u, "execution sequence has one finite entrance motion");

const brandShowcase = await readFile(path.join(root, "..", "internal", "brand", "brand-showcase.local.html"), "utf8");
for (const variant of ["Primary", "Secondary", "Simplified", "Submark"]) {
  assert.match(brandShowcase, new RegExp(`<strong>${variant}<\\/strong>`, "u"), `${variant} logo is shown`);
}
for (const size of [16, 24, 32, 48, 64, 128, 256, 512]) {
  assert.match(brandShowcase, new RegExp(`width="${size}" height="${size}"`, "u"), `${size}px submark specimen`);
}
assert.match(brandShowcase, /local identity preview/iu, "logo showcase remains available for local design review");
assert.match(brandShowcase, /class="brand-size-grid" tabindex="0" aria-label="Logo size samples from 16 through 512 pixels"/u,
  "actual-size logo samples are keyboard scrollable and described");
assert.match(brandShowcase, /On narrow screens, scroll the rail to inspect the full-size mark\./u,
  "mobile visitors are told that the true-size specimens scroll horizontally");
const brandAssets = ["besa-primary.svg", "besa-primary-on-dark.svg", "besa-secondary.svg", "besa-secondary-on-dark.svg",
  "besa-simplified.svg", "besa-simplified-on-dark.svg", "besa-submark.svg", "besa-submark-on-dark.svg",
  "besa-submark-mono.svg", "besa-favicon.svg", "besa-open-graph.svg"];
for (const asset of brandAssets) {
  const canonical = await readFile(path.join(root, "..", "brand", "assets", asset), "utf8");
  const siteCopy = await readFile(path.join(root, "brand", asset), "utf8");
  const docsCopy = await readFile(path.join(root, "..", "docs", "brand", asset), "utf8");
  assert.equal(siteCopy, canonical, `${asset} is synced byte-for-byte`);
  assert.equal(docsCopy, canonical, `${asset} docs copy is synced byte-for-byte`);
  assert.match(canonical, /^<svg\b/u, `${asset} is SVG`);
  assert.doesNotMatch(canonical, /<script\b|\bon[a-z]+\s*=|(?:href|src)\s*=\s*["']https?:/iu, `${asset} has no script, event handler, or remote reference`);
}
const pngExports = [
  ["besa-primary-904x176.png", 904, 176], ["besa-primary-on-dark-904x176.png", 904, 176],
  ["besa-secondary-480x416.png", 480, 416], ["besa-secondary-on-dark-480x416.png", 480, 416],
  ["besa-simplified-904x241.png", 904, 241], ["besa-simplified-on-dark-904x241.png", 904, 241],
  ["besa-open-graph-1200x630.png", 1200, 630],
  ...[16, 24, 32, 48, 64, 128, 256, 512].flatMap((size) => [
    [`besa-submark-${size}.png`, size, size], [`besa-submark-on-dark-${size}.png`, size, size],
    [`besa-submark-mono-${size}.png`, size, size],
  ]),
];
for (const [asset, width, height] of pngExports) {
  const png = await readFile(path.join(root, "..", "brand", "exports", "png", asset));
  assert.deepEqual(png.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), `${asset} PNG signature`);
  assert.equal(png.readUInt32BE(16), width, `${asset} width`);
  assert.equal(png.readUInt32BE(20), height, `${asset} height`);
  assert.equal(png[25], 6, `${asset} preserves RGBA alpha`);
}
const brandGuide = await readFile(path.join(root, "..", "brand", "BRAND_GUIDE.md"), "utf8");
assert.match(brandGuide, /minimum on-screen sizes/iu);
assert.match(brandGuide, /retained unchanged pending founder approval/iu);

for (const token of ["#1b3a2d", "#2e6b4f", "#a8d5b5", "#f5f8f3"]) assert.ok(css.includes(token), `brand token ${token}`);
assert.match(css, /prefers-reduced-motion/u);
assert.match(css, /@media \(max-width: 600px\)/u);
assert.match(css, /\.hero\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)\s+minmax\(0,\s*\.9fr\)/u,
  "hero tracks can shrink without forcing horizontal overflow");
assert.match(css, /\.hero\s*\{\s*grid-template-columns:\s*minmax\(0,\s*1fr\);/u,
  "stacked hero track can shrink on narrow layouts");
assert.match(css, /\.flow\s*\{\s*min-width:\s*0;/u, "execution diagram may shrink within its grid track");
assert.match(css, /\.topbar nav, \.footer nav\s*\{\s*min-width:\s*0;/u, "navigation flex items can shrink within the viewport");
assert.match(css, /\.topbar\s*\{\s*min-height:\s*64px;[^}]*flex-wrap:\s*wrap;/u,
  "mobile navigation can move to a second row without horizontal overflow");
assert.match(css, /\.topbar nav\s*\{\s*min-width:\s*0;\s*max-width:\s*100%;\s*flex:\s*1 1 100%;/u,
  "mobile navigation uses the full available second row");
assert.match(css, /h1\s*\{\s*font-size:\s*34px;/u, "mobile display heading fits compact widths");
assert.doesNotMatch(css, /\.topbar nav a:nth-child\(4\)\s*\{\s*display:\s*none;/u,
  "all primary navigation links remain available at mobile widths");
assert.doesNotMatch(css, /@import|url\(\s*(?:https?:)?\/\//iu, "no remote stylesheet or font imports");

const docsRoot = path.resolve(root, "..", "docs");
const docsHtml = await readFile(path.join(docsRoot, "index.html"), "utf8");
assert.doesNotMatch(docsHtml, /<iframe\b|<form\b|<img\b[^>]*\bsrc="https?:|<script\b[^>]*\bsrc="https?:/iu,
  "documentation has no embedded or remotely loaded active content");
assert.doesNotMatch(docsHtml, /google-analytics|googletagmanager|segment\.com|hotjar|mixpanel|doubleclick|facebook\.net\/.*\/tr/iu,
  "documentation has no known tracker references");
assert.doesNotMatch(docsHtml, /<link\b[^>]*\brel="[^"]*\b(?:preconnect|dns-prefetch|prefetch|preload|modulepreload)\b[^"]*"/iu,
  "documentation has no external resource hints");
const docsScript = await readFile(path.join(docsRoot, "app.js"), "utf8");
assert.doesNotMatch(docsScript, /(?:fetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket\s*\(|localStorage|sessionStorage|document\.cookie)/iu,
  "documentation script does not transmit data or persist browser identifiers");
assert.match(docsHtml, /Impressum und Datenschutzerklärung: noch nicht veröffentlicht|Legal notice and privacy policy: not yet published/iu,
  "documentation does not imply finalized legal notices are already available");
const legalDraft = await readFile(path.join(docsRoot, "LEGAL_FORTRESS_READINESS_DRAFT.md"), "utf8");
assert.match(legalDraft, /not legal advice; not approved for publication/iu,
  "legal assessment remains an internal unapproved draft");
assert.match(legalDraft, /\$26,625,000/iu, "California revenue threshold is qualified for 2025-2026");
assert.match(legalDraft, /\$28,488,750/iu, "California indexed revenue threshold is qualified from 2027");
assert.match(legalDraft, /effective 2026-01-01/iu, "conditional California 2026 rule effective date is recorded");
assert.match(legalDraft, /California Attorney General, automatic-renewal guidance/iu,
  "California subscription guidance is sourced to the state Attorney General");
assert.match(legalDraft, /ProdHaftG\), effective 2026-12-09/iu,
  "German software product-liability law and effective date are recorded");
assert.match(legalDraft, /Article 14 manufacturer reporting obligations apply from 2026-09-11/iu,
  "CRA phased reporting start date and conditional scope are recorded");
assert.match(legalDraft, /\[Cyber Resilience Act, Regulation \(EU\) 2024\/2847, EUR-Lex\]/u,
  "CRA analysis cites the official regulation");
assert.match(legalDraft, /United Kingdom — UK GDPR, Data Protection Act 2018, DUAA 2025 and PECR/u,
  "legal risk screen covers the intended UK market");
assert.match(legalDraft, /Switzerland — revised FADP and DPO/u,
  "legal risk screen covers the intended Swiss market");
assert.match(legalDraft, /Canada — PIPEDA, substantially similar provincial laws and CASL/u,
  "legal risk screen covers the intended Canadian market");
assert.match(legalDraft, /FTC Act section 5 and state privacy\/security laws/u,
  "US commercial privacy/security claim risk is recorded");
assert.match(legalDraft, /C-464\/01/u,
  "mixed-purpose consumer status is not inferred solely from B2B contract labels");
assert.match(legalDraft, /not approved for publication or use as customer terms/u,
  "legal draft cannot be misrepresented as an approved notice or contract");
assert.match(legalDraft, /source hash rows older than one day are opportunistically deleted in bounded batches/u,
  "legal data map records the exact source-rate-limit cleanup behavior");
assert.match(legalDraft, /verification idempotency\/result rows, monthly usage totals, Stripe event\/subscription history, meter outbox\/error reports, or append-only control audit/u,
  "legal data map identifies retained operational and billing classes without implying automatic erasure");
assert.match(legalDraft, /not a hosted BESA service or a customer's configured deployment/u,
  "customer-hosted reference behavior is not misrepresented as BESA-operated processing");
const docsCss = await readFile(path.join(docsRoot, "styles.css"), "utf8");
assert.doesNotMatch(docsCss, /@import\s+(?:url\()?\s*["']?(?:https?:)?\/\/|url\(\s*["']?(?:https?:)?\/\//iu,
  "documentation stylesheet has no remote font or asset requests");
assert.match(css, /\.hero a:focus-visible[\s\S]*\.page-hero a:focus-visible\s*\{\s*outline-color:\s*var\(--sage\);/u,
  "dark surface keyboard focus uses the high-contrast sage token");
assert.match(css, /\.brand-size-grid\s*\{[^}]*display:\s*flex;[^}]*overflow-x:\s*auto;/u,
  "actual-size logo specimens use a horizontally scrollable rail");
assert.match(css, /\.brand-size-grid img\s*\{\s*display:\s*block;\s*height:\s*auto;\s*max-width:\s*none;/u,
  "logo specimens are not constrained by cell width or scaled down");
for (const [index, size] of [16, 24, 32, 48, 64, 128, 256, 512].entries()) {
  assert.match(css, new RegExp(`\\.brand-size-grid figure:nth-child\\(${index + 1}\\) img\\s*\\{\\s*width:\\s*${size}px;\\s*\\}`, "u"),
    `${size}px visual sample is rendered at its labeled width`);
}
assert.match(css, /\.brand-size-grid:focus-visible\s*\{\s*outline:\s*3px solid var\(--sage\);/u,
  "logo size rail has a visible keyboard focus state");
assert.match(css, /html\s*\{\s*color-scheme:\s*light dark;/u, "native controls follow the system appearance");
assert.match(css, /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{/u,
  "dark appearance uses shared brand tokens");

const luminance = (hex) => {
  const channels = hex.slice(1).match(/.{2}/gu).map((channel) => parseInt(channel, 16) / 255)
    .map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
};
const assertContrast = (foreground, background, minimum, label) => {
  const values = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
  const ratio = (values[0] + 0.05) / (values[1] + 0.05);
  assert.ok(ratio >= minimum, `${label}: ${foreground} on ${background} is ${ratio.toFixed(2)}:1`);
};
for (const [foreground, background, label] of [
  ["#17281f", "#f5f8f3", "body copy"],
  ["#4a6155", "#f5f8f3", "muted copy"],
  ["#2e6b4f", "#f5f8f3", "brand links"],
  ["#2e6b4f", "#fbfcfa", "profile links"],
  ["#684715", "#fbfcfa", "partial status"],
  ["#533e61", "#fbfcfa", "experimental status"],
  ["#1b3a2d", "#ffffff", "light text on forest"],
  ["#a8d5b5", "#1b3a2d", "light eyebrow on forest"],
  ["#e7efe8", "#1b3a2d", "hero lede"],
  ["#e3ebe3", "#1b3a2d", "release note"],
  ["#d3ded5", "#223f32", "flow detail"],
  ["#d8e0da", "#202624", "dark band copy"],
  ["#e2ebe3", "#1b3a2d", "page hero copy"],
  ["#1b3a2d", "#a8d5b5", "primary button"],
]) assertContrast(foreground, background, 4.5, label);
assertContrast("#2e6b4f", "#f5f8f3", 3, "keyboard focus indicator");
assertContrast("#a8d5b5", "#1b3a2d", 3, "keyboard focus on forest surfaces");
assertContrast("#a8d5b5", "#202624", 3, "keyboard focus on charcoal surfaces");
for (const [foreground, background, label] of [
  ["#e7efe8", "#121914", "dark body copy"],
  ["#bdcbc2", "#121914", "dark muted copy"],
  ["#a8d5b5", "#121914", "dark links and focus"],
  ["#ecc77d", "#19231d", "dark partial status"],
  ["#d7b6e8", "#19231d", "dark experimental status"],
  ["#e7efe8", "#26372b", "dark table headings"],
  ["#e7efe8", "#1d2b22", "dark surface headings"],
]) assertContrast(foreground, background, 4.5, label);

process.stdout.write(`PASS: ${pages.length} static routes including ${profilePages.length} generated detail pages, local light/dark assets and anchors, ${23} catalog profiles, ${23} founder-locked pricing entries, 14 light and 7 dark WCAG AA contrast pairs, keyboard focus contrast, accessibility and privacy invariants.\n`);
