import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, stat, symlink } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { assertOutputDirectory, normalizeGeneratedText, prepareOutputDirectory, profiles, renderProfilePage, validateProfile } from "./build-regulatory-site.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "site");
const profilePages = profiles.map((profile) => `profiles/${profile.slug}.html`);
const pages = ["index.html", "solutions.html", "protocol.html", "pricing.html", "security.html", ...profilePages];
const htmlByPage = new Map(await Promise.all(pages.map(async (page) => [page, await readFile(path.join(root, page), "utf8")])));
const idsByPage = new Map([...htmlByPage].map(([page, html]) => [page, new Set([...html.matchAll(/\bid="([^"]+)"/gu)].map((match) => match[1]))]));
const staticCsp = "default-src 'none'; base-uri 'self'; connect-src 'none'; font-src 'self'; form-action 'self'; img-src 'self'; object-src 'none'; script-src 'none'; style-src 'self'; upgrade-insecure-requests";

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
  assert.ok(html.includes(`http-equiv="Content-Security-Policy" content="${staticCsp}"`), `${page}: restrictive static CSP`);
  assert.doesNotMatch(html, /<script\b|\bon[a-z]+="|<form\b|<iframe\b/iu, `${page}: no script, inline handlers, form or frame`);
  assert.doesNotMatch(html, /google-analytics|googletagmanager|segment\.com|hotjar|mixpanel/iu, `${page}: no tracking code`);
  if (generatedProfile) assert.doesNotMatch(html, /<a href="\.\.\/solutions\.html" aria-current="page">/u,
    `${page}: parent category is not marked as the current page`);
  assert.doesNotMatch(html, /(?:src|href)="http:\/\//iu, `${page}: no insecure URL`);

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
}

const solutions = htmlByPage.get("solutions.html");
assert.match(solutions, /href="profiles\.json"/u);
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
assert.equal([...pricing.matchAll(/<tr><td>/gu)].length, 23, "23 proposed profile entries");

const security = htmlByPage.get("security.html");
assert.match(security, /founder-locked/iu);
assert.match(security, /does not put its side effect behind BESA can bypass BESA/u);

const css = await readFile(path.join(root, "styles.css"), "utf8");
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
assert.doesNotMatch(css, /@import|url\(\s*https?:/iu, "no remote stylesheet or font imports");
assert.match(css, /\.hero a:focus-visible[\s\S]*\.page-hero a:focus-visible\s*\{\s*outline-color:\s*var\(--sage\);/u,
  "dark surface keyboard focus uses the high-contrast sage token");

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

process.stdout.write(`PASS: ${pages.length} static routes including ${profilePages.length} generated detail pages, local assets/anchors, ${23} catalog profiles, ${23} founder-locked pricing entries, 14 WCAG AA text contrasts, keyboard focus contrast, accessibility and privacy invariants.\n`);
