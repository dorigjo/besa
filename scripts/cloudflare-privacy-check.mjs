import assert from "node:assert/strict";

export function verifyStaticPrivacy({ html, app, styles }) {
  for (const match of html.matchAll(/<(?:script|img|iframe|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)) {
    const url = new URL(match[1], "https://withbesa.com/");
    assert.equal(url.origin, "https://withbesa.com", "unexpected external resource");
  }
  assert.doesNotMatch(html, /<iframe\b/i, "embedded content requires privacy review");
  assert.doesNotMatch(app, /\b(?:localStorage|sessionStorage|document\s*\.\s*cookie|sendBeacon|XMLHttpRequest|WebSocket|fetch)\b/,
    "browser storage or network access requires privacy review");
  assert.doesNotMatch(styles, /(?:@import|url\(\s*["']?\s*(?:https?:|\/\/))/i,
    "external styles or fonts require privacy review");
}
