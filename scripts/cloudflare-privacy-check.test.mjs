import test from "node:test";
import assert from "node:assert/strict";
import { verifyStaticPrivacy } from "./cloudflare-privacy-check.mjs";

const clean = { html: '<script src="app.js"></script>', app: "", styles: "" };
test("local static resources pass the privacy gate", () => assert.doesNotThrow(() => verifyStaticPrivacy(clean)));
test("unreviewed embeds, trackers, storage and remote fonts fail the gate", () => {
  for (const change of [
    { html: '<script src="https://tracker.example/script.js"></script>' },
    { html: '<img src="//tracker.example/pixel">' },
    { html: '<iframe src="/embedded"></iframe>' },
    { app: 'document.cookie = "id=1"' },
    { app: 'localStorage.setItem("id", "1")' },
    { app: 'navigator.sendBeacon("/collect")' },
    { app: 'fetch("/collect")' },
    { styles: '@import "https://fonts.example/font.css";' },
    { styles: 'src: url(//fonts.example/font.woff2)' },
  ]) assert.throws(() => verifyStaticPrivacy({ ...clean, ...change }));
});
