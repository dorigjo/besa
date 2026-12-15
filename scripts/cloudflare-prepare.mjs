import { mkdir, readFile, writeFile, readdir } from "node:fs/promises";
import { createHash } from "node:crypto";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const out = resolve(root, "dist/cloudflare-site");
const files = ["index.html", "app.js", "styles.css", "logo.svg", "favicon.svg"];
const sha256 = data => createHash("sha256").update(data).digest("hex");
const headers = `/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=300
`;
const manifest = { format: "besa-cloudflare-site-v1", files: {} };
await mkdir(out, { recursive: true });
const allowed = new Set([...files, "_headers", "robots.txt"]);
if ((await readdir(out)).some(name => !allowed.has(name))) {
  throw new Error("Unexpected files in generated site directory; use a clean build directory");
}
for (const name of files) {
  const data = await readFile(join(root, "site", name));
  await writeFile(join(out, name), data);
  manifest.files[name] = sha256(data);
}
const extras = {
  "_headers": headers,
  "robots.txt": "User-agent: *\nDisallow: /\n",
};
for (const [name, data] of Object.entries(extras)) {
  await writeFile(join(out, name), data);
  manifest.files[name] = sha256(data);
}
await writeFile(resolve(root, "dist/cloudflare-site-manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
process.stdout.write(JSON.stringify({ status: "LOCAL_ARTIFACT_READY", files: Object.keys(manifest.files).length, deployed: false }) + "\n");
