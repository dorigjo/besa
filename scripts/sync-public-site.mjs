import { lstat, mkdir, open, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { profiles } from "./build-regulatory-site.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const site = path.join(root, "site");
const docs = path.join(root, "docs");
const pages = ["index.html", "solutions.html", "protocol.html", "pricing.html", "security.html", "developers.html", "license.html", "profiles.json", "styles.css", "LICENSE"];
const assets = ["besa-primary.svg", "besa-primary-on-dark.svg", "besa-secondary.svg", "besa-secondary-on-dark.svg", "besa-simplified.svg", "besa-simplified-on-dark.svg", "besa-submark.svg", "besa-submark-on-dark.svg", "besa-submark-mono.svg", "besa-favicon.svg", "besa-open-graph.svg"];
const targets = [...pages, ...profiles.map(({ slug }) => `profiles/${slug}.html`), ...assets.map((name) => `brand/${name}`)];
const check = process.argv.includes("--check");

async function readRegularFile(file, description) {
  const handle = await open(file, "r");
  try {
    const descriptor = await handle.stat();
    const entry = await lstat(file);
    if (!descriptor.isFile() || !entry.isFile() || entry.isSymbolicLink() ||
        descriptor.dev !== entry.dev || descriptor.ino !== entry.ino) {
      throw new Error(`Refusing changed or non-regular ${description}: ${path.basename(file)}`);
    }
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

for (const forbidden of ["brand.html", "brand/BRAND_GUIDE.md", "brand/tokens.json", "app.js"]) {
  if (targets.includes(forbidden)) throw new Error(`Internal or legacy asset entered the public allowlist: ${forbidden}`);
}
const realRoot = await realpath(root);
const licensePath = path.join(site, "LICENSE");
const licenseBytes = await readFile(path.join(root, "LICENSE"));
if (check) {
  const siteLicense = await readFile(licensePath).catch((error) => error?.code === "ENOENT" ? null : Promise.reject(error));
  if (!siteLicense || !siteLicense.equals(licenseBytes)) throw new Error("Site license copy is stale");
} else {
  try {
    const existing = await lstat(licensePath);
    if (!existing.isFile() || existing.isSymbolicLink()) throw new Error("Refusing non-regular site license output");
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  const temporary = `${licensePath}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, licenseBytes, { flag: "wx" });
    await rename(temporary, licensePath);
  } finally {
    await rm(temporary, { force: true }).catch(() => {});
  }
}
for (const relative of targets) {
  const source = path.join(site, relative);
  const destination = path.join(docs, relative);
  const resolved = path.resolve(destination);
  if (resolved !== docs && !resolved.startsWith(`${docs}${path.sep}`)) throw new Error(`Public route escapes Pages root: ${relative}`);
  const bytes = await readRegularFile(source, "public source");
  const folder = path.dirname(destination);
  await mkdir(folder, { recursive: true });
  const folderEntry = await lstat(folder);
  const realFolder = await realpath(folder);
  if (!folderEntry.isDirectory() || folderEntry.isSymbolicLink() || !realFolder.startsWith(`${realRoot}${path.sep}`)) {
    throw new Error(`Unsafe Pages destination directory: ${relative}`);
  }
  try {
    const existing = await lstat(destination);
    if (!existing.isFile() || existing.isSymbolicLink()) throw new Error(`Refusing non-regular Pages output: ${relative}`);
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  if (check) {
    const current = await readRegularFile(destination, "Pages output")
      .catch((error) => error?.code === "ENOENT" ? null : Promise.reject(error));
    if (!current || !current.equals(bytes)) throw new Error(`Published Pages source is stale: ${relative}`);
    continue;
  }
  const temporary = `${destination}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, bytes, { flag: "wx" });
    await rename(temporary, destination);
  } finally {
    await rm(temporary, { force: true }).catch(() => {});
  }
}
process.stdout.write(`${check ? "PASS" : "SYNCED"}: ${targets.length} allowlisted Pages files; internal showcase, guides, tokens and scripts excluded.\n`);
