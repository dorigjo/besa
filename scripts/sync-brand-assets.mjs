import { lstat, mkdir, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const realRoot = await realpath(root);
const sourceRoot = path.join(root, "brand", "assets");
const files = [
  "besa-primary.svg", "besa-primary-on-dark.svg", "besa-secondary.svg", "besa-secondary-on-dark.svg",
  "besa-simplified.svg", "besa-simplified-on-dark.svg", "besa-submark.svg", "besa-submark-on-dark.svg",
  "besa-submark-mono.svg", "besa-favicon.svg", "besa-open-graph.svg",
];

function validateSvg(file, text) {
  if (!file.endsWith(".svg") || !text.startsWith("<svg ") || /<script\b|\bon[a-z]+\s*=|(?:href|src)\s*=\s*["']https?:/iu.test(text)) {
    throw new Error(`Unsafe or unsupported brand asset: ${file}`);
  }
}

async function syncFile(destination, content) {
  try {
    const current = await lstat(destination);
    if (!current.isFile() || current.isSymbolicLink()) throw new Error(`Refusing non-regular brand output: ${path.basename(destination)}`);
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

for (const destinationRoot of [path.join(root, "site", "brand"), path.join(root, "docs", "brand")]) {
  await mkdir(destinationRoot, { recursive: true });
  const directory = await lstat(destinationRoot);
  const resolvedDirectory = await realpath(destinationRoot);
  if (!directory.isDirectory() || directory.isSymbolicLink() || !resolvedDirectory.startsWith(`${realRoot}${path.sep}`)) {
    throw new Error(`Refusing unsafe brand output directory: ${path.relative(root, destinationRoot)}`);
  }
  for (const file of files) {
    const source = path.join(sourceRoot, file);
    const destination = path.join(destinationRoot, file);
    const content = await readFile(source, "utf8");
    validateSvg(file, content);
    await syncFile(destination, content);
  }
  const guide = await readFile(path.join(root, "brand", "BRAND_GUIDE.md"), "utf8");
  await syncFile(path.join(destinationRoot, "BRAND_GUIDE.md"), guide);
  const tokenSource = path.join(root, "brand", "tokens.json");
  const tokenText = await readFile(tokenSource, "utf8");
  JSON.parse(tokenText);
  await syncFile(path.join(destinationRoot, "tokens.json"), tokenText);
}

process.stdout.write(`Synced ${files.length} SVG assets and brand tokens to site/brand and docs/brand.\n`);
