import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
if (process.argv.slice(2).some(arg => arg !== "--dry-run")) {
  process.stderr.write("Production execution is founder-locked; only --dry-run is supported.\n");
  process.exit(1);
}
const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8" }).trim();
const commit = git("rev-parse", "HEAD");
const dirty = Boolean(git("status", "--porcelain"));
const manifest = JSON.parse(await readFile(new URL("../dist/cloudflare-site-manifest.json", import.meta.url), "utf8"));
execFileSync(process.execPath, ["scripts/cloudflare-verify.mjs"], { cwd: root, stdio: "ignore" });
process.stdout.write(JSON.stringify({
  status: "DRY_RUN_ONLY", commit, dirty, artifact: manifest.format,
  launch: "FOUNDER_LOCKED", deployment: false,
  missingGates: ["independent review", "exact-head CI", "Cloudflare account verification",
    "production security and database qualification", "founder launch authorization"],
}) + "\n");
