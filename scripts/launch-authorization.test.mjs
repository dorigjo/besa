import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse } from "yaml";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const workflow = (path) => parse(read(path));

const npmRelease = workflow(".github/workflows/npm-release.yml");
assert.deepEqual(Object.keys(npmRelease.on), ["workflow_dispatch"],
  "npm release must not be triggered by pushes, tags, or release events");
assert.match(npmRelease.jobs.publish.if, /github\.repository == 'dorigjo\/besa'/,
  "npm publishing must remain bound to the official repository");
assert.match(npmRelease.jobs.publish.if, /github\.ref == 'refs\/heads\/main'/,
  "npm publishing must remain bound to the protected main branch");
assert.match(npmRelease.jobs.publish.if, /inputs\.publish \|\| inputs\.probe_oidc/,
  "npm publishing must remain an explicit manual workflow action");
assert.match(npmRelease.jobs.publish.if, /github\.actor == 'dorigjo'/,
  "npm publishing must require the founder as the original run actor");
assert.match(npmRelease.jobs.publish.if, /github\.triggering_actor == 'dorigjo'/,
  "npm publishing must reject reruns initiated by another account");

const pages = workflow(".github/workflows/pages-manual-deploy.yml");
assert.match(pages.jobs.deploy.if, /github\.event_name == 'workflow_dispatch'/,
  "Pages deployment must remain manual");
assert.match(pages.jobs.deploy.if, /github\.ref == 'refs\/heads\/main'/,
  "Pages deployment must remain bound to the main branch");
assert.match(pages.jobs.deploy.if, /inputs\.confirm_deployment == 'YES'/,
  "Pages deployment must require the existing explicit confirmation input");
assert.match(pages.jobs.deploy.if, /github\.actor == 'dorigjo'/,
  "Pages deployment must require the founder as the original run actor");
assert.match(pages.jobs.deploy.if, /github\.triggering_actor == 'dorigjo'/,
  "Pages deployment must reject reruns initiated by another account");

for (const path of ["AGENTS.md", "docs/RELEASE_CHECKLIST.md"]) {
  const text = read(path);
  assert.match(text, /^`V2_LAUNCH_STATUS: FOUNDER_LOCKED`$/m,
    `${path} must retain the founder-locked V2 launch status`);
  assert.match(text, /Launch Infrastruktur v2/,
    `${path} must retain the founder-only launch instruction requirement`);
  assert.match(text, /does not prove|do not prove/i,
    `${path} must state that GitHub identity gates are not launch authorization`);
}

process.stdout.write("Founder launch-lock workflow guards passed.\n");
