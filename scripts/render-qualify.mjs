import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { parse } from "yaml";

for (const path of ["render.yaml", "infra/render/staging.yaml"]) {
const blueprint = parse(await readFile(path, "utf8"));
assert.equal(blueprint.previews.generation, "off");
assert.equal(blueprint.databases.length, 1);
assert.deepEqual(blueprint.databases[0].ipAllowList, []);
for (const service of blueprint.services) {
  assert.equal(service.region, "frankfurt");
  assert.equal(service.autoDeployTrigger, "off");
  assert.equal(service.runtime, "docker");
  for (const variable of service.envVars ?? []) {
    if (/SECRET|DATABASE_URL/.test(variable.key)) assert.equal(variable.sync, false);
  }
}
assert.equal(blueprint.services.find(s => s.type === "web").healthCheckPath, "/ready");
const worker = blueprint.services.find(s => s.type === "worker");
if (worker) assert.equal(worker.envVars[0].value, "0");
}
const budget = JSON.parse(await readFile("infra/render/budget.json", "utf8"));
const total = Object.values(budget.production).concat(Object.values(budget.staging),
  Object.values(budget.shared)).reduce((a, b) => a + b, 0);
assert.ok(total <= budget.planningCeiling);
process.stdout.write(JSON.stringify({ plannedFixedUsd: total,
  unallocatedUsd: budget.planningCeiling - total, unpriced: budget.unpriced }) + "\n");
process.stdout.write(JSON.stringify({ status: "LOCAL_BLUEPRINT_VERIFIED", deployed: false }) + "\n");
