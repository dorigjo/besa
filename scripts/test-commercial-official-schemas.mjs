import assert from "node:assert/strict";
import { access, readdir } from "node:fs/promises";
import { constants } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const verifier = join(root, "examples/commercial-verifier");
const [schemaRootArg, doraRootArg, arellePythonArg, ichSchemaRootArg, ichPackageArg, ...extra] = process.argv.slice(2);

function usage() {
  console.error("Usage: node scripts/test-commercial-official-schemas.mjs <provisioned-schema-root> <dora-package-root> <arelle-python> <ich-schema-root> <ich-package-zip>");
  process.exit(2);
}

if (!schemaRootArg || !doraRootArg || !arellePythonArg || !ichSchemaRootArg || !ichPackageArg || extra.length ||
    [schemaRootArg, doraRootArg, arellePythonArg, ichSchemaRootArg, ichPackageArg].some((value) => !isAbsolute(value))) usage();

async function requireFile(path) {
  await access(path, constants.R_OK).catch(() => {
    throw new Error(`Required operator-provisioned validation file is unavailable: ${path}`);
  });
}

const schemaRoot = resolve(schemaRootArg);
const doraRoot = resolve(doraRootArg);
const arellePython = resolve(arellePythonArg);
const ichSchemaRoot = resolve(ichSchemaRootArg);
const ichPackage = resolve(ichPackageArg);
const requiredFiles = [
  [schemaRoot, "ics2/IE3F20.xsd"], [schemaRoot, "ics2/V3/IE3N12.xsd"],
  [schemaRoot, "ics2/V3/IE3F10.xsd"],
  [schemaRoot, "dac7/DPIXML_v1.0.xsd"], [schemaRoot, "dac7/isodpitypes_v1.0.xsd"],
  [schemaRoot, "dac7/oecddpitypes_v1.0.xsd"], [schemaRoot, "dac7/dac7-example-oecd1.xml"],
  [schemaRoot, "upu/M33_ITMATT_all_in_one_strict_schema.xsd"],
  [schemaRoot, "upu/m33-13_itmatt_1_6_0_example.xml"],
  [schemaRoot, "intrastat/instat6.2.xsd"],
  [schemaRoot, "ncts-p6/CC013C.xsd"], [schemaRoot, "ncts-p6/CC014C.xsd"],
  [schemaRoot, "ncts-p6/CC015C.xsd"], [schemaRoot, "ncts-p6/ctypes.xsd"],
  [schemaRoot, "ncts-p6/htypes.xsd"], [schemaRoot, "ncts-p6/doc.xsd"],
  [schemaRoot, "ncts-p6/stypes.xsd"], [schemaRoot, "ncts-p6/tcl.xsd"],
  [schemaRoot, "fixm-ffice/schemas/applications/fficemessage/fficetemplates/filedflightplan/FiledFlightPlan.xsd"],
  [ichSchemaRoot, "multicacheschemas/MCCI_IN200100UV01.xsd"],
  [ichSchemaRoot, "multicacheschemas/MCCI_IN200101UV01.xsd"],
  [doraRoot, "taxonomy-v4.zip"], [doraRoot, "eurofiling-2.2.zip"],
];
for (const [base, relative] of requiredFiles) await requireFile(join(base, relative));
await requireFile(arellePython);
await requireFile(ichPackage);
const arelleVersion = spawnSync(arellePython, ["-c", "from arelle import Version; print(Version.version)"], {
  encoding: "utf8", timeout: 10_000, maxBuffer: 64 * 1024,
});
assert.equal(arelleVersion.status, 0, "Arelle version probe failed");
assert.equal(arelleVersion.stdout.trim(), "2.48.1", "The DORA validator requires the qualified Arelle 2.48.1 environment");
const independentXsdVersion = spawnSync(arellePython, ["-c", "import xmlschema; print(xmlschema.__version__)"], {
  encoding: "utf8", timeout: 10_000, maxBuffer: 64 * 1024,
});
assert.equal(independentXsdVersion.status, 0, "Independent XSD validator version probe failed");
assert.equal(independentXsdVersion.stdout.trim(), "4.3.2", "The independent XSD gate requires xmlschema 4.3.2");
const aarFiles = (await readdir(join(schemaRoot, "emir-aar"))).filter((name) => name.endsWith(".csv"));
for (const id of ["3163", "3164", "3165", "3166"])
  assert.ok(aarFiles.some((name) => name.includes(id)), `Missing operator-provisioned ESMA AAR template ${id}`);

const env = { ...process.env,
  BESA_ICS2_SCHEMA_ROOT: join(schemaRoot, "ics2"),
  BESA_DAC7_SCHEMA_ROOT: join(schemaRoot, "dac7"),
  BESA_DAC7_SAMPLE_PATH: join(schemaRoot, "dac7/dac7-example-oecd1.xml"),
  BESA_UPU_SCHEMA_ROOT: join(schemaRoot, "upu"),
  BESA_UPU_SAMPLE_PATH: join(schemaRoot, "upu/m33-13_itmatt_1_6_0_example.xml"),
  BESA_INTRASTAT_SCHEMA_ROOT: join(schemaRoot, "intrastat"),
  BESA_NCTS_P6_SCHEMA_ROOT: join(schemaRoot, "ncts-p6"),
  BESA_NCTS_P6_PYTHON: arellePython,
  BESA_FIXM_SCHEMA_ROOT: join(schemaRoot, "fixm-ffice"),
  BESA_ICH_E2BR3_SCHEMA_ROOT: ichSchemaRoot,
  BESA_ICH_E2BR3_PACKAGE: ichPackage,
  BESA_EMIR_AAR_TEMPLATE_ROOT: join(schemaRoot, "emir-aar"),
  BESA_DORA_SCHEMA_ROOT: doraRoot,
  BESA_DORA_ARELLE_PYTHON: arellePython,
};
delete env.BESA_EMIR_SCHEMA_ROOT;

console.log("Running the private commercial verifier with operator-provisioned, source-pinned schema inputs.");
console.log("No schema files are downloaded or copied by this gate; operator-provisioned schemas are source-pinned and EMIR Article 9 remains an explicit fail-closed absence check.");
const result = spawnSync(process.execPath, ["--test", "--test-reporter=spec", "--test-concurrency=1", "test/*.test.mjs"], {
  cwd: verifier, env, encoding: "utf8", timeout: 300_000, maxBuffer: 8 * 1024 * 1024,
});
if (result.stdout) process.stdout.write(result.stdout);
if (result.stderr) process.stderr.write(result.stderr);
if (result.error) throw result.error;
assert.equal(result.status, 0, `commercial verifier exited ${result.status}`);
const summary = result.stdout.match(/ℹ tests (\d+)[\s\S]*?ℹ pass (\d+)[\s\S]*?ℹ fail (\d+)[\s\S]*?ℹ cancelled (\d+)[\s\S]*?ℹ skipped (\d+)[\s\S]*?ℹ todo (\d+)/u);
assert.ok(summary, "Node test runner did not produce the expected complete summary");
const [, tests, passed, failed, cancelled, skipped, todo] = summary.map(Number);
assert.ok(tests > 0, "No tests were discovered");
assert.equal(passed, tests, "Not every discovered test passed");
assert.equal(failed + cancelled + skipped + todo, 0, "Failures, cancellations, skips, and todo tests are not accepted by this strict gate");
console.log(`STRICT OFFICIAL-SCHEMA GATE PASS: ${passed}/${tests}; 0 failed, 0 cancelled, 0 skipped, 0 todo.`);

console.log("Running the independent Python XSD verifier against the same source-pinned local schemas.");
const pythonXsd = spawnSync(arellePython, ["-B", "-m", "unittest", "conformance.test_official_xsd",
  "conformance.test_fixm_official_xsd", "conformance.test_eudravigilance_official_xsd",
  "conformance.test_ncts_p6_official_xsd"], {
  cwd: root,
  env: {
    ...env,
    PYTHONPATH: [join(root, "conformance"), env.PYTHONPATH].filter(Boolean).join(process.platform === "win32" ? ";" : ":"),
  },
  encoding: "utf8", timeout: 120_000, maxBuffer: 2 * 1024 * 1024,
});
if (pythonXsd.stdout) process.stdout.write(pythonXsd.stdout);
if (pythonXsd.stderr) process.stderr.write(pythonXsd.stderr);
if (pythonXsd.error) throw pythonXsd.error;
assert.equal(pythonXsd.status, 0, `independent Python XSD verifier exited ${pythonXsd.status}`);
const pythonSummary = `${pythonXsd.stdout}\n${pythonXsd.stderr}`;
assert.match(pythonSummary, /Ran 29 tests[\s\S]*OK/u,
  "Independent Python XSD test inventory changed or the summary is not successful");
assert.doesNotMatch(pythonSummary, /skipped|failures?|errors?/iu,
  "Independent Python XSD tests must not be skipped or fail");
console.log("INDEPENDENT PYTHON XSD GATE PASS: 29 tests; 0 skipped.");
