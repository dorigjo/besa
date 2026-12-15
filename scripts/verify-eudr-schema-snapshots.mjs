import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readiness = JSON.parse(await readFile(path.join(root, "docs/REGULATORY_PROFILE_READINESS_V2.json"), "utf8"));
const observation = readiness.schemaObservations?.EUDR_OPERATOR_API;
if (!observation || observation.apiVersion !== "V4") throw new Error("EUDR V4 schema snapshot is missing");

const environments = {
  acceptance: "acceptance.eudr.webcloud.ec.europa.eu",
  production: "eudr.webcloud.ec.europa.eu",
};
const services = [
  {
    name: "EUDRDueDiligenceStatementServiceV4",
    schemas: observation.schemaBundle,
    wsdl: observation.wsdlSha256,
  },
  {
    name: "EUDRSimplifiedDeclarationServiceV4",
    schemas: observation.simplifiedDeclarationService,
    wsdl: observation.simplifiedDeclarationService?.wsdlSha256,
  },
];
const MAX_ARTIFACT_BYTES = 1_000_000;

async function readBounded(response) {
  if (!response.body) throw new Error("response body is missing");
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_ARTIFACT_BYTES) {
        await reader.cancel();
        throw new Error("response exceeds size limit");
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

const jobs = [];
for (const [environment, host] of Object.entries(environments)) {
  for (const service of services) {
    if (!/^[a-f0-9]{64}$/.test(service.wsdl?.[environment] ?? "")) {
      throw new Error(`Missing pinned WSDL digest: ${service.name}/${environment}`);
    }
    jobs.push({ environment, host, service: service.name, index: "wsdl", expected: service.wsdl[environment] });
    for (let index = 1; index <= 7; index += 1) {
      const expected = service.schemas?.[environment]?.[String(index)];
      if (!/^[a-f0-9]{64}$/.test(expected ?? "")) {
        throw new Error(`Missing pinned XSD digest: ${service.name}/${environment}/${index}`);
      }
      jobs.push({ environment, host, service: service.name, index, expected });
    }
  }
}

let cursor = 0;
let failures = 0;
async function worker() {
  while (cursor < jobs.length) {
    const job = jobs[cursor++];
    const base = `https://${job.host}/tracesnt/ws/${job.service}`;
    const url = job.index === "wsdl" ? `${base}?wsdl` : `${base}?xsd=${job.index}`;
    try {
      const response = await fetch(url, {
        headers: { accept: "application/xml,text/xml" },
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const contentType = response.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
      if (contentType !== "application/xml" && contentType !== "text/xml") {
        throw new Error("response has an unsupported content type");
      }
      const length = Number(response.headers.get("content-length"));
      if (Number.isFinite(length) && length > MAX_ARTIFACT_BYTES) throw new Error("response exceeds size limit");
      const bytes = await readBounded(response);
      if (bytes.length === 0 ||
          !/^\s*(?:<\?xml|<!--|<)/.test(bytes.toString("utf8", 0, Math.min(bytes.length, 256)))) {
        throw new Error("response is not bounded XML");
      }
      const actual = createHash("sha256").update(bytes).digest("hex");
      if (actual !== job.expected) throw new Error(`pinned SHA-256 mismatch (${actual})`);
      process.stdout.write(`PASS ${job.environment} ${job.service} ${job.index}\n`);
    } catch (error) {
      failures += 1;
      process.stderr.write(`FAIL ${job.environment} ${job.service} ${job.index}: ${error.message}\n`);
    }
  }
}

await Promise.all(Array.from({ length: 3 }, () => worker()));
if (failures > 0) process.exitCode = 1;
else process.stdout.write(`Verified ${jobs.length} pinned official EUDR V4 WSDL/XSD artifacts. This checks provenance only, not payload conformance.\n`);
