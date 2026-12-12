import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readiness = JSON.parse(await readFile(path.join(root, "docs/REGULATORY_PROFILE_READINESS_V2.json"), "utf8"));
const observation = readiness.schemaObservations?.EUDR_OPERATOR_API;
if (observation?.apiVersion !== "V4") throw new Error("Official EUDR API V4 observation is missing");

const services = [
  { name: "EUDRDueDiligenceStatementServiceV4", pins: observation.schemaBundle },
  { name: "EUDRSimplifiedDeclarationServiceV4", pins: observation.simplifiedDeclarationService },
];
const environments = {
  acceptance: "acceptance.eudr.webcloud.ec.europa.eu",
  production: "eudr.webcloud.ec.europa.eu",
};
const maxBytes = 1_000_000;
const write = process.argv.includes("--write");

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

async function boundedBody(response) {
  if (!response.body) throw new Error("Schema response has no body");
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBytes) {
        await reader.cancel();
        throw new Error("Schema exceeds size limit");
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, length);
}

for (const service of services) {
  for (const [environment, host] of Object.entries(environments)) {
    const pins = service.pins?.[environment];
    if (!pins || Object.keys(pins).sort().join(",") !== "1,2,3,4,5,6,7") {
      throw new Error(`Missing exact seven-schema pin set for ${service.name}/${environment}`);
    }
    const directory = path.join(root, "examples/commercial-verifier/schemas/eudr-operator-api-v4", service.name, environment);
    if (write) await mkdir(directory, { recursive: true });
    for (let index = 1; index <= 7; index += 1) {
      const name = `schema${index}.xsd`;
      const url = `https://${host}/tracesnt/ws/${service.name}?xsd=${index}`;
      const response = await fetch(url, {
        headers: { accept: "application/xml,text/xml" },
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) throw new Error(`${service.name}/${environment}/${index}: HTTP ${response.status}`);
      const contentType = response.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
      if (contentType !== "application/xml" && contentType !== "text/xml") {
        throw new Error(`${service.name}/${environment}/${index}: unexpected content type`);
      }
      const bytes = await boundedBody(response);
      if (bytes.length === 0 || !/^\s*(?:<\?xml|<!--|<)/.test(bytes.toString("utf8", 0, 256))) {
        throw new Error(`${service.name}/${environment}/${index}: response is not XML`);
      }
      const actual = digest(bytes);
      if (actual !== pins[String(index)]) {
        throw new Error(`${service.name}/${environment}/${index}: pinned SHA-256 mismatch (${actual})`);
      }
      if (write) {
        const destination = path.join(directory, name);
        let existing;
        try { existing = await readFile(destination); } catch (error) {
          if (error.code !== "ENOENT") throw error;
        }
        if (existing && digest(existing) !== actual) {
          throw new Error(`${service.name}/${environment}/${index}: refusing to replace a different existing snapshot`);
        }
        if (!existing) await writeFile(destination, bytes, { flag: "wx" });
      }
      process.stdout.write(`PASS ${service.name}/${environment}/${index} ${actual}\n`);
    }
  }
}

process.stdout.write(`${write ? "Wrote" : "Verified"} 28 official EUDR V4 schema snapshots; TLS verification and redirect rejection remained enabled.\n`);
