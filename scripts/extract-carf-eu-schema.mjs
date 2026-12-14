import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import { unzipSync } from "fflate";
import { SaxesParser } from "saxes";

const source = "https://publications.europa.eu/resource/celex/32025R2263";
const cellarHost = "publications.europa.eu";
const maximumArchiveBytes = 1_000_000;
const maximumFormexBytes = 500_000;
const maximumFormexNodes = 50_000;
const maximumFormexDepth = 128;
const expectedArchiveSha256 = "aabb30cb564de81897b5d48e3b4c86da1c6e05fd9ecc19b14132d9388003b329";
const expected = [
  { file: "carf.xsd", namespace: "urn:oecd:ties:carf:v1", version: "1.3",
    title: "CARF XML", sha256: "3b9557e176c445a690de537045b67a0351b2d0f85038ad9cbccf41347991a8cb" },
  { file: "isocarftypes_v1.1.xsd", namespace: "urn:oecd:ties:isocarftypes:v1", version: "1.1",
    title: "ISO CARF TYPES", sha256: "d0344203fb94dd7cfba6fd57d2b5f0182b227c29557ed0e50537dbe31543c2b8" },
  { file: "oecdcarftypes_v5.0.xsd", namespace: "urn:oecd:ties:carfstf:v5", version: "5.0",
    title: "OECD CARF TYPES", sha256: "4b12554aa234b439e9c45ba7a23fa27579df82d377a2280ec28454fc7b262e3e" },
];

async function boundedBytes(response) {
  if (!response.body) throw new Error("official EUR-Lex response has no body");
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maximumArchiveBytes) {
        await reader.cancel();
        throw new Error("official CELLAR archive exceeds the size limit");
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size);
}

function nodeText(node, includeQuoteMarkers = false) {
  const output = [];
  const pending = [node];
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string") {
      output.push(item);
    } else if (item.name === "QUOT.START" || item.name === "QUOT.END") {
      if (includeQuoteMarkers) output.push('"');
    } else {
      for (let index = item.content.length - 1; index >= 0; index -= 1) pending.push(item.content[index]);
    }
  }
  return output.join("");
}

function descendantElements(node, name, result = []) {
  const pending = [...node.content].reverse();
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string") continue;
    if (item.name === name) result.push(item);
    for (let index = item.content.length - 1; index >= 0; index -= 1) {
      if (typeof item.content[index] !== "string") pending.push(item.content[index]);
    }
  }
  return result;
}

export function parseFormexSections(input) {
  if (!(input instanceof Uint8Array) || input.byteLength === 0 || input.byteLength > maximumFormexBytes) {
    throw new Error("official CARF Formex input is missing or oversized");
  }
  const xml = new TextDecoder("utf-8", { fatal: true }).decode(input);
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) throw new Error("DTD and entity declarations are not accepted in Formex input");

  const roots = [];
  const stack = [];
  let nodeCount = 0;
  const parser = new SaxesParser({ xmlns: false, fragment: false });
  parser.on("error", (error) => { throw error; });
  parser.on("doctype", () => { throw new Error("DTD is not accepted in Formex input"); });
  parser.on("processinginstruction", ({ target, body }) => {
    if (target !== "PAGE" || !/^NO="[1-9][0-9]{0,2}"$/u.test(body)) {
      throw new Error("unexpected processing instruction in Formex input");
    }
  });
  parser.on("opentag", (tag) => {
    nodeCount += 1;
    if (nodeCount > maximumFormexNodes || stack.length >= maximumFormexDepth) {
      throw new Error("Formex XML complexity limit exceeded");
    }
    const node = { name: tag.name, attributes: tag.attributes, content: [] };
    const parent = stack.at(-1);
    if (parent) parent.content.push(node);
    else roots.push(node);
    stack.push(node);
  });
  parser.on("text", (text) => {
    const parent = stack.at(-1);
    if (!parent && text.trim()) throw new Error("text outside the Formex document element");
    if (parent) parent.content.push(text);
  });
  parser.on("cdata", (text) => {
    const parent = stack.at(-1);
    if (!parent) throw new Error("CDATA outside the Formex document element");
    parent.content.push(text);
  });
  parser.on("closetag", () => { stack.pop(); });
  parser.write(xml).close();
  if (roots.length !== 1 || stack.length !== 0) throw new Error("Formex XML must contain exactly one complete document element");

  const sections = descendantElements(roots[0], "GR.SEQ")
    .filter((node) => node.attributes.LEVEL === "1");
  return sections.map((section) => ({
    text: nodeText(section),
    paragraphs: descendantElements(section, "P").map((paragraph) => nodeText(paragraph, true)),
  }));
}

function extractPinnedSchemas(formexBytes) {
  const sections = parseFormexSections(formexBytes);
  const schemas = expected.map((metadata) => {
    const section = sections.find((candidate) => candidate.text.slice(0, 2500).includes(metadata.title));
    if (!section) throw new Error(`official Formex schema section missing: ${metadata.title}`);
    const decoded = section.paragraphs.join("\n");
    const start = decoded.indexOf("<xsd:schema");
    const end = decoded.indexOf("</xsd:schema>", start);
    if (start < 0 || end < 0) throw new Error(`official XSD could not be extracted: ${metadata.file}`);
    const schema = decoded.slice(start, end + "</xsd:schema>".length);
    const digest = createHash("sha256").update(schema, "utf8").digest("hex");
    if (!schema.startsWith("<xsd:schema") || !schema.includes(`targetNamespace="${metadata.namespace}"`) ||
        !schema.includes(`version="${metadata.version}"`) || digest !== metadata.sha256) {
      throw new Error(`official XSD provenance mismatch: ${metadata.file}`);
    }
    return { ...metadata, content: schema };
  });
  if (!schemas[0].content.includes('schemaLocation="isocarftypes_v1.1.xsd"') ||
      !schemas[0].content.includes('schemaLocation="oecdcarftypes_v5.0.xsd"')) {
    throw new Error("CARF schema imports do not match the pinned bundle");
  }
  return schemas;
}

async function main() {
  const locationResponse = await fetch(source, { redirect: "manual", signal: AbortSignal.timeout(20_000),
    headers: { accept: "application/zip;mtype=fmx4", "accept-language": "eng" } });
  if (locationResponse.status !== 303) throw new Error(`official CELLAR document resolution failed (${locationResponse.status})`);
  const location = new URL(locationResponse.headers.get("location"));
  if (location.hostname !== cellarHost || location.pathname !== "/resource/cellar/ca0223e9-ca69-11f0-8da2-01aa75ed71a1.0006.02/zip") {
    throw new Error("official CELLAR returned an unexpected resource location");
  }
  const archiveUrl = new URL(location.pathname, `https://${cellarHost}`);
  const archiveResponse = await fetch(archiveUrl, { redirect: "error", signal: AbortSignal.timeout(20_000),
    headers: { accept: "application/zip;mtype=fmx4", "accept-language": "eng" } });
  if (!archiveResponse.ok || archiveResponse.url !== archiveUrl.href ||
      archiveResponse.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase() !== "application/zip") {
    throw new Error(`official CELLAR archive unavailable or unexpected (${archiveResponse.status})`);
  }
  const archive = await boundedBytes(archiveResponse);
  if (createHash("sha256").update(archive).digest("hex") !== expectedArchiveSha256) {
    throw new Error("official CELLAR archive digest mismatch");
  }
  const entries = unzipSync(archive);
  const formexBytes = entries["L_202502263EN.000602.fmx.xml"];
  if (!formexBytes || formexBytes.byteLength > maximumFormexBytes) {
    throw new Error("official CARF Annex XVIII Formex entry is missing or oversized");
  }
  const schemas = extractPinnedSchemas(formexBytes);
  const outputDirectory = path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    "../examples/commercial-verifier/schemas/carf-dac8-2025-2263");
  if (process.argv.includes("--write")) {
    await mkdir(outputDirectory, { recursive: true });
    for (const schema of schemas) await writeFile(path.join(outputDirectory, schema.file), schema.content, { flag: "w" });
  }
  process.stdout.write(`Verified ${schemas.length} EU CARF XSD modules from Commission Implementing Regulation (EU) 2025/2263 Annex XVIII using official CELLAR Formex. ${process.argv.includes("--write") ? "Snapshots written." : "No files written; pass --write to materialize the pinned source."}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  await main();
}
