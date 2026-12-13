import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { hashRequest, validateReceiverSubmissionProfilesV2 } from "@dorigjo/besa";
import { CPSC_EFILING_API_V4_CONTRACT, DAC7_SK_DPI_OECD_SCHEMA, EU_CARF_EXCHANGE_SCHEMA_V1_3,
  EUDR_OPERATOR_API_V4_SCHEMAS, ICS2_AIR_IE3F20_SCHEMA, ICS2_RESPONSE_SCHEMA_PINS, UPU_M33_ITMATT_SCHEMA,
  INTRASTAT_DE_INSTAT_XML_SCHEMA, EU_EMIR_ART9_INCOMING_SCHEMA, EU_EMIR_ART7B_AAR_SCHEMA,
  interpretCpscImportLogV4, interpretCpscImportResponseV4, interpretCpscImportStatusV4,
  validateCpscEfilingApiV4Payload, validateOfficialIcs2Response, validateOfficialRegulatoryPayload,
  validateNctsP6SubmissionBindings,
  validateIcs2Ie3n12V320Fields, validateReceiverSubmissionPayloadV2, verifyOfficialEudrResponse,
  validateEmirAarBundleV2, validateGermanIntrastatProfile } from "../src/official-schema.mjs";
import { verifyTenantRegulatorySubmissionBinding } from "../src/engine.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const schemaDirectory = resolve(root, "examples/commercial-verifier/schemas/carf-dac8-2025-2263");
const ics2Vector = JSON.parse(await readFile(resolve(root, "conformance/ics2-air-ie3f20.json"), "utf8"));
const ics2F20 = await readFile(resolve(root, "conformance/fixtures/ics2-air-ie3f20.xml"), "utf8");
const ics2N12V320 = await readFile(resolve(root, "conformance/fixtures/ics2-air-ie3n12-v320.xml"), "utf8");
const ics2N12V320Vector = JSON.parse(await readFile(resolve(root, "conformance/ics2-air-ie3n12-v320.json"), "utf8"));
const ics2MaritimeF10V3 = await readFile(resolve(root, "conformance/fixtures/ics2-maritime-ie3f10-v3.synthetic.xml"), "utf8");
const syntheticIntrastatXml = await readFile(resolve(root, "conformance/fixtures/intrastat-de-instat-6.2.xml"), "utf8");
const ics2SchemaSkip = process.env.BESA_ICS2_SCHEMA_ROOT ? false
  : "Provision the BMF ICS2 IE3F20 XSD locally; the schema files are not redistributed by this repository.";
const ics2MaritimeSchemaSkip = process.env.BESA_ICS2_SCHEMA_ROOT ? false
  : "Provision the BMF ICS2 IE3F10 V3 XSD bundle locally; the schema files are not redistributed by this repository.";
const dac7SchemaSkip = process.env.BESA_DAC7_SCHEMA_ROOT && process.env.BESA_DAC7_SAMPLE_PATH ? false
  : "Provision the Slovak authority's DAC7 DPI XSD and published sample locally; neither is redistributed by this repository.";
const upuSchemaSkip = process.env.BESA_UPU_SCHEMA_ROOT && process.env.BESA_UPU_SAMPLE_PATH ? false
  : "Provision the UPU M33 ITMATT XSD and example locally; neither is redistributed by this repository.";
const intrastatSchemaSkip = process.env.BESA_INTRASTAT_SCHEMA_ROOT ? false
  : "Provision the Destatis INSTAT/XML 6.2 XSD locally; it is not redistributed by this repository.";
const emirSchemaSkip = process.env.BESA_EMIR_SCHEMA_ROOT
  ? "A licensed operator EMIR schema is provisioned; absence-only check is not applicable."
  : false;
const emirAarSkip = process.env.BESA_EMIR_AAR_TEMPLATE_ROOT
  ? false : "Provision official ESMA AAR templates with scripts/provision-esma-emir-aar-templates.ps1.";
const nctsP6Xml = await readFile(resolve(root, "conformance/fixtures/ncts-p6-ie015.xml"), "utf8");
const nctsP6AmendXml = await readFile(resolve(root, "conformance/fixtures/ncts-p6-ie013.xml"), "utf8");
const nctsP6InvalidateXml = await readFile(resolve(root, "conformance/fixtures/ncts-p6-ie014.xml"), "utf8");
const nctsP6Pin = { schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083" };
const nctsP6AmendPin = { schemaId: "NCTS_P6_DDNTA_6_4_1_CC013C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" };
const nctsP6InvalidatePin = { schemaId: "NCTS_P6_DDNTA_6_4_1_CC014C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3" };

const syntheticAarLei = "BESA0000000000000054";
function makeValidLei(seed) {
  const body = `BESA${String(seed).padStart(14, "0")}`;
  let remainder = 0;
  for (const char of body) {
    const expanded = /[A-Z]/.test(char) ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of expanded) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  for (let check = 0; check < 100; check += 1) {
    if ((remainder * 100 + check) % 97 === 1) return `${body}${String(check).padStart(2, "0")}`;
  }
  throw new Error("unable to construct synthetic LEI check digits");
}

async function provisionedAarFiles() {
  const directory = process.env.BESA_EMIR_AAR_TEMPLATE_ROOT;
  const names = await (await import("node:fs/promises")).readdir(directory);
  const files = {};
  for (const token of ["3163", "3164", "3165", "3166"]) {
    const name = names.find((candidate) => candidate.includes(token) && candidate.endsWith(".csv"));
    if (!name) throw new Error(`Missing provisioned ESMA AAR template ${token}`);
    files[name] = await readFile(join(directory, name), "utf8");
  }
  return files;
}

function makeAarBundle(files, lei = syntheticAarLei, reportingDate = "2026-07-31") {
  const normalize = (text) => text.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  const records = (text) => normalize(text).split("\n").filter(Boolean);
  const get = (token) => Object.entries(files).find(([name]) => name.includes(token))?.[1];
  const infoLines = records(get("3163"));
  const riskLines = records(get("3164"));
  const operational = normalize(get("3165")).replace(/^c1;Y\/N(?:;Y\/N){7}$/m,
    `${lei};Y;Y;Y;Y;Y;Y;Y;Y`);
  const representation = records(get("3166")).map((line, index) => {
    if (index === 0) return line;
    const [derivativeClass, maturity, tradeSize] = line.split(";");
    return [derivativeClass, maturity, tradeSize, "2025-06-25 - 2026-06-30", "1.00", "1.00"].join(";");
  });
  const ccpRows = [1, 2, 3].map((index) => `${makeValidLei(index)};1.00;2.00;3.00`);
  return {
    counterpartyInformation: [infoLines[0], `${reportingDate};${lei};FC;${lei};${lei};${lei};Y`].join("\n"),
    activitiesRiskExposures: [riskLines[0], ...ccpRows].join("\n"),
    operationalConditions: operational,
    representativeness: representation.join("\n"),
  };
}
const cpscPin = { contractId: CPSC_EFILING_API_V4_CONTRACT.contractId,
  version: CPSC_EFILING_API_V4_CONTRACT.version, sha256: CPSC_EFILING_API_V4_CONTRACT.sha256 };
const cpscImport = { productList: [{ coreProduct: {
  versionId: "V1", primaryProductId: "SYNTHETIC-PRODUCT-1", primaryProductIdType: "Alternate ID",
  certificateType: "GCC", name: "Synthetic household item", manufacturer: {
    alternateId: "synthetic-maker", name: "Synthetic Maker", addressLine1: "Example Street 1",
  }, manufactureDate: "01/2026", lastTestDate: "01/15/2026", labs: [{
    type: "LAB", alternateId: "synthetic-lab", citationCodes: ["SYNTHETIC-CITATION"], isComponent: false,
  }], poc: { type: "Manufacturer" },
}, directives: { productUpdate: "N", manufacturer: { isNew: "N" },
  labs: [{ isNew: "N" }], poc: { isNew: "N" } } }] };

test("CPSC API V4 supported import subset validates pinned synthetic payloads and rejects mutations", () => {
  assert.deepEqual(validateCpscEfilingApiV4Payload(cpscPin, cpscImport),
    { valid: true, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_VALID" });
  const invalidDate = structuredClone(cpscImport);
  invalidDate.productList[0].coreProduct.lastTestDate = "02/30/2026";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, invalidDate).valid, false);
  const noLabOrExemption = structuredClone(cpscImport);
  delete noLabOrExemption.productList[0].coreProduct.labs;
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, noLabOrExemption).valid, false);
  const unknownField = structuredClone(cpscImport);
  unknownField.productList[0].coreProduct.unreviewedField = "not accepted";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, unknownField).valid, false);
  const malformedLab = structuredClone(cpscImport);
  malformedLab.productList[0].coreProduct.labs[0].type = "ITL";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, malformedLab).valid, false);
  const missingUpdateVersion = structuredClone(cpscImport);
  missingUpdateVersion.productList[0].directives.productUpdate = "Y";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, missingUpdateVersion).valid, false);
  const unmatchedLotFields = structuredClone(cpscImport);
  unmatchedLotFields.productList[0].coreProduct.lotNumber = "LOT-1";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, unmatchedLotFields).valid, false);
  const blankRequired = structuredClone(cpscImport);
  blankRequired.productList[0].coreProduct.primaryProductId = "  ";
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, blankRequired).valid, false);
  const exemptionOnly = structuredClone(cpscImport);
  delete exemptionOnly.productList[0].coreProduct.labs;
  exemptionOnly.productList[0].coreProduct.exemptions = ["SYNTHETIC-EXEMPTION"];
  delete exemptionOnly.productList[0].directives.labs;
  assert.equal(validateCpscEfilingApiV4Payload(cpscPin, exemptionOnly).valid, true);
  assert.equal(validateCpscEfilingApiV4Payload({ ...cpscPin, sha256: "f".repeat(64) }, cpscImport).valid, false);
});

test("CPSC receiver contract pin is restricted to the US CPSC action and supported document hash", () => {
  const policy = { profiles: [{ framework: "CPSC", jurisdiction: "US" }] };
  const profile = { entityReference: "certifier:synthetic", destination: "https://receiver.example.test/cpsc",
    payloadParameter: "submissionPayload", jurisdiction: "US", schemaVersions: ["v1"],
    actionTypes: ["cpsc.certificate.submit"], officialPayloadContract: cpscPin };
  assert.equal(validateReceiverSubmissionProfilesV2({ CPSC: profile }, policy), true);
  const missingContract = structuredClone(profile);
  delete missingContract.officialPayloadContract;
  assert.equal(validateReceiverSubmissionProfilesV2({ CPSC: missingContract }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CPSC: { ...profile, jurisdiction: "EU" } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CPSC: { ...profile,
    actionTypes: ["cpsc.certificate.cancel"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CPSC: { ...profile,
    officialPayloadContract: { ...cpscPin, sha256: "f".repeat(64) } } }, policy), false);
});

test("CPSC V4 lifecycle distinguishes queued, batch complete, and per-certificate import outcomes", () => {
  const importId = "12345678-1234-4321-1234-123456789098";
  const queued = interpretCpscImportResponseV4(cpscPin, { statusCode: "200", statusMessage: "OK",
    importId, importStatus: "Attempting to upload." });
  assert.equal(queued.reasonCode, "CPSC_IMPORT_QUEUED");
  assert.equal(queued.certificateAcceptance, "UNKNOWN");
  assert.equal(queued.transportAuthenticity, "NOT_VERIFIED_HERE");
  assert.equal(interpretCpscImportResponseV4(cpscPin, { statusCode: "200", statusMessage: "OK",
    importId, importStatus: "Upload failed" }).certificateAcceptance, "NOT_ACCEPTED");
  assert.equal(interpretCpscImportResponseV4(cpscPin, { statusCode: "200", statusMessage: "OK",
    importId: "not-an-id", importStatus: "Attempting to upload." }).valid, false);

  const context = { importId, submission: cpscImport };
  const pending = interpretCpscImportStatusV4(cpscPin, importId, { statusCode: "200", statusMessage: "OK",
    percentComplete: "44", importStatus: "Uploading..." });
  assert.equal(pending.reasonCode, "CPSC_IMPORT_PENDING");
  assert.equal(pending.certificateAcceptance, "UNKNOWN");
  assert.equal(interpretCpscImportLogV4(cpscPin, { ...context, status: pending }, {
    statusCode: "200", statusMessage: "OK", productList: [],
  }).valid, false, "a log cannot be evaluated before the batch reports complete");

  const complete = interpretCpscImportStatusV4(cpscPin, importId, { statusCode: "200", statusMessage: "OK",
    percentComplete: "100", importStatus: "Complete" });
  assert.equal(complete.reasonCode, "CPSC_IMPORT_COMPLETE_LOG_REQUIRED");
  assert.equal(interpretCpscImportLogV4(cpscPin, { ...context,
    status: { ...complete, importId: "22345678-1234-4321-1234-123456789098" } }, {
    statusCode: "200", statusMessage: "OK", productList: [],
  }).valid, false, "a completion status for a different import cannot authorize this batch log");
  const successfulLog = structuredClone(cpscImport);
  successfulLog.productList[0].validations = { importedInd: "Y", errorDetectedInd: "N", errors: [] };
  const accepted = interpretCpscImportLogV4(cpscPin, { ...context, status: complete }, {
    statusCode: "200", statusMessage: "OK", productList: successfulLog.productList,
  });
  assert.equal(accepted.allRecordsImported, true);
  assert.equal(accepted.records[0].outcome, "IMPORTED");
  assert.equal(accepted.legalCompliance, "NOT_EVALUATED");
  assert.equal(accepted.productCertification, "NOT_ESTABLISHED");
  assert.equal(accepted.transportAuthenticity, "NOT_VERIFIED_HERE");

  const rejectedLog = structuredClone(successfulLog);
  rejectedLog.productList[0].validations = { importedInd: "N", errorDetectedInd: "Y", errors: [
    { errorCode: "1025", errorField: "versionId", errorMessage: "Synthetic invalid version." },
  ] };
  const rejected = interpretCpscImportLogV4(cpscPin, { ...context, status: complete }, {
    statusCode: "200", statusMessage: "OK", productList: rejectedLog.productList,
  });
  assert.equal(rejected.allRecordsImported, false);
  assert.equal(rejected.records[0].outcome, "REJECTED_OR_REVIEW_REQUIRED");
  assert.equal(rejected.records[0].errorCount, 1);

  const substituted = structuredClone(successfulLog);
  substituted.productList[0].coreProduct.primaryProductId = "SYNTHETIC-SUBSTITUTED-PRODUCT";
  assert.equal(interpretCpscImportLogV4(cpscPin, { ...context, status: complete }, {
    statusCode: "200", statusMessage: "OK", productList: substituted.productList,
  }).reasonCode, "CPSC_IMPORT_LOG_RECORD_BINDING_MISMATCH");
  assert.equal(interpretCpscImportStatusV4(cpscPin, importId, { statusCode: "200", statusMessage: "OK",
    percentComplete: "100", importStatus: "Uploading..." }).valid, false);
});

const pin = {
  schemaId: EU_CARF_EXCHANGE_SCHEMA_V1_3.id,
  version: EU_CARF_EXCHANGE_SCHEMA_V1_3.version,
  sha256: EU_CARF_EXCHANGE_SCHEMA_V1_3.sha256,
};
const validMessage = `<carf:CARF_OECD xmlns:carf="urn:oecd:ties:carf:v1" version="1.3">
  <carf:MessageSpec>
    <carf:TransmittingCountry>DE</carf:TransmittingCountry>
    <carf:ReceivingCountry>FR</carf:ReceivingCountry>
    <carf:MessageType>CARF</carf:MessageType>
    <carf:MessageRefId>synthetic-reference-1</carf:MessageRefId>
    <carf:MessageTypeIndic>CARF703</carf:MessageTypeIndic>
    <carf:ReportingPeriod>2025-12-31</carf:ReportingPeriod>
    <carf:Timestamp>2026-01-01T00:00:00Z</carf:Timestamp>
  </carf:MessageSpec>
</carf:CARF_OECD>`;

test("EU CARF 1.3 official exchange schema validates synthetic messages and rejects mutations", async () => {
  assert.deepEqual(await validateOfficialRegulatoryPayload(pin, validMessage), {
    valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID",
  });
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    validMessage.replace("CARF703", "CARF999"))).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    validMessage.replace("2025-12-31", "not-a-date"))).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    validMessage.replace("urn:oecd:ties:carf:v1", "urn:attacker:wrong-schema"))).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "<broken" )).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
});

test("CARF receiver binding enforces exact transmitting/receiving countries and reporting date", async () => {
  const { validateCarfExchangePayloadBinding } = await import("../src/official-schema.mjs");
  const expected = { transmittingCountry: "DE", receivingCountry: "FR", reportingPeriod: "2025-12-31" };
  assert.deepEqual(validateCarfExchangePayloadBinding(validMessage, expected), {
    valid: true, reasonCode: "CARF_RECEIVER_BINDING_VERIFIED",
  });
  assert.equal(validateCarfExchangePayloadBinding(validMessage.replace("<carf:ReceivingCountry>FR",
    "<carf:ReceivingCountry>BE"), expected).reasonCode, "CARF_RECEIVER_BINDING_MISMATCH");
  assert.equal(validateCarfExchangePayloadBinding(validMessage.replace("2025-12-31", "2024-12-31"), expected).reasonCode,
    "CARF_RECEIVER_BINDING_MISMATCH");
  assert.equal(validateCarfExchangePayloadBinding(validMessage.replace("DE</carf:TransmittingCountry>",
    "US</carf:TransmittingCountry>"), expected).reasonCode, "CARF_RECEIVER_BINDING_MISMATCH");
  assert.equal(validateCarfExchangePayloadBinding(`junk${validMessage}`, expected).reasonCode,
    "CARF_PAYLOAD_BINDING_INVALID");
  assert.equal(validateCarfExchangePayloadBinding(`${validMessage}tail`, expected).reasonCode,
    "CARF_PAYLOAD_BINDING_INVALID");
  assert.equal(validateCarfExchangePayloadBinding(validMessage, { ...expected, reportingPeriod: "2025-02-31" }).valid,
    false);
});

test("commercial admission validator adapter dispatches only the receiver-pinned schema or contract", async () => {
  assert.deepEqual(await validateReceiverSubmissionPayloadV2({ kind: "schema", pin }, validMessage,
    "carf.exchange.submit", new Date("2026-01-01T00:00:00.000Z")),
  { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  assert.equal((await validateReceiverSubmissionPayloadV2({ kind: "schema", pin: { ...pin, sha256: "f".repeat(64) } },
    validMessage, "carf.exchange.submit", new Date("2026-01-01T00:00:00.000Z"))).reasonCode,
  "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  const contract = CPSC_EFILING_API_V4_CONTRACT;
  assert.equal((await validateReceiverSubmissionPayloadV2({ kind: "contract", pin: {
    contractId: contract.contractId, version: contract.version, sha256: contract.sha256,
  } }, { productList: [{}] }, "other.submit", new Date())).reasonCode,
  "OFFICIAL_PAYLOAD_CONTRACT_ACTION_MISMATCH");
  assert.equal((await validateReceiverSubmissionPayloadV2({ kind: "unknown" }, {}, "other.submit", new Date())).valid,
    false);
});

test("official schema validation rejects DTDs, oversize XML and untrusted pins before parsing", async () => {
  const dtd = `<!DOCTYPE x [<!ENTITY x "expanded">]>${validMessage}`;
  assert.equal((await validateOfficialRegulatoryPayload(pin, dtd)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, " ".repeat(1_048_577))).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload({ ...pin, sha256: "0".repeat(64) }, validMessage)).reasonCode,
    "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, validMessage, new Date("2025-12-31T23:59:59.999Z"))).reasonCode,
    "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialRegulatoryPayload(pin, Buffer.from(validMessage))).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
});

test("XML complexity limits run before optional XSD loading for submissions and authority responses", async () => {
  const atDepthLimit = `<root>${"<n>".repeat(63)}x${"</n>".repeat(63)}</root>`;
  const deepXml = `<root>${"<n>".repeat(64)}x${"</n>".repeat(64)}</root>`;
  const atNodeLimit = validMessage.replace("</carf:CARF_OECD>", `${"<n/>".repeat(9_991)}</carf:CARF_OECD>`);
  const manyNodesXml = `<root>${"<n/>".repeat(10_000)}</root>`;
  assert.equal((await validateOfficialRegulatoryPayload(pin, atDepthLimit)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID", "exactly 64 nested elements pass preflight and reach XSD validation");
  assert.equal((await validateOfficialRegulatoryPayload(pin, deepXml)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, manyNodesXml)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, atNodeLimit)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID", "exactly 10,000 elements pass preflight and reach XSD validation");

  const ics2Pin = { schemaId: "ICS2_IE3R01_V2", version: "V2",
    sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3R01_V2.sha256 };
  assert.equal((await validateOfficialIcs2Response(ics2Pin, deepXml,
    { localReferenceNumber: "SYNTH-LRN" })).reasonCode, "ICS2_RESPONSE_INTERPRETATION_INVALID");

  const eudrPin = { schemaId: "EUDR_DDS_V4_ACCEPTANCE", version: "V4",
    sha256: EUDR_OPERATOR_API_V4_SCHEMAS.EUDR_DDS_V4_ACCEPTANCE.sha256 };
  assert.equal((await verifyOfficialEudrResponse(eudrPin, "submit", manyNodesXml)).reasonCode,
    "EUDR_RESPONSE_PAYLOAD_REJECTED");
});

test("ICS2 IE3F20 uses the operator-provisioned pinned XSD and rejects mutations", { skip: ics2SchemaSkip }, async () => {
  const schema = ICS2_AIR_IE3F20_SCHEMA;
  assert.equal(schema.sha256, ics2Vector.schemaBundleSha256);
  const ics2Pin = { schemaId: schema.schemaId, version: schema.version, sha256: schema.sha256 };
  const previous = process.env.BESA_ICS2_SCHEMA_ROOT;
  process.env.BESA_ICS2_SCHEMA_ROOT = resolve(process.env.BESA_ICS2_SCHEMA_ROOT);
  try {
    assert.equal(hashRequest(ics2F20), ics2Vector.payloadDigest);
    assert.deepEqual(await validateOfficialRegulatoryPayload(ics2Pin, ics2F20, new Date(), "ics2.ens.submit"),
      { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
    assert.equal((await validateOfficialRegulatoryPayload(ics2Pin, ics2F20.replace("<totalGrossMass>1", "<totalGrossMass>x"),
      new Date(), "ics2.ens.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
    assert.equal((await validateOfficialRegulatoryPayload(ics2Pin, ics2F20.replace("urn:wco:datamodel:eu:ics2:2", "urn:wrong"),
      new Date(), "ics2.ens.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
    assert.equal((await validateOfficialRegulatoryPayload(ics2Pin, ics2F20, new Date(), "ics2.ens.amend")).reasonCode,
      "OFFICIAL_SCHEMA_ACTION_MISMATCH");
    assert.equal((await validateOfficialRegulatoryPayload(ics2Pin, ics2F20, new Date("2025-05-05T23:59:59.999Z"),
      "ics2.ens.submit")).reasonCode, "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
    assert.deepEqual(await validateOfficialRegulatoryPayload(ics2Pin, ics2F20,
      new Date("2025-05-06T00:00:00.000Z"), "ics2.ens.submit"),
    { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
    assert.equal((await validateOfficialRegulatoryPayload(ics2Pin, `<!DOCTYPE x [<!ENTITY x "y">]>${ics2F20}`,
      new Date(), "ics2.ens.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  } finally {
    if (previous === undefined) delete process.env.BESA_ICS2_SCHEMA_ROOT;
    else process.env.BESA_ICS2_SCHEMA_ROOT = previous;
  }
});

test("ICS2 maritime IE3F10 V3 validates a synthetic positive and rejects root, action, and pin mutations", { skip: ics2MaritimeSchemaSkip }, async () => {
  const pin = { schemaId: "ICS2_MARITIME_IE3F10_V3_XSD", version: "V3",
    sha256: "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef" };
  const previous = process.env.BESA_ICS2_SCHEMA_ROOT;
  process.env.BESA_ICS2_SCHEMA_ROOT = resolve(process.env.BESA_ICS2_SCHEMA_ROOT);
  try {
    assert.deepEqual(await validateOfficialRegulatoryPayload(pin, ics2MaritimeF10V3,
      new Date("2026-12-12T00:00:00.000Z"), "ics2.ens.submit"),
    { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
    assert.deepEqual(await validateOfficialRegulatoryPayload(pin,
      '<WrongMessage xmlns="urn:wco:datamodel:eu:ics2:3"/>', new Date("2026-12-12T00:00:00.000Z"), "ics2.ens.submit"),
    { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_INVALID" });
    assert.equal((await validateOfficialRegulatoryPayload(pin,
      '<WrongMessage xmlns="urn:wco:datamodel:eu:ics2:3"/>', new Date(), "ics2.ens.amend")).reasonCode,
    "OFFICIAL_SCHEMA_ACTION_MISMATCH");
    assert.equal((await validateOfficialRegulatoryPayload({ ...pin, sha256: "0".repeat(64) },
      "<WrongMessage/>", new Date(), "ics2.ens.submit")).reasonCode, "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  } finally {
    if (previous === undefined) delete process.env.BESA_ICS2_SCHEMA_ROOT;
    else process.env.BESA_ICS2_SCHEMA_ROOT = previous;
  }
});

test("ICS2 V2 response schemas validate and correlate without asserting authority authenticity", { skip: ics2SchemaSkip }, async () => {
  const root = "urn:wco:datamodel:eu:ics2:2";
  const fixtures = [
    ["ICS2_IE3R01_V2", { localReferenceNumber: "SYNTH-LRN" }, `<IE3R01 xmlns="${root}"><LRN>SYNTH-LRN</LRN><MRN>26DE12345678901234</MRN><registrationDate><DateTime>2026-12-11T00:00:00Z</DateTime></registrationDate><SpecificCircumstanceIndicator>ABC</SpecificCircumstanceIndicator></IE3R01>`],
    ["ICS2_IE3N01_V2", { localReferenceNumber: "SYNTH-LRN" }, `<IE3N01 xmlns="${root}"><LRN>SYNTH-LRN</LRN><notificationDate><DateTime>2026-12-11T00:00:00Z</DateTime></notificationDate><declarant><identificationNumber>DECLARANT-1</identificationNumber></declarant><error><description>Synthetic error</description><validationCode>1</validationCode><pointer><messageElementPath>IE3F20</messageElementPath></pointer></error></IE3N01>`],
    ["ICS2_IE3N99_V2", { functionalReference: "SYNTH-FUNC" }, `<IE3N99 xmlns="${root}"><functionalReference>SYNTH-FUNC</functionalReference><notificationDate><DateTime>2026-12-11T00:00:00Z</DateTime></notificationDate><error><validationCode>1</validationCode></error></IE3N99>`],
    ["ICS2_IE3N03_V2", { masterReferenceNumber: "26DE12345678901234" }, `<IE3N03 xmlns="${root}"><MRN>26DE12345678901234</MRN><completionDate><DateTime>2026-12-11T00:00:00Z</DateTime></completionDate><responsibleMemberState><country>DE</country></responsibleMemberState></IE3N03>`],
    ["ICS2_IE3Q01_V2", { masterReferenceNumber: "26DE12345678901234" }, `<IE3Q01 xmlns="${root}"><documentIssueDate><DateTime>2026-12-11T00:00:00Z</DateTime></documentIssueDate><MRN>26DE12345678901234</MRN><responsibleMemberState><country>DE</country></responsibleMemberState><doNotLoadDetails/></IE3Q01>`],
    ["ICS2_IE3N10_V2", { masterReferenceNumber: "26DE12345678901234" }, `<IE3N10 xmlns="${root}"><MRN>26DE12345678901234</MRN><completionDate><DateTime>2026-12-11T00:00:00Z</DateTime></completionDate><declarant><identificationNumber>SYNTH-DECL</identificationNumber></declarant></IE3N10>`],
    ["ICS2_IE3R07_V2", { masterReferenceNumber: "26DE12345678901234" }, `<IE3R07 xmlns="${root}"><MRN>26DE12345678901234</MRN><completionDate><DateTime>2026-12-11T00:00:00Z</DateTime></completionDate><declarant><identificationNumber>SYNTH-DECL</identificationNumber></declarant></IE3R07>`],
    ["ICS2_IE3R08_V2", { functionalReference: "SYNTH-FUNC" }, `<IE3R08 xmlns="${root}"><functionalReference>SYNTH-FUNC</functionalReference><ENSEntity><type>DEC</type><identification>SYNTH-DECL</identification><state>01</state></ENSEntity></IE3R08>`],
  ];
  for (const [schemaId, correlation, xml] of fixtures) {
    const schema = ICS2_RESPONSE_SCHEMA_PINS[schemaId];
    const pin = { schemaId, version: schema.version, sha256: schema.sha256 };
    const result = await validateOfficialIcs2Response(pin, xml, correlation);
    assert.equal(result.valid, true, `${schemaId}: ${result.reasonCode}`);
    assert.equal(result.transportAuthenticity, "NOT_VERIFIED_HERE");
    assert.equal(result.clearance, "NOT_ESTABLISHED");
    assert.equal(result.legalCompliance, "NOT_EVALUATED");
    const changed = await validateOfficialIcs2Response(pin, xml.replace(/SYNTH-LRN|SYNTH-FUNC|26DE12345678901234/, "SUBSTITUTED"), correlation);
    assert.equal(changed.valid, false);
  }
  const hold = await validateOfficialIcs2Response({ schemaId: "ICS2_IE3Q01_V2", version: "V2",
    sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3Q01_V2.sha256 }, fixtures[4][2], fixtures[4][1]);
  assert.equal(hold.reportedHold, "DO_NOT_LOAD");
  assert.equal(hold.requiresOperatorStop, true);
  assert.equal(hold.customsDecision, "NOT_AUTHENTICATED");
  const amendment = await validateOfficialIcs2Response({ schemaId: "ICS2_IE3N10_V2", version: "V2",
    sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3N10_V2.sha256 }, fixtures[5][2], fixtures[5][1]);
  assert.equal(amendment.reportedLifecycle, "AMENDMENT_NOTIFICATION");
  assert.equal(amendment.customsDecision, "NOT_AUTHENTICATED");
  const invalidation = await validateOfficialIcs2Response({ schemaId: "ICS2_IE3R07_V2", version: "V2",
    sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3R07_V2.sha256 }, fixtures[6][2], fixtures[6][1]);
  assert.equal(invalidation.reportedLifecycle, "INVALIDATION_ACCEPTANCE_RESPONSE");
  assert.equal(invalidation.authorityAcceptance, "NOT_ESTABLISHED");
  const consultation = await validateOfficialIcs2Response({ schemaId: "ICS2_IE3R08_V2", version: "V2",
    sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3R08_V2.sha256 }, fixtures[7][2], fixtures[7][1]);
  assert.equal(consultation.resultCount, 1);
  assert.equal(consultation.authorityAcceptance, "NOT_ESTABLISHED");
});

test("ICS2 IE3N12 V3 validates the pinned XSD, v3.20 subset, correlation, and conservative DNL handling",
  { skip: ics2SchemaSkip }, async () => {
  const schema = ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3N12_V3;
  const pin = { schemaId: schema.schemaId, version: schema.version, sha256: schema.sha256 };
  const correlation = { functionalReference: "SYNTH-FUNC-N12" };
  const xml = ics2N12V320;
  const result = await validateOfficialIcs2Response(pin, xml, correlation);
  assert.equal(result.valid, true, result.reasonCode);
  assert.deepEqual(result.reportedRiskAssessmentStatusCodes, ["RFI"]);
  assert.equal(result.reportedDoNotLoad, false);
  assert.equal(result.requiresOperatorStop, false);
  assert.equal(result.dataDictionaryRuleSet, "BMF_ICS2_IE3N12_V3_20_BOUNDED_SUBSET");
  assert.equal(result.customsDecision, "NOT_AUTHENTICATED");
  assert.equal(result.authorityAcceptance, "NOT_ESTABLISHED");

  for (const vectorCase of ics2N12V320Vector.conformanceCases) {
    let casePin = pin;
    let caseXml = xml;
    let caseCorrelation = correlation;
    if (vectorCase.mutation === "pin-version-v2") casePin = { ...pin, version: "V2" };
    else if (vectorCase.mutation === "expected-reference-substitution") {
      caseCorrelation = { functionalReference: "SUBSTITUTED-FUNCTION" };
    } else if (vectorCase.mutation === "doctype-prefix") caseXml = `<!DOCTYPE IE3N12>${xml}`;
    else assert.equal(vectorCase.mutation, "none", `unknown frozen vector mutation: ${vectorCase.mutation}`);
    const vectorResult = await validateOfficialIcs2Response(casePin, caseXml, caseCorrelation);
    assert.deepEqual({ valid: vectorResult.valid, reasonCode: vectorResult.reasonCode },
      vectorCase.expected.typescript, vectorCase.caseId);
  }

  const changedCode = xml.replace("<code>RFI</code>", "<code>BAD</code>");
  assert.equal((await validateOfficialIcs2Response(pin, changedCode, correlation)).reasonCode,
    "ICS2_RESPONSE_CODELIST_INVALID");
  assert.equal((await validateOfficialIcs2Response(pin,
    xml.replace("<type>N740</type>", "<type>N74</type>"), correlation)).valid, false);
  assert.equal((await validateOfficialIcs2Response(pin,
    xml.replace("SYNTH-REF", "R".repeat(18)), correlation)).valid, false);
  assert.equal((await validateOfficialIcs2Response(pin, xml, { functionalReference: "OTHER" })).reasonCode,
    "ICS2_RESPONSE_CORRELATION_MISMATCH");
  assert.equal((await validateOfficialIcs2Response(pin, xml, correlation, new Date("2025-05-05T23:59:59Z"))).reasonCode,
    "ICS2_RESPONSE_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialIcs2Response({ ...pin, version: "V2" }, xml, correlation)).reasonCode,
    "ICS2_RESPONSE_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialIcs2Response(pin, xml.replace("<receptacle><receptacleIdentificationNumber>SYNTH-RECEPTACLE</receptacleIdentificationNumber></receptacle>", ""), correlation)).reasonCode,
    "ICS2_RESPONSE_SCHEMA_INVALID");
  assert.equal((await validateOfficialIcs2Response(pin, `<!DOCTYPE x>${xml}`, correlation)).reasonCode,
    "ICS2_RESPONSE_PAYLOAD_REJECTED");
});

test("ICS2 IE3N12 applies the explicitly pinned v3.20 dictionary cardinalities and field bounds", () => {
  const node = (name, text = "", children = []) => ({ name, text, children });
  const status = (code = "DNL", referral) => node("houseConsignmentStatus", "", [
    node("code", code), ...(referral === undefined ? [] : [node("referralRequestReference", referral)]),
  ]);
  const info = (statuses = [status()]) => node("houseConsignmentStatusInformation", "", [
    node("transportDocumentHouseLevel", "", [node("documentNumber", "H-AWB-1"), node("type", "N740")]),
    ...statuses,
  ]);
  const risk = (items = [info()]) => node("preLoadingRiskAssessmentStatus", "", [
    node("receptacle", "", [node("receptacleIdentificationNumber", "RECEPTACLE-1")]), ...items,
  ]);
  const makeRoot = (risks = [risk()]) => node("IE3N12", "", [
    node("functionalReference", "FUNCTION-1"),
    node("documentIssueDate", "", [node("DateTime", "2026-12-11T00:00:00Z")]),
    ...risks,
  ]);

  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot()).valid, true);
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([])).reasonCode,
    "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID");
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot(Array.from({ length: 1000 }, () => risk()))).reasonCode,
    "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID");
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([risk(Array.from({ length: 1000 }, () => info()))])).reasonCode,
    "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID");
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([risk([info(Array.from({ length: 10 }, () => status()))])])).reasonCode,
    "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID");

  const longReference = makeRoot();
  longReference.children[0].text = "R".repeat(36);
  assert.equal(validateIcs2Ie3n12V320Fields(longReference).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const longReceptacle = makeRoot();
  longReceptacle.children[2].children[0].children[0].text = "R".repeat(36);
  assert.equal(validateIcs2Ie3n12V320Fields(longReceptacle).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const longDocument = makeRoot();
  longDocument.children[2].children[1].children[0].children[0].text = "D".repeat(71);
  assert.equal(validateIcs2Ie3n12V320Fields(longDocument).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const shortDocumentType = makeRoot();
  shortDocumentType.children[2].children[1].children[0].children[1].text = "N74";
  assert.equal(validateIcs2Ie3n12V320Fields(shortDocumentType).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const malformedDate = makeRoot();
  malformedDate.children[1].children[0].text = "2026-13-41T25:61:61Z";
  assert.equal(validateIcs2Ie3n12V320Fields(malformedDate).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const normalizedInvalidDate = makeRoot();
  normalizedInvalidDate.children[1].children[0].text = "2026-02-31T12:00:00Z";
  assert.equal(validateIcs2Ie3n12V320Fields(normalizedInvalidDate).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([risk([info([status("BAD")])])])).reasonCode,
    "ICS2_RESPONSE_CODELIST_INVALID");
  for (const code of ["ASC", "RFI", "RFS", "AMD", "ONG", "DNL"]) {
    assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([risk([info([status(code)])])])).valid, true,
      `the pinned BMF CL768 v3.20 code ${code} must be accepted`);
  }
  assert.equal(validateIcs2Ie3n12V320Fields(makeRoot([risk([info([status("ZZZ")])])])).reasonCode,
    "ICS2_RESPONSE_CODELIST_INVALID");
  const validReferral = makeRoot([risk([info([status("RFI", "R".repeat(17))])])]);
  assert.equal(validateIcs2Ie3n12V320Fields(validReferral).valid, true);
  const longReferral = makeRoot([risk([info([status("RFI", "R".repeat(18))])])]);
  assert.equal(validateIcs2Ie3n12V320Fields(longReferral).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const emptyReferral = makeRoot([risk([info([status("RFI", " ")])])]);
  assert.equal(validateIcs2Ie3n12V320Fields(emptyReferral).reasonCode, "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const duplicateReferral = makeRoot([risk([info([node("houseConsignmentStatus", "", [
    node("code", "RFI"), node("referralRequestReference", "REF-1"),
    node("referralRequestReference", "REF-2"),
  ])])])]);
  assert.equal(validateIcs2Ie3n12V320Fields(duplicateReferral).reasonCode,
    "ICS2_RESPONSE_V3_20_FIELD_INVALID");
  const wrongLevelReferral = makeRoot([risk([node("houseConsignmentStatusInformation", "", [
    node("transportDocumentHouseLevel", "", [node("documentNumber", "H-AWB-1"), node("type", "N740")]),
    status(), node("referralRequestReference", "REF-1"),
  ])])]);
  assert.equal(validateIcs2Ie3n12V320Fields(wrongLevelReferral).reasonCode,
    "ICS2_RESPONSE_V3_20_FIELD_INVALID");
});

test("ICS2 response verifier rejects unsupported pins, uncorrelated bodies, DTD and invalid XSD", { skip: ics2SchemaSkip }, async () => {
  const pin = { schemaId: "ICS2_IE3R01_V2", version: "V2", sha256: ICS2_RESPONSE_SCHEMA_PINS.ICS2_IE3R01_V2.sha256 };
  const xml = `<IE3R01 xmlns="urn:wco:datamodel:eu:ics2:2"><LRN>SYNTH-LRN</LRN><MRN>26DE12345678901234</MRN><registrationDate><DateTime>2026-12-11T00:00:00Z</DateTime></registrationDate><SpecificCircumstanceIndicator>ABC</SpecificCircumstanceIndicator></IE3R01>`;
  assert.equal((await validateOfficialIcs2Response({ ...pin, sha256: "0".repeat(64) }, xml,
    { localReferenceNumber: "SYNTH-LRN" })).reasonCode, "ICS2_RESPONSE_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialIcs2Response(pin, xml, {})).reasonCode, "ICS2_RESPONSE_CORRELATION_REQUIRED");
  assert.equal((await validateOfficialIcs2Response(pin, `<!DOCTYPE x>${xml}`,
    { localReferenceNumber: "SYNTH-LRN" })).reasonCode, "ICS2_RESPONSE_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialIcs2Response(pin, xml.replace("<MRN>26DE12345678901234</MRN>", ""),
    { localReferenceNumber: "SYNTH-LRN" })).reasonCode, "ICS2_RESPONSE_SCHEMA_INVALID");
});

test("ICS2 official schema is pinned by the receiver and applied to the exact tenant envelope",
  { skip: ics2SchemaSkip }, async () => {
  const audience = "https://receiver.example.test/ics2";
  const principalId = "principal:ics2-sender";
  const senderReference = "sender:ics2-itsp";
  const policy = { profiles: [{ framework: "ICS2_AIR", jurisdiction: "EU" }] };
  const regulatory = { policy, submissionProfiles: { ICS2_AIR: {
    entityReference: "declarant:synthetic", destination: audience, payloadParameter: "submissionPayload",
    jurisdiction: "EU", schemaVersions: ["v1"], actionTypes: ["ics2.ens.submit"],
    payloadValidationMode: "OFFICIAL_SCHEMA",
    technicalSenderBinding: { senderReference, principalId },
    officialPayloadSchema: { schemaId: ICS2_AIR_IE3F20_SCHEMA.schemaId,
      version: ICS2_AIR_IE3F20_SCHEMA.version, sha256: ICS2_AIR_IE3F20_SCHEMA.sha256 },
  } } };
  const submission = {
    version: 2, profileId: "ICS2_AIR", schemaVersion: "v1", actionType: "ics2.ens.submit",
    payloadValidation: { kind: "schema", pin: regulatory.submissionProfiles.ICS2_AIR.officialPayloadSchema },
    entityReference: "declarant:synthetic", destination: audience, reportingPeriod: null,
    payloadDigest: hashRequest(ics2F20), authorizationReference: "authorization:synthetic-ics2",
    evidenceReferences: ["evidence:synthetic-ics2"], attributes: {
      filingPartyReference: "declarant:synthetic", technicalSenderReference: senderReference,
      shipmentReference: "shipment:synthetic", airWaybillReference: "awb:synthetic", filingStage: "PRE_LOADING",
    },
  };
  const input = { request: { action: { principalId, agentId: "agent:synthetic-ics2", tool: "ics2.ens", operation: "submit" },
    audience, parameters: { submissionPayload: ics2F20, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience), {
    valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED",
  });

  const changedButRedigested = structuredClone(input);
  changedButRedigested.request.parameters.submissionPayload = ics2F20.replace("<totalGrossMass>1", "<totalGrossMass>x");
  changedButRedigested.request.parameters.besaRegulatorySubmissionV2.payloadDigest =
    hashRequest(changedButRedigested.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedButRedigested, regulatory, audience)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");

  const otherPrincipal = structuredClone(input);
  otherPrincipal.request.action.principalId = "principal:other";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(otherPrincipal, regulatory, audience)).reasonCode,
    "REGULATORY_SUBMISSION_SENDER_NOT_ACCEPTED");

  const changedReceiverPin = structuredClone(regulatory);
  changedReceiverPin.submissionProfiles.ICS2_AIR.officialPayloadSchema.sha256 = "0".repeat(64);
  assert.equal(validateReceiverSubmissionProfilesV2(changedReceiverPin.submissionProfiles, policy), false);

  const wrongJurisdiction = structuredClone(regulatory);
  wrongJurisdiction.submissionProfiles.ICS2_AIR.jurisdiction = "US";
  assert.equal(validateReceiverSubmissionProfilesV2(wrongJurisdiction.submissionProfiles,
    { profiles: [{ framework: "ICS2_AIR", jurisdiction: "US" }] }), false);
  const wrongAction = structuredClone(regulatory);
  wrongAction.submissionProfiles.ICS2_AIR.actionTypes = ["ics2.ens.amend"];
  assert.equal(validateReceiverSubmissionProfilesV2(wrongAction.submissionProfiles, policy), false);
});

test("DAC7 Slovak national DPI XSD validates the authority's OECD1 sample and rejects mutations",
  { skip: dac7SchemaSkip }, async () => {
  const pin = { schemaId: DAC7_SK_DPI_OECD_SCHEMA.schemaId,
    version: DAC7_SK_DPI_OECD_SCHEMA.version, sha256: DAC7_SK_DPI_OECD_SCHEMA.sha256 };
  const sample = await readFile(process.env.BESA_DAC7_SAMPLE_PATH, "utf8");
  assert.deepEqual(await validateOfficialRegulatoryPayload(pin, sample,
    new Date("2023-04-13T00:00:00.000Z"), "dac7.submit"),
  { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    sample.replace("<dpi:MessageType>DPI</dpi:MessageType>", "<dpi:MessageType>NOT_DPI</dpi:MessageType>"),
    new Date(), "dac7.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    sample.replace("urn:oecd:ties:dpi:v1", "urn:wrong"), new Date(), "dac7.submit")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, sample, new Date(), "dac7.amend")).reasonCode,
    "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    `<!DOCTYPE x [<!ENTITY x "y">]>${sample}`, new Date(), "dac7.submit")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, sample,
    new Date("2023-04-12T23:59:59.999Z"), "dac7.submit")).reasonCode, "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
});

test("DAC7 DPI schema pin is limited to the receiver-owned Slovak DAC7 profile",
  { skip: dac7SchemaSkip }, async () => {
  const audience = "https://receiver.example.test/dac7-sk";
  const principalId = "principal:platform-operator";
  const schemaPin = { schemaId: DAC7_SK_DPI_OECD_SCHEMA.schemaId,
    version: DAC7_SK_DPI_OECD_SCHEMA.version, sha256: DAC7_SK_DPI_OECD_SCHEMA.sha256 };
  const policy = { profiles: [{ framework: "DAC7", jurisdiction: "SK" }] };
  const profile = { entityReference: "operator:synthetic", destination: audience,
    payloadParameter: "submissionPayload", jurisdiction: "SK", schemaVersions: ["v1"],
    actionTypes: ["dac7.submit"], officialPayloadSchema: schemaPin };
  const regulatory = { policy, submissionProfiles: { DAC7: profile } };
  assert.equal(validateReceiverSubmissionProfilesV2(regulatory.submissionProfiles, policy), true);
  const sample = await readFile(process.env.BESA_DAC7_SAMPLE_PATH, "utf8");
  const submission = { version: 2, profileId: "DAC7", schemaVersion: "v1", actionType: "dac7.submit",
    payloadValidation: { kind: "schema", pin: schemaPin },
    entityReference: profile.entityReference, destination: audience, reportingPeriod: "2023",
    payloadDigest: hashRequest(sample), authorizationReference: "authorization:synthetic-dac7",
    evidenceReferences: ["evidence:synthetic-dac7"], attributes: {
      platformOperatorReference: profile.entityReference, reportingPeriod: "2023",
      sellerDataDigest: "a".repeat(64), submissionJurisdiction: "SK",
    } };
  const input = { request: { action: { principalId, agentId: "agent:dac7", tool: "dac7", operation: "submit" },
    audience, parameters: { submissionPayload: sample, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience),
    { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" });
  const wrongJurisdiction = structuredClone(profile);
  wrongJurisdiction.jurisdiction = "EU";
  assert.equal(validateReceiverSubmissionProfilesV2({ DAC7: wrongJurisdiction },
    { profiles: [{ framework: "DAC7", jurisdiction: "EU" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ DAC7: { ...profile,
    officialPayloadSchema: { schemaId: EU_CARF_EXCHANGE_SCHEMA_V1_3.id,
      version: EU_CARF_EXCHANGE_SCHEMA_V1_3.version, sha256: EU_CARF_EXCHANGE_SCHEMA_V1_3.sha256 },
  } }, policy), false);
  const changedButRedigested = structuredClone(input);
  changedButRedigested.request.parameters.submissionPayload = sample.replace(
    "<dpi:MessageType>DPI</dpi:MessageType>", "<dpi:MessageType>NOT_DPI</dpi:MessageType>");
  changedButRedigested.request.parameters.besaRegulatorySubmissionV2.payloadDigest =
    hashRequest(changedButRedigested.request.parameters.submissionPayload);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedButRedigested, regulatory, audience)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
});

test("UPU M33 ITMATT official example mismatch is rejected and corrected synthetic payload validates",
  { skip: upuSchemaSkip }, async () => {
  const pin = { schemaId: UPU_M33_ITMATT_SCHEMA.schemaId,
    version: UPU_M33_ITMATT_SCHEMA.version, sha256: UPU_M33_ITMATT_SCHEMA.sha256 };
  const officialSample = await readFile(process.env.BESA_UPU_SAMPLE_PATH, "utf8");
  assert.match(officialSample, /<variant\s*\/>/);
  assert.equal((await validateOfficialRegulatoryPayload(pin, officialSample,
    new Date("2026-11-12T00:00:00.000Z"), "postal.itmatt.exchange")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  const synthetic = officialSample.replace(/<variant\s*\/>/, "");
  assert.deepEqual(await validateOfficialRegulatoryPayload(pin, synthetic,
    new Date(), "postal.itmatt.exchange"),
  { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    synthetic.replace("<net_weight>4.8</net_weight>", "<net_weight>not-a-number</net_weight>"), new Date(),
    "postal.itmatt.exchange")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, synthetic, new Date(),
    "postal.customs.submit")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    `<!DOCTYPE x [<!ENTITY x "y">]>${synthetic}`, new Date(), "postal.itmatt.exchange")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, synthetic,
    new Date("invalid"), "postal.itmatt.exchange")).reasonCode,
  "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
});

test("UPU ITMATT schema pin is receiver-owned by the postal profile and exact exchange action",
  { skip: upuSchemaSkip }, async () => {
  const pin = { schemaId: UPU_M33_ITMATT_SCHEMA.schemaId,
    version: UPU_M33_ITMATT_SCHEMA.version, sha256: UPU_M33_ITMATT_SCHEMA.sha256 };
  const policy = { profiles: [{ framework: "POSTAL_CUSTOMS", jurisdiction: "DE" }] };
  const profile = { entityReference: "postal-operator:synthetic", destination: "https://postal.example.test/itmatt",
    payloadParameter: "message", jurisdiction: "DE", schemaVersions: ["v1"],
    actionTypes: ["postal.itmatt.exchange"], officialPayloadSchema: pin };
  assert.equal(validateReceiverSubmissionProfilesV2({ POSTAL_CUSTOMS: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ POSTAL_CUSTOMS: { ...profile,
    actionTypes: ["postal.customs.submit"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ POSTAL_CUSTOMS: { ...profile,
    officialPayloadSchema: { ...pin, sha256: "0".repeat(64) } } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ DAC7: { ...profile,
    jurisdiction: "SK", actionTypes: ["postal.itmatt.exchange"] } }, policy), false);

  const sample = await readFile(process.env.BESA_UPU_SAMPLE_PATH, "utf8");
  const payload = sample.replace(/<variant\s*\/>/, "");
  const audience = profile.destination;
  const submission = { version: 2, profileId: "POSTAL_CUSTOMS", schemaVersion: "v1",
    actionType: "postal.itmatt.exchange", payloadValidation: { kind: "schema", pin },
    entityReference: profile.entityReference, destination: audience,
    reportingPeriod: null, payloadDigest: hashRequest(payload), authorizationReference: "authorization:synthetic-upu",
    evidenceReferences: ["evidence:synthetic-upu"], attributes: {
      postalOperatorReference: profile.entityReference, itemReference: "item:synthetic-1",
      destinationCountry: "DE", messageType: "ITMATT", declarationDigest: "a".repeat(64),
    } };
  const input = { request: { action: { principalId: "principal:postal-operator", agentId: "agent:postal",
    tool: "postal", operation: "itmatt.exchange" }, audience,
    parameters: { message: payload, besaRegulatorySubmissionV2: submission } } };
  const regulatory = { policy, submissionProfiles: { POSTAL_CUSTOMS: profile } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience),
    { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" });
  const changedButRedigested = structuredClone(input);
  changedButRedigested.request.parameters.message = payload.replace(
    "<net_weight>4.8</net_weight>", "<net_weight>invalid</net_weight>");
  changedButRedigested.request.parameters.besaRegulatorySubmissionV2.payloadDigest =
    hashRequest(changedButRedigested.request.parameters.message);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(changedButRedigested, regulatory, audience)).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
});

test("CARF schema pin is exact and bound to its receiver policy profile", () => {
  const policy = { profiles: [{ framework: "CARF_DAC8", jurisdiction: "EU" }] };
  const profile = { entityReference: "reporter:synthetic", destination: "https://receiver.example.test",
    payloadParameter: "payload", jurisdiction: "EU", schemaVersions: ["v1"], actionTypes: ["carf.report.submit"],
    officialPayloadSchema: pin, officialPayloadBindings: {
      transmittingCountry: "DE", receivingCountry: "FR", reportingPeriod: "2025-12-31",
    } };
  assert.equal(validateReceiverSubmissionProfilesV2({ CARF_DAC8: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ CARF_DAC8: { ...profile,
    officialPayloadBindings: { ...profile.officialPayloadBindings, receivingCountry: "FRA" } } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CARF_DAC8: {
    ...profile, officialPayloadBindings: undefined,
  } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CARF_DAC8: {
    ...profile, officialPayloadSchema: { ...pin, version: "1.5" },
  } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CRA: profile },
    { profiles: [{ framework: "CRA", jurisdiction: "EU" }] }), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ CARF_DAC8: profile },
    { profiles: [{ framework: "CARF_DAC8", jurisdiction: "US" }] }), false);
});

test("bundled official XSD snapshots are the exact pinned files", async () => {
  for (const [file, expected] of Object.entries(EU_CARF_EXCHANGE_SCHEMA_V1_3.files)) {
    const contents = await readFile(resolve(schemaDirectory, file));
    assert.equal(createHash("sha256").update(contents).digest("hex"), expected);
  }
  assert.equal(EU_CARF_EXCHANGE_SCHEMA_V1_3.effectiveFrom, "2026-01-01T00:00:00.000Z");
});

const ddsNamespace = "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4";
const sdNamespace = "http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4";
const commonNamespace = "http://ec.europa.eu/tracesnt/certificate/eudr/common/v4";
const syntheticGeoJson = Buffer.from('{"type":"Point","coordinates":[0,0]}').toString("base64");
const ddsRequest = `<dds:SubmitDdsRequest xmlns:dds="${ddsNamespace}" xmlns:eudrCommon="${commonNamespace}">
  <dds:operatorRole>OPERATOR</dds:operatorRole><dds:statement>
    <dds:internalReferenceNumber>SYNTHETIC-DDS-001</dds:internalReferenceNumber>
    <dds:activityType>IMPORT</dds:activityType><dds:countryOfActivity>BE</dds:countryOfActivity>
    <dds:borderCrossCountry>BE</dds:borderCrossCountry><dds:commodities>
      <dds:position>1</dds:position><dds:descriptors>
        <eudrCommon:descriptionOfGoods>Synthetic wood product</eudrCommon:descriptionOfGoods>
        <eudrCommon:goodsMeasure><eudrCommon:netWeight>200</eudrCommon:netWeight></eudrCommon:goodsMeasure>
      </dds:descriptors><dds:hsHeading>4410</dds:hsHeading><dds:speciesInfo>
        <dds:scientificName>Synthetic species</dds:scientificName></dds:speciesInfo><dds:producers>
        <dds:position>1</dds:position><dds:country>FR</dds:country><dds:name>Synthetic producer</dds:name>
        <dds:geometryGeojson>${syntheticGeoJson}</dds:geometryGeojson></dds:producers>
    </dds:commodities><dds:geoLocationConfidential>false</dds:geoLocationConfidential>
  </dds:statement></dds:SubmitDdsRequest>`;

const sdRequest = `<sd:SubmitSdRequest xmlns:sd="${sdNamespace}" xmlns:eudrCommon="${commonNamespace}">
  <sd:operatorRole>MICRO_OPERATOR</sd:operatorRole><sd:statement>
    <sd:internalReferenceNumber>SYNTHETIC-SD-001</sd:internalReferenceNumber><sd:activityType>IMPORT</sd:activityType>
    <sd:countryOfActivity>BE</sd:countryOfActivity><sd:borderCrossCountry>BE</sd:borderCrossCountry>
    <sd:commodities><sd:position>1</sd:position><sd:descriptors>
      <eudrCommon:descriptionOfGoods>Synthetic cocoa product</eudrCommon:descriptionOfGoods>
      <eudrCommon:goodsMeasure><eudrCommon:netWeight>200</eudrCommon:netWeight></eudrCommon:goodsMeasure>
    </sd:descriptors><sd:hsHeading>1801</sd:hsHeading><sd:producers><sd:producerPosition>1</sd:producerPosition>
      <sd:producerCountry>BE</sd:producerCountry><sd:producerName>Synthetic producer</sd:producerName>
      <sd:producerLocation><sd:geometryGeojson>${syntheticGeoJson}</sd:geometryGeojson></sd:producerLocation>
    </sd:producers></sd:commodities><sd:geoLocationConfidential>false</sd:geoLocationConfidential>
  </sd:statement></sd:SubmitSdRequest>`;

function eudrPin(schemaId) {
  const schema = EUDR_OPERATOR_API_V4_SCHEMAS[schemaId];
  return { schemaId, version: "V4", sha256: schema.sha256 };
}

test("official EUDR V4 DDS and SD schema snapshots validate synthetic request bodies in both environments", async () => {
  for (const id of ["EUDR_DDS_V4_ACCEPTANCE", "EUDR_DDS_V4_PRODUCTION"]) {
    assert.deepEqual(await validateOfficialRegulatoryPayload(eudrPin(id), ddsRequest, new Date(), "eudr.dds.submit"),
      { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  }
  for (const id of ["EUDR_SD_V4_ACCEPTANCE", "EUDR_SD_V4_PRODUCTION"]) {
    assert.deepEqual(await validateOfficialRegulatoryPayload(eudrPin(id), sdRequest, new Date(), "eudr.sd.submit"),
      { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  }
});

test("official EUDR V4 amendments, updates and withdrawals are action-root bound and enforce DDS grouping lifecycle", async () => {
  const uuid = "123e4567-e89b-12d3-a456-426614174000";
  const ddsPin = eudrPin("EUDR_DDS_V4_ACCEPTANCE");
  const sdPin = eudrPin("EUDR_SD_V4_ACCEPTANCE");
  const amend = ddsRequest.replaceAll("SubmitDdsRequest", "AmendDdsRequest")
    .replace("<dds:operatorRole>OPERATOR</dds:operatorRole>", `<dds:uuid>${uuid}</dds:uuid>`);
  assert.deepEqual(await validateOfficialRegulatoryPayload(ddsPin, amend, new Date(), "eudr.dds.amend"),
    { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  const groupedAmend = amend.replace("</dds:statement>",
    "<dds:groupedDeclarations><eudrCommon:groupedDeclaration>S26FRNMNBSA96Q</eudrCommon:groupedDeclaration></dds:groupedDeclarations></dds:statement>");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, groupedAmend, new Date(), "eudr.dds.amend")).reasonCode,
    "EUDR_GROUPING_NOT_ALLOWED_ON_AMEND");
  const ddsWithdraw = `<dds:WithdrawDdsRequest xmlns:dds="${ddsNamespace}" xmlns:eudrCommon="${commonNamespace}"><dds:uuid>${uuid}</dds:uuid></dds:WithdrawDdsRequest>`;
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, ddsWithdraw, new Date(), "eudr.dds.withdraw")).valid, true);
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, ddsRequest, new Date(), "eudr.dds.amend")).reasonCode,
    "OFFICIAL_SCHEMA_ACTION_MISMATCH");

  const update = sdRequest.replaceAll("SubmitSdRequest", "UpdateSdRequest")
    .replace("<sd:operatorRole>MICRO_OPERATOR</sd:operatorRole>", `<sd:sdIdentifier>${uuid}</sd:sdIdentifier>`);
  assert.equal((await validateOfficialRegulatoryPayload(sdPin, update, new Date(), "eudr.sd.update")).valid, true);
  const sdWithdraw = `<sd:WithdrawSdRequest xmlns:sd="${sdNamespace}" xmlns:eudrCommon="${commonNamespace}"><sd:sdIdentifier>${uuid}</sd:sdIdentifier></sd:WithdrawSdRequest>`;
  assert.equal((await validateOfficialRegulatoryPayload(sdPin, sdWithdraw, new Date(), "eudr.sd.withdraw")).valid, true);

  const audience = "https://receiver.example.test/eudr";
  const schema = ddsPin;
  const policy = { profiles: [{ framework: "EUDR", jurisdiction: "EU" }] };
  const receiver = { entityReference: "operator:synthetic", destination: audience, payloadParameter: "payload",
    jurisdiction: "EU", schemaVersions: ["v1"], actionTypes: ["eudr.dds.amend"], officialPayloadSchema: schema };
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: receiver }, policy), true);
  const missingSchema = structuredClone(receiver);
  delete missingSchema.officialPayloadSchema;
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: missingSchema }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: { ...receiver, actionTypes: ["eudr.sd.update"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: { ...receiver,
    actionTypes: ["eudr.dds.amend", "eudr.sd.update"] } }, policy), false);

  const regulatory = { policy: { version: 2, policyId: "regulatory:eudr-eu",
    effectiveFrom: "2026-01-01T00:00:00.000Z", expiresAt: null,
    profiles: [{ profileId: "eudr-eu", framework: "EUDR", jurisdiction: "EU",
      entityCategory: "operator-configured", controlIds: ["EUDR-2023-1115-ART4"] }], rules: [] },
    submissionProfiles: { EUDR: receiver } };
  const submission = { version: 2, profileId: "EUDR", schemaVersion: "v1", actionType: "eudr.dds.amend",
    payloadValidation: { kind: "schema", pin: schema }, entityReference: receiver.entityReference, destination: audience,
    reportingPeriod: null, payloadDigest: hashRequest(amend), authorizationReference: "authorization:eudr",
    evidenceReferences: ["evidence:eudr"], attributes: { operatorReference: receiver.entityReference,
      productClassification: "product:synthetic", dueDiligenceStatementReference: `dds:${uuid}`,
      geolocationEvidenceDigest: "a".repeat(64) } };
  const input = { request: { action: { principalId: "principal:eudr", agentId: "agent:eudr",
    tool: "eudr.dds", operation: "amend" }, audience,
    parameters: { payload: amend, besaRegulatorySubmissionV2: submission } } };
  assert.equal((await verifyTenantRegulatorySubmissionBinding(input, regulatory, audience)).valid, true);
  const mutated = structuredClone(input);
  mutated.request.parameters.payload = groupedAmend;
  mutated.request.parameters.besaRegulatorySubmissionV2.payloadDigest = hashRequest(groupedAmend);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(mutated, regulatory, audience)).reasonCode,
    "EUDR_GROUPING_NOT_ALLOWED_ON_AMEND");
});

test("official EUDR V4 synthetic response bodies validate operation, identifier and reported lifecycle", async () => {
  const uuid = "123e4567-e89b-12d3-a456-426614174000";
  const dds = `<?xml version="1.0"?><d:SubmitDdsResponse xmlns:d="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4"><d:uuid>${uuid}</d:uuid></d:SubmitDdsResponse>`;
  const submit = await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "submit", dds);
  assert.equal(submit.valid, true);
  assert.equal(submit.identifier, uuid);
  assert.equal(submit.reasonCode, "EUDR_SUBMISSION_IDENTIFIER_RETURNED");
  assert.equal(submit.authorityAcceptance, "NOT_ESTABLISHED");
  assert.equal(submit.transportAuthenticity, "NOT_VERIFIED_HERE");

  const modified = `<d:AmendDdsResponse xmlns:d="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4"><d:uuid>${uuid}</d:uuid><d:status>AVAILABLE</d:status></d:AmendDdsResponse>`;
  const status = await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_PRODUCTION"), "amend", modified, uuid);
  assert.equal(status.valid, true);
  assert.equal(status.status, "AVAILABLE");
  assert.equal(status.authorityAcceptance, "NOT_ESTABLISHED");
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "amend", modified,
    "223e4567-e89b-12d3-a456-426614174000")).reasonCode, "EUDR_RESPONSE_IDENTIFIER_MISMATCH");

  const overview = `<d:GetDdsResponse xmlns:d="http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4" xmlns:c="http://ec.europa.eu/tracesnt/certificate/eudr/common/v4"><d:ddsOverviewList><c:uuid>${uuid}</c:uuid><c:internalReferenceNumber>SYNTHETIC-01</c:internalReferenceNumber><c:status>REJECTED</c:status></d:ddsOverviewList></d:GetDdsResponse>`;
  const rejected = await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "get", overview, uuid);
  assert.equal(rejected.valid, true);
  assert.equal(rejected.reasonCode, "EUDR_DECLARATION_REJECTED");
  assert.equal(rejected.status, "REJECTED");

  const missingOverview = overview.replace(uuid, "223e4567-e89b-12d3-a456-426614174000");
  const missing = await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "get", missingOverview, uuid);
  assert.equal(missing.valid, true, "valid response syntax is distinct from finding an accepted declaration");
  assert.equal(missing.reasonCode, "EUDR_DECLARATION_NOT_FOUND");
  assert.notEqual(missing.authorityAcceptance, "ACCEPTED");

  const inactive = modified.replace("AVAILABLE", "SUSPENDED");
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "amend", inactive, uuid)).reasonCode,
    "EUDR_RESPONSE_STATUS_INACTIVE_IN_V4");

  const sd = `<s:SubmitSdResponse xmlns:s="http://ec.europa.eu/tracesnt/certificate/eudr/simplified-declaration/v4"><s:sdIdentifier>${uuid}</s:sdIdentifier></s:SubmitSdResponse>`;
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_SD_V4_ACCEPTANCE"), "submit", sd)).identifierField,
    "sdIdentifier");
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "submit", sd)).reasonCode,
    "EUDR_RESPONSE_SCHEMA_INVALID");
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "get",
    `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">${dds}</soap:Envelope>`, uuid)).valid, false);
  assert.equal((await verifyOfficialEudrResponse(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), "get", overview)).reasonCode,
    "EUDR_RESPONSE_EXPECTED_UUID_REQUIRED");
});

test("EUDR official schema validation rejects mutations, wrong service roots, full SOAP envelopes and action substitution", async () => {
  const ddsPin = eudrPin("EUDR_DDS_V4_ACCEPTANCE");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, ddsRequest.replace("<dds:position>1", "<dds:position>x"),
    new Date(), "eudr.dds.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, ddsRequest.replace(ddsNamespace, "urn:wrong"),
    new Date(), "eudr.dds.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, sdRequest, new Date(), "eudr.dds.submit")).reasonCode,
    "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin, ddsRequest, new Date(), "eudr.dds.amend")).reasonCode,
    "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin,
    `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>${ddsRequest}</soap:Body></soap:Envelope>`,
    new Date(), "eudr.dds.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(ddsPin,
    `<!DOCTYPE x [<!ENTITY x "y">]>${ddsRequest}`, new Date(), "eudr.dds.submit")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.equal((await validateOfficialRegulatoryPayload({ ...ddsPin, sha256: "f".repeat(64) }, ddsRequest,
    new Date(), "eudr.dds.submit")).reasonCode, "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
});

test("untrusted XML schemaLocation hints cannot trigger network retrieval or replace pinned schemas", async () => {
  let requests = 0;
  const server = createServer((_request, response) => {
    requests += 1;
    response.writeHead(200, { "content-type": "application/xml" }).end("<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"/>");
  });
  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  try {
    const port = server.address().port;
    const payload = ddsRequest.replace("<dds:SubmitDdsRequest ",
      `<dds:SubmitDdsRequest xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ` +
      `xsi:schemaLocation="${ddsNamespace} http://127.0.0.1:${port}/untrusted.xsd" `);
    assert.deepEqual(await validateOfficialRegulatoryPayload(eudrPin("EUDR_DDS_V4_ACCEPTANCE"), payload,
      new Date(), "eudr.dds.submit"), { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
    await new Promise((resolveTick) => setTimeout(resolveTick, 25));
    assert.equal(requests, 0);
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test("all checked-in official EUDR XSD snapshots match the recorded per-environment hashes", async () => {
  for (const [schemaId, schema] of Object.entries(EUDR_OPERATOR_API_V4_SCHEMAS)) {
    const directory = resolve(root, "examples/commercial-verifier/schemas/eudr-operator-api-v4", schema.service,
      schema.environment);
    for (let index = 1; index <= 7; index += 1) {
      const contents = await readFile(resolve(directory, `schema${index}.xsd`));
      assert.equal(createHash("sha256").update(contents).digest("hex"), schema.files[String(index)],
        `${schemaId} schema${index}`);
    }
  }
});

test("receiver schema pins permit only known EUDR snapshots and require matching EU operation actions", () => {
  const policy = { profiles: [{ framework: "EUDR", jurisdiction: "EU" }] };
  const profile = { entityReference: "operator:synthetic", destination: "https://receiver.example.test",
    payloadParameter: "payload", jurisdiction: "EU", schemaVersions: ["v1"], actionTypes: ["eudr.dds.submit"],
    officialPayloadSchema: eudrPin("EUDR_DDS_V4_ACCEPTANCE") };
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: { ...profile,
    actionTypes: ["eudr.sd.submit"] } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: { ...profile,
    officialPayloadSchema: eudrPin("EUDR_DDS_V4_PRODUCTION") } }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EUDR: { ...profile,
    officialPayloadSchema: { ...profile.officialPayloadSchema, sha256: "0".repeat(64) } } }, policy), false);
});

test("Destatis INSTAT/XML 6.2 schema pin is immutable and source-versioned", () => {
  assert.equal(INTRASTAT_DE_INSTAT_XML_SCHEMA.version, "6.2");
  assert.equal(INTRASTAT_DE_INSTAT_XML_SCHEMA.sha256, "709140613eb99f727f6503b61b275d39c61baf6002e877eccae7092a06ca75f2");
});

test("NCTS-P6 DDNTA pin is immutable, jurisdiction/action scoped, and fails closed on absent validator material", async () => {
  const expected = process.env.BESA_NCTS_P6_PYTHON && process.env.BESA_NCTS_P6_SCHEMA_ROOT
    ? "OFFICIAL_SCHEMA_VALID" : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE";
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, nctsP6Xml,
    new Date("2026-03-24T00:00:00.000Z"), "ncts.transit.submit")).reasonCode,
  expected);
  assert.equal((await validateOfficialRegulatoryPayload({ ...nctsP6Pin, sha256: "0".repeat(64) }, nctsP6Xml,
    new Date("2026-12-13T00:00:00.000Z"), "ncts.transit.submit")).reasonCode, "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, nctsP6Xml,
    new Date("2026-03-23T23:59:59.999Z"), "ncts.transit.submit")).reasonCode, "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, nctsP6Xml,
    new Date("2026-12-13T00:00:00.000Z"), "ncts.transit.amend")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6AmendPin, nctsP6AmendXml,
    new Date("2026-03-24T00:00:00.000Z"), "ncts.transit.amend")).reasonCode, expected);
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6InvalidatePin, nctsP6InvalidateXml,
    new Date("2026-03-24T00:00:00.000Z"), "ncts.transit.invalidate")).reasonCode, expected);
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6AmendPin, nctsP6AmendXml,
    new Date("2026-12-13T00:00:00.000Z"), "ncts.transit.invalidate")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");
});

test("NCTS-P6 XSD 1.1 validation and domain bindings reject adversarial mutations", async () => {
  const expected = process.env.BESA_NCTS_P6_PYTHON && process.env.BESA_NCTS_P6_SCHEMA_ROOT
    ? "OFFICIAL_SCHEMA_VALID" : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE";
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, nctsP6Xml,
    new Date("2026-12-13T00:00:00.000Z"), "ncts.transit.submit")).reasonCode, expected);
  const invalidMessage = nctsP6Xml.replace("<messageType>CC015C</messageType>", "<messageType>CC999C</messageType>");
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, invalidMessage,
    new Date("2026-12-13T00:00:00.000Z"), "ncts.transit.submit")).reasonCode,
  process.env.BESA_NCTS_P6_PYTHON && process.env.BESA_NCTS_P6_SCHEMA_ROOT
    ? "OFFICIAL_SCHEMA_PAYLOAD_INVALID" : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE");
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6Pin, `<!DOCTYPE x>${nctsP6Xml}`,
    new Date(), "ncts.transit.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");

  const receiver = { jurisdiction: "IE", entityReference: "SYNHOLDER001", actionTypes: ["ncts.transit.submit"],
    officialPayloadSchema: nctsP6Pin };
  const submission = { profileId: "NCTS_P6_IE", actionType: "ncts.transit.submit", entityReference: "SYNHOLDER001",
    payloadValidation: { kind: "schema", pin: nctsP6Pin },
    attributes: { jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      declarantReference: "SYNHOLDER001", departureOfficeReference: "IE3KMA8M", destinationOfficeReference: "IE3KMB8M",
      guaranteeReference: "SYNTHETIC-GUARANTEE-001" } };
  assert.deepEqual(validateNctsP6SubmissionBindings(nctsP6Xml, receiver, submission),
    { valid: true, reasonCode: "NCTS_P6_PAYLOAD_BINDING_VERIFIED" });
  assert.equal(validateNctsP6SubmissionBindings(nctsP6Xml.replace("SYNTHETIC-LRN-0001", "MUTATED-LRN-0001"),
    receiver, submission).reasonCode, "NCTS_P6_PAYLOAD_BINDING_MISMATCH");
  const foreignNamespaceLrn = nctsP6Xml.replace('xmlns:ncts="http://ncts.dgtaxud.ec"',
    'xmlns:ncts="http://ncts.dgtaxud.ec" xmlns:bad="urn:attacker"')
    .replace("<LRN>SYNTHETIC-LRN-0001</LRN>", "<bad:LRN>SYNTHETIC-LRN-0001</bad:LRN>");
  assert.equal(validateNctsP6SubmissionBindings(foreignNamespaceLrn, receiver, submission).valid, false);
  const malformedAttribute = nctsP6Xml.replace('PhaseID="NCTS6"', 'PhaseID=NCTS6');
  assert.equal(validateNctsP6SubmissionBindings(malformedAttribute, receiver, submission).reasonCode,
    "NCTS_P6_PAYLOAD_INVALID");
  const unknownEntity = nctsP6Xml.replace("SYNTHETIC-LRN-0001", "SYNTHETIC&attacker;LRN");
  assert.equal(validateNctsP6SubmissionBindings(unknownEntity, receiver, submission).reasonCode,
    "NCTS_P6_PAYLOAD_INVALID");
  assert.equal(validateNctsP6SubmissionBindings(nctsP6Xml, { ...receiver, jurisdiction: "EU" }, submission).valid, false);
});

test("NCTS P6 lifecycle schema and receiver bindings cannot substitute IE013 and IE014", async () => {
  const expected = process.env.BESA_NCTS_P6_SCHEMA_ROOT && process.env.BESA_NCTS_P6_PYTHON
    ? "OFFICIAL_SCHEMA_VALID" : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE";
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6AmendPin, nctsP6AmendXml, new Date(),
    "ncts.transit.amend")).reasonCode, expected);
  assert.equal((await validateOfficialRegulatoryPayload(nctsP6InvalidatePin, nctsP6InvalidateXml, new Date(),
    "ncts.transit.invalidate")).reasonCode, expected);

  const receiver = { jurisdiction: "IE", entityReference: "SYNHOLDER001",
    actionTypes: ["ncts.transit.amend", "ncts.transit.invalidate"], officialPayloadSchemas: {
      "ncts.transit.amend": nctsP6AmendPin, "ncts.transit.invalidate": nctsP6InvalidatePin,
    } };
  const amend = { profileId: "NCTS_P6_IE", actionType: "ncts.transit.amend", entityReference: "SYNHOLDER001",
    payloadValidation: { kind: "schema", pin: nctsP6AmendPin }, attributes: {
      jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      declarantReference: "SYNHOLDER001", departureOfficeReference: "IE3KMA8M",
      destinationOfficeReference: "IE3KMB8M", guaranteeReference: "SYNTHETIC-GUARANTEE-001" } };
  assert.deepEqual(validateNctsP6SubmissionBindings(nctsP6AmendXml, receiver, amend),
    { valid: true, reasonCode: "NCTS_P6_PAYLOAD_BINDING_VERIFIED" });
  const invalidate = { profileId: "NCTS_P6_IE", actionType: "ncts.transit.invalidate", entityReference: "SYNHOLDER001",
    payloadValidation: { kind: "schema", pin: nctsP6InvalidatePin }, attributes: {
      jurisdiction: "IE", declarationReference: "SYNTHETIC-LRN-0001", holderReference: "SYNHOLDER001",
      departureOfficeReference: "IE3KMA8M" } };
  assert.deepEqual(validateNctsP6SubmissionBindings(nctsP6InvalidateXml, receiver, invalidate),
    { valid: true, reasonCode: "NCTS_P6_PAYLOAD_BINDING_VERIFIED" });
  const mrnPayload = await readFile(join(root, "conformance/fixtures/ncts-p6-ie014-mrn.xml"), "utf8");
  assert.deepEqual(validateNctsP6SubmissionBindings(mrnPayload, receiver, {
    ...invalidate, attributes: { ...invalidate.attributes, declarationReference: "26IE000000000000J0" },
  }), { valid: true, reasonCode: "NCTS_P6_PAYLOAD_BINDING_VERIFIED" });
  assert.equal(validateNctsP6SubmissionBindings(mrnPayload, receiver, {
    ...invalidate, attributes: { ...invalidate.attributes, declarationReference: "26IE000000000000J1" },
  }).reasonCode, "NCTS_P6_PAYLOAD_BINDING_MISMATCH");
  assert.equal(validateNctsP6SubmissionBindings(nctsP6InvalidateXml.replace("<initiatedByCustoms>0</initiatedByCustoms>",
    "<initiatedByCustoms>1</initiatedByCustoms>"), receiver, invalidate).reasonCode,
  "NCTS_P6_INVALIDATION_ORIGIN_NOT_ALLOWED");
  assert.equal(validateNctsP6SubmissionBindings(nctsP6AmendXml, { ...receiver,
    officialPayloadSchemas: { ...receiver.officialPayloadSchemas, "ncts.transit.amend": nctsP6InvalidatePin } }, amend).valid,
  false, "receiver pin substitution must fail closed");
  assert.equal(validateNctsP6SubmissionBindings(nctsP6InvalidateXml, receiver,
    { ...invalidate, payloadValidation: { kind: "schema", pin: nctsP6AmendPin } }).valid, false);
  assert.equal(validateNctsP6SubmissionBindings(nctsP6AmendXml.replace("SYNTHETIC-LRN-0001", "MUTATED-LRN"),
    receiver, amend).reasonCode, "NCTS_P6_PAYLOAD_BINDING_MISMATCH");
});

test("ESMA EMIR Article 9 pin is immutable, date-bound, and requires operator-provisioned licensed material", async () => {
  assert.equal(EU_EMIR_ART9_INCOMING_SCHEMA.version, "1.1.0");
  assert.equal(EU_EMIR_ART9_INCOMING_SCHEMA.sha256, "cdff94d4b4de8dc5b6981190c2130622b68a77c26cda0bf813fd4c1f2fd06a7a");
  const pin = { schemaId: EU_EMIR_ART9_INCOMING_SCHEMA.schemaId,
    version: EU_EMIR_ART9_INCOMING_SCHEMA.version, sha256: EU_EMIR_ART9_INCOMING_SCHEMA.sha256 };
  assert.equal((await validateOfficialRegulatoryPayload(pin, "<Document/>", new Date("2024-04-28T23:59:59Z"),
    "emir.report.submit")).reasonCode, "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "<Document/>", new Date("2026-12-11T00:00:00Z"),
    "emir.report.correct")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload({ ...pin, sha256: "0".repeat(64) }, "<Document/>",
    new Date("2026-12-11T00:00:00Z"), "emir.report.submit")).reasonCode, "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, "<!DOCTYPE x><Document/>",
    new Date("2026-12-11T00:00:00Z"), "emir.report.submit")).reasonCode, "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
});

test("EMIR schema absence fails closed; no synthetic validation success is claimed", { skip: emirSchemaSkip }, async () => {
  const pin = { schemaId: EU_EMIR_ART9_INCOMING_SCHEMA.schemaId,
    version: EU_EMIR_ART9_INCOMING_SCHEMA.version, sha256: EU_EMIR_ART9_INCOMING_SCHEMA.sha256 };
  const result = await validateOfficialRegulatoryPayload(pin, "<Document/>", new Date("2026-12-11T00:00:00Z"),
    "emir.report.submit");
  assert.equal(result.valid, false);
  assert.equal(result.reasonCode, "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE");
});

test("EMIR operator-provisioned schema digest mismatch is rejected before compilation", async () => {
  const previous = process.env.BESA_EMIR_SCHEMA_ROOT;
  const directory = await mkdtemp(join(tmpdir(), "besa-emir-schema-test-"));
  try {
    process.env.BESA_EMIR_SCHEMA_ROOT = directory;
    await writeFile(join(directory, EU_EMIR_ART9_INCOMING_SCHEMA.entry),
      "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"/>", "utf8");
    const pin = { schemaId: EU_EMIR_ART9_INCOMING_SCHEMA.schemaId,
      version: EU_EMIR_ART9_INCOMING_SCHEMA.version, sha256: EU_EMIR_ART9_INCOMING_SCHEMA.sha256 };
    const result = await validateOfficialRegulatoryPayload(pin, "<Document/>",
      new Date("2026-12-11T00:00:00Z"), "emir.report.submit");
    assert.deepEqual(result, { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" });
  } finally {
    if (previous === undefined) delete process.env.BESA_EMIR_SCHEMA_ROOT;
    else process.env.BESA_EMIR_SCHEMA_ROOT = previous;
    await rm(directory, { recursive: true, force: true });
  }
});

test("ESMA EMIR Article 7b AAR templates are pinned and receiver-bound", { skip: emirAarSkip }, async () => {
  assert.equal(EU_EMIR_ART7B_AAR_SCHEMA.version, "2026-04");
  assert.equal(EU_EMIR_ART7B_AAR_SCHEMA.sha256, "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319");
  const sourceFiles = await provisionedAarFiles();
  const pin = { schemaId: EU_EMIR_ART7B_AAR_SCHEMA.schemaId,
    version: EU_EMIR_ART7B_AAR_SCHEMA.version, sha256: EU_EMIR_ART7B_AAR_SCHEMA.sha256 };
  const bundle = makeAarBundle(sourceFiles);
  const payload = JSON.stringify({ files: bundle });
  const accepted = await validateOfficialRegulatoryPayload(pin, payload, new Date("2026-07-31T00:00:00Z"), "emir.aar.submit");
  assert.equal(accepted.valid, true);
  assert.equal(accepted.reportingDate, "2026-07-31");
  assert.equal(accepted.reportingEntityLei, syntheticAarLei);
  assert.equal((await validateOfficialRegulatoryPayload(pin, payload, new Date("2026-02-25T23:59:59Z"),
    "emir.aar.submit")).reasonCode, "OFFICIAL_SCHEMA_NOT_EFFECTIVE");
  assert.equal((await validateOfficialRegulatoryPayload(pin, payload, new Date("2026-07-31T00:00:00Z"),
    "emir.report.submit")).reasonCode, "OFFICIAL_SCHEMA_ACTION_MISMATCH");

  const threeFilePayload = JSON.stringify({ files: Object.fromEntries(Object.entries(bundle)
    .filter(([name]) => name !== "representativeness")) });
  assert.equal((await validateOfficialRegulatoryPayload(pin, threeFilePayload,
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).valid, true);
  assert.equal((await validateEmirAarBundleV2(payload, { entityReference: makeValidLei(9),
    reportingDate: "2026-07-31", jurisdiction: "EU", representativenessRequired: true })).reasonCode,
  "EMIR_AAR_REPORTING_ENTITY_MISMATCH");
  assert.equal((await validateEmirAarBundleV2(payload, { entityReference: syntheticAarLei,
    reportingDate: "2027-01-31", jurisdiction: "EU", representativenessRequired: true })).reasonCode,
  "EMIR_AAR_REPORTING_DATE_MISMATCH");
  assert.equal((await validateEmirAarBundleV2(threeFilePayload, { entityReference: syntheticAarLei,
    reportingDate: "2026-07-31", jurisdiction: "EU", representativenessRequired: true })).reasonCode,
  "EMIR_AAR_APPLICABILITY_CONFIGURATION_MISMATCH");

  const unsupportedPin = { ...pin, sha256: "0".repeat(64) };
  assert.equal((await validateOfficialRegulatoryPayload(unsupportedPin, payload,
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "OFFICIAL_SCHEMA_PIN_UNSUPPORTED");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: { ...bundle, extra: "x" } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "EMIR_AAR_FILE_SET_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: {
    ...bundle, counterpartyInformation: bundle.counterpartyInformation.replace("Reporting Date", "Submission Date") } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "EMIR_AAR_TEMPLATE_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: {
    ...bundle, counterpartyInformation: bundle.counterpartyInformation.replace("2026-07-31", "2026-06-30") } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode,
  "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: {
    ...bundle, activitiesRiskExposures: bundle.activitiesRiskExposures.replace("1.00", "-1.00") } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "EMIR_AAR_RISK_EXPOSURE_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: {
    ...bundle, operationalConditions: bundle.operationalConditions.replace(";Y;Y;Y;Y;Y;Y;Y;Y", ";Y;Y;M;Y;Y;Y;Y;Y") } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "EMIR_AAR_OPERATIONAL_CONDITIONS_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, JSON.stringify({ files: {
    ...bundle, representativeness: bundle.representativeness.replace("0-5Y", "0-6Y") } }),
    new Date("2026-07-31T00:00:00Z"), "emir.aar.submit")).reasonCode, "EMIR_AAR_REPRESENTATIVENESS_INVALID");

  const profile = { entityReference: syntheticAarLei, destination: "https://authority.example.test/emir-aar",
    payloadParameter: "submissionPayload", jurisdiction: "EU", schemaVersions: ["v1"],
    actionTypes: ["emir.report.submit", "emir.aar.submit"],
    officialPayloadSchemas: {
      "emir.report.submit": { schemaId: EU_EMIR_ART9_INCOMING_SCHEMA.schemaId,
        version: EU_EMIR_ART9_INCOMING_SCHEMA.version, sha256: EU_EMIR_ART9_INCOMING_SCHEMA.sha256 },
      "emir.aar.submit": pin,
    }, representativenessRequired: true };
  const policy = { profiles: [{ framework: "EU_EMIR", jurisdiction: "EU" }] };
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile, representativenessRequired: undefined } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile, entityReference: "counterparty:synthetic" } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile,
    officialPayloadSchemas: { ...profile.officialPayloadSchemas, "emir.report.submit": pin } } }, policy), false);
  assert.equal(validateReceiverSubmissionProfilesV2({ EU_EMIR: { ...profile,
    actionTypes: ["emir.aar.submit"] } }, policy), false);
  const submission = { version: 2, profileId: "EU_EMIR", schemaVersion: "v1", actionType: "emir.aar.submit",
    payloadValidation: { kind: "schema", pin }, entityReference: syntheticAarLei, destination: profile.destination,
    reportingPeriod: "2026-07", payloadDigest: hashRequest(payload), authorizationReference: "auth:synthetic-aar",
    evidenceReferences: ["evidence:synthetic-aar"], attributes: {
      reportingCounterpartyReference: syntheticAarLei, reportingDate: "2026-07-31",
    } };
  const input = { request: { action: { principalId: "principal:aar", agentId: "agent:aar",
    tool: "emir.aar", operation: "submit" }, audience: profile.destination,
    parameters: { submissionPayload: payload, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input,
    { policy, submissionProfiles: { EU_EMIR: profile } }, profile.destination),
  { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" });
  const reportingDateMutation = structuredClone(input);
  reportingDateMutation.request.parameters.besaRegulatorySubmissionV2.reportingPeriod = "2027-01";
  reportingDateMutation.request.parameters.besaRegulatorySubmissionV2.attributes.reportingDate = "2027-01-31";
  assert.equal((await verifyTenantRegulatorySubmissionBinding(reportingDateMutation,
    { policy, submissionProfiles: { EU_EMIR: profile } }, profile.destination)).reasonCode,
  "EMIR_AAR_REPORTING_DATE_MISMATCH");
});

test("Destatis INSTAT/XML 6.2 validates synthetic structure and fails closed on mutation", {
  skip: intrastatSchemaSkip,
}, async () => {
  const pin = { schemaId: INTRASTAT_DE_INSTAT_XML_SCHEMA.schemaId,
    version: INTRASTAT_DE_INSTAT_XML_SCHEMA.version, sha256: INTRASTAT_DE_INSTAT_XML_SCHEMA.sha256 };
  assert.deepEqual(await validateOfficialRegulatoryPayload(pin, syntheticIntrastatXml,
    new Date("2026-12-11T00:00:00Z"), "intrastat.report.submit"),
  { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" });
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    syntheticIntrastatXml.replace("<currencyCode>EUR</currencyCode>", ""),
    new Date("2026-12-11T00:00:00Z"), "intrastat.report.submit")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_INVALID");
  assert.equal((await validateOfficialRegulatoryPayload(pin, syntheticIntrastatXml,
    new Date("2026-12-11T00:00:00Z"), "intrastat.report.correct")).reasonCode,
  "OFFICIAL_SCHEMA_ACTION_MISMATCH");
  assert.equal((await validateOfficialRegulatoryPayload(pin,
    `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///secret">]>${syntheticIntrastatXml}`,
    new Date("2026-12-11T00:00:00Z"), "intrastat.report.submit")).reasonCode,
  "OFFICIAL_SCHEMA_PAYLOAD_REJECTED");
  assert.deepEqual(validateGermanIntrastatProfile(syntheticIntrastatXml, { entityReference: "0100000000000001",
    reportingPeriod: "2026-01", flow: "A", jurisdiction: "DE" }),
  { valid: true, reasonCode: "INTRASTAT_PROFILE_VALID" });
  assert.equal(validateGermanIntrastatProfile(syntheticIntrastatXml, { entityReference: "0100000000000002",
    reportingPeriod: "2026-01", flow: "A", jurisdiction: "DE" }).reasonCode,
  "INTRASTAT_REPORT_BINDING_MISMATCH");
  assert.equal(validateGermanIntrastatProfile(syntheticIntrastatXml, { entityReference: "0100000000000001",
    reportingPeriod: "2026-02", flow: "A", jurisdiction: "DE" }).reasonCode,
  "INTRASTAT_REPORT_BINDING_MISMATCH");
  const fakeCommentedIdentity = syntheticIntrastatXml.replace("<PSIId>0100000000000001</PSIId>",
    "<!--<PSIId>0100000000000002</PSIId>--><PSIId>0100000000000001</PSIId>");
  assert.equal(validateGermanIntrastatProfile(fakeCommentedIdentity, { entityReference: "0100000000000001",
    reportingPeriod: "2026-01", flow: "A", jurisdiction: "DE" }).reasonCode,
  "INTRASTAT_PROFILE_VALID");
  assert.equal(validateGermanIntrastatProfile(syntheticIntrastatXml.replace(
    "<MSConsDestCode>FR</MSConsDestCode>", ""), { entityReference: "0100000000000001",
    reportingPeriod: "2026-01", flow: "A", jurisdiction: "DE" }).reasonCode,
  "INTRASTAT_PROFILE_INVALID");
  assert.equal(validateGermanIntrastatProfile(syntheticIntrastatXml.replace(
    "<functionCode>O</functionCode>", "<functionCode>0</functionCode>"), { entityReference: "0100000000000001",
    reportingPeriod: "2026-01", flow: "A", jurisdiction: "DE" }).reasonCode,
  "INTRASTAT_PROFILE_INVALID");
});

test("commercial verifier binds schema-valid INSTAT declarations to receiver entity and reporting intent", {
  skip: intrastatSchemaSkip,
}, async () => {
  const pin = { schemaId: INTRASTAT_DE_INSTAT_XML_SCHEMA.schemaId,
    version: INTRASTAT_DE_INSTAT_XML_SCHEMA.version, sha256: INTRASTAT_DE_INSTAT_XML_SCHEMA.sha256 };
  const policy = { profiles: [{ framework: "INTRASTAT_DE", jurisdiction: "DE" }] };
  const profile = { entityReference: "0100000000000001", destination: "https://destatis.example.test/intrastat",
    payloadParameter: "message", jurisdiction: "DE", schemaVersions: ["v1"],
    actionTypes: ["intrastat.report.submit"], officialPayloadSchema: pin };
  assert.equal(validateReceiverSubmissionProfilesV2({ INTRASTAT_DE: profile }, policy), true);
  assert.equal(validateReceiverSubmissionProfilesV2({ INTRASTAT_DE: { ...profile,
    entityReference: "reporter:synthetic" } }, policy), false);
  const submission = { version: 2, profileId: "INTRASTAT_DE", schemaVersion: "v1",
    actionType: "intrastat.report.submit", payloadValidation: { kind: "schema", pin },
    entityReference: profile.entityReference, destination: profile.destination,
    reportingPeriod: "2026-01", payloadDigest: hashRequest(syntheticIntrastatXml),
    authorizationReference: "authorization:synthetic-intrastat", evidenceReferences: ["evidence:synthetic-intrastat"],
    attributes: { reportingEntityReference: profile.entityReference, country: "DE", flow: "A",
      commodityCode: "01012100", reportingPeriod: "2026-01" } };
  const regulatory = { policy, submissionProfiles: { INTRASTAT_DE: profile } };
  const input = { request: { action: { principalId: "principal:synthetic-intrastat", agentId: "agent:synthetic",
    tool: "intrastat", operation: "report.submit" }, audience: profile.destination,
    parameters: { message: syntheticIntrastatXml, besaRegulatorySubmissionV2: submission } } };
  assert.deepEqual(await verifyTenantRegulatorySubmissionBinding(input, regulatory, profile.destination),
    { valid: true, reasonCode: "REGULATORY_SUBMISSION_BINDING_VERIFIED" });
  const substitutedEntity = structuredClone(input);
  substitutedEntity.request.parameters.message = syntheticIntrastatXml.replace(
    "<PSIId>0100000000000001</PSIId>", "<PSIId>0100000000000002</PSIId>");
  substitutedEntity.request.parameters.besaRegulatorySubmissionV2.payloadDigest =
    hashRequest(substitutedEntity.request.parameters.message);
  assert.equal((await verifyTenantRegulatorySubmissionBinding(substitutedEntity, regulatory, profile.destination)).reasonCode,
    "INTRASTAT_REPORT_BINDING_MISMATCH");
});
