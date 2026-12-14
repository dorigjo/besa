import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { tmpdir } from "node:os";
import { createProjectValidator } from "xerces-wasm";

const SCHEMA = Object.freeze({
  id: "EU_DAC8_MEMBER_STATE_EXCHANGE_CARF_1_3",
  version: "1.3",
  effectiveFrom: "2026-01-01T00:00:00.000Z",
  sha256: "a6c22af18d72dc94244cbe7941b30bb7bd0fa3976e832e774f710ec3ba47215c",
  files: Object.freeze({
    "carf.xsd": "3b9557e176c445a690de537045b67a0351b2d0f85038ad9cbccf41347991a8cb",
    "isocarftypes_v1.1.xsd": "d0344203fb94dd7cfba6fd57d2b5f0182b227c29557ed0e50537dbe31543c2b8",
    "oecdcarftypes_v5.0.xsd": "4b12554aa234b439e9c45ba7a23fa27579df82d377a2280ec28454fc7b262e3e",
  }),
});
const EUDR_FILES = Object.freeze({
  EUDR_DDS_V4_ACCEPTANCE: Object.freeze({
    "1": "657d4cdbac387d760000b280c99bba82e509c5ce8202b3c30cc58e86a11dd2dc",
    "2": "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
    "3": "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
    "4": "824e25664553b38abe888b9d95be2bc3e33d3a4221cdd84210ea1e19d6926da6",
    "5": "c570201924fd221997c92281505b8fd7f4bb6924b3e14e66610558686969088a",
    "6": "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
    "7": "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc",
  }),
  EUDR_DDS_V4_PRODUCTION: Object.freeze({
    "1": "a1236ecb2081c0b97628622905b076774b668f09c05447288a3e1142952c3486",
    "2": "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
    "3": "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
    "4": "ec8f3fe764377b5a826cd33d55b63128520af16f0e9057845e8ac54cf8129df6",
    "5": "b155c2e43e71092197501895f371c05a439a57be787c8bc2bc43a193540452b5",
    "6": "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
    "7": "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc",
  }),
  EUDR_SD_V4_ACCEPTANCE: Object.freeze({
    "1": "602f57b7e99277aaccac1f276bbc678cc759dce53f6fe8de2db7822b9d961c1a",
    "2": "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
    "3": "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
    "4": "fb6eb74fda7537dcccc31ec9cfd5490c1c4bac401d8e6d7ab957c9df5d30f010",
    "5": "6fbffcfd981c149a4823b603b39e3269589bbb54c326673ceb1f0b138efc2b02",
    "6": "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
    "7": "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc",
  }),
  EUDR_SD_V4_PRODUCTION: Object.freeze({
    "1": "022e767735f10128fab224dfefa62c7c97477bde2a2c46517ae8461951ead108",
    "2": "5162c764ccee3bbeffe929e384a380e8c5f508864f59f28f39a7ef185bba8436",
    "3": "e815e3bf2b44736c490c16af8c3bc66d90b572e3687a2551dbf124cd5e59f17d",
    "4": "b9cc1580765e7a261668f890aee593fe6a9bca37ba84b1172221ab535f540bea",
    "5": "2a77c860ef28c042952b51ae2c54128a9800856a645e102f1bd1c830a3f16b40",
    "6": "7186348230af6f1a68784f0de587c334a8c0b059c8608ee2a5434a22f0a9e851",
    "7": "181ffe4396ef21804d5df5ec86ca74f71bc03d3c99d6eadbc3ce54cebd1736fc",
  }),
});
const EUDR_SCHEMAS = Object.freeze({
  EUDR_DDS_V4_ACCEPTANCE: Object.freeze({ service: "EUDRDueDiligenceStatementServiceV4", environment: "acceptance",
    host: "acceptance.eudr.webcloud.ec.europa.eu",
    sha256: "33c74e21a0eacfe0fe442333b3f5199620a73c6ce3ae206348a57769ef33c888", files: EUDR_FILES.EUDR_DDS_V4_ACCEPTANCE }),
  EUDR_DDS_V4_PRODUCTION: Object.freeze({ service: "EUDRDueDiligenceStatementServiceV4", environment: "production",
    host: "eudr.webcloud.ec.europa.eu",
    sha256: "816af5a0e7d0d129e107059bd0d7d7b40f12a2911dad8b7a457e7b501e49704b", files: EUDR_FILES.EUDR_DDS_V4_PRODUCTION }),
  EUDR_SD_V4_ACCEPTANCE: Object.freeze({ service: "EUDRSimplifiedDeclarationServiceV4", environment: "acceptance",
    host: "acceptance.eudr.webcloud.ec.europa.eu",
    sha256: "8f30b1d2d6dbfa3ea3a64d5f9307d1ec91b9a1808f4222f00252708eb3a0a93a", files: EUDR_FILES.EUDR_SD_V4_ACCEPTANCE }),
  EUDR_SD_V4_PRODUCTION: Object.freeze({ service: "EUDRSimplifiedDeclarationServiceV4", environment: "production",
    host: "eudr.webcloud.ec.europa.eu",
    sha256: "13469ff1dae054b5240b395540eb9788adfab652c93bdb57cc6e14fe41c30231", files: EUDR_FILES.EUDR_SD_V4_PRODUCTION }),
});
const EUDR_REQUEST_OPERATIONS = Object.freeze({
  EUDRDueDiligenceStatementServiceV4: Object.freeze({
    "eudr.dds.submit": Object.freeze({ root: "SubmitDdsRequest" }),
    "eudr.dds.amend": Object.freeze({ root: "AmendDdsRequest", disallowGrouping: true }),
    "eudr.dds.withdraw": Object.freeze({ root: "WithdrawDdsRequest" }),
  }),
  EUDRSimplifiedDeclarationServiceV4: Object.freeze({
    "eudr.sd.submit": Object.freeze({ root: "SubmitSdRequest" }),
    "eudr.sd.update": Object.freeze({ root: "UpdateSdRequest" }),
    "eudr.sd.withdraw": Object.freeze({ root: "WithdrawSdRequest" }),
  }),
});
const ICS2_AIR_IE3F20 = Object.freeze({
  schemaId: "ICS2_AIR_IE3F20_XSD",
  version: "V2",
  availableFrom: "2025-05-06T00:00:00.000Z",
  sha256: "405e014cec0ba219f0be66b181c05387107be760012b707553ad2afb35957c7e",
  actionType: "ics2.ens.submit",
  namespace: "urn:wco:datamodel:eu:ics2:2",
  entry: "IE3F20.xsd",
  files: Object.freeze({
    "IE3F20.xsd": "bc1e0bd411925224b61c0ca001cd9c8059b1510c8e358b896c254b32a540a672",
    "ctypes.xsd": "9d3b685fe47089da7b33c55441dceff6d6576dc1042f46a5bb48803c8b5a68f2",
    "htypes.xsd": "ee4b2d42f701281d2411d093bc05fa7d5d3c0db3e281218a7d8a52a6b6379043",
    "stypes.xsd": "b8828a266edd10459f3e56228f665e85a38d79b2dd68a6884e410810ce6f8f91",
  }),
});
const ICS2_MARITIME_IE3F10 = Object.freeze({
  schemaId: "ICS2_MARITIME_IE3F10_V3_XSD",
  version: "V3",
  availableFrom: "2025-05-06T00:00:00.000Z",
  sha256: "76cfb0f41dfbc9cf68664dc336efb95b25de9ec69256a930173df26cccf681ef",
  actionType: "ics2.ens.submit",
  namespace: "urn:wco:datamodel:eu:ics2:3",
  entry: "IE3F10.xsd",
  directory: "V3",
  files: Object.freeze({
    "IE3F10.xsd": "d1928949e01bf9a3252a9d2ecb1b10fae29c06051fe65723cf66a8bca0518a09",
    "ctypes.xsd": "88c6dcd0ae361bec5ad9545c25b963b7ac9345b6e7ffcee3d833715ecefb20bf",
    "htypes.xsd": "8e26629680c8f548bac13a4d091a2b2ba2512a691ad693a3433c92694a440481",
    "stypes.xsd": "7b2c3996f5d48a7f8c2ba61011c63994e3784384d271390979fa6725dbd97d8a",
  }),
});
const ICS2_COMMON_FILES = Object.freeze({
  "ctypes.xsd": ICS2_AIR_IE3F20.files["ctypes.xsd"],
  "htypes.xsd": ICS2_AIR_IE3F20.files["htypes.xsd"],
  "stypes.xsd": ICS2_AIR_IE3F20.files["stypes.xsd"],
});
const ICS2_RESPONSE_SCHEMAS = Object.freeze({
  ICS2_IE3R01_V2: Object.freeze({ schemaId: "ICS2_IE3R01_V2", version: "V2", root: "IE3R01",
    outcome: "REGISTRATION_RESPONSE", entry: "IE3R01.xsd", files: Object.freeze({
      "IE3R01.xsd": "7d86e9c0b4250da7f9926443dee1a076fea84d8f7312bbfa23e2c6dacebd0ed9", ...ICS2_COMMON_FILES }),
    sha256: "3803809821572f0a7ecdcd146e5d1800c6fc5e7381d83f9734348036545fc35e" }),
  ICS2_IE3N01_V2: Object.freeze({ schemaId: "ICS2_IE3N01_V2", version: "V2", root: "IE3N01",
    outcome: "LIFECYCLE_VALIDATION_ERROR", entry: "IE3N01.xsd", files: Object.freeze({
      "IE3N01.xsd": "661bd4aaaedfd7acff71a78a875280c3d9d523c56eb8fbd9e3508ce1cf637d36", ...ICS2_COMMON_FILES }),
    sha256: "450126db1254ffc3f063686bc692041b4bda8fded268f33a14c7de5566d998c9" }),
  ICS2_IE3N99_V2: Object.freeze({ schemaId: "ICS2_IE3N99_V2", version: "V2", root: "IE3N99",
    outcome: "TECHNICAL_ERROR", entry: "IE3N99.xsd", files: Object.freeze({
      "IE3N99.xsd": "d5de2e6f402807e655d307f140cc002c345ea81c0ed655f6d7023ed068d98939", ...ICS2_COMMON_FILES }),
    sha256: "4341f9737a6ae3434f73cca0c19e9b43ee4b49f08279d441ef85914ce70b2678" }),
  ICS2_IE3N03_V2: Object.freeze({ schemaId: "ICS2_IE3N03_V2", version: "V2", root: "IE3N03",
    outcome: "ASSESSMENT_COMPLETE_NOTICE", entry: "IE3N03.xsd", files: Object.freeze({
      "IE3N03.xsd": "0f487ff751db445e1656d08d8150b253b945919d9c607d1e60c1b61f2fef64ae", ...ICS2_COMMON_FILES }),
    sha256: "245b90a3fd8030ff29b07a879d887c9f2bfd3e6e82764bf139614578893b8032" }),
  ICS2_IE3Q01_V2: Object.freeze({ schemaId: "ICS2_IE3Q01_V2", version: "V2", root: "IE3Q01",
    outcome: "DO_NOT_LOAD_REQUEST", entry: "IE3Q01.xsd", files: Object.freeze({
      "IE3Q01.xsd": "fa1f87bcc54104e93a0a45ca63a6fe0d0dfbfda2aaea396f9891239ed2765a96", ...ICS2_COMMON_FILES }),
    sha256: "e80a142a486e6d73be9f808b3b6a13371ce632ef095fba73c9569ea469ef4c0f" }),
  ICS2_IE3N10_V2: Object.freeze({ schemaId: "ICS2_IE3N10_V2", version: "V2", root: "IE3N10",
    outcome: "AMENDMENT_NOTIFICATION", entry: "IE3N10.xsd", files: Object.freeze({
      "IE3N10.xsd": "ca28a1830fa481051a81825c9ded1cac86b33718ab4c2ce1656f3f82b02d3da4", ...ICS2_COMMON_FILES }),
    sha256: "49dd59e8985c4a060049a1666954ba9c78560dbfeb6bd8f7f36a0d9776f364e4" }),
  ICS2_IE3R07_V2: Object.freeze({ schemaId: "ICS2_IE3R07_V2", version: "V2", root: "IE3R07",
    outcome: "INVALIDATION_ACCEPTANCE_RESPONSE", entry: "IE3R07.xsd", files: Object.freeze({
      "IE3R07.xsd": "9c15cbbd6af8175f899dcd7ae6b0bb3c6ea0e211ee915d25e1fa831616b4aef2", ...ICS2_COMMON_FILES }),
    sha256: "2ffb6e285e207889600175c64989d8b17d93b05a9c9d8f42b6f3154827541bd2" }),
  ICS2_IE3R08_V2: Object.freeze({ schemaId: "ICS2_IE3R08_V2", version: "V2", root: "IE3R08",
    outcome: "ENS_CONSULTATION_RESULTS", entry: "IE3R08.xsd", files: Object.freeze({
      "IE3R08.xsd": "d3c43c75c2c187a43ba2203e0a29cc96e18ee89f8424daaab5926ffd5328c283", ...ICS2_COMMON_FILES }),
    sha256: "bf92a2c1aa449c33520f7e2afb543b6e14a20ab5fd3df83dbf2a00a938a98d09" }),
  ICS2_IE3N12_V3: Object.freeze({ schemaId: "ICS2_IE3N12_V3", version: "V3", root: "IE3N12",
    outcome: "PRE_LOADING_RISK_ASSESSMENT_STATUS", entry: "IE3N12.xsd", directory: "V3",
    availableFrom: "2025-05-06T00:00:00.000Z", files: Object.freeze({
      "IE3N12.xsd": "596c180c412c4829c38da660222183d31bf4f9aab7c2b77e83833a0b66d6a962",
      "ctypes.xsd": "88c6dcd0ae361bec5ad9545c25b963b7ac9345b6e7ffcee3d833715ecefb20bf",
      "htypes.xsd": "8e26629680c8f548bac13a4d091a2b2ba2512a691ad693a3433c92694a440481",
      "stypes.xsd": "7b2c3996f5d48a7f8c2ba61011c63994e3784384d271390979fa6725dbd97d8a",
    }), sha256: "9b4d05810a700d48bf88c912033ba07cc119cab8e852c004992bd33bf8b937fe" }),
});
const ICS2_CL768_CODES_V3_20 = Object.freeze(["ASC", "RFI", "RFS", "AMD", "ONG", "DNL"]);
const DAC7_SK_DPI = Object.freeze({
  schemaId: "DAC7_SK_DPI_OECD_V1_0",
  version: "1.0",
  availableFrom: "2023-04-13T00:00:00.000Z",
  sha256: "5bff87ee8216923a75c750f54545b20b0921d677fb4833f3081a16476c5df638",
  actionType: "dac7.submit",
  namespace: "urn:oecd:ties:dpi:v1",
  entry: "DPIXML_v1.0.xsd",
  files: Object.freeze({
    "DPIXML_v1.0.xsd": "b618b5ac35b5fd52da51ee3f3249b4ca0cb97e6e8707165253cbce0b617c8e08",
    "isodpitypes_v1.0.xsd": "188cf3ec0a7ff4e482851424b50802e6260514972e4f9c7fb5875c583f745b21",
    "oecddpitypes_v1.0.xsd": "89a8915792eef3602805c302dff2c042235b6b356b07286441c096c91e1a29c0",
  }),
});
const UPU_M33_ITMATT = Object.freeze({
  schemaId: "UPU_M33_ITMATT_V1_6_STRICT",
  version: "1.6.0",
  sourceSnapshotAt: "2026-11-12T00:00:00.000Z",
  sha256: "95bf584b759c8224e8c296f83666bd2e07287917c4297fbdd674efb23614037f",
  actionType: "postal.itmatt.exchange",
  entry: "M33_ITMATT_all_in_one_strict_schema.xsd",
  files: Object.freeze({
    "M33_ITMATT_all_in_one_strict_schema.xsd": "eef9b5baf256dca4e6a99a6ac468ae7c8b4b88cd774f27ecbe59b3141838f271",
  }),
});
const INTRASTAT_DE_INSTAT_XML_6_2 = Object.freeze({
  schemaId: "INTRASTAT_DE_INSTAT_XML_6_2",
  version: "6.2",
  sourceSnapshotAt: "2026-09-17T14:55:59.000Z",
  sha256: "709140613eb99f727f6503b61b275d39c61baf6002e877eccae7092a06ca75f2",
  archiveSha256: "0d38cbe30b99bdee3ac0bc86a14d80d45993b506382d3710ced9477e6bf30679",
  actionType: "intrastat.report.submit",
  entry: "instat6.2.xsd",
  files: Object.freeze({
    "instat6.2.xsd": "77ac585bb748ba3191289a620555e51eddedf4b4e505ab10752deb6aa4a75712",
  }),
});
const EU_EMIR_ART9_INCOMING_DATTAR_1_1_0 = Object.freeze({
  schemaId: "EU_EMIR_ART9_INCOMING_DATTAR_1_1_0",
  version: "1.1.0",
  availableFrom: "2024-04-29T00:00:00.000Z",
  sha256: "cdff94d4b4de8dc5b6981190c2130622b68a77c26cda0bf813fd4c1f2fd06a7a",
  actionType: "emir.report.submit",
  entry: "auth.030.001.03_ESMAUG_DATTAR_1.1.0.xsd",
});
const EU_EMIR_ART7B_AAR_CSV_2026_04 = Object.freeze({
  schemaId: "EU_EMIR_ART7B_AAR_CSV_2026_04",
  version: "2026-04",
  availableFrom: "2026-02-26T00:00:00.000Z",
  sha256: "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319",
  templatesZipSha256: "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319",
  instructionsXlsxSha256: "f2646b94fad809d7029e75f698d01fa029499f02fea35e1df3e32a10f9031401",
  actionType: "emir.aar.submit",
  headerSha256: Object.freeze({
    counterpartyInformation: "1fe4ab00904347780d310004e516d5d7d9ba9038a66aec036ed838dc6cd987eb",
    activitiesRiskExposures: "c03d5aff365f2c6a28f00db341d79e8dcb99128cc85b18d42b90bbebe319e764",
    operationalConditions: "c3a943b8fad251c159b8d02c5a7506e96e64c8034f0838cf6de99a7c09c16d6d",
    representativeness: "1b4069dd537d7360ae6de7d13f7ede7ba247c4a454edb195ff735a16d35c1e1e",
  }),
  representativenessRows: 46,
  representativenessKeySha256: "001bfd3337970f60ee9c102ccbdd3fad8ed3ad04131a3b0340742a87e6820587",
});
const NCTS_P6_DDNTA_6_4_1_CC015C = Object.freeze({
  schemaId: "NCTS_P6_DDNTA_6_4_1_CC015C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  availableFrom: "2026-03-24T00:00:00.000Z",
  sha256: "caf829e8db2c653302f3b3f395124e7f7e72a2f5beb683f10b6355631adbe083",
  actionType: "ncts.transit.submit",
  entry: "CC015C.xsd",
  files: Object.freeze({
    "CC015C.xsd": "33e06fb1c9865fbe2d7bcbb5012638fde8af93065c65ee4e7f97e7f35daeeb29",
    "ctypes.xsd": "7ed40925984db34115be1686d3478fdff099219490da0869888cd5d503c4b7d9",
    "htypes.xsd": "1b45c5548b45b6cfeb25d5218fb625620e0330e6be5d9887aae5465eb14b3b9d",
    "doc.xsd": "b467c9d49026c116d62fda89c39a4706f36647e5d2da5cd1f26419ce7f107f12",
    "stypes.xsd": "4d3ec20a6b0c1da478064dbfa3d7341d4b86436882588c2c87f010c4d52c0fc6",
    "tcl.xsd": "e2e38ba5e8e87c69c0b96976818cf4125a3a2a0f97f60eeed37c161f43e51291",
  }),
});
const NCTS_P6_DDNTA_6_4_1_CC013C = Object.freeze({
  schemaId: "NCTS_P6_DDNTA_6_4_1_CC013C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  availableFrom: "2026-03-24T00:00:00.000Z",
  sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3",
  actionType: "ncts.transit.amend",
  entry: "CC013C.xsd",
});
const NCTS_P6_DDNTA_6_4_1_CC014C = Object.freeze({
  schemaId: "NCTS_P6_DDNTA_6_4_1_CC014C",
  version: "DDNTA-6.4.1-v1.00/XSD-60.4.16",
  availableFrom: "2026-03-24T00:00:00.000Z",
  sha256: "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3",
  actionType: "ncts.transit.invalidate",
  entry: "CC014C.xsd",
});
const NCTS_P6_SCHEMAS = Object.freeze({
  [NCTS_P6_DDNTA_6_4_1_CC013C.schemaId]: NCTS_P6_DDNTA_6_4_1_CC013C,
  [NCTS_P6_DDNTA_6_4_1_CC014C.schemaId]: NCTS_P6_DDNTA_6_4_1_CC014C,
  [NCTS_P6_DDNTA_6_4_1_CC015C.schemaId]: NCTS_P6_DDNTA_6_4_1_CC015C,
});
const MAX_XML_BYTES = 1_048_576;
const MAX_OPERATOR_SCHEMA_BYTES = 1_048_576;
const MAX_CPSC_ITEMS = 100;
const MAX_XML_NODES = 10_000;
const MAX_XML_DEPTH = 64;
const MAX_AAR_ROWS = 512;
const MAX_AAR_FIELD_CHARS = 32_768;

function parseStrictSemicolonCsv(source) {
  if (typeof source !== "string" || source.length === 0 || source.includes("\0") ||
      /\r(?!\n)/.test(source) || /[\u0001-\u0008\u000b\u000c\u000e-\u001f]/.test(source)) return undefined;
  const text = source.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  let quoteClosed = false;
  const pushField = () => {
    row.push(field);
    field = "";
    quoteClosed = false;
  };
  const pushRow = () => {
    pushField();
    if (row.some((cell) => cell.length > 0)) {
      rows.push(row);
      if (rows.length > MAX_AAR_ROWS) throw new Error("row limit");
    } else if (rows.length > 0) {
      throw new Error("blank row");
    }
    row = [];
  };
  try {
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index];
      if (quoted) {
        if (char === '"') {
          if (text[index + 1] === '"') {
            field += '"';
            index += 1;
          } else {
            quoted = false;
            quoteClosed = true;
          }
        } else field += char;
      } else if (quoteClosed) {
        if (char === ";") pushField();
        else if (char === "\n") pushRow();
        else throw new Error("characters after quoted field");
      } else if (char === '"' && field.length === 0) quoted = true;
      else if (char === '"') throw new Error("unexpected quote");
      else if (char === ";") pushField();
      else if (char === "\n") pushRow();
      else field += char;
      if (field.length > MAX_AAR_FIELD_CHARS) throw new Error("field limit");
    }
    if (quoted) return undefined;
    if (field.length > 0 || row.length > 0 || quoteClosed) pushRow();
    return rows;
  } catch {
    return undefined;
  }
}

function validLei(lei) {
  if (typeof lei !== "string" || !/^[A-Z0-9]{18}[0-9]{2}$/.test(lei)) return false;
  let remainder = 0;
  for (const char of lei.slice(0, 18)) {
    const expanded = /[A-Z]/.test(char) ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of expanded) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  for (const digit of lei.slice(18)) remainder = (remainder * 10 + Number(digit)) % 97;
  return remainder === 1;
}

function validAarDate(value) {
  return typeof value === "string" && /^\d{4}-(?:01-31|07-31)$/.test(value) &&
    Number.isFinite(Date.parse(`${value}T00:00:00Z`)) &&
    new Date(`${value}T00:00:00Z`).toISOString().slice(0, 10) === value;
}

function validateEmirAarBundle(payload) {
  let envelope;
  try { envelope = JSON.parse(payload); } catch { return { valid: false, reasonCode: "EMIR_AAR_BUNDLE_INVALID" }; }
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) ||
      Object.keys(envelope).join(",") !== "files" || !envelope.files ||
      typeof envelope.files !== "object" || Array.isArray(envelope.files)) {
    return { valid: false, reasonCode: "EMIR_AAR_BUNDLE_INVALID" };
  }
  const files = envelope.files;
  const required = ["activitiesRiskExposures", "counterpartyInformation", "operationalConditions"];
  const allowed = [...required, "representativeness"];
  const names = Object.keys(files).sort();
  if (required.some((name) => !Object.hasOwn(files, name)) ||
      names.some((name) => !allowed.includes(name)) ||
      (names.length !== required.length && names.length !== allowed.length) ||
      Object.values(files).some((value) => typeof value !== "string")) {
    return { valid: false, reasonCode: "EMIR_AAR_FILE_SET_INVALID" };
  }
  const parsed = {};
  for (const [name, csv] of Object.entries(files)) {
    const rows = parseStrictSemicolonCsv(csv);
    if (!rows || rows.length < 2 || createHash("sha256").update(JSON.stringify(rows[0])).digest("hex") !==
        EU_EMIR_ART7B_AAR_CSV_2026_04.headerSha256[name] || rows.slice(1).some((row) => row.length !== rows[0].length)) {
      return { valid: false, reasonCode: "EMIR_AAR_TEMPLATE_MISMATCH" };
    }
    parsed[name] = rows;
  }
  const information = parsed.counterpartyInformation;
  if (information.length !== 2 || !validAarDate(information[1][0]) || !validLei(information[1][1]) ||
      !information[1][2] || information[1][6] !== "Y" && information[1][6] !== "N") {
    return { valid: false, reasonCode: "EMIR_AAR_COUNTERPARTY_INFORMATION_INVALID" };
  }
  const risk = parsed.activitiesRiskExposures;
  const ccpLeis = new Set();
  for (const row of risk.slice(1)) {
    if (!validLei(row[0]) || ccpLeis.has(row[0]) || row.slice(1).some((value) => !/^\d+\.\d{2}$/.test(value))) {
      return { valid: false, reasonCode: "EMIR_AAR_RISK_EXPOSURE_INVALID" };
    }
    ccpLeis.add(row[0]);
  }
  const operational = parsed.operationalConditions;
  if (operational.length !== 2 || operational[1][0] !== information[1][1] ||
      operational[1].slice(1).some((value) => value !== "Y" && value !== "N")) {
    return { valid: false, reasonCode: "EMIR_AAR_OPERATIONAL_CONDITIONS_INVALID" };
  }
  if (parsed.representativeness) {
    const rows = parsed.representativeness;
    const keys = rows.slice(1).map((row) => row.slice(0, 3));
    const keyDigest = createHash("sha256").update(JSON.stringify(keys)).digest("hex");
    if (rows.length !== EU_EMIR_ART7B_AAR_CSV_2026_04.representativenessRows + 1 ||
        keyDigest !== EU_EMIR_ART7B_AAR_CSV_2026_04.representativenessKeySha256 ||
        rows.slice(1).some((row) => !row[3] || row.slice(4).some((value) => !/^\d+\.\d{2}$/.test(value)))) {
      return { valid: false, reasonCode: "EMIR_AAR_REPRESENTATIVENESS_INVALID" };
    }
  }
  return { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID", reportingDate: information[1][0],
    reportingEntityLei: information[1][1] };
}

function parseIntrastatDeclarations(xml) {
  const stack = [];
  const declarations = [];
  let declaration;
  let itemCount = 0;
  let cursor = 0;
  const values = new Set(["PSIId", "referencePeriod", "flowCode", "currencyCode", "functionCode",
    "CN8Code", "MSConsDestCode", "countryOfOriginCode", "partnerId"]);
  const assignText = (text) => {
    if (!declaration || !text.trim()) return;
    const leaf = stack.at(-1);
    if (!values.has(leaf)) return;
    if (text.includes("&")) throw new Error("entity references are not accepted in mapped Intrastat fields");
    const value = text.trim();
    if (!value) return;
    const path = stack.join("/");
    if (path === "INSTAT/Envelope/Declaration/PSIId") declaration.psiId = value;
    else if (path === "INSTAT/Envelope/Declaration/referencePeriod") declaration.period = value;
    else if (path === "INSTAT/Envelope/Declaration/flowCode") declaration.flow = value;
    else if (path === "INSTAT/Envelope/Declaration/currencyCode") declaration.currency = value;
    else if (path === "INSTAT/Envelope/Declaration/Function/functionCode") declaration.functionCode = value;
    else if (path === "INSTAT/Envelope/Declaration/Item/CN8/CN8Code") declaration.cn8.push(value);
    else if (path === "INSTAT/Envelope/Declaration/Item/MSConsDestCode") declaration.destinations.push(value);
    else if (path === "INSTAT/Envelope/Declaration/Item/countryOfOriginCode") declaration.origins.push(value);
    else if (path === "INSTAT/Envelope/Declaration/Item/partnerId") declaration.partners.push(value);
  };
  while (cursor < xml.length) {
    const open = xml.indexOf("<", cursor);
    if (open < 0) { assignText(xml.slice(cursor)); break; }
    assignText(xml.slice(cursor, open));
    if (xml.startsWith("<!--", open)) {
      const end = xml.indexOf("-->", open + 4);
      if (end < 0) throw new Error("unterminated XML comment");
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", open)) {
      const end = xml.indexOf("]]>", open + 9);
      if (end < 0) throw new Error("unterminated CDATA section");
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<?", open)) {
      const end = xml.indexOf("?>", open + 2);
      if (end < 0) throw new Error("unterminated processing instruction");
      cursor = end + 2;
      continue;
    }
    if (xml.startsWith("<!", open)) throw new Error("unsupported XML declaration");
    let end = open + 1;
    let quote;
    for (; end < xml.length; end += 1) {
      const character = xml[end];
      if (quote) { if (character === quote) quote = undefined; }
      else if (character === "\"" || character === "'") quote = character;
      else if (character === ">") break;
    }
    if (end >= xml.length) throw new Error("unterminated XML tag");
    let content = xml.slice(open + 1, end).trim();
    const closing = content.startsWith("/");
    if (closing) {
      const name = content.slice(1).trim();
      if (!/^[A-Za-z_][A-Za-z0-9._:-]*$/.test(name) || stack.pop() !== name) throw new Error("unbalanced XML element");
      if (name === "Declaration") {
        if (!declaration || !/^\d{16}$/.test(declaration.psiId ?? "") ||
            !/^\d{4}-(0[1-9]|1[0-2])$/.test(declaration.period ?? "") ||
            !["A", "D"].includes(declaration.flow) || declaration.functionCode !== "O" ||
            !["EUR", "2"].includes(declaration.currency) || itemCount < 1 ||
            declaration.cn8.length !== itemCount || declaration.destinations.length !== itemCount ||
            declaration.origins.length !== itemCount ||
            declaration.cn8.length !== itemCount || declaration.destinations.length !== itemCount ||
            declaration.origins.length !== itemCount ||
            declaration.cn8.some((value) => !/^\d{8}$/.test(value)) ||
            [...declaration.destinations, ...declaration.origins].some((value) => !/^[A-Z]{2}$/.test(value)) ||
            (declaration.flow === "D" && declaration.partners.length !== itemCount) ||
            (declaration.flow === "A" && declaration.partners.length !== 0)) {
          throw new Error("German INSTAT/XML extended field checks failed");
        }
        declarations.push(declaration);
        declaration = undefined;
      }
    } else {
      const selfClosing = /\/$/.test(content);
      if (selfClosing) content = content.slice(0, -1).trimEnd();
      const name = /^([A-Za-z_][A-Za-z0-9._:-]*)/.exec(content)?.[1];
      if (!name) throw new Error("invalid XML element name");
      if (name === "Declaration" && stack.join("/") === "INSTAT/Envelope") {
        if (declaration) throw new Error("nested declaration");
        declaration = { psiId: undefined, period: undefined, flow: undefined, currency: undefined,
          functionCode: undefined, cn8: [], destinations: [], origins: [], partners: [] };
        itemCount = 0;
      } else if (name === "Item" && declaration && stack.join("/") === "INSTAT/Envelope/Declaration") {
        itemCount += 1;
      }
      if (!selfClosing) {
        stack.push(name);
        if (stack.length > 64) throw new Error("XML nesting limit exceeded");
      }
    }
    cursor = end + 1;
  }
  if (stack.length !== 0 || declaration || declarations.length === 0) throw new Error("incomplete INSTAT document");
  return declarations;
}

export function validateGermanIntrastatProfile(payload, { entityReference, reportingPeriod, flow, jurisdiction }) {
  if (jurisdiction !== "DE" || !/^\d{16}$/.test(entityReference ?? "") ||
      !/^\d{4}-(0[1-9]|1[0-2])$/.test(reportingPeriod ?? "") || !["A", "D"].includes(flow)) {
    return { valid: false, reasonCode: "INTRASTAT_RECEIVER_BINDING_INVALID" };
  }
  try {
    const declarations = parseIntrastatDeclarations(payload);
    if (declarations.some((item) => item.psiId !== entityReference || item.period !== reportingPeriod || item.flow !== flow)) {
      return { valid: false, reasonCode: "INTRASTAT_REPORT_BINDING_MISMATCH" };
    }
    return { valid: true, reasonCode: "INTRASTAT_PROFILE_VALID" };
  } catch {
    return { valid: false, reasonCode: "INTRASTAT_PROFILE_INVALID" };
  }
}
const CPSC_FIELDS = Object.freeze({
  core: Object.freeze({
    versionId: 19, primaryProductId: 19, primaryProductIdType: null, identifiers: null,
    certificateType: null, name: 250, tradeBrandName: 50, description: 250, color: 50, style: 50,
    manufacturer: null, manufactureDate: null, productionStartDate: null, productionEndDate: null,
    lotNumber: 20, lotNumberAssignedBy: null, lastTestDate: null, labs: null, exemptions: null, poc: null,
  }),
  manufacturer: Object.freeze({ gln: 50, alternateId: 50, sbmId: 50, name: 100, addressLine1: 100,
    addressLine2: 100, aptNumber: 10, city: 50, stateProvince: 100, country: 50, postalCode: 10,
    phone: 20, email: 50 }),
  lab: Object.freeze({ type: null, cpscId: null, gln: 50, alternateId: 50, name: 100, addressLine1: 100,
    addressLine2: 100, aptNumber: 10, city: 50, stateProvince: 100, country: 50, postalCode: 10,
    phone: 20, email: 50, citationCodes: null, testReportId: 400, testURL: 400,
    testReportAccessKey: 400, isComponent: null, componentDescription: 250 }),
  poc: Object.freeze({ type: null, gln: 50, alternateId: 50, name: 100, addressLine1: 100,
    addressLine2: 100, aptNumber: 10, city: 50, stateProvince: 100, country: 50, postalCode: 10,
    phone: 20, email: 50 }),
});
const CPSC_IDENT_TYPES = new Set(["GTIN", "UPC", "SKU", "Model #", "Serial #", "Registered #", "Alternate ID"]);

function record(value, allowed, required = []) {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).every((key) => Object.hasOwn(allowed, key)) &&
    required.every((key) => Object.hasOwn(value, key));
}

function stringFields(value, fields, required = [], nonEmpty = []) {
  if (!record(value, fields, required)) return false;
  return nonEmpty.every((key) => typeof value[key] === "string" && value[key].trim().length > 0) &&
    Object.entries(value).every(([key, item]) => fields[key] === null ||
      (typeof item === "string" && item.length <= fields[key]));
}

function validDate(value, format) {
  if (typeof value !== "string") return false;
  const match = format === "month" ? /^(0[1-9]|1[0-2])\/(\d{4})$/.exec(value)
    : /^(0[1-9]|1[0-2])\/(0[1-9]|[12]\d|3[01])\/(\d{4})$/.exec(value);
  if (!match) return false;
  const date = format === "month" ? new Date(Number(match[2]), Number(match[1]), 0)
    : new Date(Number(match[3]), Number(match[1]) - 1, Number(match[2]));
  return format === "month" || (date.getFullYear() === Number(match[3]) &&
    date.getMonth() === Number(match[1]) - 1 && date.getDate() === Number(match[2]));
}

function validCpscDirectiveParty(value) {
  if (value === undefined) return true;
  if (!record(value, { isNew: null, gln: 50, alternateId: 50 })) return false;
  if (value.isNew !== undefined && !["Y", "N", ""].includes(value.isNew)) return false;
  return value.isNew !== "Y" || Boolean(value.gln?.trim() || value.alternateId?.trim());
}

function validCpscLab(lab) {
  return stringFields(lab, CPSC_FIELDS.lab, ["type", "citationCodes"]) &&
    ["ITL", "LAB"].includes(lab.type) && Array.isArray(lab.citationCodes) &&
    lab.citationCodes.length >= 1 && lab.citationCodes.length <= 50 &&
    lab.citationCodes.every((code) => typeof code === "string" && code.length >= 1 && code.length <= 50) &&
    (lab.type !== "ITL" || /^\d{4}$/.test(lab.cpscId ?? "")) &&
    (lab.type !== "LAB" || Boolean(lab.gln?.trim() || lab.alternateId?.trim())) &&
    (lab.isComponent === undefined || [true, false, "true", "false", "Yes", "No", "YES", "NO"].includes(lab.isComponent)) &&
    (![true, "true", "Yes", "YES"].includes(lab.isComponent) ||
      (typeof lab.componentDescription === "string" && lab.componentDescription.length <= 250));
}

function validCpscImportItem(item) {
  if (!record(item, { coreProduct: null, directives: null }, ["coreProduct", "directives"])) return false;
  const core = item.coreProduct;
  if (!stringFields(core, CPSC_FIELDS.core, ["versionId", "primaryProductId", "primaryProductIdType",
    "certificateType", "name", "manufacturer", "manufactureDate", "lastTestDate", "poc"],
      ["versionId", "primaryProductId", "primaryProductIdType", "certificateType", "name"]) ||
      !CPSC_IDENT_TYPES.has(core.primaryProductIdType) || !["GCC", "CPC"].includes(core.certificateType) ||
      !validDate(core.manufactureDate, "month") || !validDate(core.lastTestDate, "date") ||
      (core.productionStartDate !== undefined && !validDate(core.productionStartDate, "date")) ||
      (core.productionEndDate !== undefined && !validDate(core.productionEndDate, "date")) ||
      (core.lotNumber !== undefined) !== (core.lotNumberAssignedBy !== undefined) ||
      (core.lotNumberAssignedBy !== undefined && !["Manufacturer", "Seller"].includes(core.lotNumberAssignedBy))) return false;

  if (core.identifiers !== undefined && (!Array.isArray(core.identifiers) || core.identifiers.length > 50 ||
      core.identifiers.some((entry) => !record(entry, { identifier: 50, identType: null }, ["identifier", "identType"]) ||
        typeof entry.identifier !== "string" || entry.identifier.length > 50 || !CPSC_IDENT_TYPES.has(entry.identType)))) return false;
  if (!stringFields(core.manufacturer, CPSC_FIELDS.manufacturer) ||
      !(core.manufacturer.gln?.trim() || core.manufacturer.alternateId?.trim())) return false;
  if (core.labs !== undefined && (!Array.isArray(core.labs) || core.labs.length < 1 ||
      core.labs.length > 50 || core.labs.some((lab) => !validCpscLab(lab)))) return false;
  if (core.exemptions !== undefined && (!Array.isArray(core.exemptions) || core.exemptions.length > 100 ||
      core.exemptions.some((code) => typeof code !== "string" || code.length < 1 || code.length > 100))) return false;
  if ((!core.labs || core.labs.length === 0) && (!core.exemptions || core.exemptions.length === 0)) return false;
  if (!stringFields(core.poc, CPSC_FIELDS.poc, ["type"]) ||
      !["Importer", "Manufacturer", "Laboratory", "Broker", "Other"].includes(core.poc.type) ||
      (core.poc.type === "Other" && !(core.poc.gln?.trim() || core.poc.alternateId?.trim()))) return false;

  const directives = item.directives;
  if (!record(directives, { productUpdate: null, versionIdToUpdate: 19, manufacturer: null, labs: null, poc: null })) return false;
  if (directives.productUpdate !== undefined && !["Y", "N"].includes(directives.productUpdate)) return false;
  if ((directives.productUpdate === "Y") !== (directives.versionIdToUpdate !== undefined)) return false;
  if (directives.versionIdToUpdate !== undefined &&
      (typeof directives.versionIdToUpdate !== "string" || directives.versionIdToUpdate.length > 19)) return false;
  if (!validCpscDirectiveParty(directives.manufacturer) || !validCpscDirectiveParty(directives.poc)) return false;
  if (directives.manufacturer?.isNew === "Y" &&
      (!core.manufacturer.name?.trim() || !core.manufacturer.addressLine1?.trim())) return false;
  if (directives.poc?.isNew === "Y" && core.poc.type === "Other" &&
      (!core.poc.name?.trim() || !core.poc.addressLine1?.trim() || !core.poc.phone?.trim() || !core.poc.email?.trim())) return false;
  if (directives.labs !== undefined && (!Array.isArray(directives.labs) || !core.labs ||
      directives.labs.length !== core.labs.length ||
      directives.labs.some((entry) => !validCpscDirectiveParty(entry)))) return false;
  if (directives.labs?.some((entry, index) => entry?.isNew === "Y" &&
      (!core.labs[index].name?.trim() || !core.labs[index].addressLine1?.trim()))) return false;
  return true;
}

export const CPSC_EFILING_API_V4_CONTRACT = Object.freeze({
  contractId: "CPSC_EFILING_API_V4_IMPORT",
  version: "4.0",
  sha256: "327d4b2c337427e33287e7bed6fc04fcdbb347be26327c0503e54093fa81fa52",
  source: "https://www.cpsc.gov/s3fs-public/eFiling-API-Specifications_V4.pdf",
});

export function validateCpscEfilingApiV4Payload(pin, payload) {
  if (pin === null || typeof pin !== "object" || Array.isArray(pin) ||
      Object.keys(pin).sort().join(",") !== "contractId,sha256,version" ||
      pin.contractId !== CPSC_EFILING_API_V4_CONTRACT.contractId ||
      pin.version !== CPSC_EFILING_API_V4_CONTRACT.version || pin.sha256 !== CPSC_EFILING_API_V4_CONTRACT.sha256) {
    return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_UNSUPPORTED" };
  }
  if (!record(payload, { productList: null }, ["productList"]) || !Array.isArray(payload.productList) ||
      payload.productList.length < 1 || payload.productList.length > MAX_CPSC_ITEMS ||
      payload.productList.some((item) => !validCpscImportItem(item))) {
    return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_INVALID" };
  }
  return { valid: true, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_VALID" };
}

const CPSC_IMPORT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function validCpscResponseBase(value, keys) {
  return record(value, Object.fromEntries(keys.map((key) => [key, null])), keys) &&
    value.statusCode === "200" && typeof value.statusMessage === "string" && value.statusMessage.length <= 256;
}

function validCpscImportId(value) {
  return typeof value === "string" && CPSC_IMPORT_ID.test(value);
}

/** Parses the documented initial acknowledgement; it means queued, never accepted/certified. */
export function interpretCpscImportResponseV4(pin, response) {
  if (!validCpscPin(pin)) return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_UNSUPPORTED" };
  if (!validCpscResponseBase(response, ["statusCode", "statusMessage", "importId", "importStatus"]) ||
      !validCpscImportId(response.importId) ||
      !["Attempting to upload.", "Upload failed"].includes(response.importStatus)) {
    return { valid: false, reasonCode: "CPSC_IMPORT_RESPONSE_INVALID" };
  }
  return response.importStatus === "Attempting to upload."
    ? { valid: true, reasonCode: "CPSC_IMPORT_QUEUED", importId: response.importId,
      next: "POLL_STATUS", certificateAcceptance: "UNKNOWN", transportAuthenticity: "NOT_VERIFIED_HERE" }
    : { valid: true, reasonCode: "CPSC_IMPORT_FAILED", importId: response.importId,
      next: "STOP", certificateAcceptance: "NOT_ACCEPTED", transportAuthenticity: "NOT_VERIFIED_HERE" };
}

/** Status is batch progress only. A Complete state requires getImportLog before row outcomes are known. */
export function interpretCpscImportStatusV4(pin, importId, response) {
  if (!validCpscPin(pin)) return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_UNSUPPORTED" };
  if (!validCpscImportId(importId) ||
      !validCpscResponseBase(response, ["statusCode", "statusMessage", "percentComplete", "importStatus"]) ||
      typeof response.percentComplete !== "string" || !/^(?:100|[0-9]{1,2})$/.test(response.percentComplete) ||
      !["Uploading...", "Complete", "Failed"].includes(response.importStatus)) {
    return { valid: false, reasonCode: "CPSC_IMPORT_STATUS_INVALID" };
  }
  const percent = Number(response.percentComplete);
  if ((response.importStatus === "Uploading..." && percent >= 100) ||
      (response.importStatus === "Complete" && percent !== 100) ||
      (response.importStatus === "Failed" && percent > 100)) {
    return { valid: false, reasonCode: "CPSC_IMPORT_STATUS_INCONSISTENT" };
  }
  if (response.importStatus === "Failed") return { valid: true, importId,
    reasonCode: "CPSC_IMPORT_FAILED", next: "STOP", certificateAcceptance: "NOT_ACCEPTED",
    transportAuthenticity: "NOT_VERIFIED_HERE" };
  return { valid: true, importId,
    reasonCode: response.importStatus === "Complete" ? "CPSC_IMPORT_COMPLETE_LOG_REQUIRED" : "CPSC_IMPORT_PENDING",
    next: response.importStatus === "Complete" ? "FETCH_IMPORT_LOG" : "POLL_STATUS",
    certificateAcceptance: "UNKNOWN", transportAuthenticity: "NOT_VERIFIED_HERE" };
}

function cpscProductKey(product) {
  const core = product?.coreProduct;
  if (!core || typeof core !== "object" || Array.isArray(core) ||
      ![core.primaryProductId, core.primaryProductIdType, core.versionId].every((item) =>
        typeof item === "string" && item.length > 0 && item.length <= 64)) return undefined;
  return JSON.stringify([core.primaryProductIdType, core.primaryProductId, core.versionId]);
}

/** Interprets authenticated-client getImportLog content against the exact submitted certificate identities. */
export function interpretCpscImportLogV4(pin, importContext, response) {
  if (!validCpscPin(pin)) return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_UNSUPPORTED" };
  const submitted = importContext?.submission;
  const prior = importContext?.status;
  if (!validCpscImportId(importContext?.importId) || prior?.valid !== true || prior.importId !== importContext.importId ||
      prior.reasonCode !== "CPSC_IMPORT_COMPLETE_LOG_REQUIRED" || prior.next !== "FETCH_IMPORT_LOG" ||
      !validateCpscEfilingApiV4Payload(pin, submitted) ||
      !validCpscResponseBase(response, ["statusCode", "statusMessage", "productList"]) ||
      !Array.isArray(response.productList) || response.productList.length !== submitted.productList.length ||
      response.productList.some((row) => !record(row, { coreProduct: null, directives: null, validations: null },
        ["coreProduct", "directives", "validations"]) || !row.coreProduct ||
        typeof row.directives !== "object" || row.directives === null || Array.isArray(row.directives) || !row.validations ||
        !record(row.validations, { importedInd: null, errorDetectedInd: null, errors: null },
          ["importedInd", "errorDetectedInd", "errors"]) ||
        !["Y", "N"].includes(row.validations.importedInd) || !["Y", "N"].includes(row.validations.errorDetectedInd) ||
        !Array.isArray(row.validations.errors) || row.validations.errors.length > 100 ||
        row.validations.errors.some((error) => !error || typeof error !== "object" || Array.isArray(error) ||
          Object.keys(error).some((key) => !["errorCode", "errorField", "errorMessage"].includes(key)) ||
          (error.errorCode !== undefined && (typeof error.errorCode !== "string" || error.errorCode.length > 32)) ||
          (error.errorField !== undefined && (typeof error.errorField !== "string" || error.errorField.length > 256)) ||
          typeof error.errorMessage !== "string" || error.errorMessage.length < 1 || error.errorMessage.length > 1024))) {
    return { valid: false, reasonCode: "CPSC_IMPORT_LOG_INVALID" };
  }
  const expected = submitted.productList.map(cpscProductKey);
  const actual = response.productList.map(cpscProductKey);
  if (expected.some((key) => key === undefined) || actual.some((key) => key === undefined) ||
      new Set(expected).size !== expected.length || new Set(actual).size !== actual.length ||
      expected.some((key) => !actual.includes(key))) {
    return { valid: false, reasonCode: "CPSC_IMPORT_LOG_RECORD_BINDING_MISMATCH" };
  }
  const records = response.productList.map((row) => {
    const validations = row.validations;
    const hasErrors = validations.errorDetectedInd === "Y" || validations.errors.length > 0;
    const imported = validations.importedInd === "Y" && !hasErrors;
    return { certificateKey: cpscProductKey(row), outcome: imported ? "IMPORTED" : "REJECTED_OR_REVIEW_REQUIRED",
      reasonCode: imported ? "CPSC_RECORD_IMPORTED" : "CPSC_RECORD_NOT_ACCEPTED",
      errorCount: validations.errors.length };
  });
  return { valid: true, importId: importContext.importId, reasonCode: "CPSC_IMPORT_LOG_INTERPRETED",
    records, allRecordsImported: records.every((item) => item.outcome === "IMPORTED"),
    legalCompliance: "NOT_EVALUATED", productCertification: "NOT_ESTABLISHED",
    customsEntryOrRelease: "NOT_ESTABLISHED", transportAuthenticity: "NOT_VERIFIED_HERE" };
}

function validCpscPin(pin) {
  return pin !== null && typeof pin === "object" && !Array.isArray(pin) &&
    Object.keys(pin).sort().join(",") === "contractId,sha256,version" &&
    pin.contractId === CPSC_EFILING_API_V4_CONTRACT.contractId &&
    pin.version === CPSC_EFILING_API_V4_CONTRACT.version && pin.sha256 === CPSC_EFILING_API_V4_CONTRACT.sha256;
}
const SCHEMA_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../schemas");
const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const validatorPromises = new Map();
const DORA_ROI_SCHEMA = Object.freeze({ schemaId: "EBA_DORA_ROI_XBRLCSV_4_0", version: "4.0.0.0",
  sha256: "fc84e496bc46e1b679ef4c2584ea7440dfc74bdaa5f5ed86b68d82fe2700288a",
  source: "https://eba.europa.eu/risk-and-data-analysis/reporting/reporting-frameworks/reporting-framework-40",
  availableFrom: "2024-12-19T00:00:00.000Z", effectiveFrom: "2025-03-31T00:00:00.000Z",
  actionType: "dora.roi.submit" });
const DORA_PAYLOAD_PREFIX = "BESA_DORA_ROI_ZIP_V1:";
const DORA_MAX_BASE64_CHARS = 933_336;
const DORA_VALIDATION_TIMEOUT_MS = 180_000;
let doraValidationInFlight = false;

function doraUnavailable() {
  return { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" };
}

async function validateDoraRoiArchive(payload) {
  if (typeof payload !== "string" || !payload.startsWith(DORA_PAYLOAD_PREFIX)) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" };
  }
  const encoded = payload.slice(DORA_PAYLOAD_PREFIX.length);
  if (!encoded || encoded.length > DORA_MAX_BASE64_CHARS ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" };
  }
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.length > 700_000 || decoded.toString("base64") !== encoded) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" };
  }
  const python = process.env.BESA_DORA_ARELLE_PYTHON;
  const schemaRoot = process.env.BESA_DORA_SCHEMA_ROOT;
  if (typeof python !== "string" || !path.isAbsolute(python) ||
      typeof schemaRoot !== "string" || !path.isAbsolute(schemaRoot)) return doraUnavailable();
  if (doraValidationInFlight) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATOR_BUSY" };
  doraValidationInFlight = true;
  const script = path.join(PROJECT_ROOT, "scripts", "validate-dora-roi.py");
  let jobDirectory;
  try { jobDirectory = await mkdtemp(path.join(tmpdir(), "besa-dora-")); }
  catch { doraValidationInFlight = false; return doraUnavailable(); }
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  const env = { BESA_DORA_SCHEMA_ROOT: schemaRoot, BESA_DORA_JOB_DIR: jobDirectory,
    PYTHONNOUSERSITE: "1", PYTHONUTF8: "1",
    PATH: [path.dirname(python), systemRoot ? path.join(systemRoot, "System32") : ""].filter(Boolean).join(path.delimiter),
    TEMP: tmpdir(), TMP: tmpdir() };
  if (systemRoot) { env.SystemRoot = systemRoot; env.WINDIR = systemRoot; }
  return new Promise((resolve) => {
    let child;
    let settled = false;
    let output = "";
    let timedOut = false;
    let overflow = false;
    const timer = setTimeout(() => { timedOut = true; child?.kill(); }, DORA_VALIDATION_TIMEOUT_MS);
    const finish = async (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      doraValidationInFlight = false;
      try { await rm(jobDirectory, { recursive: true, force: true }); }
      catch { return resolve(doraUnavailable()); }
      resolve(result);
    };
    try {
      child = spawn(python, [script], { env, windowsHide: true, stdio: ["pipe", "pipe", "ignore"] });
      child.stdout.on("data", (chunk) => {
        output += chunk.toString("utf8");
        if (output.length > 8_192) { overflow = true; child.kill(); }
      });
      child.on("error", () => { void finish(doraUnavailable()); });
      child.on("close", async (code) => {
        if (timedOut || overflow || code === null) return void finish(doraUnavailable());
        try {
          const result = JSON.parse(output.trim());
          if (result.format !== "besa-dora-roi-validation-v1" || typeof result.valid !== "boolean" ||
              typeof result.reasonCode !== "string") return void finish(doraUnavailable());
          return void finish({ valid: code === 0 && result.valid === true,
            reasonCode: code === 0 && result.valid === true ? "OFFICIAL_SCHEMA_VALID" :
              result.valid === false && /^[A-Z0-9_]{1,80}$/.test(result.reasonCode)
                ? result.reasonCode : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE",
            ...(result.valid === true ? { schemaId: result.schemaId, schemaVersion: result.schemaVersion,
              assertionCount: result.assertionCount, satisfied: result.satisfied,
              reportingEntityReference: result.reportingEntityReference, referenceDate: result.referenceDate } : {}) });
        } catch { return void finish(doraUnavailable()); }
      });
      child.stdin.end(JSON.stringify({ version: 1, payloadBase64: encoded }));
    } catch {
      void finish(doraUnavailable());
    }
  });
}

function bundleDigest(fileDigests) {
  const material = Object.entries(fileDigests).map(([name, digest]) => `${name}\0${digest}`).join("\n");
  return createHash("sha256").update(material, "utf8").digest("hex");
}

async function getCarfValidator() {
  const key = SCHEMA.id;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const files = {};
      for (const [name, expectedDigest] of Object.entries(SCHEMA.files)) {
        const content = await readFile(path.join(SCHEMA_ROOT, "carf-dac8-2025-2263", name), "utf8");
        const digest = createHash("sha256").update(content, "utf8").digest("hex");
        if (digest !== expectedDigest) throw new Error("pinned official schema digest mismatch");
        files[name] = content;
      }
      if (bundleDigest(SCHEMA.files) !== SCHEMA.sha256) throw new Error("pinned official schema bundle mismatch");
      return createProjectValidator({ entry: "carf.xsd", files });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

async function getEudrValidator(pin, schema) {
  if (!validatorPromises.has(pin.schemaId)) {
    validatorPromises.set(pin.schemaId, (async () => {
      const directory = path.join(SCHEMA_ROOT, "eudr-operator-api-v4", schema.service, schema.environment);
      const files = {};
      for (let index = 1; index <= 7; index += 1) {
        const name = `schema${index}.xsd`;
        const content = await readFile(path.join(directory, name), "utf8");
        const expected = schema.files[String(index)];
        if (createHash("sha256").update(content, "utf8").digest("hex") !== expected) {
          throw new Error("pinned EUDR schema digest mismatch");
        }
        const location = `https://${schema.host}:443/tracesnt/ws/${schema.service}?xsd=${index}`;
        files[location] = content;
      }
      if (bundleDigest(schema.files) !== schema.sha256) throw new Error("pinned EUDR schema bundle mismatch");
      const entry = `https://${schema.host}:443/tracesnt/ws/${schema.service}?xsd=4`;
      return createProjectValidator({ entry, files });
    })().catch((error) => {
      validatorPromises.delete(pin.schemaId);
      throw error;
    }));
  }
  return validatorPromises.get(pin.schemaId);
}

async function getIcs2Validator(schema) {
  const key = schema.schemaId;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const directory = process.env.BESA_ICS2_SCHEMA_ROOT;
      if (typeof directory !== "string" || directory.length === 0 || !path.isAbsolute(directory)) {
        throw new Error("ICS2 schemas must be provisioned by the operator at an absolute path");
      }
      const files = {};
      for (const [name, expectedDigest] of Object.entries(schema.files)) {
        const content = await readFile(path.join(directory, schema.directory ?? "", name), "utf8");
        if (createHash("sha256").update(content, "utf8").digest("hex") !== expectedDigest) {
          throw new Error("ICS2 schema file digest mismatch");
        }
        files[name] = content;
      }
      if (bundleDigest(schema.files) !== schema.sha256) throw new Error("ICS2 schema bundle digest mismatch");
      return createProjectValidator({ entry: schema.entry, files });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

async function getDac7Validator(schema) {
  const key = schema.schemaId;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const directory = process.env.BESA_DAC7_SCHEMA_ROOT;
      if (typeof directory !== "string" || directory.length === 0 || !path.isAbsolute(directory)) {
        throw new Error("DAC7 DPI schema files must be provisioned by the operator at an absolute path");
      }
      const files = {};
      for (const [name, expectedDigest] of Object.entries(schema.files)) {
        const content = await readFile(path.join(directory, name), "utf8");
        if (createHash("sha256").update(content, "utf8").digest("hex") !== expectedDigest) {
          throw new Error("DAC7 DPI schema file digest mismatch");
        }
        files[name] = content;
      }
      if (bundleDigest(schema.files) !== schema.sha256) throw new Error("DAC7 DPI schema bundle digest mismatch");
      return createProjectValidator({ entry: schema.entry, files });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

async function getUpuValidator(schema) {
  const key = schema.schemaId;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const directory = process.env.BESA_UPU_SCHEMA_ROOT;
      if (typeof directory !== "string" || directory.length === 0 || !path.isAbsolute(directory)) {
        throw new Error("UPU M33 schema must be provisioned by the operator at an absolute path");
      }
      const files = {};
      for (const [name, expectedDigest] of Object.entries(schema.files)) {
        const content = await readFile(path.join(directory, name), "utf8");
        if (createHash("sha256").update(content, "utf8").digest("hex") !== expectedDigest) {
          throw new Error("UPU M33 schema file digest mismatch");
        }
        files[name] = content;
      }
      if (bundleDigest(schema.files) !== schema.sha256) throw new Error("UPU M33 schema bundle digest mismatch");
      return createProjectValidator({ entry: schema.entry, files });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

async function getIntrastatValidator(schema) {
  const key = schema.schemaId;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const directory = process.env.BESA_INTRASTAT_SCHEMA_ROOT;
      if (typeof directory !== "string" || directory.length === 0 || !path.isAbsolute(directory)) {
        throw new Error("INSTAT/XML 6.2 schema must be provisioned by the operator at an absolute path");
      }
      const files = {};
      for (const [name, expectedDigest] of Object.entries(schema.files)) {
        const bytes = await readFile(path.join(directory, name));
        if (createHash("sha256").update(bytes).digest("hex") !== expectedDigest) {
          throw new Error("INSTAT/XML 6.2 schema file digest mismatch");
        }
        files[name] = new TextDecoder("iso-8859-1").decode(bytes);
      }
      if (bundleDigest(schema.files) !== schema.sha256) throw new Error("INSTAT/XML 6.2 schema bundle digest mismatch");
      return createProjectValidator({ entry: schema.entry, files });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

const NCTS_VALIDATION_TIMEOUT_MS = 15_000;
const NCTS_MAX_VALIDATION_OUTPUT = 8_192;
let nctsValidationInFlight = false;

async function validateNctsP6Payload(schemaId, payload) {
  const python = process.env.BESA_NCTS_P6_PYTHON;
  const schemaRoot = process.env.BESA_NCTS_P6_SCHEMA_ROOT;
  if (typeof python !== "string" || !path.isAbsolute(python) ||
      typeof schemaRoot !== "string" || !path.isAbsolute(schemaRoot)) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" };
  }
  if (nctsValidationInFlight) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATOR_BUSY" };
  nctsValidationInFlight = true;
  const script = path.join(PROJECT_ROOT, "scripts", "validate-ncts-p6-xsd.py");
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  const env = { BESA_NCTS_P6_SCHEMA_ROOT: schemaRoot, PYTHONNOUSERSITE: "1", PYTHONUTF8: "1",
    PATH: [path.dirname(python), systemRoot ? path.join(systemRoot, "System32") : ""].filter(Boolean).join(path.delimiter),
    TEMP: tmpdir(), TMP: tmpdir() };
  if (systemRoot) { env.SystemRoot = systemRoot; env.WINDIR = systemRoot; }
  return new Promise((resolve) => {
    let child;
    let settled = false;
    let output = "";
    let timedOut = false;
    let overflow = false;
    const timer = setTimeout(() => { timedOut = true; child?.kill(); }, NCTS_VALIDATION_TIMEOUT_MS);
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      nctsValidationInFlight = false;
      resolve(result);
    };
    try {
      child = spawn(python, [script], { env, windowsHide: true, stdio: ["pipe", "pipe", "ignore"] });
      child.stdout.on("data", (chunk) => {
        output += chunk.toString("utf8");
        if (output.length > NCTS_MAX_VALIDATION_OUTPUT) { overflow = true; child.kill(); }
      });
      child.on("error", () => finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" }));
      child.stdin.on("error", () => finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" }));
      child.on("close", (code) => {
        if (timedOut || overflow || code === null) {
          return finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" });
        }
        try {
          const result = JSON.parse(output.trim());
          if (result.format !== "besa-ncts-p6-xsd-validation-v1" || typeof result.valid !== "boolean" ||
              typeof result.reasonCode !== "string") {
            return finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" });
          }
          finish({ valid: code === 0 && result.valid === true,
            reasonCode: code === 0 && result.valid === true ? "OFFICIAL_SCHEMA_VALID" :
              /^[A-Z0-9_]{1,80}$/.test(result.reasonCode)
                ? result.reasonCode : "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" });
        } catch { finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" }); }
      });
      child.stdin.end(JSON.stringify({ version: 1, schemaId, payloadBase64: Buffer.from(payload, "utf8").toString("base64") }));
    } catch { finish({ valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" }); }
  });
}

async function getEmirValidator(schema) {
  const key = schema.schemaId;
  if (!validatorPromises.has(key)) {
    validatorPromises.set(key, (async () => {
      const directory = process.env.BESA_EMIR_SCHEMA_ROOT;
      if (typeof directory !== "string" || directory.length === 0 || !path.isAbsolute(directory)) {
        throw new Error("EMIR schema must be separately licensed and provisioned by the operator at an absolute path");
      }
      const file = path.join(directory, schema.entry);
      const bytes = await readFile(file);
      if (bytes.length > MAX_OPERATOR_SCHEMA_BYTES ||
          createHash("sha256").update(bytes).digest("hex") !== schema.sha256) {
        throw new Error("operator-provisioned EMIR schema size or digest mismatch");
      }
      return createProjectValidator({ entry: schema.entry, files: { [schema.entry]: bytes.toString("utf8") } });
    })().catch((error) => {
      validatorPromises.delete(key);
      throw error;
    }));
  }
  return validatorPromises.get(key);
}

export function isSupportedOfficialSchemaPin(pin) {
  if (pin === null || typeof pin !== "object" || Array.isArray(pin) ||
      Object.keys(pin).sort().join(",") !== "schemaId,sha256,version") return false;
  if (pin.schemaId === DORA_ROI_SCHEMA.schemaId) {
    return pin.version === DORA_ROI_SCHEMA.version && pin.sha256 === DORA_ROI_SCHEMA.sha256;
  }
  if (pin.schemaId === SCHEMA.id) return pin.version === SCHEMA.version && pin.sha256 === SCHEMA.sha256;
  if (pin.schemaId === ICS2_AIR_IE3F20.schemaId) {
    return pin.version === ICS2_AIR_IE3F20.version && pin.sha256 === ICS2_AIR_IE3F20.sha256;
  }
  if (pin.schemaId === ICS2_MARITIME_IE3F10.schemaId) {
    return pin.version === ICS2_MARITIME_IE3F10.version && pin.sha256 === ICS2_MARITIME_IE3F10.sha256;
  }
  if (pin.schemaId === DAC7_SK_DPI.schemaId) {
    return pin.version === DAC7_SK_DPI.version && pin.sha256 === DAC7_SK_DPI.sha256;
  }
  if (pin.schemaId === UPU_M33_ITMATT.schemaId) {
    return pin.version === UPU_M33_ITMATT.version && pin.sha256 === UPU_M33_ITMATT.sha256;
  }
  if (pin.schemaId === INTRASTAT_DE_INSTAT_XML_6_2.schemaId) {
    return pin.version === INTRASTAT_DE_INSTAT_XML_6_2.version && pin.sha256 === INTRASTAT_DE_INSTAT_XML_6_2.sha256;
  }
  if (pin.schemaId === EU_EMIR_ART9_INCOMING_DATTAR_1_1_0.schemaId) {
    return pin.version === EU_EMIR_ART9_INCOMING_DATTAR_1_1_0.version && pin.sha256 === EU_EMIR_ART9_INCOMING_DATTAR_1_1_0.sha256;
  }
  if (NCTS_P6_SCHEMAS[pin.schemaId]) {
    const schema = NCTS_P6_SCHEMAS[pin.schemaId];
    return pin.version === schema.version && pin.sha256 === schema.sha256;
  }
  if (pin.schemaId === EU_EMIR_ART7B_AAR_CSV_2026_04.schemaId) {
    return pin.version === EU_EMIR_ART7B_AAR_CSV_2026_04.version && pin.sha256 === EU_EMIR_ART7B_AAR_CSV_2026_04.sha256;
  }
  const schema = EUDR_SCHEMAS[pin.schemaId];
  return schema !== undefined && pin.version === "V4" && pin.sha256 === schema.sha256;
}

export async function validateOfficialRegulatoryPayload(pin, payload, at = new Date(), actionType) {
  if (!isSupportedOfficialSchemaPin(pin)) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PIN_UNSUPPORTED" };
  const doraSchema = pin.schemaId === DORA_ROI_SCHEMA.schemaId ? DORA_ROI_SCHEMA : undefined;
  const eudrSchema = pin.schemaId.startsWith("EUDR_") ? EUDR_SCHEMAS[pin.schemaId] : undefined;
  const ics2Schema = pin.schemaId === ICS2_AIR_IE3F20.schemaId ? ICS2_AIR_IE3F20
    : pin.schemaId === ICS2_MARITIME_IE3F10.schemaId ? ICS2_MARITIME_IE3F10 : undefined;
  const dac7Schema = pin.schemaId === DAC7_SK_DPI.schemaId ? DAC7_SK_DPI : undefined;
  const upuSchema = pin.schemaId === UPU_M33_ITMATT.schemaId ? UPU_M33_ITMATT : undefined;
  const intrastatSchema = pin.schemaId === INTRASTAT_DE_INSTAT_XML_6_2.schemaId ? INTRASTAT_DE_INSTAT_XML_6_2 : undefined;
  const emirSchema = pin.schemaId === EU_EMIR_ART9_INCOMING_DATTAR_1_1_0.schemaId ? EU_EMIR_ART9_INCOMING_DATTAR_1_1_0 : undefined;
  const emirAarSchema = pin.schemaId === EU_EMIR_ART7B_AAR_CSV_2026_04.schemaId ? EU_EMIR_ART7B_AAR_CSV_2026_04 : undefined;
  const nctsSchema = NCTS_P6_SCHEMAS[pin.schemaId];
  const eudrOperation = eudrSchema ? EUDR_REQUEST_OPERATIONS[eudrSchema.service]?.[actionType] : undefined;
  if ((eudrSchema && !eudrOperation) ||
      (!eudrSchema && (ics2Schema || dac7Schema || upuSchema || intrastatSchema || emirSchema || emirAarSchema || nctsSchema) &&
        actionType !== (ics2Schema ?? dac7Schema ?? upuSchema ?? intrastatSchema ?? emirSchema ?? emirAarSchema ?? nctsSchema).actionType)) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_ACTION_MISMATCH" };
  }
  const instant = at instanceof Date ? at.getTime() : Number.NaN;
  if (!Number.isFinite(instant) ||
      (doraSchema && instant < Date.parse(doraSchema.effectiveFrom)) ||
      ((ics2Schema || dac7Schema || emirSchema || emirAarSchema || nctsSchema) &&
        instant < Date.parse((ics2Schema ?? dac7Schema ?? emirSchema ?? emirAarSchema ?? nctsSchema).availableFrom)) ||
      (!doraSchema && !eudrSchema && !ics2Schema && !dac7Schema && !upuSchema && !intrastatSchema && !emirSchema && !emirAarSchema && !nctsSchema && instant < Date.parse(SCHEMA.effectiveFrom))) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_NOT_EFFECTIVE" };
  }
  if (doraSchema) {
    if (actionType !== doraSchema.actionType) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_ACTION_MISMATCH" };
    return validateDoraRoiArchive(payload);
  }
  if (typeof payload !== "string" || Buffer.byteLength(payload, "utf8") > MAX_XML_BYTES ||
      /<!DOCTYPE/i.test(payload)) {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" };
  }
  if (emirAarSchema) return validateEmirAarBundle(payload);
  let root;
  try { root = parseBoundedXmlTree(payload); }
  catch { return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_REJECTED" }; }
  try {
    const validator = eudrSchema ? await getEudrValidator(pin, eudrSchema)
      : ics2Schema ? await getIcs2Validator(ics2Schema)
      : dac7Schema ? await getDac7Validator(dac7Schema)
        : upuSchema ? await getUpuValidator(upuSchema)
        : intrastatSchema ? await getIntrastatValidator(intrastatSchema)
      : emirSchema ? await getEmirValidator(emirSchema) : await getCarfValidator();
    if (nctsSchema) {
      if (root.name !== nctsSchema.entry.slice(0, -4) || parseNctsPhaseId(payload) !== "NCTS6") {
        return { valid: false, reasonCode: "NCTS_P6_MESSAGE_IDENTITY_MISMATCH" };
      }
      return validateNctsP6Payload(nctsSchema.schemaId, payload);
    }
    const result = await validator.validate(payload);
    if (!result.valid) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_PAYLOAD_INVALID" };
    if (eudrSchema) {
      if (root.name !== eudrOperation.root) return { valid: false, reasonCode: "OFFICIAL_SCHEMA_ACTION_MISMATCH" };
      if (eudrOperation.disallowGrouping) {
        const statement = root.children.find((child) => child.name === "statement");
        if (statement?.children.some((child) => child.name === "groupedDeclarations")) {
          return { valid: false, reasonCode: "EUDR_GROUPING_NOT_ALLOWED_ON_AMEND" };
        }
      }
    }
    return { valid: true, reasonCode: "OFFICIAL_SCHEMA_VALID" };
  } catch {
    return { valid: false, reasonCode: "OFFICIAL_SCHEMA_VALIDATION_UNAVAILABLE" };
  }
}

export async function validateReceiverSubmissionPayloadV2(validation, payload, actionType, at, receiverProfile, submission) {
  if (!validation || typeof validation !== "object" || Array.isArray(validation)) {
    return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_VALIDATION_KIND_UNSUPPORTED" };
  }
  if (validation.kind === "schema") {
    const result = await validateOfficialRegulatoryPayload(validation.pin, payload, at, actionType);
    if (!result.valid || validation.pin.schemaId !== EU_EMIR_ART7B_AAR_CSV_2026_04.schemaId) return result;
    return validateEmirAarBundleV2(payload, { entityReference: receiverProfile?.entityReference,
      reportingDate: submission?.attributes?.reportingDate,
      jurisdiction: receiverProfile?.jurisdiction,
      representativenessRequired: receiverProfile?.representativenessRequired });
  }
  if (validation.kind === "contract") {
    if (actionType !== "cpsc.certificate.submit") {
      return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_CONTRACT_ACTION_MISMATCH" };
    }
    return validateCpscEfilingApiV4Payload(validation.pin, payload);
  }
  return { valid: false, reasonCode: "OFFICIAL_PAYLOAD_VALIDATION_KIND_UNSUPPORTED" };
}

/** Validate a receiver-pinned ICS2 V2 response/notification body and correlate it to local filing identifiers. */
export async function validateOfficialIcs2Response(pin, payload, correlation, at = new Date()) {
  if (pin === null || typeof pin !== "object" || Array.isArray(pin) ||
      Object.keys(pin).sort().join(",") !== "schemaId,sha256,version") {
    return { valid: false, reasonCode: "ICS2_RESPONSE_SCHEMA_PIN_UNSUPPORTED" };
  }
  const schema = ICS2_RESPONSE_SCHEMAS[pin.schemaId];
  if (!schema || pin.version !== schema.version || pin.sha256 !== schema.sha256) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_SCHEMA_PIN_UNSUPPORTED" };
  }
  const validationInstant = at instanceof Date ? at.getTime() : Number.NaN;
  if (!Number.isFinite(validationInstant) ||
      (schema.availableFrom && validationInstant < Date.parse(schema.availableFrom))) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_SCHEMA_NOT_EFFECTIVE" };
  }
  if (!correlation || typeof correlation !== "object" || Array.isArray(correlation) ||
      Object.keys(correlation).some((key) => !["localReferenceNumber", "masterReferenceNumber", "functionalReference"].includes(key)) ||
      Object.values(correlation).some((value) => typeof value !== "string" || value.length < 1 || value.length > 35)) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_INVALID" };
  }
  const required = schema.root === "IE3R01" ? ["localReferenceNumber"]
      : schema.root === "IE3N99" || schema.root === "IE3R08" || schema.root === "IE3N12" ? ["functionalReference"]
      : schema.root === "IE3N03" || schema.root === "IE3Q01" ? ["masterReferenceNumber"] :
        ["localReferenceNumber", "masterReferenceNumber"].filter((key) => key in correlation);
  if (required.length === 0 || required.some((key) => !(key in correlation))) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_REQUIRED" };
  }
  if (typeof payload !== "string" || Buffer.byteLength(payload, "utf8") > MAX_XML_BYTES || /<!DOCTYPE/i.test(payload)) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_PAYLOAD_REJECTED" };
  }
  let root;
  try { root = parseBoundedXmlTree(payload); }
  catch { return { valid: false, reasonCode: "ICS2_RESPONSE_INTERPRETATION_INVALID" }; }
  let validator;
  try {
    validator = await getIcs2Validator(schema);
  } catch {
    return { valid: false, reasonCode: "ICS2_RESPONSE_SCHEMA_UNAVAILABLE" };
  }
  let schemaResult;
  try {
    schemaResult = await validator.validate(payload);
  } catch {
    return { valid: false, reasonCode: "ICS2_RESPONSE_VALIDATION_UNAVAILABLE" };
  }
  if (!schemaResult.valid) return { valid: false, reasonCode: "ICS2_RESPONSE_SCHEMA_INVALID" };
  if (root.name !== schema.root) return { valid: false, reasonCode: "ICS2_RESPONSE_MESSAGE_MISMATCH" };
  if (schema.root === "IE3N12") {
    const domainValidation = validateIcs2Ie3n12V320Fields(root);
    if (!domainValidation.valid) return domainValidation;
  }

  const result = { valid: true, reasonCode: "ICS2_RESPONSE_SCHEMA_AND_CORRELATION_VALID", messageType: schema.root,
    outcome: schema.outcome, transportAuthenticity: "NOT_VERIFIED_HERE", senderIdentity: "NOT_VERIFIED_HERE",
    customsDecision: "NOT_AUTHENTICATED", authorityAcceptance: "NOT_ESTABLISHED", clearance: "NOT_ESTABLISHED",
    legalCompliance: "NOT_EVALUATED" };
  if (schema.root === "IE3R01") {
    const localReferenceNumber = childText(root, "LRN");
    const masterReferenceNumber = childText(root, "MRN");
    if (localReferenceNumber !== correlation.localReferenceNumber) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
    }
    return { ...result, localReferenceNumber, masterReferenceNumber,
      registration: "MRN_REPORTED_BY_IE3R01", clearance: "NOT_ESTABLISHED" };
  }
  if (schema.root === "IE3N01") {
    const local = root.children.find((child) => child.name === "LRN")?.text.trim();
    const master = root.children.find((child) => child.name === "MRN")?.text.trim();
    if ((!local && !master) || (correlation.localReferenceNumber && local !== correlation.localReferenceNumber) ||
        (correlation.masterReferenceNumber && master !== correlation.masterReferenceNumber)) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
    }
    return { ...result, localReferenceNumber: local ?? null, masterReferenceNumber: master ?? null,
      errorCount: root.children.filter((child) => child.name === "error").length };
  }
  if (schema.root === "IE3N99") {
    if (childText(root, "functionalReference") !== correlation.functionalReference) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
    }
    return { ...result, functionalReference: correlation.functionalReference,
      errorCount: root.children.filter((child) => child.name === "error").length };
  }
  if (schema.root === "IE3N12") {
    const functionalReference = childText(root, "functionalReference");
    if (functionalReference !== correlation.functionalReference) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
    }
    const reportedRiskAssessmentStatusCodes = root.children
      .filter((child) => child.name === "preLoadingRiskAssessmentStatus")
      .flatMap((status) => status.children.filter((child) => child.name === "houseConsignmentStatusInformation"))
      .flatMap((information) => information.children.filter((child) => child.name === "houseConsignmentStatus"))
      .map((status) => childText(status, "code"));
    if (reportedRiskAssessmentStatusCodes.some((code) => !ICS2_CL768_CODES_V3_20.includes(code))) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CODELIST_INVALID" };
    }
    const reportedDoNotLoad = reportedRiskAssessmentStatusCodes.includes("DNL");
    return { ...result, functionalReference, reportedRiskAssessmentStatusCodes,
      reportedDoNotLoad, requiresOperatorStop: reportedDoNotLoad,
      statusCodeList: "BMF_ICS2_CFSS_CL768_V3_20",
      dataDictionaryRuleSet: "BMF_ICS2_IE3N12_V3_20_BOUNDED_SUBSET",
      customsDecision: "NOT_AUTHENTICATED" };
  }
  if (schema.root === "IE3R08") {
    const functionalReference = childText(root, "functionalReference");
    if (functionalReference !== correlation.functionalReference) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
    }
    return { ...result, functionalReference, resultCount: root.children.filter((child) => child.name === "ENSEntity").length,
      authorityAcceptance: "NOT_ESTABLISHED" };
  }
  const masterReferenceNumber = childText(root, "MRN");
  if (masterReferenceNumber !== correlation.masterReferenceNumber) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_CORRELATION_MISMATCH" };
  }
  if (schema.root === "IE3Q01") {
    return { ...result, masterReferenceNumber, reportedHold: "DO_NOT_LOAD", requiresOperatorStop: true };
  }
  if (schema.root === "IE3N10") {
    return { ...result, masterReferenceNumber, reportedLifecycle: "AMENDMENT_NOTIFICATION" };
  }
  if (schema.root === "IE3R07") {
    return { ...result, masterReferenceNumber, reportedLifecycle: "INVALIDATION_ACCEPTANCE_RESPONSE" };
  }
  return { ...result, masterReferenceNumber, reportedNotice: "ASSESSMENT_COMPLETE" };
}

export function validateIcs2Ie3n12V320Fields(root) {
  const children = (parent, name) => parent.children.filter((child) => child.name === name);
  const exactlyOne = (parent, name) => children(parent, name).length === 1;
  const boundedField = (parent, name, maximum, minimum = 1) => {
    const values = children(parent, name);
    const rawValue = values[0]?.text;
    const value = typeof rawValue === "string" ? rawValue.trim() : undefined;
    return values.length === 1 && value !== undefined &&
      value.length >= minimum && value.length <= maximum;
  };

  if (!exactlyOne(root, "functionalReference") || !boundedField(root, "functionalReference", 35) ||
      !exactlyOne(root, "documentIssueDate")) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
  }
  const issueDateValues = children(children(root, "documentIssueDate")[0], "DateTime");
  const issueDate = issueDateValues[0]?.text.trim();
  const parsedIssueDate = Date.parse(issueDate);
  const normalizedIssueDate = Number.isFinite(parsedIssueDate)
    ? new Date(parsedIssueDate).toISOString().replace(".000Z", "Z") : "";
  if (issueDateValues.length !== 1 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(issueDate) ||
      normalizedIssueDate !== issueDate) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
  }

  const riskStatuses = children(root, "preLoadingRiskAssessmentStatus");
  if (riskStatuses.length < 1 || riskStatuses.length > 999) {
    return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID" };
  }
  for (const riskStatus of riskStatuses) {
    const receptacles = children(riskStatus, "receptacle");
    if (receptacles.length !== 1 || !boundedField(receptacles[0], "receptacleIdentificationNumber", 35)) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
    }
    const information = children(riskStatus, "houseConsignmentStatusInformation");
    if (information.length > 999) {
      return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID" };
    }
    for (const item of information) {
      const documents = children(item, "transportDocumentHouseLevel");
      const statuses = children(item, "houseConsignmentStatus");
      if (documents.length !== 1 || statuses.length < 1 || statuses.length > 9) {
        return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_CARDINALITY_INVALID" };
      }
      if (!boundedField(documents[0], "documentNumber", 70) ||
          !boundedField(documents[0], "type", 4, 4)) {
        return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
      }
      for (const status of statuses) {
        const codes = children(status, "code");
        if (codes.length !== 1 || !ICS2_CL768_CODES_V3_20.includes(codes[0].text.trim())) {
          return { valid: false, reasonCode: "ICS2_RESPONSE_CODELIST_INVALID" };
        }
        const referrals = children(status, "referralRequestReference");
        if (referrals.length > 1 || referrals.some((reference) => {
          const value = typeof reference.text === "string" ? reference.text.trim() : "";
          return value.length < 1 || value.length > 17;
        })) {
          return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
        }
      }
      if (children(item, "referralRequestReference").length > 0) {
        return { valid: false, reasonCode: "ICS2_RESPONSE_V3_20_FIELD_INVALID" };
      }
    }
  }
  return { valid: true, reasonCode: "ICS2_RESPONSE_V3_20_RULES_VALID" };
}

const EUDR_RESPONSE_OPERATIONS = Object.freeze({
  "EUDRDueDiligenceStatementServiceV4": Object.freeze({
    submit: { root: "SubmitDdsResponse", id: "uuid" },
    amend: { root: "AmendDdsResponse", id: "uuid", status: true },
    withdraw: { root: "WithdrawDdsResponse", id: "uuid", status: true },
    get: { roots: ["GetDdsResponse", "GetDdsByInternalReferenceResponse"], overview: "ddsOverviewList" },
  }),
  "EUDRSimplifiedDeclarationServiceV4": Object.freeze({
    submit: { root: "SubmitSdResponse", id: "sdIdentifier" },
    update: { root: "UpdateSdResponse", id: "uuid", status: true },
    withdraw: { root: "WithdrawSdResponse", id: "uuid", status: true },
    get: { roots: ["GetSdResponse", "GetSdByInternalReferenceResponse"], overview: "sdOverviewList" },
  }),
});

function parseBoundedXmlTree(xml) {
  const document = { name: "#document", namespaceURI: "", namespaceBindings: new Map([[
    "xml", "http://www.w3.org/XML/1998/namespace",
  ]]), text: "", children: [] };
  const stack = [document];
  let cursor = 0;
  let nodes = 0;
  while (cursor < xml.length) {
    const open = xml.indexOf("<", cursor);
    const text = open < 0 ? xml.slice(cursor) : xml.slice(cursor, open);
    if (text) stack.at(-1).text += text.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (entity) => {
      const named = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": "\"", "&apos;": "'" };
      if (Object.hasOwn(named, entity)) return named[entity];
      const hex = entity.startsWith("&#x");
      const point = Number.parseInt(entity.slice(hex ? 3 : 2, -1), hex ? 16 : 10);
      if (!Number.isInteger(point) || point < 1 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) {
        throw new Error("invalid XML character reference");
      }
      return String.fromCodePoint(point);
    }).replace(/&/g, (match, offset, source) => {
      if (/^(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/.test(source.slice(offset + 1))) return match;
      throw new Error("invalid XML entity reference");
    });
    if (open < 0) break;
    if (xml.startsWith("<!--", open)) {
      const end = xml.indexOf("-->", open + 4);
      if (end < 0) throw new Error("invalid XML comment");
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", open)) {
      const end = xml.indexOf("]]>", open + 9);
      if (end < 0) throw new Error("invalid CDATA section");
      stack.at(-1).text += xml.slice(open + 9, end);
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<?", open)) {
      const end = xml.indexOf("?>", open + 2);
      if (end < 0) throw new Error("invalid XML processing instruction");
      cursor = end + 2;
      continue;
    }
    if (xml.startsWith("<!", open)) throw new Error("unsupported XML declaration");
    let end = open + 1;
    let quote;
    for (; end < xml.length; end += 1) {
      const character = xml[end];
      if (quote) { if (character === quote) quote = undefined; }
      else if (character === "\"" || character === "'") quote = character;
      else if (character === ">") break;
    }
    if (end >= xml.length) throw new Error("unterminated XML tag");
    let token = xml.slice(open + 1, end).trim();
    if (token.startsWith("/")) {
      const close = /^\/([A-Za-z_][A-Za-z0-9._:-]*)\s*$/.exec(token);
      if (!close || stack.length < 2 || stack.at(-1).qname !== close[1]) throw new Error("unbalanced XML element");
      stack.pop();
    } else {
      const selfClosing = token.endsWith("/");
      if (selfClosing) token = token.slice(0, -1).trimEnd();
      const name = /^([A-Za-z_][A-Za-z0-9._:-]*)/.exec(token)?.[1];
      if (!name || (name.match(/:/g) ?? []).length > 1) throw new Error("invalid XML element");
      const attributes = new Map();
      let rest = token.slice(name.length);
      while (rest.trim()) {
        const attribute = /^\s+([A-Za-z_][A-Za-z0-9._:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(rest);
        if (!attribute || (attribute[1].match(/:/g) ?? []).length > 1 || attributes.has(attribute[1])) {
          throw new Error("invalid XML attribute");
        }
        attributes.set(attribute[1], attribute[2] ?? attribute[3]);
        rest = rest.slice(attribute[0].length);
      }
      const namespaceBindings = new Map(stack.at(-1).namespaceBindings);
      for (const [attribute, value] of attributes) {
        if (attribute === "xmlns") namespaceBindings.set("", value);
        else if (attribute.startsWith("xmlns:")) {
          const prefix = attribute.slice(6);
          if (!prefix || prefix === "xmlns" || !value) throw new Error("invalid namespace declaration");
          namespaceBindings.set(prefix, value);
        }
      }
      const [prefix = "", localName] = name.includes(":") ? name.split(":") : ["", name];
      if (prefix && !namespaceBindings.has(prefix)) throw new Error("undeclared XML prefix");
      const node = { qname: name, name: localName, namespaceURI: namespaceBindings.get(prefix) ?? "",
        namespaceBindings, text: "", children: [] };
      stack.at(-1).children.push(node);
      if (++nodes > MAX_XML_NODES) throw new Error("XML node limit exceeded");
      if (!selfClosing) {
        if (stack.length > MAX_XML_DEPTH) throw new Error("XML depth limit exceeded");
        stack.push(node);
      }
    }
    cursor = end + 1;
  }
  if (stack.length !== 1 || document.children.length !== 1 || document.text.trim() !== "") {
    throw new Error("invalid XML document");
  }
  return document.children[0];
}

function childText(node, name) {
  const matches = node.children.filter((child) => child.name === name);
  if (matches.length !== 1 || matches[0].children.length !== 0) throw new Error("missing or ambiguous EUDR response field");
  return matches[0].text.trim();
}

function parseNctsPhaseId(xml) {
  let cursor = 0;
  while (cursor < xml.length) {
    const open = xml.indexOf("<", cursor);
    if (open < 0) return undefined;
    if (xml.startsWith("<!--", open)) {
      const end = xml.indexOf("-->", open + 4);
      if (end < 0) return undefined;
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<?", open)) {
      const end = xml.indexOf("?>", open + 2);
      if (end < 0) return undefined;
      cursor = end + 2;
      continue;
    }
    if (xml.startsWith("<!", open)) return undefined;
    let end = open + 1;
    let quote;
    for (; end < xml.length; end += 1) {
      const character = xml[end];
      if (quote) { if (character === quote) quote = undefined; }
      else if (character === "\"" || character === "'") quote = character;
      else if (character === ">") break;
    }
    if (end >= xml.length) return undefined;
    const token = xml.slice(open + 1, end).trim();
    const element = /^([A-Za-z_][A-Za-z0-9._:-]*)/.exec(token);
    if (!element || !["CC013C", "CC014C", "CC015C"].includes(element[1].split(":").at(-1))) return undefined;
    let rest = token.slice(element[0].length);
    const attributes = new Map();
    while (rest.trim()) {
      const match = /^\s+([A-Za-z_][A-Za-z0-9._:-]*)\s*=\s*("([^"]*)"|'([^']*)')/.exec(rest);
      if (!match || attributes.has(match[1])) return undefined;
      attributes.set(match[1], match[3] ?? match[4]);
      rest = rest.slice(match[0].length);
    }
    return attributes.get("PhaseID");
  }
  return undefined;
}

export function validateNctsP6SubmissionBindings(payload, receiverProfile, submission) {
  const expectedSchemas = {
    "ncts.transit.submit": "NCTS_P6_DDNTA_6_4_1_CC015C",
    "ncts.transit.amend": "NCTS_P6_DDNTA_6_4_1_CC013C",
    "ncts.transit.invalidate": "NCTS_P6_DDNTA_6_4_1_CC014C",
  };
  const actionType = submission?.actionType;
  const receiverPin = receiverProfile?.officialPayloadSchemas?.[actionType] ?? receiverProfile?.officialPayloadSchema;
  const expectedSchemaId = expectedSchemas[actionType];
  if (typeof payload !== "string" || receiverProfile?.jurisdiction !== "IE" ||
      submission?.profileId !== "NCTS_P6_IE" || !expectedSchemaId ||
      !receiverProfile?.actionTypes?.includes(actionType) || receiverPin?.schemaId !== expectedSchemaId ||
      submission?.payloadValidation?.kind !== "schema" ||
      submission.payloadValidation.pin?.schemaId !== receiverPin.schemaId ||
      submission.payloadValidation.pin?.version !== receiverPin.version ||
      submission.payloadValidation.pin?.sha256 !== receiverPin.sha256 ||
      submission.entityReference !== receiverProfile.entityReference ||
      submission.attributes?.jurisdiction !== "IE" ||
      submission.attributes?.holderReference !== receiverProfile.entityReference) {
    return { valid: false, reasonCode: "NCTS_P6_RECEIVER_BINDING_MISMATCH" };
  }
  let root;
  try { root = parseBoundedXmlTree(payload); }
  catch { return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_INVALID" }; }
  const expectedRoot = expectedSchemaId.slice(-6);
  if (root.name !== expectedRoot || root.namespaceURI !== "http://ncts.dgtaxud.ec" ||
      parseNctsPhaseId(payload) !== "NCTS6") {
    return { valid: false, reasonCode: "NCTS_P6_MESSAGE_IDENTITY_MISMATCH" };
  }
  try {
    const nctsChildren = (node, name) => node.children.filter((child) => child.namespaceURI === "" && child.name === name);
    const nctsText = (node, name) => {
      const matches = nctsChildren(node, name);
      if (matches.length !== 1 || matches[0].children.length !== 0) throw new Error("missing or ambiguous NCTS field");
      return matches[0].text.trim();
    };
    if (nctsText(root, "messageType") !== expectedRoot) {
      return { valid: false, reasonCode: "NCTS_P6_MESSAGE_IDENTITY_MISMATCH" };
    }
    const transit = nctsChildren(root, "TransitOperation");
    const holder = nctsChildren(root, "HolderOfTheTransitProcedure");
    const departure = nctsChildren(root, "CustomsOfficeOfDeparture");
    if ([transit.length, holder.length, departure.length].some((count) => count !== 1)) {
      return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_AMBIGUOUS" };
    }
    const holderReference = nctsText(holder[0], "identificationNumber");
    const referenceNames = expectedRoot === "CC014C" ? ["LRN", "MRN"] : ["LRN"];
    const declarationReferences = referenceNames.flatMap((name) => nctsChildren(transit[0], name));
    if (declarationReferences.length !== 1 || declarationReferences[0].children.length !== 0) {
      return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_AMBIGUOUS" };
    }
    const actual = {
      declarationReference: declarationReferences[0].text.trim(),
      holderReference,
      departureOfficeReference: nctsText(departure[0], "referenceNumber"),
    };
    if (expectedRoot !== "CC014C") {
      const destination = nctsChildren(root, "CustomsOfficeOfDestinationDeclared");
      const guarantees = nctsChildren(root, "Guarantee");
      if (destination.length !== 1 || guarantees.length !== 1) {
        return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_AMBIGUOUS" };
      }
      const representative = nctsChildren(root, "Representative");
      if (representative.length > 1) return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_AMBIGUOUS" };
      const guaranteeReferences = guarantees[0].children.filter((child) => child.namespaceURI === "" &&
        (child.name === "guaranteeReference" || child.name === "otherGuaranteeReference"));
      if (guaranteeReferences.length !== 1 || guaranteeReferences[0].children.length !== 0) {
        return { valid: false, reasonCode: "NCTS_P6_GUARANTEE_REFERENCE_AMBIGUOUS" };
      }
      actual.declarantReference = representative.length === 1
        ? nctsText(representative[0], "identificationNumber") : holderReference;
      actual.destinationOfficeReference = nctsText(destination[0], "referenceNumber");
      actual.guaranteeReference = guaranteeReferences[0].text.trim();
    } else {
      const invalidation = nctsChildren(root, "Invalidation");
      if (invalidation.length !== 1 || nctsText(invalidation[0], "initiatedByCustoms") !== "0") {
        return { valid: false, reasonCode: "NCTS_P6_INVALIDATION_ORIGIN_NOT_ALLOWED" };
      }
    }
    return Object.entries(actual).every(([key, value]) => value === submission.attributes[key])
      ? { valid: true, reasonCode: "NCTS_P6_PAYLOAD_BINDING_VERIFIED" }
      : { valid: false, reasonCode: "NCTS_P6_PAYLOAD_BINDING_MISMATCH" };
  } catch {
    return { valid: false, reasonCode: "NCTS_P6_PAYLOAD_BINDING_INVALID" };
  }
}

export function validateCarfExchangePayloadBinding(payload, expected) {
  if (!expected || !/^[A-Z]{2}$/.test(expected.transmittingCountry ?? "") ||
      !/^[A-Z]{2}$/.test(expected.receivingCountry ?? "") ||
      !/^\d{4}-(?:0[1-9]|1[0-2])-\d{2}$/.test(expected.reportingPeriod ?? "") ||
      Number.isNaN(Date.parse(`${expected.reportingPeriod}T00:00:00.000Z`)) ||
      new Date(`${expected.reportingPeriod}T00:00:00.000Z`).toISOString().slice(0, 10) !== expected.reportingPeriod) {
    return { valid: false, reasonCode: "CARF_RECEIVER_BINDING_INVALID" };
  }
  try {
    const root = parseBoundedXmlTree(payload);
    if (root.name !== "CARF_OECD") throw new Error("unsupported CARF root");
    const message = root.children.filter((child) => child.name === "MessageSpec");
    if (message.length !== 1 ||
        childText(message[0], "TransmittingCountry") !== expected.transmittingCountry ||
        childText(message[0], "ReceivingCountry") !== expected.receivingCountry ||
        childText(message[0], "ReportingPeriod") !== expected.reportingPeriod) {
      return { valid: false, reasonCode: "CARF_RECEIVER_BINDING_MISMATCH" };
    }
    return { valid: true, reasonCode: "CARF_RECEIVER_BINDING_VERIFIED" };
  } catch {
    return { valid: false, reasonCode: "CARF_PAYLOAD_BINDING_INVALID" };
  }
}

const EUDR_STATUSES = new Set(["SUBMITTED", "AVAILABLE", "REJECTED", "WITHDRAWN", "CANCELLED",
  "ARCHIVED", "SUSPENDED", "UPDATED", "GROUPED", "OBSOLETE"]);

/**
 * Validate and interpret an EUDR V4 inner operation response body. Callers must
 * first authenticate and correlate the SOAP/TLS exchange; this function does
 * not verify WS-Security, authority identity, or legal effect.
 */
export async function verifyOfficialEudrResponse(pin, operation, payload, expectedUuid) {
  if (!isSupportedOfficialSchemaPin(pin) || !pin.schemaId.startsWith("EUDR_")) {
    return { valid: false, reasonCode: "EUDR_RESPONSE_SCHEMA_PIN_UNSUPPORTED" };
  }
  const schema = EUDR_SCHEMAS[pin.schemaId];
  const contract = EUDR_RESPONSE_OPERATIONS[schema.service]?.[operation];
  if (!contract) return { valid: false, reasonCode: "EUDR_RESPONSE_OPERATION_UNSUPPORTED" };
  if ((operation === "get" || contract.status) &&
      (typeof expectedUuid !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(expectedUuid))) {
    return { valid: false, reasonCode: "EUDR_RESPONSE_EXPECTED_UUID_REQUIRED" };
  }
  if (typeof payload !== "string" || Buffer.byteLength(payload, "utf8") > MAX_XML_BYTES || /<!DOCTYPE/i.test(payload)) {
    return { valid: false, reasonCode: "EUDR_RESPONSE_PAYLOAD_REJECTED" };
  }
  let root;
  try { root = parseBoundedXmlTree(payload); }
  catch { return { valid: false, reasonCode: "EUDR_RESPONSE_PAYLOAD_REJECTED" }; }
  try {
    const validation = await (await getEudrValidator(pin, schema)).validate(payload);
    if (!validation.valid) return { valid: false, reasonCode: "EUDR_RESPONSE_SCHEMA_INVALID" };
    const allowedRoots = contract.roots ?? [contract.root];
    if (!allowedRoots.includes(root.name)) return { valid: false, reasonCode: "EUDR_RESPONSE_OPERATION_MISMATCH" };
    const unverified = { transportAuthenticity: "NOT_VERIFIED_HERE", authorityAcceptance: "NOT_ESTABLISHED",
      legalCompliance: "NOT_EVALUATED" };
    if (operation === "submit") {
      const id = childText(root, contract.id);
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
        return { valid: false, reasonCode: "EUDR_RESPONSE_IDENTIFIER_INVALID" };
      }
      return { valid: true, reasonCode: "EUDR_SUBMISSION_IDENTIFIER_RETURNED", identifier: id,
        identifierField: contract.id, submissionStatus: "NOT_INCLUDED_IN_SUBMIT_RESPONSE", ...unverified };
    }
    if (operation === "get") {
      const entries = root.children.filter((child) => child.name === contract.overview);
      if (entries.length > 100) return { valid: false, reasonCode: "EUDR_RESPONSE_OVERVIEW_INVALID" };
      const found = entries.filter((entry) => entry.children.some((field) => field.name === "uuid" &&
        field.text.trim().toLowerCase() === expectedUuid.toLowerCase()));
      if (found.length === 0) return { valid: true, found: false, reasonCode: "EUDR_DECLARATION_NOT_FOUND", ...unverified };
      if (found.length !== 1) return { valid: false, reasonCode: "EUDR_RESPONSE_IDENTIFIER_AMBIGUOUS" };
      const status = childText(found[0], "status");
      if (!EUDR_STATUSES.has(status)) return { valid: false, reasonCode: "EUDR_RESPONSE_STATUS_UNSUPPORTED" };
      if (status === "SUSPENDED" || status === "UPDATED") {
        return { valid: false, reasonCode: "EUDR_RESPONSE_STATUS_INACTIVE_IN_V4" };
      }
      return { valid: true, found: true, reasonCode: status === "REJECTED" ? "EUDR_DECLARATION_REJECTED" :
        "EUDR_DECLARATION_STATUS_REPORTED", identifier: expectedUuid, status,
      lifecycle: status, ...unverified };
    }
    const identifier = childText(root, contract.id);
    if (identifier.toLowerCase() !== expectedUuid.toLowerCase()) {
      return { valid: false, reasonCode: "EUDR_RESPONSE_IDENTIFIER_MISMATCH" };
    }
    const status = childText(root, "status");
    if (!EUDR_STATUSES.has(status)) return { valid: false, reasonCode: "EUDR_RESPONSE_STATUS_UNSUPPORTED" };
    if (status === "SUSPENDED" || status === "UPDATED") {
      return { valid: false, reasonCode: "EUDR_RESPONSE_STATUS_INACTIVE_IN_V4" };
    }
    return { valid: true, reasonCode: status === "REJECTED" ? "EUDR_DECLARATION_REJECTED" :
      "EUDR_MODIFICATION_STATUS_REPORTED", identifier, status, lifecycle: status, ...unverified };
  } catch {
    return { valid: false, reasonCode: "EUDR_RESPONSE_VALIDATION_UNAVAILABLE" };
  }
}

export const EU_CARF_EXCHANGE_SCHEMA_V1_3 = SCHEMA;
export const EUDR_OPERATOR_API_V4_SCHEMAS = EUDR_SCHEMAS;
export const ICS2_AIR_IE3F20_SCHEMA = ICS2_AIR_IE3F20;
export const ICS2_MARITIME_IE3F10_V3_SCHEMA = ICS2_MARITIME_IE3F10;
export const ICS2_RESPONSE_SCHEMA_PINS = ICS2_RESPONSE_SCHEMAS;
export const DAC7_SK_DPI_OECD_SCHEMA = DAC7_SK_DPI;
export const UPU_M33_ITMATT_SCHEMA = UPU_M33_ITMATT;
export const INTRASTAT_DE_INSTAT_XML_SCHEMA = INTRASTAT_DE_INSTAT_XML_6_2;
export const EU_EMIR_ART9_INCOMING_SCHEMA = EU_EMIR_ART9_INCOMING_DATTAR_1_1_0;
export const EU_EMIR_ART7B_AAR_SCHEMA = EU_EMIR_ART7B_AAR_CSV_2026_04;
export function validateEmirAarBundleV2(payload, expected = {}) {
  const result = validateEmirAarBundle(payload);
  if (!result.valid) return result;
  if (expected.entityReference !== undefined && result.reportingEntityLei !== expected.entityReference) {
    return { valid: false, reasonCode: "EMIR_AAR_REPORTING_ENTITY_MISMATCH" };
  }
  if (expected.reportingDate !== undefined && result.reportingDate !== expected.reportingDate) {
    return { valid: false, reasonCode: "EMIR_AAR_REPORTING_DATE_MISMATCH" };
  }
  if (expected.representativenessRequired !== undefined) {
    let envelope;
    try { envelope = JSON.parse(payload); } catch { return { valid: false, reasonCode: "EMIR_AAR_BUNDLE_INVALID" }; }
    if (typeof expected.representativenessRequired !== "boolean" ||
        Object.hasOwn(envelope.files, "representativeness") !== expected.representativenessRequired) {
      return { valid: false, reasonCode: "EMIR_AAR_APPLICABILITY_CONFIGURATION_MISMATCH" };
    }
  }
  if (expected.jurisdiction !== undefined && expected.jurisdiction !== "EU") {
    return { valid: false, reasonCode: "EMIR_AAR_JURISDICTION_MISMATCH" };
  }
  return { valid: true, reasonCode: "EMIR_AAR_BUNDLE_VALID" };
}
