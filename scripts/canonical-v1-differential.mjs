import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { canonicalize } from "../dist/crypto.js";

const python = process.env.BESA_PYTHON || (process.platform === "win32" ? "py" : "python3");
const prefix = process.platform === "win32" && python === "py" ? ["-3"] : [];
const values = [
  { "10": "ten", "2": "two", "01": "leading", "4294967295": "not-index", "😀": "astral", "\ue000": "bmp" },
  { "ä": "e\u0301", text: "\u0000\n\t\"\\", nested: [null, true, false, "日本語"] },
  [0, -0, 1e-7, 1e-6, 1e20, 1e21, Number.MIN_VALUE, Number.MAX_VALUE, 9007199254740992],
];
let state = 0x12345678;
const bytes = Buffer.alloc(8);
for (let i = 0; i < 5000; i++) {
  for (let j = 0; j < 8; j++) {
    state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
    bytes[j] = state & 255;
  }
  const value = bytes.readDoubleLE();
  if (Number.isFinite(value)) values.push(value);
}
const program = [
  "import sys, json",
  "sys.path.insert(0, 'conformance')",
  "from canonical_v1 import parse, canonical",
  "for raw in [b'{\"a\":1,\"a\":2}', b'9007199254740993', b'1e400', b'NaN', bytes([255]), b'\"\\\\ud800\"', b'[' * 70 + b'0' + b']' * 70]:",
  "    try: parse(raw)",
  "    except ValueError: continue",
  "    raise AssertionError('invalid JSON accepted')",
  "values = parse(sys.stdin.buffer.read())",
  "print(json.dumps([canonical(v).decode('utf-8') for v in values], ensure_ascii=True))",
].join("\n");
const output = JSON.parse(execFileSync(python, [...prefix, "-B", "-c", program], {
  input: JSON.stringify(values), encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 30000,
}));
assert.deepEqual(output, values.map(canonicalize));
console.log(JSON.stringify({ canonicalVectors: values.length, status: "PASS" }));
