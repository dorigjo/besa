import test from "node:test";
import assert from "node:assert/strict";
import * as published from "@dorigjo/besa";
import * as candidate from "../../../dist/sdk.js";

test("candidate preserves published SDK runtime exports", () => {
  const missing = Object.keys(published).filter(name => !(name in candidate));
  assert.deepEqual(missing, [], "published exports must remain available");
  for (const name of Object.keys(published)) {
    assert.equal(typeof candidate[name], typeof published[name], `export type changed: ${name}`);
  }
});
