import assert from "node:assert/strict";
import test from "node:test";
import { simulateAbsence } from "./founder-absence.mjs";

test("absence model includes fixed work, support and incident costs", () => {
  const row = simulateAbsence(100, { requestsPerCustomer: 0 });
  assert.equal(row.weeklyHours, 2 + 5 + 0.75);
  assert.equal(row.underFiveHours, false);
  assert.equal(simulateAbsence(0).weeklyHours, 2.75);
});

test("request failures create additional work and invalid assumptions fail closed", () => {
  const base = simulateAbsence(10);
  assert.ok(simulateAbsence(10, { escalationFraction: 1 }).weeklyHours > base.weeklyHours);
  for (const [n, a] of [[-1, {}], [1, { requestFailureRate: 2 }], [1, { typo: 1 }], [1, { fixedHours: NaN }]]) {
    assert.throws(() => simulateAbsence(n, a), RangeError);
  }
});
