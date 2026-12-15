import test from "node:test";
import assert from "node:assert/strict";
import { median } from "../src/benchmark-statistics.mjs";

test("median averages the middle pair without mutating samples", () => {
  const values = [8, 2, 4, 10];
  assert.equal(median(values), 6);
  assert.deepEqual(values, [8, 2, 4, 10]);
  assert.equal(median([9, 1, 3]), 3);
});

test("median rejects missing and invalid measurements", () => {
  for (const values of [[], [NaN], [Infinity], ["1"]]) {
    assert.throws(() => median(values), TypeError);
  }
});
