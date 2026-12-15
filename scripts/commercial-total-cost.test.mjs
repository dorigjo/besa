import assert from "node:assert/strict";
import test from "node:test";
import { modelTotalCost } from "./commercial-total-cost.mjs";

test("total cost separates gross margin, contribution and cash flow", () => {
  const row = modelTotalCost(1_000_000, { capex: 25 });
  assert.equal(row.revenue, 100);
  assert.equal(row.grossProfit, row.revenue - row.directCost);
  assert.equal(row.contribution, row.grossProfit - row.payment - row.support - row.refundsAndDisputes);
  assert.equal(row.preTaxFreeCashFlow, row.operatingProfit - 25);
  assert.ok(row.preTaxFreeCashFlow < row.contribution);
});

test("zero demand retains fixed costs and abuse increases direct cost", () => {
  assert.equal(modelTotalCost(0).grossMargin, null);
  assert.ok(modelTotalCost(0).preTaxFreeCashFlow < 0);
  assert.ok(modelTotalCost(100_000, { abuseMultiplier: 5 }).directCost >
    modelTotalCost(100_000, { abuseMultiplier: 1 }).directCost);
});

test("invalid assumptions fail closed", () => {
  for (const [volume, overrides] of [[-1, {}], [1.5, {}], [1, { typo: 1 }],
    [1, { abuseMultiplier: 0 }], [1, { billingPercent: 2 }], [1, { legal: NaN }]]) {
    assert.throws(() => modelTotalCost(volume, overrides), RangeError);
  }
});
