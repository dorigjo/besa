import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { normalizeGeneratedText } from "./generated-text.mjs";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = async (relative) => JSON.parse(await readFile(path.join(root, relative), "utf8"));

test("generated artifact comparisons tolerate CRLF without hiding content changes", () => {
  assert.equal(normalizeGeneratedText("a\r\nb\r\n"), normalizeGeneratedText("a\nb\n"));
  assert.notEqual(normalizeGeneratedText("a\r\nc\r\n"), normalizeGeneratedText("a\nb\n"));
  assert.notEqual(normalizeGeneratedText("a\rb"), normalizeGeneratedText("a\nb"));
});

test("pricing catalog is reproducible and exactly covers the 23 supported profiles", async () => {
  execFileSync(process.execPath, ["scripts/commercial-pricing.mjs", "--check"], { cwd: root, stdio: "pipe" });
  const [profiles, catalog] = await Promise.all([json("site/profiles.json"), json("commercial/pricing-catalog.v1.json")]);
  assert.equal(profiles.length, 23);
  assert.equal(catalog.profiles.length, 23);
  assert.equal(catalog.status, "FOUNDER_LOCKED_NOT_FOR_SALE");
  assert.equal(new Set(catalog.profiles.map((profile) => profile.profileId)).size, 23);
  for (const profile of profiles) {
    const row = catalog.profiles.find((entry) => entry.profileId === profile.slug);
    assert.ok(row, `missing pricing row for ${profile.slug}`);
    assert.equal(row.recommendedLaunchPriceEur, null);
    assert.match(row.priceDecision, /DO_NOT_RAISE_OR_SELL/u);
    assert.ok(row.currentHypothesis.usageUnit.length > 3);
    assert.equal(row.modeledUnitEconomics.status, "ASSUMPTION_ONLY_NOT_A_PRICE_RECOMMENDATION");
    assert.ok(Object.hasOwn(row.modeledUnitEconomics.minimumBaseForPreTaxCashBreakEvenAtCustomerCountsEurPerMonth, "1000"));
    assert.ok(profile.price.includes(`EUR ${row.currentHypothesis.monthlyBaseEur} `));
    assert.ok(row.validationRequired.length >= 4);
  }
});

test("60-month model is explicit, separates the open protocol and Managed Payments, and reproduces CSV", async () => {
  const [model, assumptions, monthlyCsv, scaleCsv, sensitivityCsv] = await Promise.all([
    json("commercial/operation-mint-model.v1.json"),
    json("commercial/operation-mint-assumptions.v1.json"),
    readFile(path.join(root, "commercial/operation-mint-monthly.csv"), "utf8"),
    readFile(path.join(root, "commercial/operation-mint-scale-cases.csv"), "utf8"),
    readFile(path.join(root, "commercial/operation-mint-sensitivity.csv"), "utf8"),
  ]);
  assert.equal(model.monthlyRows.length, 180);
  assert.deepEqual(Object.keys(assumptions.scenarios).sort(), ["aggressive", "base", "conservative"]);
  assert.equal(model.snapshots.length, 12);
  assert.equal(model.scaleCases.length, 12);
  assert.equal(model.sensitivity.length, 12);
  assert.equal(assumptions.startingPayingCustomers, 0);
  assert.equal(assumptions.managedPaymentsSensitivity.includedInBaseScenarios, false);
  assert.ok(assumptions.notes.some((note) => note.includes("locally executed open protocol operations are not billed")));
  for (const scenario of Object.values(assumptions.scenarios)) {
    assert.equal(Object.values(scenario.fixedOperatingCostBreakdownEur).reduce((sum, value) => sum + value, 0),
      scenario.fixedOperatingCostPerMonthEur);
    assert.ok(scenario.refundRate >= 0 && scenario.disputeRate >= 0 && scenario.fxFeeRate >= 0);
    assert.ok(scenario.founderEconomicCostPerHourEur > 0);
  }
  const conservative = model.monthlyRows.filter((row) => row.scenario === "conservative");
  assert.ok(conservative.every((row) => row.customers === 0 && row.mrrEur === 0));
  const baseMonth60 = model.monthlyRows.find((row) => row.scenario === "base" && row.month === 60);
  assert.equal(baseMonth60.customers, model.snapshots.find((row) => row.scenario === "base" && row.month === 60).customers);
  assert.equal(baseMonth60.freeCashFlowPreTaxEur, baseMonth60.operatingProfitEur - baseMonth60.capexEur);
  assert.equal(baseMonth60.grossMonthlyRevenueEur - baseMonth60.refundsEur, baseMonth60.netMonthlyRevenueEur);
  assert.equal(baseMonth60.recurringSubscriptionMrrEur, baseMonth60.subscriptionRevenueEur);
  assert.ok(baseMonth60.ownerAdjustedFreeCashFlowPreTaxEur < baseMonth60.freeCashFlowPreTaxEur);
  assert.equal(monthlyCsv.trim().split(/\r?\n/u).length, 181);
  assert.equal(scaleCsv.trim().split(/\r?\n/u).length, 13);
  assert.equal(sensitivityCsv.trim().split(/\r?\n/u).length, 13);
  for (const count of [10, 100, 1000, 10000]) {
    assert.ok(model.scaleCases.some((row) => row.scenario === "base" && row.customerCount === count));
  }
  assert.ok(model.sensitivity.some((row) => row.dimension === "paidConversionRate" && row.factor === 0.5));
  assert.ok(model.sensitivity.some((row) => row.dimension === "monthlySubscriptionPerModuleEur" && row.factor === 1.25));
  assert.ok(model.sensitivity.some((row) => row.dimension === "monthlyBillableOperationsPerCustomer" && row.factor === 2));
  assert.ok(model.sensitivity.some((row) => row.dimension === "monthlyCustomerChurnRate" && row.factor === 2));
});
