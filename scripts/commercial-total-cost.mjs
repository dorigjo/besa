import { pathToFileURL } from "node:url";

// Illustrative monthly USD assumptions, not measured provider prices.
export const assumptions = Object.freeze({
  pricePerMillion: 100, computePerMillion: 0.02, databasePerMillion: 2,
  storagePerMillion: 0.5, networkPerMillion: 1, queuePerMillion: 0.5,
  abuseMultiplier: 1.2, auth: 25, database: 60, monitoring: 20,
  secrets: 10, backups: 15, supportHours: 4, laborHourly: 75,
  securityHours: 3, legal: 50, billingPercent: 0.022, paymentFixed: 0.25,
  payments: 1, capex: 0, acquisition: 100, regulatoryHours: 2,
  refundPercent: 0.01, disputeCost: 10,
});

export function modelTotalCost(volume, overrides = {}) {
  const a = { ...assumptions, ...overrides };
  if (!Number.isSafeInteger(volume) || volume < 0 ||
      Object.keys(overrides).some(key => !(key in assumptions)) ||
      Object.values(a).some(value => !Number.isFinite(value) || value < 0) ||
      a.abuseMultiplier < 1 || a.billingPercent > 1 || a.refundPercent > 1 || !Number.isSafeInteger(a.payments)) {
    throw new RangeError("Invalid cost-model assumptions");
  }
  const millions = volume / 1e6;
  const load = millions * a.abuseMultiplier;
  const revenue = millions * a.pricePerMillion;
  const direct = {
    compute: load * a.computePerMillion, database: a.database + load * a.databasePerMillion,
    storage: load * a.storagePerMillion, network: load * a.networkPerMillion,
    queue: load * a.queuePerMillion, auth: a.auth, monitoring: a.monitoring,
    secrets: a.secrets, backups: a.backups,
  };
  const directCost = Object.values(direct).reduce((sum, value) => sum + value, 0);
  const payment = revenue * a.billingPercent + (revenue > 0 ? a.payments * a.paymentFixed : 0);
  const support = a.supportHours * a.laborHourly;
  const security = a.securityHours * a.laborHourly;
  const grossProfit = revenue - directCost;
  const refundsAndDisputes = revenue ? revenue * a.refundPercent + a.disputeCost : 0;
  const regulatory = a.regulatoryHours * a.laborHourly;
  const contribution = grossProfit - payment - support - refundsAndDisputes;
  const operatingProfit = contribution - security - a.legal - regulatory - a.acquisition;
  return { volume, revenue, direct, directCost, payment, support, security, legal: a.legal,
    refundsAndDisputes, regulatory, acquisition: a.acquisition, capex: a.capex,
    grossProfit, grossMargin: revenue ? grossProfit / revenue : null, contribution,
    operatingProfit, preTaxFreeCashFlow: operatingProfit - a.capex };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const volumes = [1_000, 100_000, 1_000_000, 100_000_000];
  process.stdout.write(JSON.stringify({
    currency: "USD", scope: "illustrative monthly model; not measured costs or demand",
    assumptions, rows: volumes.map(volume => modelTotalCost(volume)),
    sensitivity: [1, 2, 5].map(abuseMultiplier => ({
      abuseMultiplier, row: modelTotalCost(1_000_000, { abuseMultiplier }),
    })),
    exclusions: ["tax", "working capital", "nonlinear capacity limits", "incident costs"],
  }, null, 2) + "\n");
}
