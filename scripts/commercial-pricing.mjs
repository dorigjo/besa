import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeGeneratedText } from "./generated-text.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const profilePath = path.join(root, "site", "profiles.json");
const catalogPath = path.join(root, "commercial", "pricing-catalog.v1.json");
const modelInputPath = path.join(root, "commercial", "operation-mint-assumptions.v1.json");
const modelPath = path.join(root, "commercial", "operation-mint-model.v1.json");
const monthlyCsvPath = path.join(root, "commercial", "operation-mint-monthly.csv");
const scaleCsvPath = path.join(root, "commercial", "operation-mint-scale-cases.csv");
const sensitivityCsvPath = path.join(root, "commercial", "operation-mint-sensitivity.csv");
const dossierPath = path.join(root, "docs", "commercial", "OPERATION_MINT.md");
const pricingPagePath = path.join(root, "site", "pricing.html");
const allowedUnits = new Map([
  ["clear-emir", "reporting entity"], ["root-eudr", "operator"], ["manifest-ics2-maritime", "carrier or filer"],
  ["toll-ncts", "holder"], ["verdict-dsa", "platform"], ["airlock-ffice", "operator"],
  ["dose-eudravigilance", "reporting organization"], ["border-ched", "operator"],
  ["stamp-eprel", "supplier"], ["grave-diwass", "facility"], ["psd2-sca", "tenant"],
  ["dora", "entity"], ["eu-ai-act", "entity"], ["gdpr-data-actions", "tenant"],
  ["nis2-bsig", "entity"], ["cra-reporting", "product portfolio"], ["carf-dac8", "reporting entity"],
  ["ics2-air", "filing entity"], ["german-intrastat", "reporting entity"], ["postal-itmatt", "postal operator"],
  ["dac7", "reporting entity"], ["cpsc-efiling", "importer"], ["fda-prior-notice", "importer"],
]);

function parseProposal(profile) {
  const match = /^Proposed only: EUR (\d+(?:\.\d{1,4})?) per .+?\/month plus EUR (\d+(?:\.\d{1,4})?) per (.+)\.$/u.exec(profile.price);
  if (!match) throw new TypeError(`Unrecognized pricing hypothesis for ${profile.slug}`);
  return { monthlyBaseEur: Number(match[1]), usageEurPerOperation: Number(match[2]), usageUnit: match[3] };
}

function csvEscape(value) {
  const text = String(value ?? "");
  return /[",\r\n]/u.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function csv(rows, columns) {
  return `${columns.join(",")}\n${rows.map((row) => columns.map((key) => csvEscape(row[key])).join(",")).join("\n")}\n`;
}

function round(value) { return Number(value.toFixed(2)); }

export function simulateMonth(previousCustomers, assumptions, month) {
  const acquired = assumptions.monthlyDeveloperAcquisition * assumptions.activationRate * assumptions.paidConversionRate;
  const customers = previousCustomers * (1 - assumptions.monthlyCustomerChurnRate) + acquired;
  const subscriptionRevenue = customers * assumptions.modulesPerCustomer * assumptions.monthlySubscriptionPerModuleEur;
  const billableOperations = customers * assumptions.monthlyBillableOperationsPerCustomer;
  const usageRevenue = billableOperations * assumptions.usagePricePerOperationEur;
  const grossRevenue = subscriptionRevenue + usageRevenue;
  const refunds = grossRevenue * assumptions.refundRate;
  const revenue = grossRevenue - refunds;
  const infrastructureCost = customers * assumptions.variableInfrastructureCostPerCustomerMonthEur;
  const operationCost = billableOperations * assumptions.directCostPerOperationEur;
  const costOfRevenue = infrastructureCost + operationCost;
  const grossProfit = revenue - costOfRevenue;
  const paymentProcessingCost = grossRevenue * assumptions.cardFeeRate + customers * assumptions.cardFeeFixedEurPerPayment +
    refunds * assumptions.cardFeeRate * assumptions.unrecoveredRefundFeeRate;
  const billingCost = subscriptionRevenue * assumptions.billingFeeRate;
  const fxCost = grossRevenue * assumptions.internationalPaymentShare * assumptions.fxFeeRate;
  const disputeCost = grossRevenue * assumptions.disputeRate * assumptions.disputeFeeEur;
  const supportCost = customers * assumptions.supportCostPerCustomerMonthEur;
  const acquisitionCost = acquired * assumptions.acquisitionCostPerNewCustomerEur;
  const contributionProfit = grossProfit - paymentProcessingCost - billingCost - fxCost - disputeCost - supportCost - acquisitionCost;
  const operatingProfit = contributionProfit - assumptions.fixedOperatingCostPerMonthEur;
  const freeCashFlowPreTax = operatingProfit - assumptions.capexPerMonthEur;
  const founderHours = assumptions.founderHoursBasePerMonth + customers * assumptions.founderHoursPerCustomerMonth;
  const founderEconomicCost = founderHours * assumptions.founderEconomicCostPerHourEur;
  const managedPaymentsIncrement = revenue * assumptions.managedPaymentsSensitivityRate;
  return {
    month,
    customers: round(customers),
    newCustomers: round(acquired),
    churnedCustomers: round(previousCustomers * assumptions.monthlyCustomerChurnRate),
    modulesPerCustomer: assumptions.modulesPerCustomer,
    subscriptionRevenueEur: round(subscriptionRevenue),
    recurringSubscriptionMrrEur: round(subscriptionRevenue),
    billableOperations: round(billableOperations),
    usageRevenueEur: round(usageRevenue),
    grossMonthlyRevenueEur: round(grossRevenue),
    refundsEur: round(refunds),
    netMonthlyRevenueEur: round(revenue),
    mrrEur: round(revenue),
    arrRunRateEur: round(revenue * 12),
    revenuePerCustomerEur: round(customers ? revenue / customers : 0),
    infrastructureCostEur: round(infrastructureCost),
    directOperationCostEur: round(operationCost),
    totalCostOfRevenueEur: round(costOfRevenue),
    grossProfitEur: round(grossProfit),
    grossMarginPercent: round(revenue ? grossProfit / revenue * 100 : 0),
    paymentProcessingCostEur: round(paymentProcessingCost),
    billingCostEur: round(billingCost),
    fxCostEur: round(fxCost),
    disputeCostEur: round(disputeCost),
    supportCostEur: round(supportCost),
    acquisitionCostEur: round(acquisitionCost),
    contributionProfitEur: round(contributionProfit),
    contributionMarginPercent: round(revenue ? contributionProfit / revenue * 100 : 0),
    fixedOperatingCostEur: assumptions.fixedOperatingCostPerMonthEur,
    operatingProfitEur: round(operatingProfit),
    capexEur: assumptions.capexPerMonthEur,
    freeCashFlowPreTaxEur: round(freeCashFlowPreTax),
    freeCashFlowMarginPercent: round(revenue ? freeCashFlowPreTax / revenue * 100 : 0),
    managedPaymentsAdditionalFeeSensitivityEur: round(managedPaymentsIncrement),
    founderHoursPerMonth: round(founderHours),
    founderEconomicCostEur: round(founderEconomicCost),
    ownerAdjustedFreeCashFlowPreTaxEur: round(freeCashFlowPreTax - founderEconomicCost),
  };
}

export function createModel(inputs) {
  const rows = [];
  const snapshots = [];
  for (const [scenarioName, raw] of Object.entries(inputs.scenarios)) {
    const assumptions = { ...raw, managedPaymentsSensitivityRate: inputs.managedPaymentsSensitivity.additionalFeeRate };
    let active = inputs.startingPayingCustomers;
    for (let month = 1; month <= inputs.horizonMonths; month += 1) {
      const row = { scenario: scenarioName, ...simulateMonth(active, assumptions, month) };
      active = row.customers;
      rows.push(row);
      if ([12, 24, 36, 60].includes(month)) snapshots.push(row);
    }
  }
  const sensitivity = [];
  const base = inputs.scenarios.base;
  const sensitivityFactors = [
    ["paidConversionRate", [0.5, 1, 2]],
    ["monthlySubscriptionPerModuleEur", [0.75, 1, 1.25]],
    ["monthlyBillableOperationsPerCustomer", [0.5, 1, 2]],
    ["monthlyCustomerChurnRate", [0.5, 1, 2]],
  ];
  for (const [field, factors] of sensitivityFactors) {
    for (const factor of factors) {
      const variant = { ...base, [field]: base[field] * factor,
        monthlyCustomerChurnRate: field === "monthlyCustomerChurnRate"
          ? Math.min(1, base.monthlyCustomerChurnRate * factor)
          : base.monthlyCustomerChurnRate,
        managedPaymentsSensitivityRate: inputs.managedPaymentsSensitivity.additionalFeeRate };
      let active = inputs.startingPayingCustomers;
      let final;
      for (let month = 1; month <= inputs.horizonMonths; month += 1) {
        final = simulateMonth(active, variant, month);
        active = final.customers;
      }
      sensitivity.push({
        dimension: field,
        factor,
        month: inputs.horizonMonths,
        customers: final.customers,
        mrrEur: final.mrrEur,
        operatingProfitEur: final.operatingProfitEur,
        freeCashFlowPreTaxEur: final.freeCashFlowPreTaxEur,
        freeCashFlowMarginPercent: final.freeCashFlowMarginPercent,
      });
    }
  }
  const scales = [];
  for (const [scenarioName, raw] of Object.entries(inputs.scenarios)) {
    const assumptions = { ...raw, managedPaymentsSensitivityRate: inputs.managedPaymentsSensitivity.additionalFeeRate };
    for (const customerCount of inputs.scaleCases) {
      const monthlyDevelopers = raw.monthlyDeveloperAcquisition;
      const row = simulateMonth(customerCount, { ...assumptions, monthlyDeveloperAcquisition: 0, monthlyCustomerChurnRate: 0 }, 1);
      scales.push({
        scenario: scenarioName,
        customerCount,
        modulesPerCustomer: raw.modulesPerCustomer,
        monthlyRevenueEur: row.mrrEur,
        annualRevenueRunRateEur: round(row.mrrEur * 12),
        averageContractValueAnnualEur: round(raw.modulesPerCustomer * raw.monthlySubscriptionPerModuleEur * 12),
        monthlyUsageRevenueEur: row.usageRevenueEur,
        monthlyContributionProfitEur: row.contributionProfitEur,
        monthlyOperatingProfitEur: row.operatingProfitEur,
        monthlyFreeCashFlowPreTaxEur: row.freeCashFlowPreTaxEur,
        founderHoursPerMonth: row.founderHoursPerMonth,
        monthlyNewCustomersUnderScenario: round(monthlyDevelopers * raw.activationRate * raw.paidConversionRate),
        monthlyNewCustomerEquivalentAcquisitionCostEur: round(monthlyDevelopers * raw.activationRate * raw.paidConversionRate * raw.acquisitionCostPerNewCustomerEur),
        managedPaymentsAdditionalFeeSensitivityEur: row.managedPaymentsAdditionalFeeSensitivityEur,
      });
    }
  }
  return { rows, snapshots, scales, sensitivity };
}

function renderPricingTable(catalog) {
  const rows = catalog.profiles.map((profile) => `<tr><td><a href="profiles/${escapeHtml(profile.profileId)}.html">${escapeHtml(profile.name)}</a></td><td>€${profile.currentHypothesis.monthlyBaseEur} / ${escapeHtml(profile.billingUnit)}</td><td>€${profile.currentHypothesis.usageEurPerOperation.toFixed(profile.currentHypothesis.usageEurPerOperation < 0.01 ? 3 : 2)} / ${escapeHtml(profile.currentHypothesis.usageUnit)}</td><td>${escapeHtml(profile.operationBoundary)} <strong>NOT FOR SALE</strong></td></tr>`).join("\n");
  return rows;
}

function escapeHtml(value) {
  return String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function buildCatalog(profiles, checkedAt, unitCostAssumptions) {
  if (!Array.isArray(profiles) || profiles.length !== 23) throw new TypeError("Expected the repository's exact 23-profile catalog");
  const slugs = new Set();
  const entries = profiles.map((profile) => {
    if (!allowedUnits.has(profile.slug) || slugs.has(profile.slug)) throw new TypeError(`Unknown or duplicate commercial profile: ${profile.slug}`);
    slugs.add(profile.slug);
    const pricing = parseProposal(profile);
    const monthlyOperations = unitCostAssumptions.monthlyBillableOperationsPerCustomer;
    const variableCost = unitCostAssumptions.variableInfrastructureCostPerCustomerMonthEur +
      monthlyOperations * unitCostAssumptions.directCostPerOperationEur +
      unitCostAssumptions.supportCostPerCustomerMonthEur +
      unitCostAssumptions.monthlyCustomerChurnRate * unitCostAssumptions.acquisitionCostPerNewCustomerEur;
    const netBaseMultiplier = 1 - unitCostAssumptions.cardFeeRate - unitCostAssumptions.billingFeeRate;
    const usageNet = monthlyOperations * pricing.usageEurPerOperation * (1 - unitCostAssumptions.cardFeeRate);
    const floorBeforeSharedFixed = Math.max(0, (variableCost + unitCostAssumptions.cardFeeFixedEurPerPayment - usageNet) / netBaseMultiplier);
    const contributionAtAnchor = netBaseMultiplier * pricing.monthlyBaseEur + usageNet - variableCost - unitCostAssumptions.cardFeeFixedEurPerPayment;
    const cashBreakEven = Object.fromEntries([10, 100, 1000, 10000].map((payingCustomers) => [
      String(payingCustomers), Number(Math.max(0, floorBeforeSharedFixed +
        (unitCostAssumptions.fixedOperatingCostPerMonthEur + unitCostAssumptions.capexPerMonthEur) /
        (payingCustomers * netBaseMultiplier)).toFixed(2)),
    ]));
    return {
      profileId: profile.slug,
      name: profile.name,
      economicBuyerHypothesis: profile.buyer,
      billingUnit: allowedUnits.get(profile.slug),
      operationBoundary: profile.boundary,
      existingAlternatives: profile.alternatives,
      currentHypothesis: {
        monthlyBaseEur: pricing.monthlyBaseEur,
        usageEurPerOperation: pricing.usageEurPerOperation,
        usageUnit: pricing.usageUnit,
        source: "site/profiles.json; existing proposal only; not approved or for sale",
      },
      modeledUnitEconomics: {
        status: "ASSUMPTION_ONLY_NOT_A_PRICE_RECOMMENDATION",
        monthlyOperationsPerCustomer: monthlyOperations,
        contributionAtCurrentAnchorEurPerCustomerMonth: Number(contributionAtAnchor.toFixed(2)),
        minimumBasePriceForPositiveMarginalContributionEurPerMonth: Number(floorBeforeSharedFixed.toFixed(2)),
        minimumBaseForPreTaxCashBreakEvenAtCustomerCountsEurPerMonth: cashBreakEven,
        exclusions: "Uses base-scenario assumed costs, card mix, payment fees and usage; excludes taxes, refunds, disputes, full founder labor, legal/security shocks and validated per-profile operating cost.",
      },
      capabilityLimitation: profile.limitation,
      priceDecision: "HOLD_AS_UNVALIDATED_TEST_ANCHOR; DO_NOT_RAISE_OR_SELL",
      recommendedLaunchPriceEur: null,
      valueEvidence: "No verified BESA-specific savings, customer willingness-to-pay, CAC, support costs, or production usage data in this repository.",
      validationRequired: [
        "Identify the budget owner and current internal or vendor alternative for this exact boundary.",
        "Measure baseline implementation, maintenance, and manual review cost without attributing unrelated regulatory fines.",
        "Verify production-ready enforcement, required official artifacts, entitlement scope, and support obligations for this profile.",
        "Run a founder-approved non-binding price test before setting a sale price; compare contribution, conversion, and support burden.",
      ],
      pricingQualityEvidenceScore: {
        rubric: "1 means no independently verified buyer/value evidence for this dimension; 10 requires observed, repeatable, customer-backed evidence. These are evidence-maturity ratings, not estimates of market size or customer value.",
        valueCapture: 1,
        competitiveDifferentiation: 2,
        pricingSimplicity: 8,
        conversionEvidence: 1,
        revenueScalability: 3,
        marginalProfitability: 1,
        operationalBurdenEvidence: 2,
        technicalEnforceability: 2,
        customerTrustAndTransparency: 8,
        supportingEvidenceQuality: 1,
      },
    };
  });
  if (slugs.size !== 23) throw new TypeError("Pricing catalog does not cover every profile exactly once");
  return {
    schemaVersion: 1,
    catalogId: "besa-founder-locked-pricing-hypotheses",
    currency: "EUR",
    status: "FOUNDER_LOCKED_NOT_FOR_SALE",
    reviewedAt: checkedAt,
    sourceOfProfileScope: "site/profiles.json",
    rule: "No profile-level price is a launch recommendation. Existing numeric proposals are preserved solely as unvalidated research anchors; neither the protocol nor customer-hosted local authorization is billable by default.",
    profiles: entries,
    commercialLayers: {
      openProtocol: { status: "PRESERVE_EXISTING_LICENSES", billable: false, boundary: "No charge for customer-run authorization or offline verification without a separately agreed commercial service." },
      regulatoryModules: { status: "NOT_OFFERED", proposedEvaluationRangeEurPerMonth: [299, 1499], condition: "Only after per-module demand, maintained artifacts, actual entitlement enforcement, and support costs are validated." },
      enterpriseInfrastructure: { status: "NOT_OFFERED", proposedEvaluationRangeEurPerMonth: [1499, 9999], condition: "Requires implemented multi-entity controls, capacity, compatibility commitments, and scoped support; do not sell absent these deliverables." },
      multiRegulatory: { status: "NOT_OFFERED", proposedEvaluationRangeEurPerMonth: [4999, 24999], condition: "No unlimited bundle; quote only against enabled modules, committed volumes, and tested incremental value." },
      oem: { status: "NOT_OFFERED", proposedAnnualContractValueEur: [25000, 250000], condition: "Charge only for genuine separately licensed assets, maintained commercial distributions, capacity, or service obligations; do not claim exclusivity over open-source rights." },
      usage: { status: "NOT_ACTIVE", billableBoundary: "Only authenticated, idempotent hosted commercial-verifier operations under explicit contract; never local/open-protocol operations by default." },
    },
  };
}

function renderDossier(catalog, model) {
  const money = (value) => `EUR ${Number(value).toLocaleString("en-GB", { maximumFractionDigits: 3 })}`;
  const profileSections = catalog.profiles.map((profile) => {
    const price = profile.currentHypothesis;
    const economics = profile.modeledUnitEconomics;
    return [
      `### ${profile.name}`,
      `- Current proposal anchor: ${money(price.monthlyBaseEur)}/month per ${profile.billingUnit} plus ${money(price.usageEurPerOperation)} per ${price.usageUnit}. This is copied from the repository profile manifest, not an approved price.`,
      `- Buyer/workflow hypothesis: ${profile.economicBuyerHypothesis}`,
      `- Protected boundary: ${profile.operationBoundary}`,
      `- Relevant alternative: ${profile.existingAlternatives}`,
      `- Product limitation constraining willingness to pay: ${profile.capabilityLimitation}`,
      `- Assumption-only contribution check: at ${economics.monthlyOperationsPerCustomer.toLocaleString("en-GB")} hosted billable actions/customer-month, current proposal contribution is ${money(economics.contributionAtCurrentAnchorEurPerCustomerMonth)} per customer-month before shared fixed cost; assumed positive marginal-contribution base floor is ${money(economics.minimumBasePriceForPositiveMarginalContributionEurPerMonth)}/month. The modeled base needed to cover shared fixed cost plus capex at 10/100/1,000/10,000 customers is ${Object.entries(economics.minimumBaseForPreTaxCashBreakEvenAtCustomerCountsEurPerMonth).map(([count, amount]) => `${count}: ${money(amount)}`).join(", ")}. This is arithmetic under unverified inputs, not a recommended or sustainable price.`,
      `- Price decision: retain only as an unvalidated interview anchor; no defensible launch price or BESA-attributable savings are evidenced. Do not increase or sell.`,
      `- Proof required: establish baseline labor and build/maintenance cost for this specific buyer; demonstrate a protected production operation, entitlement boundary and recurring paid utility; validate conversion and ongoing support cost.`,
      `- Price-evidence maturity: value 1/10; comparable differentiation 2/10; simplicity 8/10; conversion 1/10; revenue scalability 3/10; marginal profitability 1/10; support/operations evidence 2/10; paid technical enforceability 2/10; transparency 8/10; external evidence 1/10. These are rubric-based evidence scores, not customer-value scores.\n`,
    ].join("\n");
  }).join("\n");
  const snapshots = model.snapshots.map((row) => `| ${row.scenario} | ${row.month} | ${row.customers} | ${money(row.recurringSubscriptionMrrEur)} | ${money(row.usageRevenueEur)} | ${money(row.refundsEur)} | ${money(row.mrrEur)} | ${money(row.operatingProfitEur)} | ${money(row.freeCashFlowPreTaxEur)} | ${money(row.ownerAdjustedFreeCashFlowPreTaxEur)} | ${row.founderHoursPerMonth} |`).join("\n");
  const scale = model.scales.filter((row) => row.scenario === "base").map((row) => `| ${row.customerCount.toLocaleString("en-GB")} | ${money(row.monthlyRevenueEur)} | ${money(row.monthlyOperatingProfitEur)} | ${money(row.monthlyFreeCashFlowPreTaxEur)} | ${row.founderHoursPerMonth} |`).join("\n");
  const sensitivity = model.sensitivity.map((row) => `| ${row.dimension} | ${row.factor}x | ${row.customers} | ${money(row.mrrEur)} | ${money(row.operatingProfitEur)} | ${money(row.freeCashFlowPreTaxEur)} | ${row.freeCashFlowMarginPercent}% |`).join("\n");
  return `# Operation Mint: founder-locked monetization review\n\n> Status: research artifact only. No prices are approved, offered, billed, or active. V2_LAUNCH_STATUS: FOUNDER_LOCKED. No Stripe request or payment qualification was performed.\n\n## Executive decision\n\nDo not raise or activate any of the 23 existing profile prices. Keep them only as non-binding price-test anchors. The repository has implementation descriptions and proposed meters, but no verified BESA buyer savings, paid demand, usage mix, customer acquisition cost, support cost, or total cost per operation. Some relevant functionality is partial or unavailable. Higher prices cannot be justified by regulated context alone. All recommendedLaunchPriceEur fields are intentionally null.\n\nThe strongest candidate architecture is: preserve the open protocol and local/offline use; sell only genuinely maintained commercial distributions, separately contracted OEM rights/assets, or authenticated, idempotent hosted verification that is measurable and has real operational value. Do not charge for local open-protocol execution. Profiles should be priced only when a buyer and supportable value unit are demonstrated.\n\n## Existing 23-price audit\n\nThe catalog below is generated from site/profiles.json; commercial/pricing-catalog.v1.json is the canonical generated, founder-locked research artifact. Each anchor is challenged individually against the buyer, operation boundary, actual alternatives, and the explicit implementation limitation. The evidence scores measure evidence maturity (1 = unverified hypothesis, 10 = repeatable customer-backed evidence), not product attractiveness.\n\n${profileSections}\n## Revenue layers and release state\n\n| Layer | Proposed structure | Decision | Missing proof / constraints |\n|---|---|---|---|\n| Open protocol | Existing open-source terms; local authorization and offline verification | Preserve; not billable by default | Do not retroactively restrict rights or meter customer-run operations without a valid contract. |\n| Regulatory module | Evaluate EUR 299–1,499/month per module only after demand and maintained value are proven | Not offered | Actual schemas/receiver connectors vary; customer value, support, update burden and paid entitlement enforcement are unverified. |\n| Enterprise infrastructure | Evaluate EUR 1,499–9,999/month for committed capacity, multi-entity controls, maintained compatibility and defined support | Not offered | Those service obligations/capabilities are not generally qualified; do not imply SLA or support promise. |\n| Multi-regulatory | Evaluate EUR 4,999–24,999/month for a defined module set, entity count and volume commitment | Not offered; no unlimited bundle | No measured incremental willingness-to-pay; double-charging shared operations must be prevented. |\n| OEM / redistribution | Evaluate EUR 25,000–250,000+ annual contracts for maintained distributions, independent rights or capacity obligations | Not offered | MIT/open rights are not exclusive. Contract value, royalties, downstream reporting and support scope need validation. |\n| Usage | Contracted event rate for successful hosted commercial-verifier work only | Inactive | Must be idempotently measured once; retries must not double bill. Local open-source verification remains free of BESA meter dependence. |\n\nAn economically better unit may be reporting entity, carrier/filer, operator, product portfolio, facility, platform, or tenant as specified per row in the catalog. A flat base-plus-use design is easy to understand but may misalign with workload; annual minimums should be considered only after observed distribution and capacity data.\n\n## Cost and payment sensitivity\n\nCurrent Stripe Germany public pricing checked 14 December 2026: standard EEA cards 1.5% + EUR 0.25 per successful charge; Stripe Billing 0.7% of subscription volume; one-time paid Invoicing 0.4%; Managed Payments adds 3.5% per successful transaction, in addition to processing fees. Actual payment mix, contract, international charges and tax treatment change the result. Billing subscription invoices and one-time invoice fees are distinct; they are not added indiscriminately. Sources: [Stripe Germany pricing](https://stripe.com/en-de/pricing), [Managed Payments pricing](https://stripe.com/en-de/managed-payments/pricing).\n\nThe included simulation applies 1.5% + EUR 0.25 to modeled monthly card receipts and 0.7% to subscription revenue. It does not include 0.4% one-time invoice fees. A separate 3.5% Managed Payments sensitivity is shown but is not part of base revenue/cost; the calculation excludes tax-on-top and does not qualify Managed Payments. This fee stack is a cost illustration, not a recommendation to use Stripe.\n\nGross profit subtracts only modeled infrastructure and per-operation costs. Contribution subtracts payment fees, support and modeled acquisition. Operating profit subtracts fixed OPEX. Pre-tax free cash flow subtracts modeled capex. Taxes, refunds/disputes, FX, working capital, insurance, legal entity costs, security incidents, and full founder compensation are excluded; therefore the model cannot substantiate actual FCF margin or after-tax profit.\n\n## 60-month model\n\nAll customer acquisition, conversion, churn, usage, pricing, unit costs and founder-hour values are assumptions, not BESA historical metrics. The conservative case is zero customers/revenue but keeps EUR 2,500/month costs. Base assumes 1,000 monthly developer prospects, 10% activation, 1% paid conversion of activated users (one new customer/month expected), 1.5% churn, one profile module at EUR 349 plus 2,500 billable hosted operations at EUR 0.01. Aggressive requires 5,000 prospects/month, 20% activation, 2% paid conversion (20 new/month expected), 1% churn, two EUR 499 modules and 10,000 hosted operations/customer. Aggressive is a stress case, not a forecast of likely distribution.\n\n| Case | Month | Expected active customers | Revenue / MRR | Operating profit | Pre-tax FCF | Founder hours / month |\n|---|---:|---:|---:|---:|---:|---:|\n${snapshots}\n\nThese assumptions do not establish probability, demand or 90% FCF. In the base case month 12 is loss-making; improving average price or operation count is not a substitute for validating conversion and cost. At scale, the model's founder hours grow by the explicitly assumed per-customer amount, but the model does not capture nonlinear support, security or regulatory operations.\n\n### Base unit-economics sensitivity at fixed month-60 customer count\n\n| Paying customers | Monthly revenue | Operating profit | Pre-tax FCF | Founder hours/month |\n|---:|---:|---:|---:|---:|\n${scale}\n\nScale table holds active customer count constant for a representative month; it is not an acquisition forecast. Revenue is mathematically linear because one-module usage assumptions are fixed. Costs and workload are not proven linear.\n\nMachine-readable assumptions and full 180-row monthly model: commercial/operation-mint-assumptions.v1.json, commercial/operation-mint-monthly.csv, commercial/operation-mint-scale-cases.csv. Reproduce with npm run commercial:pricing; verify with npm run commercial:pricing:check.\n\n## Competitor and alternative evidence\n\n| Workflow | Published alternative evidence (checked 2026-12-14) | Scope caveat for BESA |\n|---|---|---|\n| EUDR | EUDRplot lists EUR 39/99/199 monthly tiers with filing, supplier/product records, risk assessment and API on upper tier. Clearlane lists EUR 149/workspace/month, with data collection, geodata checks and evidence dossier. | Both provide broader operational EUDR workflow than BESA's pre-send exact-action authorization; their prices show the BESA EUR 349 anchor is not self-evidently cheap or valuable, not a direct apples-to-apples comparator. |\n| DORA / CRA | Vendorica publishes EUR 249 Essentials and EUR 899 Professional, including vendor-risk/compliance functions; ReportAct publishes EUR 299/month/location for broader regulatory services and volume tiers. | These are compliance/workflow products, not a direct receiver-side authorization primitive. They constrain broad SaaS price positioning but cannot prove BESA value. |\n| EMIR | LSEG's published 2026 standard repository license is EUR 4,300/year including 2,000 UTIs; EMIRate lists EUR 100/month automated upload plus setup/ramp-up fees and repository charges. | Both perform/report or provide infrastructure outside BESA's current scope; comparing their whole workflow cost against BESA would overstate BESA value. |\n| Billing rail | Stripe Germany lists 0.7% subscription volume and 1.5% + EUR 0.25 standard EEA card processing; Managed Payments adds 3.5% per successful transaction. | Stripe is a cost provider, not a competitor or proof that MoR is qualified. |\n\nSources: [EUDRplot pricing](https://eudrplot.com/pricing), [Clearlane pricing](https://www.clearlane.eu/pricing/), [Vendorica pricing](https://vendorica.com/pricing/), [ReportAct pricing](https://reportact.com/pricing), [LSEG 2026 EMIR TR pricing](https://www.lseg.com/en/post-trade/regulatory-reporting/solutions/emir-reporting/emir-trade-repository-pricing), [EMIRate pricing](https://www.emir-ate.com/en/emir-reporting/pricing), [Stripe Germany pricing](https://stripe.com/en-de/pricing), [Stripe Managed Payments pricing](https://stripe.com/en-de/managed-payments/pricing). Vendor pricing is self-published and can change. Direct prices for every one of BESA's 23 narrow profiles were not found; absent evidence is not evidence that a market or competitor does not exist.\n\n## Price validation war room\n\nFor each module, the first discovery call should establish: named budget owner; existing tool/build/manual workflow; annual engineering and operations hours; affected action count; exact failure or delay cost attributable to the protected boundary; willingness to pay for BESA specifically; whether buyer can enforce the gateway; required schema/receiver availability; procurement/security review; annual versus monthly preference; and support expectation. No price is live and no customer experiment was run.\n\nSuggested decision rule for later founder-approved testing: raise only when at least three independent qualified buyers accept the same documented paid scope at the tested level and contribution remains positive under a 2x direct-cost stress case; lower or redesign if multiple qualified evaluators confirm price—not product/scope gaps—as the primary barrier and a lower price still covers measured support/security burden. Stop pursuing a module if no receiver can enforce it, no buyer owns the budget, or recurring maintenance exceeds expected contribution. These are proposed validation thresholds, not observed results.\n\n## Risks and decision\n\n- No launch price is recommended today; founder approval and willingness-to-pay research are missing.\n- A hypothetical meter cannot bill locally executed protocol operations. Hosted verifier metering must be contractually clear and duplicate-safe.\n- No claim of 90–99% FCF is supported. Small-scale fixed costs dominate; at higher scale founder support and regulatory maintenance can rise nonlinearly.\n- OEM economics require careful license review; open-source redistribution cannot be misrepresented as exclusive.\n- Managed Payments cost may materially reduce contribution and its suitability/qualification is deferred.\n- No live billing, checkout, price activation, account setting change, or customer commitment occurred.\n`;
}

function renderQualifiedDossier(catalog, model) {
  let report = renderDossier(catalog, model);
  const pilotSection = `## Standardized paid-pilot specification (internal; not available)\n\nStatus: NOT QUOTEABLE. This is a founder-review specification, not an offer, customer commitment, or approved price. No pilot has been sold or run.\n\nBuyer hypothesis: a B2B platform or regulated software provider that owns a protected execution boundary, has a named security/platform budget owner, and can install a receiver-controlled BESA gateway. Validate an existing manual or internal control and its attributable operating cost before proposing a pilot.\n\nScope hypothesis: one customer-owned, non-production environment; one named integration and operation family; synthetic or customer-authorized test data; a fixed evaluation window and request ceiling to be agreed in writing. Prove an allowed exact action, rejection of a tampered or unauthorized action, replay rejection, and independent receipt verification. No authority filing, production traffic, legal-compliance determination, or third-party acceptance is included.\n\nAcceptance evidence: customer-observable test commands and results; exact configuration and software versions; positive and negative outcomes; an independently verifiable evidence artifact; measured setup effort and operating cost; and a jointly reviewed list of limitations. A test passes only if rejected actions do not invoke the protected handler. External regulatory acceptance is out of scope unless separately provisioned and proven.\n\nCommercial hypothesis: fixed-fee paid evaluation, with amount, currency, taxes, payment terms, cancellation/refund terms, data handling, support boundary, and any production conversion specified only after founder approval and customer validation. No automatic renewal, usage overage, or production entitlement. Do not select or advertise a numeric pilot price from this document.\n\nOperating boundary: standardized self-service instructions and bounded technical support; no bespoke code fork, unlimited integration work, unsupported SLA, customer data retention beyond the agreed evaluation, or live billing activation. Any material support or security obligation must be costed before quoting.\n\nConversion evidence: record buyer role, existing budget/workflow, measurable time or cost change, technical fit, procurement requirements, explicit willingness-to-pay range, support consumed, and a production decision. Internal tests and expressions of interest are not paid-pilot or adoption evidence. Founder approval is required before external outreach, quotation, contracting, or payment collection.\n\n`;
  const pilotAnchor = "## Risks and decision\n\n- No launch price is recommended today;";
  if (!report.includes(pilotAnchor)) throw new Error("Could not find paid-pilot insertion point in generated dossier");
  report = report.replace(pilotAnchor, `${pilotSection}${pilotAnchor}`);
  const replacements = [
    [
      "Gross profit subtracts only modeled infrastructure and per-operation costs. Contribution subtracts payment fees, support and modeled acquisition. Operating profit subtracts fixed OPEX. Pre-tax free cash flow subtracts modeled capex. Taxes, refunds/disputes, FX, working capital, insurance, legal entity costs, security incidents, and full founder compensation are excluded; therefore the model cannot substantiate actual FCF margin or after-tax profit.",
      "Gross profit is net of modeled refunds and subtracts variable infrastructure and operation costs. Contribution further subtracts card, Billing, FX, dispute, support, and customer-acquisition costs. Fixed operating cost is itemized for shared infrastructure/monitoring, legal/accounting, security maintenance, regulatory schema/profile maintenance, insurance, founder cash compensation, and other costs. Pre-tax FCF subtracts capex. A separate owner-adjusted FCF deducts imputed founder time at the scenario rate; it is an economic view, not a cash expense. Tax/VAT and working-capital timing remain excluded because entity, contract and settlement assumptions are unverified, so after-tax profit is not stated.",
    ],
    [
      "| Case | Month | Expected active customers | Revenue / MRR | Operating profit | Pre-tax FCF | Founder hours / month |\n|---|---:|---:|---:|---:|---:|---:|",
      "| Case | Month | Customers | Subscription MRR | Usage revenue | Refunds | Net monthly revenue (not contracted MRR) | Operating profit | Pre-tax FCF | Owner-adjusted pre-tax FCF | Founder hours |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ],
    [
      "Machine-readable assumptions and full 180-row monthly model: commercial/operation-mint-assumptions.v1.json, commercial/operation-mint-monthly.csv, commercial/operation-mint-scale-cases.csv. Reproduce with npm run commercial:pricing; verify with npm run commercial:pricing:check.",
      "Machine-readable assumptions, all 180 scenario-month rows, cost breakdowns, sensitivities and scale cases are in commercial/operation-mint-assumptions.v1.json, commercial/operation-mint-model.v1.json, commercial/operation-mint-monthly.csv, commercial/operation-mint-scale-cases.csv and commercial/operation-mint-sensitivity.csv. Reproduce with npm run commercial:pricing; verify with npm run commercial:pricing:check. All non-observed inputs remain assumptions; pre-tax and owner-adjusted FCF are not forecasts.",
    ],
  ];
  for (const [before, after] of replacements) {
    if (!report.includes(before)) throw new Error("Generated commercial dossier source changed; review its economic disclosures before regeneration");
    report = report.replace(before, after);
  }
  return report;
}

async function writeOrCheck(file, expected, checkOnly) {
  if (!checkOnly) {
    await writeFile(file, expected, "utf8");
    return;
  }
  let actual;
  try { actual = await readFile(file, "utf8"); } catch { throw new Error(`Missing generated pricing artifact: ${path.relative(root, file)}`); }
  if (normalizeGeneratedText(actual) !== normalizeGeneratedText(expected)) {
    throw new Error(`Generated pricing artifact is stale: ${path.relative(root, file)}`);
  }
}

const checkOnly = process.argv.includes("--check");
if (checkOnly && process.argv.includes("--write")) throw new Error("Use only one pricing generation mode");
const [profilesText, inputText] = await Promise.all([readFile(profilePath, "utf8"), readFile(modelInputPath, "utf8")]);
const profiles = JSON.parse(profilesText);
const inputs = JSON.parse(inputText);
const catalog = buildCatalog(profiles, inputs.asOf, inputs.scenarios.base);
const model = createModel(inputs);
const modelDocument = {
  schemaVersion: 1,
  modelId: "besa-operation-mint-illustrative-model",
  currency: "EUR",
  classification: inputs.classification,
  asOf: inputs.asOf,
  assumptions: inputs,
  formulas: {
    newCustomers: "monthlyDeveloperAcquisition * activationRate * paidConversionRate",
    activeCustomers: "priorMonthCustomers * (1 - monthlyCustomerChurnRate) + newCustomers",
    subscriptionRevenue: "activeCustomers * modulesPerCustomer * monthlySubscriptionPerModuleEur",
    usageRevenue: "activeCustomers * monthlyBillableOperationsPerCustomer * usagePricePerOperationEur",
    costOfRevenue: "activeCustomers * variableInfrastructureCostPerCustomerMonthEur + billableOperations * directCostPerOperationEur",
    refunds: "grossRevenue * refundRate; netRevenue = grossRevenue - refunds",
    processingFees: "grossRevenue * cardFeeRate + activeCustomers * cardFeeFixedEurPerPayment + unrecovered refunded processing fees",
    billingFees: "subscriptionRevenue * billingFeeRate",
    otherPaymentRiskCosts: "grossRevenue * internationalPaymentShare * fxFeeRate + grossRevenue * disputeRate * disputeFeeEur",
    contributionProfit: "netRevenue - costOfRevenue - processingFees - billingFees - FX/dispute fees - supportCost - acquisitionCost",
    operatingProfit: "contributionProfit - fixedOperatingCostPerMonthEur",
    freeCashFlowPreTax: "operatingProfit - capexPerMonthEur",
    ownerAdjustedFreeCashFlowPreTax: "freeCashFlowPreTax - founderHoursPerMonth * founderEconomicCostPerHourEur (non-cash opportunity-cost view)",
  },
  snapshots: model.snapshots,
  monthlyRows: model.rows,
  scaleCases: model.scales,
  sensitivity: model.sensitivity,
};
let page = await readFile(pricingPagePath, "utf8");
const tableToken = "<tbody>\n<!-- GENERATED_PROFILE_PRICING -->\n</tbody>";
const beginMarker = "<!-- PRICING_ROWS_BEGIN -->";
const endMarker = "<!-- PRICING_ROWS_END -->";
if (!page.includes(tableToken) && !(page.includes(beginMarker) && page.includes(endMarker))) {
  if (checkOnly) throw new Error("Pricing page is missing the generated catalog marker");
  const start = page.indexOf("<tbody>");
  const end = page.indexOf("</tbody>", start);
  if (start < 0 || end < 0) throw new Error("Could not locate profile pricing table body");
  page = `${page.slice(0, start)}${tableToken}${page.slice(end + "</tbody>".length)}`;
}
const rendered = renderPricingTable(catalog);
if (page.includes(beginMarker) && page.includes(endMarker)) {
  const start = page.indexOf(beginMarker) + beginMarker.length;
  const end = page.indexOf(endMarker, start);
  if (end < 0) throw new Error("Malformed generated pricing table markers");
  const between = page.slice(start, end);
  if (checkOnly && normalizeGeneratedText(between) !== `\n${rendered}\n`) throw new Error("Generated pricing rows are stale");
  if (!checkOnly) page = `${page.slice(0, start)}\n${rendered}\n${page.slice(end)}`;
} else {
  const start = page.indexOf(tableToken);
  if (start < 0) throw new Error("Could not locate generated pricing table placeholder");
  const replacement = `<tbody>\n${beginMarker}\n${rendered}\n${endMarker}\n</tbody>`;
  page = `${page.slice(0, start)}${replacement}${page.slice(start + tableToken.length)}`;
}
const products = catalog.profiles;
const monthlyColumns = Object.keys(model.rows[0]);
const scaleColumns = Object.keys(model.scales[0]);
const sensitivityColumns = Object.keys(model.sensitivity[0]);
if (!checkOnly) {
  await mkdir(path.dirname(catalogPath), { recursive: true });
  await mkdir(path.dirname(dossierPath), { recursive: true });
}
await Promise.all([
  writeOrCheck(catalogPath, `${JSON.stringify(catalog, null, 2)}\n`, checkOnly),
  writeOrCheck(modelPath, `${JSON.stringify(modelDocument, null, 2)}\n`, checkOnly),
  writeOrCheck(monthlyCsvPath, csv(model.rows, monthlyColumns), checkOnly),
  writeOrCheck(scaleCsvPath, csv(model.scales, scaleColumns), checkOnly),
  writeOrCheck(sensitivityCsvPath, csv(model.sensitivity, sensitivityColumns), checkOnly),
  writeOrCheck(dossierPath, renderQualifiedDossier(catalog, model), checkOnly),
  writeOrCheck(pricingPagePath, page, checkOnly),
]);
process.stdout.write(`${checkOnly ? "PASS" : "BUILT"}: ${products.length} founder-locked profile hypotheses and ${model.rows.length} modeled months across ${Object.keys(inputs.scenarios).length} scenarios.\n`);
