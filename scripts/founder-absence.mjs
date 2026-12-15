import { pathToFileURL } from "node:url";

// Weekly planning assumptions, not observed incident or support rates.
export const defaults = Object.freeze({ fixedHours: 2, minutesPerTicket: 30,
  ticketsPerCustomer: 0.1, incidentsPerWeek: 0.25, hoursPerIncident: 3,
  requestsPerCustomer: 10_000, requestFailureRate: 0.00001,
  escalationFraction: 0.001, minutesPerEscalation: 15 });

export function simulateAbsence(customers, overrides = {}) {
  const a = { ...defaults, ...overrides };
  if (!Number.isSafeInteger(customers) || customers < 0 ||
      Object.keys(overrides).some(key => !(key in defaults)) ||
      Object.values(a).some(value => !Number.isFinite(value) || value < 0) ||
      a.requestFailureRate > 1 || a.escalationFraction > 1) throw new RangeError("invalid workload assumptions");
  const requests = customers * a.requestsPerCustomer;
  const tickets = customers * a.ticketsPerCustomer;
  const escalations = requests * a.requestFailureRate * a.escalationFraction;
  const hours = { maintenance: a.fixedHours, support: tickets * a.minutesPerTicket / 60,
    incidents: a.incidentsPerWeek * a.hoursPerIncident, escalations: escalations * a.minutesPerEscalation / 60 };
  const weeklyHours = Object.values(hours).reduce((sum, value) => sum + value, 0);
  if (!Number.isFinite(weeklyHours) || !Number.isFinite(requests)) throw new RangeError("workload overflow");
  return { customers, requests, tickets, escalations, hours, weeklyHours, underFiveHours: weeklyHours < 5 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify({ scope: "illustrative weekly expectations, not measured staffing",
    assumptions: defaults, rows: [10, 100, 1000, 10000].map(n => simulateAbsence(n)),
    limitations: ["incident tails and simultaneous outages are not modeled", "human ownership remains necessary"] }, null, 2) + "\n");
}
