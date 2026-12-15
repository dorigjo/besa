/** FDA timing-window check for the protected admission boundary, not a filing acknowledgement. */
export function evaluateFdaPriorNoticeTimingV2(
  attributes: Record<string, string>,
  at: Date,
): { valid: boolean; reasonCode: string } {
  const now = at instanceof Date ? at.getTime() : Number.NaN;
  const arrival = Date.parse(attributes.arrivalAt ?? "");
  const sent = attributes.shipmentSentAt === undefined ? undefined : Date.parse(attributes.shipmentSentAt);
  if (!Number.isFinite(now) || !Number.isFinite(arrival) || arrival <= now ||
      (attributes.submissionMethod !== "ACE" && attributes.submissionMethod !== "PNSI")) {
    return { valid: false, reasonCode: "FDA_PRIOR_NOTICE_TIME_CONTEXT_INVALID" };
  }
  if (attributes.arrivalMode === "INTERNATIONAL_MAIL") {
    return Number.isFinite(sent) && (sent as number) > now
      ? { valid: true, reasonCode: "FDA_PRIOR_NOTICE_MAIL_SUBMISSION_WINDOW_OPEN" }
      : { valid: false, reasonCode: "FDA_PRIOR_NOTICE_MAIL_MUST_PRECEDE_DISPATCH" };
  }
  const minimumHours = { ROAD: 2, RAIL: 4, AIR: 4, WATER: 8 }[attributes.arrivalMode];
  if (!minimumHours) return { valid: false, reasonCode: "FDA_PRIOR_NOTICE_ARRIVAL_MODE_UNSUPPORTED" };
  const earliestArrival = now + minimumHours * 60 * 60 * 1000;
  const maximumLookahead = (attributes.submissionMethod === "ACE" ? 30 : 15) * 24 * 60 * 60 * 1000;
  if (arrival < earliestArrival) return { valid: false, reasonCode: "FDA_PRIOR_NOTICE_MINIMUM_NOTICE_NOT_MET" };
  if (arrival - now > maximumLookahead) return { valid: false, reasonCode: "FDA_PRIOR_NOTICE_MAXIMUM_LOOKAHEAD_EXCEEDED" };
  return { valid: true, reasonCode: "FDA_PRIOR_NOTICE_TIMING_WINDOW_OPEN" };
}
