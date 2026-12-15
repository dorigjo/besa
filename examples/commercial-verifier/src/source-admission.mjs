export async function admitSourceRequest(req, { resolveClientAddress, consumeSourceRateLimit, send, requireJson = false }) {
  let address;
  try { address = resolveClientAddress(req); }
  catch { req.resume(); send(400, { valid: false, reasonCode: "SOURCE_ADDRESS_INVALID" }); return false; }
  let allowed;
  try { allowed = await consumeSourceRateLimit(address); }
  catch { req.resume(); send(503, { valid: false, reasonCode: "RATE_LIMIT_STORE_UNAVAILABLE" }); return false; }
  if (!allowed) { req.resume(); send(429, { valid: false, reasonCode: "RATE_LIMITED" }); return false; }
  if (requireJson && req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    req.resume(); send(415, { valid: false, reasonCode: "CONTENT_TYPE_UNSUPPORTED" }); return false;
  }
  return true;
}
