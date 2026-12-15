import { isIP } from "node:net";

function normalizedIp(value) {
  if (typeof value !== "string") return undefined;
  const address = value.startsWith("::ffff:") && isIP(value.slice(7)) === 4 ? value.slice(7) : value;
  return isIP(address) ? address : undefined;
}

export function createClientAddressResolver(proxies = []) {
  if (!Array.isArray(proxies) || proxies.length > 64 || new Set(proxies).size !== proxies.length ||
      proxies.some(address => typeof address !== "string" || normalizedIp(address) !== address)) {
    throw new TypeError("trusted proxies must be unique literal IP addresses");
  }
  const trusted = new Set(proxies);
  return request => {
    const remote = normalizedIp(request?.socket?.remoteAddress);
    if (!remote) throw new TypeError("invalid socket address");
    if (!trusted.has(remote)) return remote;
    const forwarded = request.headers?.["x-forwarded-for"];
    if (typeof forwarded !== "string" || forwarded.length > 1024) throw new TypeError("invalid forwarding chain");
    const chain = forwarded.split(",").map(part => normalizedIp(part.trim()));
    if (chain.length > 16 || chain.some(address => !address)) throw new TypeError("invalid forwarding chain");
    for (let index = chain.length - 1; index >= 0; index--) if (!trusted.has(chain[index])) return chain[index];
    return chain[0];
  };
}

export async function admitSourceRequest(req, { resolveClientAddress, consumeSourceRateLimit, send }) {
  let address;
  try { address = resolveClientAddress(req); }
  catch { req.resume(); send(400, { valid: false, reasonCode: "SOURCE_ADDRESS_INVALID" }); return false; }
  let allowed;
  try { allowed = await consumeSourceRateLimit(address); }
  catch { req.resume(); send(503, { valid: false, reasonCode: "RATE_LIMIT_STORE_UNAVAILABLE" }); return false; }
  if (allowed !== true) { req.resume(); send(429, { valid: false, reasonCode: "RATE_LIMITED" }); return false; }
  return true;
}
