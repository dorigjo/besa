import { isIP } from "node:net";
import { createHmac } from "node:crypto";

export function sourceRateLimitHash(databaseUrl, address) {
  return createHmac("sha256", databaseUrl).update(`besa-source-rate-limit-v1\0${address}`).digest("hex");
}

export function normalizedIp(value) {
  if (typeof value !== "string") return undefined;
  if (value.includes("%")) return undefined;
  const version = isIP(value);
  if (version === 4) return value;
  if (version !== 6) return undefined;
  // URL serializes IPv6 consistently, including IPv4-mapped addresses.
  const address = new URL(`http://[${value}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(address);
  if (!mapped) return address;
  const high = parseInt(mapped[1], 16), low = parseInt(mapped[2], 16);
  return `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
}

export function createClientAddressResolver(proxies = []) {
  if (!Array.isArray(proxies) || proxies.length > 64 || new Set(proxies).size !== proxies.length ||
      proxies.some(address => typeof address !== "string" || !normalizedIp(address)) ||
      new Set(proxies.map(normalizedIp)).size !== proxies.length) {
    throw new TypeError("trusted proxies must be unique literal IP addresses");
  }
  const trusted = new Set(proxies.map(normalizedIp));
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
