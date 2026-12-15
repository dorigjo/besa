import { isIP } from "node:net";

const MAX_FORWARDED_HOPS = 16;

function normalizedIp(value) {
  if (typeof value !== "string") return undefined;
  const address = value.startsWith("::ffff:") && isIP(value.slice(7)) === 4 ? value.slice(7) : value;
  return isIP(address) ? address : undefined;
}

export function createClientAddressResolver(trustedProxyAddresses = []) {
  if (!Array.isArray(trustedProxyAddresses) || trustedProxyAddresses.length > 64 ||
      trustedProxyAddresses.some((address) => typeof address !== "string" || normalizedIp(address) !== address) ||
      new Set(trustedProxyAddresses).size !== trustedProxyAddresses.length) {
    throw new TypeError("trusted proxy addresses must be unique literal IP addresses");
  }
  const trusted = new Set(trustedProxyAddresses);
  return (request) => {
    const remote = normalizedIp(request?.socket?.remoteAddress);
    if (!remote) throw new TypeError("request socket address is invalid");
    if (!trusted.has(remote)) return remote;
    const forwarded = request.headers?.["x-forwarded-for"];
    if (typeof forwarded !== "string" || forwarded.length > 1024) {
      throw new TypeError("trusted proxy must provide a bounded X-Forwarded-For chain");
    }
    const chain = forwarded.split(",").map((part) => part.trim());
    if (chain.length < 1 || chain.length > MAX_FORWARDED_HOPS || chain.some((part) => !normalizedIp(part))) {
      throw new TypeError("trusted proxy forwarding chain is invalid");
    }
    for (let index = chain.length - 1; index >= 0; index--) {
      const address = normalizedIp(chain[index]);
      if (!trusted.has(address)) return address;
    }
    return normalizedIp(chain[0]);
  };
}
