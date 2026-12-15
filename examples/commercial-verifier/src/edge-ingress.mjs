import { timingSafeEqual } from "node:crypto";
import { normalizedIp } from "./source-admission.mjs";

export function createEdgeIngress(secret) {
  if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{43,128}$/.test(secret)) {
    throw new TypeError("BESA_EDGE_INGRESS_SECRET must be a high-entropy base64url secret");
  }
  const expected = Buffer.from(secret);
  return request => {
    const supplied = request.headers["x-besa-edge-auth"];
    if (typeof supplied !== "string" || !/^[A-Za-z0-9_-]+$/.test(supplied) || supplied.length !== expected.length ||
        !timingSafeEqual(Buffer.from(supplied), expected)) return undefined;
    return normalizedIp(request.headers["x-besa-edge-client"]);
  };
}
