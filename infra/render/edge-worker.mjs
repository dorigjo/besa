export default {
  async fetch(request, env) {
    let origin;
    try { origin = new URL(env.BESA_RENDER_ORIGIN); }
    catch { return new Response("Unavailable", { status: 503 }); }
    if (origin.protocol !== "https:" || !/^[a-z0-9-]+\.onrender\.com$/.test(origin.hostname) ||
        origin.pathname !== "/" || origin.search || origin.hash || origin.username || origin.password ||
        !/^[A-Za-z0-9_-]{43,128}$/.test(env.BESA_EDGE_INGRESS_SECRET ?? "")) {
      return new Response("Unavailable", { status: 503 });
    }
    const incoming = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP");
    if (!ip || incoming.protocol !== "https:") return new Response("Forbidden", { status: 403 });
    const target = new URL(origin);
    target.pathname = incoming.pathname;
    target.search = incoming.search;
    const headers = new Headers(request.headers);
    for (const name of ["host", "x-besa-edge-auth", "x-besa-edge-client", "x-forwarded-for",
      "x-forwarded-host", "x-forwarded-proto", "cf-connecting-ip"]) headers.delete(name);
    headers.set("x-besa-edge-auth", env.BESA_EDGE_INGRESS_SECRET);
    headers.set("x-besa-edge-client", ip);
    const response = await fetch(new Request(target, request), {
      headers, redirect: "manual", cache: "no-store",
    });
    const result = new Response(response.body, response);
    result.headers.set("Cache-Control", "no-store");
    return result;
  },
};
