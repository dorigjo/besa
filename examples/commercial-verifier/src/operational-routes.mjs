export async function handleOperationalRoute(req, { pool, send }) {
  if (req.method !== "GET") return false;
  if (req.url === "/health") {
    send(200, { status: "ok" });
    return true;
  }
  if (req.url !== "/ready") return false;
  try {
    await pool.query("SELECT 1");
    send(200, { status: "ready" });
  } catch {
    send(503, { status: "not_ready", reasonCode: "DATABASE_UNAVAILABLE" });
  }
  return true;
}
