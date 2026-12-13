export function createProcessRateLimiter({ limit = 120, windowMs = 60_000, maxKeys = 10_000,
  clock = Date.now } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || !Number.isSafeInteger(windowMs) || windowMs < 1 ||
      !Number.isSafeInteger(maxKeys) || maxKeys < 1 || typeof clock !== "function") {
    throw new TypeError("valid process rate-limit settings are required");
  }
  const windows = new Map();
  return (key) => {
    if (typeof key !== "string" || key.length < 1 || key.length > 256) return false;
    const now = clock();
    const current = windows.get(key);
    if (current && now - current.start < windowMs) {
      if (current.count >= limit) return false;
      current.count += 1;
      return true;
    }
    if (current) windows.delete(key);
    while (windows.size > 0) {
      const [oldestKey, oldest] = windows.entries().next().value;
      if (now - oldest.start < windowMs) break;
      windows.delete(oldestKey);
    }
    if (windows.size >= maxKeys) return false;
    windows.set(key, { start: now, count: 1 });
    return true;
  };
}
