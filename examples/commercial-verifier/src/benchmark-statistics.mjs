export function median(values) {
  if (!Array.isArray(values) || !values.length || values.some(value => !Number.isFinite(value))) {
    throw new TypeError("median requires finite samples");
  }
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : sorted[middle - 1] / 2 + sorted[middle] / 2;
}
