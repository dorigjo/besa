const MAX_SAMPLES_PER_METRIC = 50_000;

export function createBenchmarkMetrics() {
  const samples = new Map();
  return Object.freeze({
    observe(name, elapsedMs) {
      if (typeof name !== "string" || !/^[a-z][a-z0-9_.-]{0,63}$/.test(name) ||
          !Number.isFinite(elapsedMs) || elapsedMs < 0) return;
      let values = samples.get(name);
      if (!values) samples.set(name, values = []);
      if (values.length < MAX_SAMPLES_PER_METRIC) values.push(elapsedMs);
    },
    snapshotAndReset() {
      const output = {};
      for (const [name, values] of samples) {
        const sorted = [...values].sort((a, b) => a - b);
        const percentile = (fraction) => Number(sorted[Math.min(sorted.length - 1,
          Math.ceil(fraction * sorted.length) - 1)].toFixed(3));
        output[name] = { samples: values.length, p50Ms: percentile(0.5), p95Ms: percentile(0.95),
          p99Ms: percentile(0.99), maxMs: Number(sorted.at(-1).toFixed(3)) };
      }
      samples.clear();
      return output;
    },
  });
}
