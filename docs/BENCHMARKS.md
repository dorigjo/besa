# Besa v1.1 benchmark

This benchmark measures the local, synchronous cryptographic and policy paths
used by exact-action verification. It is a reproducible engineering reference,
not an SLA and not a hosted-service latency claim.

## Reproduce

```bash
npm ci
npm run benchmark
```

The default run records 250 samples after 100 warmup iterations. Each sample
times ten operations and reports microseconds per operation. Increase the sample
count with `BESA_BENCHMARK_ITERATIONS` (accepted range: 100-100000).

```bash
BESA_BENCHMARK_ITERATIONS=1000 npm run benchmark
```

## Reference run

Recorded on 2026-09-22 with:

- Besa 1.1.0
- Node.js v24.20.0
- Windows `win32 10.0.26200 x64`
- Intel Core i3-1005G1 CPU at 1.20 GHz
- 250 measured samples, 100 warmups, 10 operations per sample

| Operation | Median (us) | p95 (us) | p99 (us) |
| --- | ---: | ---: | ---: |
| Canonicalize action | 5.67 | 10.64 | 20.88 |
| Hash action envelope | 21.56 | 40.42 | 56.18 |
| Verify action capability | 583.21 | 741.05 | 966.34 |
| Evaluate action policy | 51.85 | 81.98 | 128.17 |
| Verify delegation, capability, and evidence | 3116.46 | 6309.71 | 6698.38 |

## Method

`src/benchmark.ts` constructs one deterministic high-risk action, policy,
delegation, signed capability, signed evidence record, and trust anchor. Timings
use `process.hrtime.bigint()` after warmup. The full verification case validates
the delegation chain, exact-action capability, and linked result evidence.

Results vary with CPU, Node.js version, power state, and operating-system load.
They exclude HTTP parsing, network transit, persistent replay-store I/O, policy
loading, key generation, and application execution time.

## Regulatory V2 benchmark

Run the separately scoped V2 benchmark after building the SDK:

```bash
npm run regulatory:benchmark -- 1000
```

The command warms the five paths before measurement and reports per-operation
p50/p95/p99, throughput and fixture setup time. It covers deterministic policy
evaluation, human-approval signature and binding verification, offline
regulatory-evidence verification, offline admission-receipt verification, and
the full synthetic regulatory admission plus a mock handler. Admission
fixtures and signatures are prepared before the timed section; admission still
includes admission issuance, approval and evidence checks, in-memory replay
claims, runtime checks and mock execution. The benchmark caps full-admission
samples at 1,000 to bound synthetic fixture memory. It does not measure a
persistent replay database, HTTP service, concurrent workers, external
authority, or a real side effect.

### Local reference, 2026-12-12

Three runs of 1,000 samples were recorded on Node.js v24.22.2, Windows
`win32-x64`. The host CPU model was not captured. Values below are medians across
the three runs; they are not an SLA, production-capacity estimate, or hosted
unit-economics result. Fixture preparation took 3.92-3.98 seconds per run and
is excluded from operation timings.

| V2 operation | Throughput/s | p50 (us) | p95 (us) | p99 (us) |
| --- | ---: | ---: | ---: | ---: |
| Deterministic policy evaluation | 2,363 | 349.5 | 786.8 | 1,027.2 |
| Approval signature and binding verification | 2,537 | 326.3 | 816.5 | 935.6 |
| Offline regulatory evidence verification | 569 | 1,455.2 | 3,416.6 | 3,949.7 |
| Offline admission-receipt verification | 398 | 2,097.3 | 4,787.0 | 5,654.7 |
| Full admission and mock execution, in-memory replay | 56 | 16,006.8 | 26,249.8 | 30,667.1 |

The third approval-only run had higher tail latency (p99 2,670.6 us), showing
host-load/GC sensitivity. Across the three full-admission runs, p99 ranged from
29.1 to 31.6 ms and measured throughput from 55 to 56 operations/s. This path
is dominated by the complete sequence of canonicalization, repeated policy and
evidence verification, cryptographic operations and runtime evidence
generation; this benchmark does not isolate a single CPU bottleneck. No V1
benchmark using the same methodology was run, so these numbers must not be
compared to the historical V1.1 table above. No infrastructure cost, gross
margin, production throughput or hosted performance has been measured.

A later single 1,000-sample smoke run on the same host completed all 1,000 mock
handler calls. It measured policy evaluation at 1,596/s (p50 639.7 us), offline
regulatory evidence verification at 404/s, and full admission at 55/s (p50
16.13 ms, p95 27.31 ms, p99 31.75 ms). This non-aggregated run is reported
separately rather than folded into the three-run table; the variation reinforces
that these local figures are environment-sensitive and are not capacity claims.
