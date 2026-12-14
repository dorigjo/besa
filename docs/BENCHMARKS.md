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

### Qualification refresh, exact PR head `30ecd349a45fd31b599a24335231aea2d66ea2d9`, 2026-12-14

Single local runs used Node.js v24.22.2 on Windows 10.0.26300 x64 with an
Intel Core i3-1005G1 CPU at 1.20 GHz. The core benchmark used 250 samples,
100 warmups and ten operations per sample; full-action verification measured
2,147.34 us p50, 3,275.12 us p95 and 3,559.87 us p99, with 364.4 sequential
operations/s. The regulatory benchmark used 1,000 samples for each path and
prepared fixtures in 6,251.9 ms outside the per-operation timings:

| V2 operation | Throughput/s | p50 (us) | p95 (us) | p99 (us) |
| --- | ---: | ---: | ---: | ---: |
| Deterministic policy evaluation | 896 | 939.3 | 2,085.2 | 2,679.1 |
| Approval signature and binding verification | 2,053 | 406.0 | 777.0 | 1,169.9 |
| Offline regulatory evidence verification | 283 | 3,161.7 | 6,676.9 | 10,257.4 |
| Offline admission-receipt verification | 203 | 4,487.1 | 8,191.5 | 18,250.6 |
| Full admission and mock execution, in-memory replay | 34 | 27,335.4 | 47,216.2 | 70,120.9 |

All 1,000 mock handler calls completed. The reported memory delta was 13.3 MB
heap and 38.0 MB RSS. These are one-run, local synthetic measurements and are
not directly comparable to the prior three-run aggregate. They exclude HTTP,
database and durable replay costs, concurrency, external authorities, hosted
capacity, and real side effects. No infrastructure cost, gross margin, SLA or
production capacity is established.

### HTTP/PostgreSQL contention characterization, 2026-12-12

`BESA_HTTP_BENCH_SAMPLES=100 BESA_HTTP_BENCH_REPEATS=3 npm run benchmark:http --prefix examples/commercial-verifier`
completed four local synthetic workloads (same vs. independent tenants,
metered vs. unmetered) at concurrency 1, 2, 4, 8, 16, 32, and 64. Each trial
used 20 warm-ups, an ephemeral PostgreSQL container pinned to
`postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73`,
loopback-only HTTP, and disposable tenant credentials. All measured requests
succeeded. The host was Windows x64, Node.js v24.22.2, 4 logical CPUs, Intel
Core i3-1005G1 at 1.20 GHz. These are local measurements, not capacity or SLA
claims.

Representative observations from the 10-connection server-pool run:

| Workload | Workers | Median throughput | Median p95 latency |
| --- | ---: | ---: | ---: |
| Same tenant, unmetered | 1 | 25.52 req/s | 46.19 ms |
| Same tenant, unmetered | 8 | 46.79 req/s | 188.80 ms |
| Same tenant, unmetered | 64 | 43.21 req/s | 1,571.13 ms |
| Independent tenants, unmetered | 1 | 32.09 req/s | 34.28 ms |
| Independent tenants, unmetered | 16 | 51.42 req/s | 390.58 ms |
| Independent tenants, metered | 4 | 54.50 req/s | 90.54 ms |
| Independent tenants, metered | 64 | 54.88 req/s | 1,234.91 ms |

Instrumentation attributes the same-tenant tail primarily to serialization on
the tenant quota row: at 8 workers, tenant-lock p95 was 144.58 ms; at 64,
connection-pool acquisition p95 was 902.87 ms and tenant-lock p95 was 224.39
ms. This serialization is part of atomic per-tenant quota enforcement and was
not removed. With independent tenants, database lock waits were zero in sampled
runs; at 64 metered workers, pool-acquisition p95 was 595.30 ms. The measured
admission-verification phase was about 7-13 ms p95 and linked execution-evidence
verification about 1.5-3 ms p95, identifying CPU-side verification as a
material limit on this four-logical-CPU host.

A separate independent-tenant pool-tuning run (`BESA_HTTP_BENCH_PROFILE=pool-tuning`,
100 requests x 3 repeats, pool maximum 20) produced 56.47, 58.68, and 57.26
req/s unmetered at 16, 32, and 64 workers; metered results were 49.02, 52.12,
and 52.51 req/s. It did not consistently improve the default-pool result and
raised measured tail latency/idle transaction counts at higher concurrency.
No pool default was changed. Do not infer a production tuning recommendation
from this single-host experiment; further optimization requires a representative
deployment profile and must preserve atomic quotas, tenant isolation, and
idempotent billing.

### HTTP/PostgreSQL requalification, PR head `2b9280e6d43cd4b5d683989748a764821b5a04a9`, 2026-12-14

The full profile ran 56 trials (four tenant/metering scenarios x seven worker
counts x two repeats), with 100 measured requests and 20 warm-ups per trial.
All 5,600 measured requests and 1,120 warm-ups completed without errors. The
run used Node.js v24.22.2, Windows 10.0.26300 x64, an Intel Core i3-1005G1,
four logical CPUs, loopback HTTP, disposable tenants, and the same digest-pinned
ephemeral PostgreSQL image. It is not production capacity or service-level
evidence.

Representative median results from the 10-connection pool run:

| Workload | Workers | Throughput | p95 latency |
| --- | ---: | ---: | ---: |
| Same tenant, unmetered | 1 | 22.21 req/s | 75.12 ms |
| Same tenant, unmetered | 64 | 29.75 req/s | 2,243.33 ms |
| Independent tenants, unmetered | 1 | 21.34 req/s | 83.36 ms |
| Same tenant, metered | 64 | 26.27 req/s | 2,627.41 ms |
| Independent tenants, metered | 1 | 18.46 req/s | 84.60 ms |
| Independent tenants, metered | 64 | 33.67 req/s | 2,218.71 ms |

The initial attempt exposed a benchmark-fixture issue: its boundary probe and
warm-ups shared the same source-IP quota bucket as measured requests, so the
first trial exceeded the configured 120-request test budget. The benchmark now
resets the source bucket only in its own fresh, disposable PostgreSQL database
before each independent trial. The production rate-limit policy and code are
unchanged. The corrected full run completed all scenarios with zero HTTP errors.
High-concurrency same-tenant latency remains dominated by serialized quota
work and finite pool capacity; this result does not justify changing production
pool or quota settings. External services, TLS termination, hosted database
costs, billing, backup, monitoring, abuse load, and support remain unmeasured.

### Local action-core microbenchmark, PR candidate `87e2a8b5`, 2026-12-14

`npm run benchmark` completed on Node.js v24.22.2, Windows 10.0.26300 x64,
Intel Core i3-1005G1 @ 1.20 GHz. The harness used 100 warm-ups, 250 samples,
and 10 operations per sample. Times are microseconds per operation:

| Operation | Median | p95 | p99 |
| --- | ---: | ---: | ---: |
| Canonicalize | 9.66 | 16.89 | 51.75 |
| Hash action | 33.88 | 65.43 | 92.95 |
| Verify capability | 409.79 | 889.99 | 1,081.88 |
| Admit action | 57.34 | 125.04 | 171.14 |
| Full verification | 1,868.70 | 2,621.54 | 3,030.44 |

The sequential aggregate was 2,000 full verifications in 4,151.977 ms
(481.7 operations/s). This is a single local microbenchmark, not a capacity
claim. It excludes HTTP, database access, durable replay, multi-approver
coordination, regulatory schema validation, network latency, and protected
external side effects. It is not representative production throughput.

### SOVEREIGN qualification rerun, exact PR head `78edd7a213d73db9517690eab797ff4b124fd1bb`, 2026-12-14

On Node.js v24.22.2, Windows 10.0.26300 x64, Intel Core i3-1005G1 @ 1.20 GHz,
`npm run benchmark` completed 250 samples after 100 warmups. Full action
verification measured 2,948.52 us p50, 4,299.56 us p95, and 7,703.04 us p99;
the separate sequential run completed 2,000 operations in 5,396.305 ms
(370.62/s).

`npm run regulatory:benchmark -- 1000` completed 1,000 samples in each path,
with 5,124.4 ms fixture setup outside timed operations. Results:

| V2 operation | Throughput/s | p50 (us) | p95 (us) | p99 (us) |
| --- | ---: | ---: | ---: | ---: |
| Deterministic policy evaluation | 1,596 | 576.2 | 1,320.5 | 1,751.1 |
| Approval signature and binding verification | 1,614 | 601.1 | 1,019.1 | 1,502.7 |
| Offline regulatory evidence verification | 359 | 2,759.5 | 4,446.5 | 5,755.7 |
| Offline admission-receipt verification | 252 | 3,695.6 | 6,695.6 | 9,589.1 |
| Full admission and mock execution, in-memory replay | 37 | 25,999.7 | 38,062.1 | 52,310.5 |

All 1,000 synthetic mock-handler calls completed. The reported memory delta was
26.4 MB heap and 12.2 MB RSS. These are single-run local microbenchmarks, not
production capacity or an SLA; fixture setup, HTTP, persistent replay, database
contention, external authorities, hosted cost, and real side effects are
excluded. Variation from the earlier exact-head run demonstrates host and
runtime sensitivity. No operating-cost or margin claim follows from these
measurements.
