# Performance

TechnitiumDNSRust is designed for low-latency, high-concurrency query handling,
but performance is a measured property, not a slogan. This page records what
has been measured so far and how to reproduce it.

## Micro-benchmarks

`crates/tdns-core/benches/hot_paths.rs` benchmarks the hot-path building
blocks with [Criterion](https://bheisler.github.io/criterion.rs/).

Environment for the numbers below (2026-12-22):

- Windows 11, Intel Core i5-14600K, 32 GiB RAM
- Rust 1.100.1, `bench` profile (release + thin LTO + debug info)
- `cargo bench -p tdns-core --bench hot_paths -- --quick`

| Benchmark | Time (median) |
| --- | --- |
| Authoritative zone lookup, A hit | ~1.31 µs |
| Authoritative zone lookup, MX (NODATA) | ~1.33 µs |
| Block-list check, blocked suffix | ~2.06 µs |
| Block-list check, allowed name | ~1.63 µs |
| DNS wire decode (query) | ~131 ns |
| DNS wire encode (query) | ~244 ns |

`--quick` mode is indicative rather than statistically rigorous; run without
it for confidence intervals and outlier analysis. Block-list matching currently
builds suffix strings per lookup and is the first candidate for optimisation
(reversed-label trie) if a profile shows it matters.

## What the architecture does for performance

- Zone and block-list data are read through `ArcSwap` snapshots: queries never
  take a writer lock.
- The response cache is bounded and concurrent (Moka), with TTL ageing done on
  the served copy.
- Statistics use atomics only, including a lock-free per-second QPS ring.
- UDP and TCP concurrency is bounded by semaphores, so overload is shed instead
  of increasing latency without bound.
- Resolution has an overall timeout (`server.query_timeout_ms`), so a slow
  upstream cannot pin a permit forever.
- All wire parsing is hickory-proto's hardened codec; no hand-written unsafe
  parsing.

## End-to-end comparison (not done yet)

A fair comparison with Technitium DNS Server needs the same machine, query
mix, cache state and upstream conditions. Use [dnsperf](https://github.com/DNS-OARC/dnsperf)
against both servers with:

1. A warm cache and a cold cache run.
2. Authoritative-only queries against an equivalent zone.
3. Recursive queries with an equivalent forwarder.
4. UDP and TCP, IPv4 and IPv6.
5. CPU, memory and p99 latency recorded alongside QPS.

Until that is run, this project does **not** claim to be faster than
Technitium; it claims to be built on a memory-safe stack with a concurrency
model that is intended to scale well.

## Reproduce

```sh
cargo bench -p tdns-core --bench hot_paths
cargo bench -p tdns-core --bench hot_paths -- --quick
```
