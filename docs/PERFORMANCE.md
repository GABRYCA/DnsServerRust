# Performance

TechnitiumDNSRust is designed for low-latency, high-concurrency query handling,
but performance is a measured property, not a slogan. This page records what
has been measured so far and how to reproduce it.

## Micro-benchmarks

`crates/tdns-core/benches/hot_paths.rs` benchmarks the hot-path building
blocks with [Criterion](https://bheisler.github.io/criterion.rs/).

Environment for the numbers below (2026-12-23):

- Windows 11, Intel Core i5-14600K (14 cores / 20 threads), 32 GiB RAM
- Rust 1.100.1, `bench` profile (release + thin LTO + debug info)
- `cargo bench -p tdns-core --bench hot_paths -- --quick`

| Benchmark | Time (median) |
| --- | --- |
| Authoritative zone lookup, A hit | ~284 ns |
| Authoritative zone lookup, MX (NODATA) | ~307 ns |
| Authoritative zone lookup, A hit, 1000 zones | ~483 ns |
| Full UDP packet handling (decode + resolve + encode), authoritative A | ~1.38 µs |
| QPM limiter check, default limits | ~99 ns |
| Block-list check, blocked suffix | ~1.21 µs |
| Block-list check, allowed name | ~958 ns |
| DNS wire decode (query) | ~137 ns |
| DNS wire encode (query) | ~235 ns |

Before the 0.5.0 hot-path pass the same benchmarks measured ~1.31 µs for an A
hit and ~1.33 µs for MX NODATA; the 1000-zone lookup took ~140 µs because it
scanned every zone. `--quick` mode is indicative rather than statistically
rigorous; run without it for confidence intervals and outlier analysis.

### What 0.5.0 changed on the hot path

- `Name` canonicalization clones already-lowercase names (the usual case)
  instead of rebuilding the name label by label, and subdomain checks use
  hickory's allocation-free comparison.
- The built-in zones (`localhost`, `invalid`, `onion`, `local`) are matched on
  the last label instead of being parsed per query.
- A zone lookup canonicalizes once, skips the delegation and APP-record
  ancestor walks when the zone has neither, and finds the longest-suffix zone
  by walking ancestors (O(labels)) instead of scanning every zone.
- Response materialization moves the record sections instead of cloning them.
- The UDP receive loop drains a batch of datagrams per wakeup and answers a
  query that never waits inline: only genuinely pending work is spawned, so
  the common authoritative or cache-hit query avoids a task allocation and a
  scheduler round trip. Sockets use larger datagram buffers (1 MiB receive,
  256 KiB send) instead of the 64 KiB OS default.

## In-process UDP benchmark

`crates/tdns-core/examples/udp_bench.rs` starts the real server in-process and
drives it from pipelined UDP clients:

```sh
cargo run --release -p tdns-core --example udp_bench -- \
    --records 10000 --clients 64 --outstanding 32 --seconds 5
```

It is a loopback measurement on one machine where clients and server share the
same runtime and CPU, so it is client-bound and its absolute numbers swing by
several times between runs (a trivial UDP echo server reaches the same order of
magnitude): use it only for paired, relative comparisons, not as an absolute
ceiling. Measured on the environment above in six paired runs alternating the
0.4.0 server and the 0.5.0 one (10 000-record zone, 64 clients x 32
outstanding):

| Metric | Before 0.5.0 | After 0.5.0 |
| --- | --- | --- |
| Throughput | 181-712k QPS (median ~455k) | 241-744k QPS (median ~490k) |
| p50 latency | 2.0-8.2 ms | 2.6-7.2 ms |
| p99 latency | 7.2-20.5 ms | 4.1-28.7 ms |
| Max latency | 0.45-2.6 s | 10-104 ms |

Only the tail is conclusive: every pre-change run ended with a multi-hundred-
millisecond (or multi-second) outlier, while every post-change run stayed under
104 ms. Throughput and percentiles overlap because the harness, not the server,
is the bottleneck.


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

## End-to-end comparison against Technitium DNS Server

> This comparison was measured on 0.4.0, before the 0.5.0 UDP hot-path pass;
> the in-process numbers above are the post-change measurement. A rerun of the
> containerized comparison is listed as follow-up work.

Measured on 2026-12-23 against the official upstream image
(`technitium/dns-server:15.6.2`, the version this project targets) with
[dnsperf](https://github.com/DNS-OARC/dnsperf) 2.14.0.

Environment:

- Windows 11, Intel Core i5-14600K, 32 GiB RAM, Docker Desktop 29.10.1
- Both servers and the load generator run as containers on the same Docker
  bridge network, so they share the same CPUs: absolute numbers are limited by
  the VM and the client, but both servers face identical conditions.
- Identical authoritative zone: `perf.example.` with 10 000 A records plus a
  hot name, each server seeded the same way; the query file walks every name.
- Identical feature settings: QPM rate limiting and block lists disabled on
  both (Technitium applies its QPM defaults otherwise, which caps it at ~100
  QPS per client network), no DNSSEC signing, no recursion involved.
- Three runs per scenario, medians reported.

| Scenario | TechnitiumDNSRust | Technitium 15.6.2 |
| --- | --- | --- |
| UDP max throughput (64 clients, 8 threads, 2000 outstanding) | 591k QPS, 0.06% lost, 0.25 ms avg latency | 611k QPS, 0% lost, 2.33 ms avg |
| UDP fixed 100k QPS | 100k QPS, 0% lost, **68 µs** avg | 100k QPS, 0% lost, **409 µs** avg |
| UDP heavier client (128 clients, 16 threads, 4000 outstanding) | 404k QPS, 0.19% lost, 0.28 ms avg | **497k QPS**, 0.03% lost, 4.28 ms avg |
| TCP max throughput (32 clients, 8 threads) | 395k QPS, 0.55 ms avg | **457k QPS**, 0.85 ms avg |
| Light load (1000 QPS, 1 outstanding) | **~90 µs** avg | ~113 µs avg |
| Memory, idle | **84 MiB** | 132 MiB |

Honest reading of the numbers:

- **Throughput is comparable, and Technitium is not slower.** At saturation
  both servers exceed what the single load-generator container can reliably
  drive; with a heavier client Technitium sustains more QPS than tdns while
  tdns sheds a few more queries (its concurrency cap bounds queueing instead of
  letting latency grow).
- **Latency at a given offered load is where tdns wins**: 6x lower average
  latency at a fixed 100k QPS and roughly 10x lower at saturation. Technitium
  trades latency for throughput by queueing more aggressively
  (`maxConcurrentResolutionsPerCore`), tdns caps in-flight queries and drops
  beyond the cap.
- **Memory**: tdns starts around 84 MiB against 132 MiB for the .NET server
  with this zone.

Reproduce it:

```sh
docker run -d --name technitium -p 53:53 technitium/dns-server:15.6.2
docker run -d --name tdns -p 53:53 anonymousgca/dnsserverrust:latest
# Load a 10k-record zone into each, then:
docker run --rm --network <net> -v $PWD/data:/data hectorm/dnsperf:latest \
  dnsperf -s tdns -d /data/queries.txt -c 64 -T 8 -q 2000 -n 100000 -l 20
```

This is a single-host, containerized measurement: it compares the two servers
under equal conditions, not their theoretical ceilings on bare metal.

## Reproduce

```sh
cargo bench -p tdns-core --bench hot_paths
cargo bench -p tdns-core --bench hot_paths -- --quick
```
