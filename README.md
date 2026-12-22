# TechnitiumDNSRust

[![CI](https://github.com/GABRYCA/DnsServerRust/actions/workflows/ci.yml/badge.svg)](https://github.com/GABRYCA/DnsServerRust/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](rust-toolchain.toml)
[![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-informational.svg)](Cargo.toml)

A memory-safe Rust rewrite of [Technitium DNS Server](https://github.com/TechnitiumSoftware/DnsServer),
built on tokio and [hickory-proto](https://github.com/hickory-dns/hickory-dns). It is an
authoritative + recursive DNS server with a block-list engine, a response cache, a JSON API, a
DNS-over-HTTPS endpoint and a small web console.

> **Status: 0.1.0, early but functional.** UDP/TCP DNS, authoritative zones, iterative recursion,
> forwarding, caching, block lists, ACLs, zone transfers, the HTTP API/DoH/console and Linux/Docker
> packaging work today and are covered by tests. DNSSEC validation/signing, encrypted DNS transports,
> DHCP, clustering and the app/plugin system are still on the roadmap.
> See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

Target: feature compatibility with Technitium DNS Server **15.6.2** (tracked automatically, see
[docs/UPSTREAM_SYNC.md](docs/UPSTREAM_SYNC.md)).

## Why another DNS server?

- **Memory safety first.** All wire parsing goes through hickory-proto's hardened codec; the
  workspace contains no `unsafe` DNS parsing.
- **One query pipeline.** Authoritative answers, block lists, cache, forwarding and recursion share
  the same code path for UDP, TCP and DoH, so policy is applied consistently.
- **Honest, conservative defaults.** Recursion is limited to private networks, zone transfers are
  denied, the API binds to loopback and requires a bearer token.
- **Fast by construction.** Lock-free snapshot reads for zones and block lists, a bounded concurrent
  cache, per-query semaphores and no blocking I/O on the query path.

## Quick start

Requirements: Rust **1.88+**. A C toolchain plus CMake is needed because rustls uses aws-lc-rs.

```sh
cargo build --release -p tdns

# Create a configuration file (edit listen addresses if port 53 is busy)
./target/release/tdns config-init --config tdns.toml

# Run (port 53 needs privileges; change server.listen for unprivileged testing)
./target/release/tdns serve --config tdns.toml
```

On first start an admin password is generated and printed once. Open
<http://127.0.0.1:5380> and log in.

### Docker

```sh
docker compose up -d --build
```

The image is multi-arch (`linux/amd64`, `linux/arm64`). Ports 53/udp, 53/tcp and 5380/tcp are
published; `NET_BIND_SERVICE` lets the non-root container bind port 53.

### Ubuntu / Debian (including ARM64)

```sh
VERSION=v0.1.0 sh scripts/install.sh
systemctl enable --now tdns
```

The installer supports x86_64 and aarch64, verifies the release checksum when published, creates the
`tdns` user and a hardened systemd unit. Details: [docs/INSTALL.md](docs/INSTALL.md).

## Features

| Area | Status |
| --- | --- |
| Authoritative primary zones (BIND files, wildcards, CNAME chase, delegation + glue, NXDOMAIN/NODATA with SOA, ANY, DNSSEC passthrough/filtering) | Implemented |
| UDP + TCP DNS, EDNS(0), truncation, IPv4/IPv6 listeners, AXFR with ACL | Implemented |
| Iterative recursion from root hints (embedded hints, bailiwick filtering, loop/depth limits) | Implemented, no DNSSEC validation |
| Forwarding over UDP/TCP with TCP + EDNS fallback and upstream failover | Implemented |
| Response cache: positive/negative, TTL ageing, DO/CD-aware keys, TTL clamping | Implemented |
| Block lists: hosts/plain/wildcard/Adblock subset, allowlist, remote sources, hot reload | Implemented |
| Recursion policy ACL and zone-transfer ACL | Implemented |
| HTTP JSON API, DoH (`/dns-query`), Prometheus metrics, embedded web console | Implemented |
| Argon2id admin auth, sessions, API token, login lockout | Implemented |
| DNSSEC validation and zone signing | Roadmap (records pass through unchanged) |
| DoT / DoQ / DoH3 | Roadmap |
| Secondary/stub/forwarder zones, NOTIFY, IXFR, TSIG | Roadmap |
| DHCP, clustering, app/plugin system | Roadmap |

Full matrix: [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Configuration

TOML (`tdns.toml`), with `TDNS_*` environment overrides
(defaults < file < environment). Unknown keys are rejected. See
[tdns.example.toml](tdns.example.toml) and [docs/OPERATIONS.md](docs/OPERATIONS.md).

```toml
[server]
domain = "dns-server"
listen = ["0.0.0.0:53", "[::]:53"]
tcp_max_connections = 1024
tcp_max_connections_per_ip = 32
max_udp_payload = 1232
query_timeout_ms = 10000

[recursion]
mode = "allowOnlyForPrivateNetworks"   # allow | deny | allowOnlyForPrivateNetworks | useSpecifiedNetworkAcl
forwarders = []                       # e.g. ["9.9.9.9:53"]; empty = iterate from root hints
# root_hints = "/etc/tdns/root.hints"

[cache]
enabled = true
max_entries = 100000
max_bytes = 268435456

[zones]
dir = "data/zones"
auto_reload = true
allow_axfr_from = []                  # empty denies all transfers

[blocklist]
enabled = false
files = []
urls = []

[api]
enabled = true
listen = "127.0.0.1:5380"
auth_file = "data/auth.json"

[logging]
level = "info"
```

`TDNS_ADMIN_PASSWORD` sets the admin password at startup (its hash is persisted).
Zone files are BIND-format `*.zone` files under `zones.dir`; `zones.auto_reload` polls for changes
and reloads atomically. Block lists refresh every `blocklist.refresh_interval_secs` in the background.

## API and DoH

The API is bearer-token authenticated (Authorization: Bearer <session-or-api-token>); there are no
cookies or query-string tokens. Full reference with request/response examples:
[docs/API.md](docs/API.md).

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/login` | `{"password": "..."}` → session token |
| GET | `/health` | Public liveness probe |
| GET | `/api/status`, `/api/dashboard/stats` | Server status and counters |
| GET | `/api/settings` | Effective configuration |
| GET/POST | `/api/zones` | List / create zones |
| GET/DELETE | `/api/zones/{zone}` | Zone details / delete |
| GET/POST/DELETE | `/api/zones/{zone}/records` | List / add / remove records (BIND line syntax) |
| GET | `/api/zones/{zone}/export` | Export a zone file |
| POST | `/api/zones/{zone}/import` | Import a new zone |
| POST | `/api/cache/flush` | Flush the response cache |
| GET | `/api/blocklist` | Block-list stats |
| POST | `/api/blocklist/reload` | Reload block lists |
| POST/DELETE | `/api/auth/token` | Create / revoke the API token |
| POST | `/api/auth/password` | Change the admin password |
| GET | `/api/dnsClient/resolve?name=&type=` | Resolve through the server pipeline |
| GET | `/metrics` | Prometheus metrics |
| GET/POST | `/dns-query` | DNS-over-HTTPS (RFC 8484; no auth, recursion ACL applies) |

## Architecture

```
crates/
  tdns-proto   wire helpers over hickory-proto (request/response views, EDNS, truncation, TTL ageing)
  tdns-core    engine: config, ACL, zones, cache, block list, forwarder, recursor, auth, stats,
               pipeline, UDP/TCP server
  tdns-api     axum HTTP API, DoH, Prometheus endpoint and embedded dashboard
  tdns         the `tdns` CLI binary
xtask          upstream synchronization and dev automation
```

Query flow: built-ins (`localhost`, `invalid`, `onion`, `local`) → block list → authoritative zones →
recursion policy → cache → forwarder, or iterative recursion from the root hints. Zones and block
lists are swapped atomically (`ArcSwap`), the cache is Moka-backed, and concurrency is bounded by
semaphores. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo bench -p tdns-core --no-run
```

Unit tests sit next to the code; `crates/tdns-core/tests/server.rs` runs real UDP/TCP queries against
an ephemeral server, `crates/tdns-api/tests/api.rs` drives the HTTP router, and
`crates/tdns/tests/cli.rs` covers the CLI. Benchmarks and current numbers are in
[docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Project layout

```
Cargo.toml            workspace manifest
crates/               Rust crates (see above)
docs/                 architecture, compatibility, install, operations, upstream sync
packaging/systemd/    hardened systemd unit
scripts/install.sh    Ubuntu/Debian installer
Dockerfile            multi-arch container image
upstream.lock.json    tracked Technitium upstream revision
.upstream/            local C# reference checkout (git-ignored, never committed)
```

## Security

Early software: do not expose recursion to the internet, keep the API on loopback (or behind a
firewall/reverse proxy with a strong password), and grant AXFR only to trusted secondaries.

- Recursion defaults to private networks; use `recursion.mode` deliberately.
- `zones.allow_axfr_from = []` denies all transfers.
- The container API listens on `0.0.0.0:5380` so the published port works; firewall it.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)), matching the upstream project.

This project is a reimplementation of [Technitium DNS Server](https://github.com/TechnitiumSoftware/DnsServer)
by Technitium, distributed under GPL-3.0. The original C# source is used as a behavioural reference.
TechnitiumDNSRust is not affiliated with or endorsed by Technitium.
