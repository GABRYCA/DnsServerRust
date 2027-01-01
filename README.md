# DnsServerRust (tdns)

[![CI](https://github.com/GABRYCA/DnsServerRust/actions/workflows/ci.yml/badge.svg)](https://github.com/GABRYCA/DnsServerRust/actions/workflows/ci.yml)
[![Docs site](https://img.shields.io/badge/docs-gabryca.github.io%2FDnsServerRust-6ea8ff.svg)](https://gabryca.github.io/DnsServerRust/)
[![llms.txt](https://img.shields.io/badge/llms.txt-available-34d3be.svg)](llms.txt)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](rust-toolchain.toml)
[![Version 0.11.4](https://img.shields.io/badge/version-0.11.4-informational.svg)](Cargo.toml)

A memory-safe Rust rewrite of [Technitium DNS Server](https://github.com/TechnitiumSoftware/DnsServer)
with a redesigned web console, built on tokio and [hickory-proto](https://github.com/hickory-dns/hickory-dns). It is an
authoritative + recursive DNS server with DNSSEC signing and validation, a block-list engine, a
response cache with serve-stale/prefetch, secondary/stub/forwarder zones, a DHCP server, encrypted
transports (DoT/DoQ/DoH3), a JSON API with RBAC, catalog-zone clustering, a dynamic app system, an
embedded web console and automatic update checks with in-place self-update.

> **Status: 0.11.4.** Covered by 600+ tests: DNSSEC signing (NSEC and NSEC3) and validation,
> DoT/DoQ/DoH3, secondary/stub/forwarder zones with NOTIFY/IXFR/TSIG, dynamic updates, DHCP,
> serve-stale/prefetch and per-client QPM rate limiting, multi-user RBAC with TOTP, LDAP and
> OpenID Connect SSO, EDNS ECS, QNAME minimisation, 0x20, catalog-zone clustering with user,
> settings and DNSSEC key sync plus explicit promotion/step-down, dynamic app loading,
> per-zone APP records and self-update. Remaining gaps are listed in
> [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

Target: feature compatibility with Technitium DNS Server **15.6.2** (tracked automatically, see
[docs/UPSTREAM_SYNC.md](docs/UPSTREAM_SYNC.md)).

## Website and docs

- Documentation site: <https://gabryca.github.io/DnsServerRust/> — overview, real console screenshots, install snippets, and a searchable `tdns.toml` reference.
- Docs hub: <https://gabryca.github.io/DnsServerRust/docs/> (install, configuration, operations, clustering, compatibility, HTTP API).
- For AI agents: [`llms.txt`](llms.txt) and [`llms-full.txt`](llms-full.txt) in the repository root, also served from the docs site.
- Published images: [`anonymousgca/dnsserverrust`](https://hub.docker.com/r/anonymousgca/dnsserverrust) on Docker Hub and `ghcr.io/gabryca/dnsserverrust` on GHCR.

## Web console

The embedded console at `http://127.0.0.1:5380` keeps the 12 upstream tabs (Dashboard, Zones, Cache,
Allowed, Blocked, Apps, DNS Client, Settings, DHCP, Administration, Logs, About) and adds a
browser-driven **Stress Test** page. It uses a grouped sticky sidebar, System / Light / Dark / Amber
themes, typed badges and a responsive layout down to phone widths.

| Dark | Light | Amber |
| --- | --- | --- |
| ![Dashboard in dark theme](site/assets/shots/dashboard-dark.png) | ![Dashboard in light theme](site/assets/shots/dashboard-light.png) | ![Dashboard in amber theme](site/assets/shots/dashboard-amber.png) |

More screenshots: [Zones](site/assets/shots/zones-dark.png) · [DNS Client (amber)](site/assets/shots/dnsclient-amber.png).
All screenshots come from a local `tdns 0.11.4` instance with a demo zone.

## DnsServerRust vs. Technitium DNS Server

| Area | DnsServerRust (tdns) 0.11.4 | Technitium DNS Server 15.6.2 |
| --- | --- | --- |
| Language and runtime | Rust workspace on tokio and hickory-proto; no managed runtime | C# on .NET; needs the .NET runtime |
| Wire parsing safety | All wire parsing through hickory-proto / tdns-proto; no hand-written unsafe parsing | Managed C# codec |
| Web console | Rebuilt embedded console with grouped sticky sidebar; System, Light, Dark and Amber themes; extra browser DNS Stress Test page | 12-tab console with light/dark/amber themes and a .NET app store |
| Plugin apps | Rust cdylib plugins through the versioned `tdns-app-abi` C ABI, plus built-ins and per-zone APP records; .NET apps do not load | .NET assembly apps loaded at runtime |
| HTTP API | Native bearer-token JSON API plus a partial Technitium-compatible route subset (gaps in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)) | Upstream HTTP API (about 139 routes) |
| Encrypted DNS | DoT, DoQ, DoH and DoH3 (separate QUIC listener) | DoT, DoQ, DoH and DoH3 on its HTTPS listener |
| DNSSEC signing | Ed25519, ECDSAP256SHA256, ECDSAP384SHA384, RSASHA256; NSEC or NSEC3; manual ZSK rollover (no timer-driven rollover) | Supported signing algorithms; NSEC/NSEC3; automatic rollover |
| Clustering | Primary/secondary over HTTP; snapshot or RFC 9432 catalog sync; explicit promote/step-down; no automatic failover | Primary/secondary clustering with explicit promotion |
| Measured memory, idle (10k-record zone) | ~84 MiB | ~132 MiB |
| Measured UDP throughput (same container host) | 591k QPS max; lower average latency at fixed load (68 µs vs 409 µs at 100k QPS) | 611k QPS max; higher average latency at fixed load |
| Platforms | Linux amd64/arm64, Windows service (no tray app), macOS builds, multi-arch Docker image, Ubuntu/Debian installer | Windows, Linux, macOS, Docker, WinForms tray app |
| License | GPL-3.0-or-later; independent reimplementation, not affiliated with Technitium | GPL-3.0 |

Performance figures are single-host container measurements from 2026-12-23 (see
[docs/PERFORMANCE.md](docs/PERFORMANCE.md)); feature status and known gaps are in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Why another DNS server?

- **Memory safety first.** All wire parsing goes through hickory-proto's hardened codec; the
  workspace contains no `unsafe` DNS parsing.
- **One query pipeline.** Authoritative answers, block lists, cache, forwarding and recursion share
  the same code path for UDP, TCP and DoH, so policy is applied consistently.
- **Conservative defaults.** Recursion is limited to private networks, zone transfers are
  denied, the API binds to loopback and requires a bearer token.
- **Fast on the hot path.** Zones and block lists use lock-free snapshot reads, the cache is bounded
  and concurrent, and per-query semaphores cap concurrency without blocking I/O on the query path.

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

The image is multi-arch (`linux/amd64`, `linux/arm64`). Ports 53/udp, 53/tcp and
`127.0.0.1:5380/tcp` are published; the API is kept on loopback.

### Ubuntu / Debian (including ARM64)

```sh
sh scripts/install.sh            # latest release, or VERSION=v0.11.3 for a specific one
```

The installer supports x86_64 and aarch64, verifies the release checksum when published, creates the
`tdns` user and a hardened systemd unit, starts the service and prints the generated admin password
once. Running it again updates an existing installation (binary, unit and restart). Details:
[docs/INSTALL.md](docs/INSTALL.md).

## Features

| Area | Status |
| --- | --- |
| Authoritative primary zones (BIND files, wildcards, CNAME chase, delegation + glue, NXDOMAIN/NODATA with SOA, ANY, DNSSEC passthrough/filtering) | Implemented |
| UDP + TCP DNS, EDNS(0) (incl. ECS and EXPIRE), truncation, IPv4/IPv6 listeners, AXFR with ACL | Implemented |
| Iterative recursion from root hints (embedded hints, bailiwick filtering, loop/depth limits, DNSSEC validation, QNAME minimisation, 0x20) | Implemented |
| Forwarding over UDP/TCP/DoT/DoH/DoQ with TCP + EDNS fallback, upstream failover and optional outbound proxy | Implemented |
| Response cache: positive/negative, TTL ageing, DO/CD-aware keys, TTL clamping | Implemented |
| Block lists: hosts/plain/wildcard/Adblock subset, allowlist, remote sources and allow-list URLs, disk cache, hot reload | Implemented |
| Recursion policy ACL and zone-transfer ACL | Implemented |
| HTTP JSON API, DoH (`/dns-query`), Prometheus metrics, embedded web console with grouped sidebar navigation (system/light/dark/amber themes), dashboard Upstreams health panel and browser-driven DNS stress test | Implemented |
| Persistent query statistics and cache across restarts/updates (saved once on clean shutdown) | Implemented |
| Auto-update: background GitHub release check, web-console banner, SHA-256 verified in-place self-update | Implemented |
| Argon2id admin auth, sessions, API token, login lockout, TOTP 2FA | Implemented |
| LDAP and OpenID Connect SSO auth backends | Implemented |
| DNSSEC signing (Ed25519/ECDSAP256, NSEC + NSEC3) and validation (chain + NSEC/NSEC3 proofs, AD bit) | Implemented |
| DoT, DoQ and DoH3 | Implemented |
| Secondary/stub/forwarder zones, NOTIFY, IXFR (journal persisted across restarts), TSIG, dynamic updates (RFC 2136) | Implemented |
| Serve-stale + prefetch, per-client-subnet QPM rate limiting | Implemented |
| EDNS ECS, QNAME minimisation, 0x20 randomisation | Implemented |
| DHCPv4 server (scopes, leases, DNS updates) + API | Implemented |
| Multi-user RBAC (users/groups/sections, per-zone permissions) | Implemented |
| Clustering (config sync incl. users, settings and DNSSEC keys; catalog zones; promotion/step-down; push notify) | Implemented |
| Plugin apps (`tdns-app-abi` cdylibs, per-zone APP records; .NET apps incompatible) | Implemented |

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
update_check = true                    # background GitHub release check
update_check_interval_secs = 21600

[recursion]
mode = "allowOnlyForPrivateNetworks"   # allow | deny | allowOnlyForPrivateNetworks | useSpecifiedNetworkAcl
forwarders = []                       # e.g. ["9.9.9.9:53"]; empty = iterate from root hints
# root_hints = "/etc/tdns/root.hints"

[cache]
enabled = true
max_entries = 100000
max_bytes = 268435456
serve_stale = true              # RFC 8767, upstream defaults (259200s retention)
prefetch_enabled = true
persist = false                 # persist cache entries across restarts

[zones]
dir = "data/zones"
auto_reload = true
allow_axfr_from = []                  # empty denies all transfers

[blocklist]
enabled = false
files = []
urls = []
allowlist_urls = []             # remote allow lists (see tdns.example.toml)

[transports]
dot_enabled = false             # DNS-over-TLS on dot_listen (default 853/tcp, PEM cert/key)
doq_enabled = false             # DNS-over-QUIC on doq_listen (default 853/udp, ALPN "doq")
doh3_enabled = false            # DNS-over-HTTPS/3 on doh3_listen (default 443/udp, same cert)

[dhcp]
enabled = false                 # DHCPv4 scopes live under dhcp.scopes

[cluster]
enabled = false
role = "primary"                # or "secondary" (requires primary_url)
zone_sync = "snapshot"          # or "catalog" (RFC 9432 catalog-zone replication)
# catalog_zone = "cluster-catalog.example.com"     # default cluster-catalog.<cluster_domain>
# catalog_include_all = true    # primary: publish every zone (false: only assigned ones)
# primary_dns = "192.0.2.53:53"  # secondary: the primary's DNS address
# secondary_dns = ["192.0.2.54:53"]  # primary: NOTIFY targets for catalog changes
# transfer_tsig_key = "xfr-key."     # shared TSIG key for catalog/member transfers
# secondary_read_only = true    # mutating API calls on a secondary return 409

[apps]
enabled = []                    # builtins, e.g. ["synthesizer", "query-logger"]
folder = "data/apps"            # external cdylib apps (tdns-app-abi), one directory each

[api]
enabled = true
listen = "127.0.0.1:5380"
auth_file = "data/auth.json"

[logging]
level = "info"
max_file_days = 30              # delete rotated logs older than this (0 = keep)
```

`TDNS_ADMIN_PASSWORD` sets the admin password at startup (its hash is persisted). The full option
reference is searchable on the [configuration page](https://gabryca.github.io/DnsServerRust/docs/configuration.html).
Zone files are BIND-format `*.zone` files under `zones.dir`; `zones.auto_reload` polls for changes
and reloads atomically. Block lists refresh every `blocklist.refresh_interval_secs` in the background.

## API and DoH

The API is bearer-token authenticated (Authorization: Bearer <session-or-api-token>); there are no
cookies or query-string tokens. Full reference with request/response examples:
[docs/API.md](docs/API.md).

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/login` | `{"username"?, "password": "...", "totp"?}` → session token (401 `totpRequired` asks for the code) |
| GET | `/api/sso/status`, `/api/sso/login`, `/api/sso/callback` | OpenID Connect SSO (when `[api.sso]` is enabled) |
| GET | `/health` | Public liveness probe |
| GET | `/api/status`, `/api/dashboard/stats` | Server status and counters |
| GET | `/api/settings` | Effective configuration |
| GET/POST | `/api/zones` | List / create zones |
| GET/DELETE | `/api/zones/{zone}` | Zone details / delete |
| GET/POST/DELETE | `/api/zones/{zone}/records` | List / add / remove records (BIND line syntax) |
| GET | `/api/zones/{zone}/export` | Export a zone file |
| POST | `/api/zones/{zone}/import` | Import a new zone |
| POST | `/api/zones/{zone}/disable`, `/enable`, `/resync`, `/clone`, `/convert` | Zone lifecycle operations |
| POST | `/api/cache/flush` | Flush the response cache |
| GET | `/api/blocklist` | Block-list stats |
| POST | `/api/blocklist/reload` | Reload block lists |
| GET/POST | `/api/settings/backup`, `/api/settings/restore` | Download / restore a redacted settings backup |
| GET | `/api/update` | Cached release check |
| POST | `/api/update/apply` | Download, verify and install the latest release |
| POST/DELETE | `/api/auth/token` | Create / revoke the API token |
| POST | `/api/auth/password` | Change a password (own, or admin reset) |
| GET/POST | `/api/auth/2fa…` | TOTP status / initialize / enable / disable |
| GET/POST/DELETE | `/api/users…` | RBAC user management (Administration section) |
| GET/POST | `/api/zones/{zone}/dnssec…` | DNSSEC signing status / sign / unsigned |
| GET/POST/DELETE | `/api/zones/{zone}/dnssec/rollover…` | Manual ZSK pre-publish rollover (status / start / switch / retire / abort) |
| GET/POST/PUT/DELETE | `/api/dhcp/scopes…` | DHCP scope management |
| GET | `/api/dhcp/leases` | DHCP leases |
| POST | `/api/dhcp/leases/release` | Release a DHCP lease |
| GET | `/api/apps` | Loaded DNS apps |
| GET/POST | `/api/cluster/…` | Cluster state / config transfer / notify (when enabled) |
| GET | `/api/dnsClient/resolve?name=&type=` | Resolve through the server pipeline |
| GET | `/metrics` | Prometheus metrics |
| GET/POST | `/dns-query` | DNS-over-HTTPS (RFC 8484; no auth, recursion ACL applies) |

## Architecture

```
crates/
  tdns-proto   wire helpers over hickory-proto (request/response views, EDNS, truncation, TTL ageing)
  tdns-core    engine: config, ACL, zones (+secondary/stub/forwarder, XFR, TSIG), DNSSEC
               signing/validation, cache (serve-stale/prefetch/persist), block list, forwarder,
               recursor, DHCP, clustering, apps, auth/RBAC, stats, pipeline, UDP/TCP/DoT/DoQ server
  tdns-api     axum HTTP API, DoH/DoH3, Prometheus endpoint and embedded web console
  tdns         the `tdns` CLI binary
  tdns-app-abi dependency-free C ABI for cdylib DNS plugins
  tdns-app-*   example and builtin plugins (autoptr, nodata, whatismydns, wildip, example)
xtask          upstream synchronization and dev automation
```

Query flow: built-ins (`localhost`, `invalid`, `onion`, `local`) → block list → authoritative zones →
recursion policy → cache → forwarder, or iterative recursion from the root hints. Zones and block
lists are swapped atomically (`ArcSwap`), the cache is Moka-backed, and concurrency is bounded by
semaphores. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Testing

```sh
cargo build -p tdns-app-example    # plugin tests skip without the cdylib
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
cargo deny check
cargo bench -p tdns-core --no-run
```

Unit tests sit next to the code; `crates/tdns-core/tests/server.rs` runs real UDP/TCP queries against
an ephemeral server, `crates/tdns-api/tests/api.rs` drives the HTTP router, and
`crates/tdns/tests/cli.rs` covers the CLI. Plugin suites in `crates/tdns-core/tests/apps.rs` need
the plugin cdylibs built for the same target dir (see `AGENTS.md`). Benchmarks and current numbers
are in [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Project layout

```
Cargo.toml            workspace manifest
crates/               Rust crates (see above)
docs/                 architecture, compatibility, install, operations, upstream sync
site/                 GitHub Pages showcase and documentation site
llms.txt, llms-full.txt  machine-readable index and full reference for AI agents
packaging/systemd/    hardened systemd unit
scripts/install.sh    Ubuntu/Debian installer and updater
scripts/uninstall.sh  Ubuntu/Debian uninstaller
Dockerfile            multi-arch container image
.github/workflows/    CI, release, tag, upstream-sync and Pages workflows
upstream.lock.json    tracked Technitium upstream revision
.upstream/            local C# reference checkout (git-ignored, never committed)
```

## Security

Early software: do not expose recursion to the internet, keep the API on loopback (or behind a
firewall/reverse proxy with a strong password), and grant AXFR only to trusted secondaries.

- Recursion defaults to private networks; use `recursion.mode` deliberately.
- `zones.allow_axfr_from = []` denies all transfers.
- The API listens on loopback (`127.0.0.1:5380`) with the default config; the container image and
the install script's sample config listen on `0.0.0.0:5380` so the console is reachable. Firewall
it or terminate TLS in a reverse proxy.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)), matching the upstream project.

This project is an independent Rust reimplementation of [Technitium DNS Server](https://github.com/TechnitiumSoftware/DnsServer)
by Technitium, distributed under GPL-3.0. The original C# source is used as a behavioural reference.
TechnitiumDNSRust is not affiliated with or endorsed by Technitium. The "Technitium" name is used
only to describe compatibility. See [NOTICE](NOTICE) for attribution and trademark details.
