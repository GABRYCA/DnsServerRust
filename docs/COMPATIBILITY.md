# Compatibility with Technitium DNS Server

Reference: Technitium DNS Server **15.6.2** (GPL-3.0), the upstream C# project. This document maps
feature areas to their status in TechnitiumDNSRust. It describes `0.1.0` and is deliberately
conservative: something is only marked **Implemented** when it works and is tested in this
repository.

Status values:

- **Implemented**: works today.
- **Partial**: some of the area works; the gaps are listed.
- **Roadmap**: not available yet.

## Summary

| Area | Status |
| --- | --- |
| Authoritative primary zones | Implemented |
| UDP/TCP DNS service, EDNS(0) | Implemented |
| Forwarding resolver | Implemented |
| Iterative recursion | Implemented (no DNSSEC validation) |
| Response cache | Implemented |
| Block lists | Implemented |
| Recursion and zone-transfer ACLs | Implemented |
| AXFR zone transfers | Implemented |
| DNSSEC | Partial (passthrough only) |
| HTTP API, DoH, web console | Implemented |
| Encrypted transports (DoT, DoQ, DoH3) | Roadmap |
| Secondary / stub / forwarder zones | Roadmap |
| DHCP, clustering, apps | Roadmap |

## Details

### Authoritative zones

| Feature | Status | Notes |
| --- | --- | --- |
| Primary zones from BIND zone files | Implemented | `*.zone` files under `zones.dir`. |
| Wildcard records (RFC 4592) | Implemented | Synthesis from the closest encloser. |
| CNAME chasing | Implemented | Within the zone, with loop protection (max 8 hops). |
| Delegation / referral with glue | Implemented | Closest NS below the apex wins; glue for NS/MX/SRV targets. |
| NXDOMAIN / NODATA with SOA | Implemented | SOA in the authority section. |
| DS queries at delegations | Implemented | Answered authoritatively at the parent. |
| DNSSEC records (RRSIG, DNSKEY, NSEC, ...) | Partial | Served/filtered as stored; no validation or signing. |
| Secondary zones, NOTIFY, IXFR | Roadmap | Only primary zones exist. |
| Stub / forwarder zones | Roadmap | |
| TSIG-protected transfers | Roadmap | AXFR is ACL-gated but unsigned. |
| Zone journal / dynamic updates | Roadmap | |
| `$INCLUDE` in zone files | Not supported | Rejected on purpose: zone text can arrive through the API, and `$INCLUDE` reads arbitrary paths. |

### DNS service

| Feature | Status | Notes |
| --- | --- | --- |
| UDP and TCP | Implemented | IPv4 and IPv6 listeners, `SO_REUSEADDR` on Unix. |
| EDNS(0) | Implemented | Version 0; BADVERS for higher versions; advertised payload from `server.max_udp_payload`. |
| Truncation | Implemented | TC bit set when the response exceeds the client's payload size. |
| EDNS options (ECS, cookies, padding) | Roadmap | |
| DoH (RFC 8484) | Implemented | `GET/POST /dns-query` on the API listener (plain HTTP; terminate TLS in a reverse proxy for now). |
| DoT, DoQ, DoH3 | Roadmap | |
| HTTP/3 | Roadmap | |
| Built-in zones (`localhost`, `invalid`, `onion`, `local`) | Implemented | |

### Resolver

| Feature | Status | Notes |
| --- | --- | --- |
| Forwarding over UDP | Implemented | Multiple upstreams, retries, timeout. |
| TCP fallback and EDNS fallback | Implemented | On truncation or FORMERR/BADVERS. |
| Forwarding over TCP | Implemented | `forwarder_protocol = "tcp"`. |
| Iterative recursion from root hints | Implemented | Embedded root hints or `recursion.root_hints`; bailiwick filtering; depth and delegation-loop limits. No DNSSEC validation, QNAME minimisation or 0x20 encoding yet. |
| Recursion policy (allow/deny/private/ACL) | Implemented | Default is private networks only. |
| Response validation against spoofing | Implemented | ID and question checked on every upstream reply. |
| Serve-stale, prefetch | Roadmap | |

### Cache

| Feature | Status | Notes |
| --- | --- | --- |
| Positive response caching | Implemented | TTL clamped to `min_ttl`/`max_ttl`, aged on read. |
| Negative caching | Implemented | SOA minimum capped by `negative_ttl`. |
| Cache key incl. DO/CD flags | Implemented | |
| Bounded size | Implemented | Moka, `cache.max_entries` plus an approximate `cache.max_bytes` weight. |
| Flush / stats | Implemented | `POST /api/cache/flush`, `GET /api/dashboard/stats`. |
| Prefetch, serve-stale | Roadmap | |

### Block lists

| Feature | Status | Notes |
| --- | --- | --- |
| hosts, plain, wildcard, Adblock subset | Implemented | `||example.com^`, `@@` allow rules. |
| Allow list | Implemented | Checked before block rules. |
| Local files and HTTP(S) sources | Implemented | 64 MiB per source, 5M rules cap. |
| Atomic hot reload | Implemented | Old rules are kept if a reload fails completely. |
| Blocking modes | Implemented | NXDOMAIN (default), address, refused; optional TXT report. |
| Scheduled refresh | Implemented | Background refresh in `tdns serve`; `refresh_interval_secs = 0` disables it. |

### Administration

| Feature | Status | Notes |
| --- | --- | --- |
| HTTP JSON API | Implemented | Bearer-authenticated axum API under `/api`. |
| Web console / dashboard | Implemented | Embedded single-page console at `/`. |
| Admin auth (Argon2id, sessions, API token) | Implemented | Argon2id password, expiring sessions, non-expiring API token, lockout backoff. |
| Prometheus metrics | Implemented | `GET /metrics` (authenticated). |
| Query stats (QPS, rcodes, qtypes, sources) | Implemented | Lock-free counters exposed by the dashboard API. |
| Multi-user / roles | Roadmap | Single admin credential. |

### Platform features

| Feature | Status | Notes |
| --- | --- | --- |
| DHCP server | Roadmap | |
| Clustering / primary-secondary HA | Roadmap | |
| App store / plugin apps | Roadmap | |
| Docker image, systemd units, install script | Implemented | Multi-arch container, hardened unit, Ubuntu/Debian installer. |
| CLI (`tdns serve`, `tdns healthcheck`) | Implemented | Also `check-config`, `config-init`, `version`. |
| Upstream sync (`cargo xtask upstream-sync`) | Implemented | Tracks the official repository in `upstream.lock.json`. |

## Upstream reference

The original C# source is checked out locally under `.upstream/` (git-ignored, read-only) for
behavioural reference. Where this rewrite differs from upstream, the difference should be documented
here. The tracked upstream version is recorded in `upstream.lock.json`; see
[UPSTREAM_SYNC.md](UPSTREAM_SYNC.md).
