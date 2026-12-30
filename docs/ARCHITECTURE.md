# Architecture

TechnitiumDNSRust is a Rust workspace (edition 2024) that reimplements Technitium DNS Server. This
document describes how the code is organized and how a query flows through the system.

## Workspace layout

| Crate | Responsibility |
| --- | --- |
| `tdns-proto` | Thin, safe layer over `hickory-proto`: `RequestView`/`ResponseBuilder` wrappers, EDNS helpers, truncation-aware encoding, TTL ageing. |
| `tdns-core` | The engine: configuration, ACLs, authoritative zones, cache, block list, forwarder, authentication, statistics, the resolution pipeline, and the UDP/TCP server. |
| `tdns-api` | axum HTTP API, DoH/DoH3 endpoints, Prometheus endpoint and embedded console. |
| `tdns` | The `tdns` CLI binary: serve, check-config, config-init, healthcheck, service. |
| `xtask` | Development automation, including upstream synchronization. |

### Module map (`tdns-core`)

| Module | Contents |
| --- | --- |
| `config` | `Config` model for `tdns.toml`, `TDNS_*` environment overrides, validation. |
| `error` | Shared `Error`/`Result` types. |
| `acl` | Ordered allow/deny `NetworkAcl`, private-address classification. |
| `auth` | Argon2id password hashing, sessions, API token, RBAC, per-user TOTP and LDAP/SSO account types, persisted in `auth.json`. |
| `ldap` | LDAP client for the `[api.ldap]` backend: service bind, user search, group lookup, user bind. |
| `totp` | RFC 6238 one-time password generation and verification. |
| `zone` | `ZoneStore` and `Zone`: BIND parser, RFC 1034/4592 lookup, AXFR, mutation with serial bump. |
| `cache` | Moka-backed response cache with per-entry TTL ageing and negative caching. |
| `blocklist` | hosts/plain/wildcard/Adblock parsing, suffix matching, allow list, atomic reload. |
| `forwarder` | Upstream resolution over UDP/TCP/DoT/DoH/DoQ with TCP and EDNS fallback, pinning and an optional outbound proxy. |
| `client` | Low-level validated DNS exchange over UDP/TCP/TLS/HTTPS/QUIC, shared by the forwarder and the recursor. |
| `recursor` | Iterative resolution from the root hints: referral chasing, glue handling, CNAME following, bailiwick filtering, depth/loop limits. |
| `stats` | Lock-free counters, QPS ring buffer, Prometheus exposition. |
| `control` | `ServerControl`: shared state (config, runtime settings overlay, zones, cache, block list, forwarder, auth, stats, ACLs, shutdown token). |
| `pipeline` | The resolution pipeline shared by all transports. |
| `server` | UDP/TCP listeners, per-query handling, AXFR streaming. |

## Request pipeline

```mermaid
flowchart TD
    A[UDP datagram / TCP stream] --> B{decode}
    B -- malformed --> X[drop]
    B -- response, not query --> X
    B --> C[RequestView::new]
    C -- invalid --> F[FormErr]
    C --> D[ServerControl::resolve]
    D --> E{EDNS version > 0?}
    E -- yes --> R1[BADVERS]
    E -- no --> G{opcode QUERY?}
    G -- no --> R2[NOTIMP]
    G -- yes --> H{class IN?}
    H -- no --> R3[REFUSED]
    H -- yes --> I{AXFR / IXFR on this path?}
    I -- yes --> R4[REFUSED - transfers only on TCP with ACL]
    I -- no --> J[built-ins: localhost, invalid, onion, local]
    J -- answered --> FIN[finish: stats + optional query log]
    J -- not handled --> K{block list match?}
    K -- yes --> BLK[blocked response per mode]
    BLK --> FIN
    K -- no --> L{authoritative zone covers qname?}
    L -- yes --> AUTH[zone answer: positive, wildcard, CNAME, referral, NXDOMAIN, NODATA]
    AUTH --> FIN
    L -- no --> M{RD set and recursion allowed?}
    M -- no --> R5[REFUSED]
    M -- yes --> N{cache hit?}
    N -- yes --> CACHE[cached response, TTLs aged]
    CACHE --> FIN
    N -- no --> O{forwarder configured?}
    O -- yes --> FWD[forward upstream]
    FWD -- ok --> INS[insert into cache] --> FIN
    FWD -- error --> R6[SERVFAIL]
    O -- no --> P{recursor available?}
    P -- yes --> REC[iterate from root hints] --> INS
    REC -- error --> R6
    P -- no --> R6
    R1 & R2 & R3 & R4 & R5 & R6 --> FIN
```

DoH requests enter at the same `ServerControl::resolve` through
`server::handle_packet` with `Transport::Doh`; only the framing differs.

Key properties:

- One pipeline for every transport (UDP, TCP, DoT, DoQ, DoH and DoH3).
- Replies are never sent to messages that are themselves responses, which avoids reflection loops.
- Forwarders take precedence when configured; otherwise the iterative recursor resolves from the root
  hints. Recursive responses are cached under the (name, type, class, DO, CD) key.
- Responses are encoded with truncation relative to the client's EDNS payload size or the configured
  `server.max_udp_payload` (TCP is never truncated).

### Zone transfers

AXFR is handled on the TCP path before the normal pipeline (`server::axfr_transfer`):

1. Decode the request; only `AXFR`/`IXFR` questions are intercepted.
2. Check `zones.allow_axfr_from` (an ordered ACL; empty means deny).
3. Look up the zone; unknown zones are refused.
4. Stream the records in chunks of 64 records per DNS message, SOA first and last.

IXFR is answered from the zone's persisted delta journal when the client's serial is
known, falling back to a full AXFR response otherwise (and always for signed zones).
Secondary and stub zones refresh via SOA probes and NOTIFY (RFC 1996) is both sent on
primary changes and accepted to trigger a refresh; TSIG keys protect transfers and NOTIFY.

## Concurrency model

- **Runtime:** tokio, multi-threaded. Each UDP socket is served by `server.udp_workers` receive loops
  (`0` = one per available CPU, clamped to 64); each TCP listener has its own accept loop.
- **Backpressure:** a `Semaphore` on `ServerControl` bounds concurrent queries across
  UDP, TCP and DoH (`server.max_concurrent_queries`; UDP drops the datagram when exhausted) and
  another bounds TCP connections globally and per client.
- **Zones:** `ZoneStore` keeps an `RwLock<HashMap<Name, Arc<Zone>>>`. Each `Zone` holds its data in an
  `ArcSwap` snapshot: readers are lock-free, writers serialize on a per-zone `Mutex` and publish a new
  snapshot atomically after writing the zone file.
- **Block list:** rules live in an `ArcSwap`; a reload builds a complete new rule set and swaps it in,
  so queries never see a partially loaded list.
- **Cache:** `moka::future::Cache`, bounded by both `cache.max_entries` and an approximate
  `cache.max_bytes` weight, with per-entry expiry and TTL ageing on read.
- **Stats:** atomics only, including a 300-slot ring of per-second counters for QPS.
- **Shared state:** everything a handler needs is reachable through `Arc<ServerControl>`.
- **Shutdown:** a `CancellationToken`; `DnsServer::run` aborts the listener tasks when it fires.
- **HTTP API:** axum over a wrapped listener that caps connections at 1024 with a five-minute
  absolute lifetime, plus a request concurrency limit; the query semaphore is shared with DNS
  transports, so unauthenticated DoH cannot bypass backpressure.

## Security boundaries

| Boundary | Mechanism |
| --- | --- |
| Who may recurse | `recursion.mode`: allow / deny / private networks only (default) / explicit ACL. ACLs are ordered, first match wins, default deny. |
| Who may transfer zones | `zones.allow_axfr_from`, default empty (deny). |
| Upstream trust | The forwarder only accepts responses that match the query ID, question and source socket; malformed or spoofed datagrams are ignored until the deadline. |
| Admin access | Argon2id password hashes; 256-bit session tokens and API token stored as SHA-256 hashes; session TTL; lockout after repeated failures; bearer-token middleware on every management route. |
| Untrusted input | All wire parsing goes through hickory-proto; zone files and block lists are parsed with explicit size/rule caps; unknown TOML keys are rejected. |
| DNSSEC | Validated on recursion (DS→DNSKEY→RRSIG chain with NSEC/NSEC3 proofs); the AD bit is set only for fully Secure answers when CD is not set. Bogus answers return SERVFAIL and are not cached. DNSSEC records are passed through when the client asks (DO bit) and filtered otherwise. |

Recursion is a policy decision per client address (`ServerControl::recursion_allowed`), not a global
flag, so a single instance can serve authority publicly while recursing only for LAN clients.

## Persistence

- **Zones:** one BIND-format file per zone under `zones.dir` (`*.zone`). Writes are atomic
  (temporary file, fsync, rename) and bump the SOA serial.
- **Auth state:** `api.auth_file` (default `data/auth.json`) stores the password hash, the API
  token hash, SSO subject identifiers and TOTP secrets, written with restrictive permissions.
- **Stats and cache:** query statistics (`server.stats_file`, default `data/stats.json`) and
  unexpired cache entries (`cache.persist`, default on) are written on clean shutdown and restored
  at startup. The recent-queries ring and other runtime state stay in memory.
- There is no database.

## Testing strategy

- Unit tests colocated with the code: config parsing and validation, ACL semantics, cache TTL
  ageing and negative caching, block list matching, zone lookups, auth, stats, proto helpers.
- Property tests for wire handling in `tdns-proto`.
- End-to-end tests in `crates/tdns-core/tests/server.rs`: a real server on ephemeral ports, queried
  over UDP/TCP, covering authoritative answers, NXDOMAIN with SOA, forwarding plus cache hits,
  recursion refusal, blocking, AXFR ACL allow/deny, and ignoring response packets.

Run everything with `cargo test --workspace`; lint with `cargo clippy --workspace --all-targets -- -D warnings`.

## Extension points

- **New transports:** feed decoded messages into `ServerControl::resolve` and reuse
  `tdns_proto::message` for response construction (DoH already does this).
- **New pipeline stages:** add a branch in `pipeline::resolve_after_builtin` and a `QuerySource`
  variant so stats stay meaningful.
- **New record handling:** `tdns-proto` re-exports hickory types, so support for additional record
  types usually lands in `zone.rs` lookup/glue logic.
- **API:** add routes in `tdns-api` on top of `ServerControl` and the zone/cache/blocklist handles.
- **Upstream tracking:** `cargo xtask upstream-sync` keeps `upstream.lock.json` current.
