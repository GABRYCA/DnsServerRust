# Changelog

All notable changes to TechnitiumDNSRust are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added

- Rust workspace with protocol, engine, HTTP API and CLI crates.
- Authoritative primary zones loaded from BIND zone files, with exact,
  wildcard (RFC 4592), CNAME chasing, delegation referrals with glue,
  NXDOMAIN/NODATA responses with SOA, ANY queries and DNSSEC record filtering.
- Zone CRUD through the API, atomic zone-file persistence, import/export and
  AXFR with an explicit transfer ACL.
- UDP and TCP DNS transports with EDNS(0), response truncation, connection and
  concurrency limits, EDNS payload negotiation and graceful shutdown.
- Forwarding resolver with UDP/TCP fallback, EDNS downgrade retry, upstream
  failover, response validation (ID and question) and timeout handling.
- Iterative recursive resolver from embedded or configured root hints, with
  referral chasing, glue handling, CNAME following, bailiwick filtering and
  depth/loop limits.
- Concurrent response cache with TTL aging, negative caching from SOA,
  DNSSEC/CD-aware keys, TTL clamping and Prometheus counters.
- Block-list engine supporting hosts files, plain lists, wildcards and common
  Adblock syntax, an allowlist, hot reload and remote HTTP(S) sources.
- Recursion policy ACL: allow, deny, private networks only (default) or a
  custom ordered network ACL.
- Argon2id admin authentication, in-memory sessions with lockout backoff and a
  long-lived API token, all persisted as hashes only.
- HTTP JSON API, DoH endpoint, embedded dashboard and Prometheus metrics.
- Lock-free query statistics with per-response-code, per-source and per-type
  counters.
- Docker multi-arch image, Compose file, systemd unit, Linux install script and
  GitHub Actions CI/release workflows.
- `cargo xtask upstream-sync` to track the official Technitium repository,
  including the embedded root hints.

### Fixed

- Overall query timeout (`server.query_timeout_ms`) so slow upstreams cannot pin
  concurrency permits indefinitely.
- `tdns serve` now stops zone-reload and block-list refresh tasks on shutdown.
- Zone record changes from the API are applied in one atomic mutation.
- Concurrent login password verifications are bounded.

### Security

- Recursion is restricted to loopback/private networks by default.
- API binds to loopback by default and requires a bearer token.
- Zone transfer is denied unless an ACL is configured.
- Admin credentials are stored as Argon2id hashes; tokens as SHA-256 hashes.
- `$INCLUDE` is rejected in zone text, preventing API-supplied zone data from
  reading arbitrary files.
- UDP responses honour the client's negotiated EDNS payload (or 512 without
  EDNS), bounding amplification; DoH shares the global query concurrency limit;
  TCP connections are capped per client and HTTP connections have a cap and a
  fixed lifetime.
- `X-Forwarded-For` is only trusted from configured proxies and is read
  right-to-left, so client-supplied entries cannot spoof the address used for
  login lockout or recursion policy.
- The recursor only uses in-bailiwick glue and only follows CNAMEs whose owner
  matches the resolved name, and answer/authority/additional sections are
  filtered before caching.
- The response cache is bounded by approximate bytes as well as entry count,
  and remote block-list bodies are streamed with a hard size limit.
- The AD bit is never set when the server has not validated DNSSEC.
- Transient UDP/TCP socket errors no longer stop the DNS service.
- Nested nameserver lookups only accept records owned by the NS name, AXFR
  fails cleanly when a record cannot fit a TCP frame, and CNAME-only NODATA
  uses the negative SOA TTL.

[Unreleased]: https://github.com/GABRYCA/DnsServerRust/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.1.0
