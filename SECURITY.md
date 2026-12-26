# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.6.x | Yes |
| < 0.6 | No |

The project is pre-1.0: only the latest release receives fixes, and security fixes may require
breaking changes to configuration or APIs.

## Reporting a vulnerability

Please report vulnerabilities privately using **GitHub Security Advisories** on the repository
(Repository → Security → "Report a vulnerability"). Do not open a public issue for a suspected
vulnerability.

Include, when possible:

- Affected version/commit and configuration (redact secrets).
- Steps to reproduce, or a minimal zone file/query/packet that triggers the problem.
- Impact: what an attacker controls and what they gain.

You can expect an acknowledgement within a few days and a coordinated disclosure timeline (usually a
fix in the next release plus an advisory). No bounty program is offered. Please give the maintainers
a reasonable window to fix the issue before publishing details.

## Threat model

TechnitiumDNSRust handles untrusted input from several directions:

| Input | Trust |
| --- | --- |
| DNS queries (UDP/TCP/DoT/DoQ/DoH/DoH3) | Untrusted. Parsed via hickory-proto; concurrency, query rate and TCP connection counts are bounded. |
| Upstream responses | Semi-trusted. The forwarder and recursor validate response ID and question match (with 0x20 when enabled), and apply bailiwick filtering. |
| Zone files and block lists | Admin-supplied but untrusted content: parsed with caps on size and rule counts. |
| Block list URLs | Remote content fetched over HTTP(S); size-limited. |
| HTTP API clients | Expected to be authenticated; only reachable on the configured listen address (loopback by default). |
| Admin credentials | Protected at rest: Argon2id password hash, SHA-256 hashes of session/API tokens. |
| Dynamic DNS apps | Native code with full process privileges. Install only apps you trust. |

Out of scope: a compromised host or user account, a malicious administrator, supply-chain attacks on
crates.io, and traffic analysis.

### Known limitations

- **Plaintext client transports:** DNS over UDP/TCP travels in clear text. DoH is served over plain
  HTTP unless DoH3 is used or a TLS-terminating reverse proxy sits in front. Use DoT, DoQ or DoH3
  where transport encryption matters.
- **No RRL:** per-client QPM rate limiting exists, but response-rate limiting for a spoofed-source
  authoritative service is not implemented. Use a firewall or upstream DDoS protection for a
  public-facing authoritative service.
- **HTTP listener:** connections, concurrent requests, request size and absolute connection lifetime
  are capped, but header-read timeouts are best enforced by a reverse proxy when the API is exposed
  beyond loopback.
- **Compat token parameter:** the Technitium-compatible API accepts the token in a query/form
  parameter as upstream does. Prefer the `Authorization: Bearer` header because URLs can be logged.
- **Cluster transfer:** the configuration snapshot contains TSIG secrets, DNSSEC key material and
  user password/TOTP hashes. The cluster token authenticates peers but does not encrypt the
  transfer, so run clustering over TLS or a private network.
- **Clustering:** promotion and step-down are explicit; there is no automatic failover.
- **DNS apps:** Technitium `.NET` apps cannot be loaded. Native Rust apps run in-process without a
  sandbox.
- **Windows service:** the tray companion is not ported.

## Hardening defaults

The defaults are chosen to be safe, but review them before exposure:

- **Recursion** defaults to `allowOnlyForPrivateNetworks`. Never set `recursion.mode = "allow"` on a
  public interface; use `useSpecifiedNetworkAcl` with explicit networks instead.
- **Zone transfers** are denied unless `zones.allow_axfr_from` lists the secondaries.
- **API** is configured to listen on `127.0.0.1:5380`. Keep it on loopback or behind a trusted
  reverse proxy; `api.trusted_proxies` controls who may set `X-Forwarded-For`.
- **Credentials**: set `TDNS_ADMIN_PASSWORD` deliberately or handle the generated password printed on
  first start; protect `data/auth.json` (created with owner-only permissions where supported).
- **Query logging** is off by default; enabling it writes every queried name to the logs.
- Run the service as an unprivileged user (ports below 1024 may need capabilities on Linux).
- Keep the block list sources you trust: they influence which names resolve.
- The default Docker configuration publishes the API on `0.0.0.0:5380`; firewall it.

## Dependency and disclosure policy

Security-relevant dependencies (hickory-proto for parsing, tokio, axum, argon2, rustls for TLS,
aws-lc-rs) are updated promptly when advisories are published. Fixes are noted in CHANGELOG.md under
"Security". `cargo deny check` runs in CI and checks advisories, licenses, bans and sources.
