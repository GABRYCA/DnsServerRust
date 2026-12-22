# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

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
| DNS queries (UDP/TCP) | Untrusted. Parsed via hickory-proto; concurrency and TCP connection counts are bounded. |
| Upstream responses | Semi-trusted. The forwarder validates response ID and question match before accepting a datagram. |
| Zone files and block lists | Admin-supplied but untrusted content: parsed with caps on size and rule counts. |
| Block list URLs | Remote content fetched over HTTP(S); size-limited. |
| HTTP API clients | Expected to be authenticated; only reachable on the configured listen address (loopback by default). |
| Admin credentials | Protected at rest: Argon2id password hash, SHA-256 hashes of session/API tokens. |

Out of scope: a compromised host or user account, a malicious administrator, supply-chain attacks on
crates.io, and traffic analysis.

### Not yet provided

- DNSSEC validation: responses are not cryptographically validated. Do not rely on the AD bit as
  proof of authenticity.
- Encrypted client transports (DoT/DoQ/DoH3): DoH is served over plain HTTP unless a TLS
  terminating reverse proxy is used; DNS over UDP/TCP travels in clear text.
- TSIG: zone transfers are ACL-gated but not cryptographically authenticated.
- Per-client DNS rate limiting (RRL/QPM) is not implemented yet; recursion
  ACLs, concurrency caps and the overall query timeout are the current
  mitigations. Use a firewall for a public-facing authoritative service.
- The HTTP listener caps connections, concurrent requests and connection
  lifetime, but header-read timeouts are best enforced by a reverse proxy when
  the API is exposed beyond loopback.

## Hardening defaults

The defaults are chosen to be safe, but review them before exposure:

- **Recursion** defaults to `allowOnlyForPrivateNetworks`. Never set `recursion.mode = "allow"` on a
  public interface; use `useSpecifiedNetworkAcl` with explicit networks instead.
- **Zone transfers** are denied unless `zones.allow_axfr_from` lists the secondaries.
- **API** is configured to listen on `127.0.0.1:5380`. Keep it on loopback or behind a trusted
  reverse proxy; `api.trusted_proxies` controls who may set `X-Forwarded-For`.
- **Credentials**: set `TDNS_ADMIN_PASSWORD` deliberately or handle the generated password printed on
  first start; protect `data/auth.json`.
- **Query logging** is off by default; enabling it writes every queried name to the logs.
- Run the service as an unprivileged user (ports below 1024 may need capabilities on Linux).
- Keep the block list sources you trust: they influence which names resolve.

## Dependency and disclosure policy

Security-relevant dependencies (hickory-proto for parsing, tokio, axum, argon2, rustls for HTTPS
fetching) are updated promptly when advisories are published. Fixes are noted in CHANGELOG.md under
"Security".
