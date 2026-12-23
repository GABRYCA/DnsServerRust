# HTTP API

This document describes the HTTP API of **TechnitiumDNSRust 0.2.0** as implemented by the
`tdns-api` crate. The same listener serves the JSON management API (`/api`), the DNS-over-HTTPS
endpoint (`/dns-query`), Prometheus metrics (`/metrics`) and the embedded web console (`/`).

The API is a small, self-contained JSON API. It is not a drop-in replacement for the upstream
Technitium API; see [Compatibility with the Technitium API](#compatibility-with-the-technitium-api).

## Base URL and listener

The API is plain HTTP (no TLS in-process). The base URL is the configured `api.listen` address,
for example `http://127.0.0.1:5380`.

| Setting | Default | Notes |
| --- | --- | --- |
| `api.enabled` | `true` | When `false`, no HTTP listener is started. |
| `api.listen` | `127.0.0.1:5380` | Loopback by default. |
| Container image | `0.0.0.0:5380` | The Docker image seeds this value so the published port works; firewall it or terminate TLS in a reverse proxy. |
| `api.session_ttl_secs` | `28800` (8 hours) | Lifetime of a login session. |
| `api.auth_file` | `data/auth.json` | Stores the Argon2id password hash and the SHA-256 hash of the API token. |
| `api.trusted_proxies` | `[]` | Peers whose `X-Forwarded-For` header is trusted. |

Server version: `0.2.0` (compiled in from the workspace version and returned by `/health` and
`/api/status`).

## Authentication

Every `/api/*` route except `POST /api/login`, and also `/metrics`, requires a **bearer token** in
the `Authorization` header:

```
Authorization: Bearer <token>
```

The scheme name is case-insensitive and surrounding whitespace around the token is trimmed.
There are **no cookies and no query-string tokens**; the only accepted credential is the header.

Two kinds of token are accepted:

| Token | Created by | Lifetime | Notes |
| --- | --- | --- | --- |
| Session token | `POST /api/login` | Expires after `api.session_ttl_secs` | Kept in memory only (lost on restart). At most 1024 sessions; the oldest is evicted when full. Revoked by `POST /api/logout`. |
| API token | `POST /api/auth/token` | Does not expire | Persisted as a SHA-256 hash. Rotated by posting again, revoked by `DELETE /api/auth/token`. |

Tokens are random 256-bit values encoded with unpadded base64url. They are never logged.

### 401 behaviour

A request without a valid token gets `401 Unauthorized` with a JSON error body and the header
`WWW-Authenticate: Bearer`:

```json
{ "error": "missing bearer token" }
```

```json
{ "error": "invalid or expired token" }
```

Login failures (`POST /api/login`) and a wrong current password (`POST /api/auth/password`) are
also `401`, with their own messages (`invalid credentials`, `invalid current password`).

### Login rate limiting

Failed logins are counted per client IP. After 5 failures within 15 minutes the client is locked
out: the first lockout lasts 30 seconds and doubles with each further failure, capped at 900
seconds. A successful login clears the counter. The API still answers `401` with the lockout message
while a client is locked out.

## Client IP and trusted proxies

Handlers that need a client address (login lockout, recursion checks for `/api/dnsClient/resolve`
and `/dns-query`) use the TCP peer address. `X-Forwarded-For` is consulted **only when the direct
peer is listed in `api.trusted_proxies`** (exact IP match, no CIDR):

- Entries are read from right to left; addresses that are themselves trusted proxies are skipped.
- The first untrusted address is treated as the client.
- Anything further left was supplied by the client and is ignored.
- If any entry is not a valid IP address, the peer address is used instead.

Reverse proxies should append to the header (the standard behaviour). Never enable
`trusted_proxies` for peers that clients can reach directly.

## Errors

Errors from the API are JSON objects with a single `error` field:

```json
{ "error": "zone missing.example. not found" }
```

| Status | Meaning in this API |
| --- | --- |
| `200 OK` | Success. Every successful route returns 200, including `DELETE` and `POST`. |
| `400 Bad Request` | Malformed JSON, invalid domain name or record type, unparsable zone/record text, zone validation failure, importing an existing zone, bad DoH input, block-list reload failure. |
| `401 Unauthorized` | Missing, invalid or expired bearer token; wrong login password; wrong current password. Always carries `WWW-Authenticate: Bearer`. |
| `404 Not Found` | Unknown route (JSON fallback), or an unknown zone for detail/records/export. |
| `405 Method Not Allowed` | A known path with an unsupported method (axum's default method-router response). |
| `413 Payload Too Large` | Request body over the applicable limit. |
| `500 Internal Server Error` | Unexpected internal failure (I/O, poisoned state). The message is the generic `internal server error`; details are logged server-side. |

Core errors map to HTTP as follows: configuration, zone, auth, cache and protocol errors become
`400` with the error text; everything else becomes `500` with a generic message.

Unknown paths, including unknown `/api/...` paths, fall through to:

```json
{ "error": "not found" }
```

### Request body limits

| Scope | Limit |
| --- | --- |
| `POST /api/login` | 4 KiB |
| `/dns-query` (POST body) | 65,535 bytes |
| All other JSON API routes | 8 MiB (large enough for zone imports) |

JSON bodies must use `Content-Type: application/json` (a `+json` media type is also accepted).
Oversized JSON requests return
`413` with `{ "error": "request body too large" }`; an oversized DoH body returns axum's plain
`413` response.

### Response headers

Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer`. API and metrics responses add `Cache-Control: no-store` and
`Pragma: no-cache`. The console at `/` additionally gets a Content-Security-Policy.

## Route overview

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | No | Embedded web console (HTML). |
| GET | `/health` | No | Liveness probe. |
| POST | `/api/login` | No | Create a session token. |
| GET | `/dns-query` | No | DNS-over-HTTPS, base64url `dns` parameter. |
| POST | `/dns-query` | No | DNS-over-HTTPS, wire-format body. |
| POST | `/api/logout` | Yes | Revoke the presented session. |
| GET | `/api/status` | Yes | Server status summary. |
| GET | `/api/dashboard/stats` | Yes | Query counters and cache stats. |
| GET | `/api/settings` | Yes | Effective configuration (read-only). |
| GET | `/api/zones` | Yes | List zones. |
| POST | `/api/zones` | Yes | Create a zone. |
| GET | `/api/zones/{zone}` | Yes | Zone metadata and records. |
| DELETE | `/api/zones/{zone}` | Yes | Delete a zone. |
| GET | `/api/zones/{zone}/records` | Yes | List records as text. |
| POST | `/api/zones/{zone}/records` | Yes | Add records (BIND lines). |
| DELETE | `/api/zones/{zone}/records` | Yes | Remove records (BIND lines). |
| GET | `/api/zones/{zone}/export` | Yes | Export the zone file. |
| POST | `/api/zones/{zone}/import` | Yes | Import a zone that does not exist yet. |
| POST | `/api/cache/flush` | Yes | Flush the response cache. |
| GET | `/api/blocklist` | Yes | Block-list statistics. |
| POST | `/api/blocklist/reload` | Yes | Reload block lists. |
| POST | `/api/auth/token` | Yes | Create/rotate the API token. |
| DELETE | `/api/auth/token` | Yes | Revoke the API token. |
| POST | `/api/auth/password` | Yes | Change the admin password. |
| GET | `/api/dnsClient/resolve` | Yes | Resolve a name through the server pipeline. |
| GET | `/metrics` | Yes | Prometheus metrics. |
| GET | `/api/zones/{zone}/dnssec` | Yes | DNSSEC signing status of a primary zone. |
| POST | `/api/zones/{zone}/dnssec/sign` | Yes | Sign a primary zone (generates KSK/ZSK; NSEC or NSEC3). |
| POST | `/api/zones/{zone}/dnssec/nsec3` | Yes | Convert a signed zone to NSEC3 or update its NSEC3 parameters. |
| POST | `/api/zones/{zone}/dnssec/nsec` | Yes | Convert an NSEC3-signed zone back to NSEC. |
| POST | `/api/zones/{zone}/dnssec/unsigned` | Yes | Remove DNSSEC signing and delete keys. |
| GET | `/api/users` | Yes | List API users (Administration section). |
| POST | `/api/users` | Yes | Create a user. |
| DELETE | `/api/users/{username}` | Yes | Delete a user. |
| POST | `/api/users/{username}/password` | Yes | Set a user's password. |
| POST | `/api/users/{username}/groups` | Yes | Set a user's group memberships. |
| GET | `/api/dhcp/scopes` | Yes | DHCP scopes from configuration. |
| GET | `/api/dhcp/leases` | Yes | Active DHCP leases. |
| POST | `/api/dhcp/leases/release` | Yes | Release a lease by client key. |
| GET | `/api/apps` | Yes | Loaded DNS apps. |
| GET | `/api/cluster/state` | Cluster only | Cluster role, config hash (ETag), zone count. |
| GET | `/api/cluster/transferConfig` | Cluster only | Configuration snapshot for secondaries. |
| POST | `/api/cluster/notify` | Cluster only | Wake a secondary's sync loop. |

`{zone}` is a DNS zone name, for example `example.com` or `example.com.`; a missing trailing dot is
added automatically. All zone file paths are relative to `zones.dir`.

## Public endpoints

### `GET /`

Returns the embedded single-page web console (`text/html`). It is a static asset; it talks to the
same API with a bearer token.

### `GET /health`

Liveness probe. No authentication.

```json
{ "status": "ok", "version": "0.2.0", "uptime_secs": 1234 }
```

### `POST /api/login`

Exchanges the admin password for an expiring session token. No authentication. Body limit 4 KiB.

Request:

```json
{ "password": "correct horse battery" }
```

Success (`200`):

```json
{ "status": "ok", "token": "kM3v...base64url..." }
```

Errors:

| Status | Body | Cause |
| --- | --- | --- |
| `400` | `{ "error": "..." }` | Missing/invalid JSON, or missing `password` field. |
| `401` | `{ "error": "invalid credentials" }` or the lockout message | Wrong password, or the client is temporarily locked out. |

The token is a session: it expires after `api.session_ttl_secs` and does not survive a restart.
Use `POST /api/auth/token` for a non-expiring token.

```sh
TOKEN=$(curl -s -X POST http://127.0.0.1:5380/api/login \
  -H 'content-type: application/json' \
  -d '{"password":"correct horse battery"}' | jq -r .token)
```

### `GET /dns-query` and `POST /dns-query`

DNS-over-HTTPS (RFC 8484). No authentication, but the **recursion ACL still applies** to the client
IP (see below). Requests share the same global query concurrency limit as UDP/TCP. When
`[transports] doh3_enabled` is set, the same `/dns-query` path is also served over HTTP/3 on
`doh3_listen` (see the security notes).

`GET /dns-query?dns=<base64url>`: the `dns` parameter is the DNS query message in unpadded (padding
is tolerated) base64url. `POST /dns-query` requires `Content-Type: application/dns-message` and the
raw query message as the body (at most 65,535 bytes).

The response is always the DNS wire message with `Content-Type: application/dns-message`, HTTP
`200` even when the DNS response itself is an error (for example `REFUSED` because recursion is not
allowed, or `NXDOMAIN`). HTTP errors are only for malformed input:

| Status | Cause |
| --- | --- |
| `400` | Missing or invalid base64url `dns` parameter; wrong content type; body is not a valid DNS query. |
| `413` | POST body larger than 65,535 bytes. |

Examples:

```sh
# GET: AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE is a minimal A query for example.com
curl -s 'http://127.0.0.1:5380/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' \
     --output answer.bin

# POST: send a raw query file with --data-binary
curl -s -H 'content-type: application/dns-message' \
     --data-binary @query.bin \
     http://127.0.0.1:5380/dns-query \
     --output answer.bin
```

To turn the GET example into `query.bin` on a POSIX shell:

```sh
printf '%s=' 'AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' | tr '_-' '/+' | base64 -d > query.bin
```

Recursion is allowed per `recursion.mode` (`allow`, `deny`, `allowOnlyForPrivateNetworks` - the
default - or `useSpecifiedNetworkAcl`). With the default, only loopback, RFC 1918, link-local,
CGNAT, ULA and other non-globally-routable clients can recurse; others still get authoritative
answers but `REFUSED` for recursive lookups.
The address checked is the trusted-proxy-aware client IP described above.

## Session and token management

All routes in this section require a bearer token.

### `POST /api/logout`

Revokes the presented session token.

```json
{ "status": "ok" }
```

A session token stops working immediately. The long-lived API token is not a session, so logging
out with it has no effect on it.

### `POST /api/auth/token`

Creates a new API token (or replaces the existing one) and returns it once. The previous API token
stops working immediately. The token does not expire; it only changes when rotated or revoked.

```json
{ "token": "Jb7Q...base64url..." }
```

Errors: `400` if the auth state is unusable, `500` if the auth file cannot be written.

### `DELETE /api/auth/token`

Revokes the API token. Existing sessions are unaffected.

```json
{ "status": "ok" }
```

### `POST /api/auth/password`

Changes the admin password. Existing sessions remain valid.

Request:

```json
{ "current_password": "correct horse battery", "new_password": "a much better password" }
```

```json
{ "status": "ok" }
```

Errors:

| Status | Cause |
| --- | --- |
| `400` | New password shorter than 8 characters, malformed JSON. |
| `401` | `current_password` is wrong. |

## Status, settings and metrics

### `GET /api/status`

A summary of the running server.

```json
{
  "version": "0.2.0",
  "domain": "dns-server",
  "started_at_unix": 1766400000,
  "uptime_secs": 3600,
  "listen": ["0.0.0.0:53", "[::]:53"],
  "api_listen": "127.0.0.1:5380",
  "recursion_mode": "allowOnlyForPrivateNetworks",
  "forwarders": [],
  "zones": 1,
  "cache": { "hits": 12, "misses": 4, "inserts": 9, "entries": 9 },
  "blocklist": {
    "sources": 1,
    "blocked_rules": 8421,
    "allowed_rules": 2,
    "last_updated": 1766399000,
    "errors": []
  },
  "stats": {
    "started_at_unix": 1766400000,
    "uptime_secs": 3600,
    "total_queries": 25,
    "blocked_queries": 3,
    "qps_1m": 0.05,
    "qps_5m": 0.01,
    "by_source": [
      ["authoritative", 10], ["cache", 8], ["forwarder", 4], ["recursor", 0],
      ["blocked", 3], ["refused", 0], ["error", 0], ["other", 0]
    ],
    "by_rcode": [["NOERROR", 20], ["NXDOMAIN", 5]],
    "by_qtype": [["A", 18], ["AAAA", 7]],
    "cache": { "hits": 12, "misses": 4, "inserts": 9, "entries": 9 }
  }
}
```

Notes on the shape:

- `started_at_unix` is a Unix timestamp in seconds.
- `listen` and `forwarders` are socket-address strings.
- `recursion_mode` uses the camelCase names `allow`, `deny`, `allowOnlyForPrivateNetworks`,
  `useSpecifiedNetworkAcl`.
- `cache` is the same object embedded in `/api/dashboard/stats`, `blocklist` is the same object as
  `/api/blocklist`, and `stats` is the `/api/dashboard/stats` snapshot.

### `GET /api/dashboard/stats`

Query counters, rates and cache statistics.

```json
{
  "started_at_unix": 1766400000,
  "uptime_secs": 3600,
  "total_queries": 25,
  "blocked_queries": 3,
  "qps_1m": 0.05,
  "qps_5m": 0.01,
  "by_source": [
    ["authoritative", 10], ["cache", 8], ["forwarder", 4], ["recursor", 0],
    ["blocked", 3], ["refused", 0], ["error", 0], ["other", 0]
  ],
  "by_rcode": [["NOERROR", 20], ["NXDOMAIN", 5]],
  "by_qtype": [["A", 18], ["AAAA", 7]],
  "cache": { "hits": 12, "misses": 4, "inserts": 9, "entries": 9 }
}
```

`by_source` always contains all eight source names in a fixed order (zero entries included);
`by_rcode` and `by_qtype` only contain non-zero counters, sorted by count. Entries are
`[label, count]` pairs.

### `GET /api/settings`

Returns the full effective configuration as JSON - the same model as the TOML file, with defaults
filled in and environment overrides applied. It is read-only: there is no endpoint to change
settings; edit the configuration file and restart the server.

```json
{
  "server": {
    "domain": "dns-server",
    "listen": ["0.0.0.0:53", "[::]:53"],
    "udp_workers": 0,
    "tcp_max_connections": 1024,
    "tcp_idle_timeout_secs": 30,
    "max_udp_payload": 1232,
    "max_concurrent_queries": 4096,
    "query_timeout_ms": 10000
  },
  "recursion": {
    "mode": "allowOnlyForPrivateNetworks",
    "network_acl": [],
    "forwarders": [],
    "forwarder_protocol": "udp",
    "timeout_ms": 2000,
    "retries": 2,
    "prefer_ipv6": false
  },
  "cache": {
    "enabled": true,
    "max_entries": 100000,
    "max_bytes": 268435456,
    "min_ttl": 0,
    "max_ttl": 86400,
    "negative_ttl": 300
  },
  "zones": {
    "dir": "data/zones",
    "auto_reload": true,
    "default_ttl": 300,
    "allow_axfr_from": []
  },
  "blocklist": {
    "enabled": false,
    "files": [],
    "urls": [],
    "allowlist": [],
    "block_ttl": 30,
    "mode": "nxDomain",
    "block_a": "0.0.0.0",
    "block_aaaa": "::",
    "refresh_interval_secs": 86400,
    "txt_report": false
  },
  "api": {
    "enabled": true,
    "listen": "127.0.0.1:5380",
    "auth_file": "data/auth.json",
    "session_ttl_secs": 28800,
    "trusted_proxies": []
  },
  "logging": {
    "level": "info",
    "console": true,
    "format": "text",
    "query_log": false
  }
}
```

Optional fields are omitted when unset: `recursion.root_hints` and `logging.file`.

### `GET /metrics`

Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`). Requires the bearer token
like the rest of `/api`; configure your scraper to send the header.

| Metric | Type | Meaning |
| --- | --- | --- |
| `tdns_uptime_seconds` | gauge | Server uptime. |
| `tdns_queries_total` | counter | DNS queries answered. |
| `tdns_queries_by_source_total{source}` | counter | Queries by answering subsystem (`authoritative`, `cache`, `forwarder`, `recursor`, `blocked`, `refused`, `error`, `other`). |
| `tdns_queries_by_rcode_total{rcode}` | counter | Queries by response code (e.g. `NOERROR`, `NXDOMAIN`). |
| `tdns_blocked_queries_total` | counter | Queries blocked by the block list. |
| `tdns_cache_hits_total` | counter | Cache hits. |
| `tdns_cache_misses_total` | counter | Cache misses. |
| `tdns_cache_entries` | gauge | Cached responses. |

Excerpt:

```
# HELP tdns_uptime_seconds Server uptime.
# TYPE tdns_uptime_seconds gauge
tdns_uptime_seconds 3600
# HELP tdns_queries_total DNS queries answered.
# TYPE tdns_queries_total counter
tdns_queries_total 25
tdns_queries_by_source_total{source="authoritative"} 10
tdns_queries_by_rcode_total{rcode="NOERROR"} 20
tdns_blocked_queries_total 3
tdns_cache_hits_total 12
tdns_cache_misses_total 4
tdns_cache_entries 9
```

## Zones

Zone files are managed by the server: every mutation rewrites the zone file and bumps the SOA
serial. `{zone}` is a zone name; a trailing dot is optional. Per-zone routes need the zone to be
loaded already - the one exception is `POST /api/zones/{zone}/import`, which creates it.

### `GET /api/zones`

Lists loaded zones, sorted by name.

```json
[
  {
    "name": "example.com.",
    "kind": "primary",
    "record_count": 7,
    "serial": 2024010101,
    "file": "data/zones/z-example.com-0123456789abcdef.zone"
  }
]
```

`kind` is one of `primary`, `secondary`, `stub` or `forwarder` (see `POST /api/zones`). Zone
summaries also carry `dnssec_status`: `unsigned`, `signed-nsec-<algorithm>` or
`signed-nsec3-<algorithm>` for locally signed zones, and `signed-nsec3-secondary` for a
transferred NSEC3-signed secondary.

### `POST /api/zones`

Creates a primary zone with a generated SOA/NS pair and writes the initial zone file.

Request:

```json
{ "name": "example.com" }
```

Non-primary kinds are selected with extra fields (all optional, defaults preserve primary
behaviour):

```json
{
  "name": "example.com",
  "kind": "secondary",
  "primaries": ["192.0.2.53:53"],
  "tsig_key": "xfr-key",
  "xfr_tsig_keys": ["secondary-key"]
}
```

- `kind: "secondary"` — `primaries` (required, non-empty `ip:port` list) are the transfer
  sources; `tsig_key` optionally names a `zones.tsig_keys` entry used to sign transfers.
  `xfr_tsig_keys` lists key names accepted from downstream secondaries (empty = ACL only).
- `kind: "stub"` — `primaries` are the stub name servers; queries are resolved iteratively
  starting from them.
- `kind: "forwarder"` — `forwarder_targets: [{ "socket": "192.0.2.53:53", "protocol": "udp" }]`
  (non-empty) receive matching queries as conditional forwarders.

Zone kind and options persist in a `<zone-file>.meta.json` sidecar next to the zone file. A zone
file without a sidecar loads as a primary zone, so dropping `*.zone` files into `zones.dir` keeps
working. Errors: `400` for an invalid name/kind/options or a zone that already exists.

Success (`200`) returns the zone summary:

```json
{
  "name": "example.com.",
  "kind": "primary",
  "record_count": 2,
  "serial": 1766400000,
  "file": "data/zones/z-example.com-0123456789abcdef.zone"
}
```

Errors: `400` for an invalid name or a zone that already exists; `500` if the zone file cannot be
written.

### `GET /api/zones/{zone}`

Zone metadata plus every record, as text.

```json
{
  "name": "example.com.",
  "kind": "primary",
  "record_count": 3,
  "serial": 2024010101,
  "file": "data/zones/z-example.com-0123456789abcdef.zone",
  "records": [
    "example.com. 300 IN NS dns-server.",
    "example.com. 300 IN SOA dns-server. hostmaster.example.com. 2024010101 3600 600 604800 300",
    "www.example.com. 300 IN A 192.0.2.1"
  ]
}
```

Errors: `400` for an invalid name, `404` for an unknown zone.

### `DELETE /api/zones/{zone}`

Deletes the zone from memory and removes its zone file (when it lives in `zones.dir`).

```json
{ "deleted": true }
```

An unknown zone is not an error here: the response is `200` with `{ "deleted": false }`.

### `GET /api/zones/{zone}/records`

Returns the zone's records as strings (hickory's `name ttl class type rdata` format).

```json
[
  "example.com. 300 IN NS dns-server.",
  "example.com. 300 IN SOA dns-server. hostmaster.example.com. 2024010101 3600 600 604800 300",
  "www.example.com. 300 IN A 192.0.2.1"
]
```

Errors: `400` invalid name, `404` unknown zone.

### `POST /api/zones/{zone}/records`

Adds one or more records using BIND zone-file line syntax (every record type hickory can parse is
accepted). Multiple lines can be sent in one string; they are applied atomically. A `$TTL 300` is
assumed, so a line without an explicit TTL gets 300. `$INCLUDE` is rejected.

Request:

```json
{ "record": "www 300 IN A 192.0.2.1\nmail 300 IN MX 10 mail.example.com." }
```

```json
{ "added": 2 }
```

`added` is the number of parsed records in the request (identical records are collapsed in the
zone). The zone is re-validated and its SOA serial is bumped.

Errors (`400`): unparsable record text, empty input, a record owner outside the zone, a CNAME
conflict, or any other zone validation failure. `404` if the zone does not exist.

### `DELETE /api/zones/{zone}/records`

Removes records matching the given BIND lines (owner, type and RDATA must match). Same request
body as above.

```json
{ "removed": 1 }
```

Errors (`400`): unparsable text, or a removal that would leave the zone invalid (for example
removing the apex SOA or NS). `404` for an unknown zone.

### `GET /api/zones/{zone}/export`

Returns the generated zone file as `text/plain; charset=utf-8`:

```
; Managed by TechnitiumDNSRust. Edits are overwritten.
$ORIGIN example.com.
$TTL 300
example.com. 300 IN NS dns-server.
example.com. 300 IN SOA dns-server. hostmaster.example.com. 2024010101 3600 600 604800 300
www.example.com. 300 IN A 192.0.2.1
```

Errors: `400` invalid name, `404` unknown zone.

### `POST /api/zones/{zone}/import`

Creates a zone from a full BIND zone file. **Only for zones that do not exist yet**; importing over
an existing zone is rejected with `400`.

Request:

```json
{
  "zone_file": "$TTL 300\n@ IN SOA ns1.imported.example. hostmaster.imported.example. 2024010101 3600 600 604800 300\n@ IN NS ns1.imported.example.\nwww IN A 192.0.2.10\n"
}
```

Success (`200`) returns the zone summary (`name`, `kind`, `records`, `serial`, `file`). The origin in
the file must match `{zone}`. `$INCLUDE` is rejected. Errors: `400` for an existing zone or invalid
zone text, `500` if the file cannot be written.

## Cache and block list

### `POST /api/cache/flush`

Flushes the response cache. Cache counters are not reset.

```json
{ "status": "ok" }
```

### `GET /api/blocklist`

Returns the current block-list statistics (no reload is performed).

```json
{
  "sources": 1,
  "blocked_rules": 8421,
  "allowed_rules": 2,
  "last_updated": 1766399000,
  "errors": []
}
```

`last_updated` is `null` before the first successful load. `sources` counts loaded files/URLs;
`errors` lists per-source failures.

### `POST /api/blocklist/reload`

Re-fetches every configured block-list source, then returns the same statistics object as
`GET /api/blocklist`.

- Per-source failures are reported in `errors`.
- If every source fails and there were previous rules, the old rules are kept.
- `400` is returned only when the reload itself fails (for example more than 5,000,000 rules).

## Resolver

### `GET /api/dnsClient/resolve?name=<name>&type=<type>`

Resolves a query through the same pipeline used by UDP/TCP/DoH (authoritative zones, block list,
cache, forwarder/recursor). `name` is required; `type` defaults to `A` when absent or empty.
Standard record type mnemonics are accepted (`A`, `AAAA`, `MX`, `TXT`, ...).

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:5380/api/dnsClient/resolve?name=www.example.com&type=A'
```

```json
{
  "rcode": "NOERROR",
  "authoritative": true,
  "answers": ["www.example.com. 300 IN A 192.0.2.1"],
  "authorities": [],
  "additionals": []
}
```

- `rcode` is an uppercase mnemonic (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, ...).
- The HTTP status is `200` even when the DNS result is an error; inspect `rcode`.
- The recursion ACL applies to the client IP, exactly as for DoH: a recursive lookup from a
  disallowed client returns `REFUSED` (authoritative answers are unaffected).
- Errors: `400` for an empty/invalid `name` or an unknown `type`.

## DNSSEC signing

Only primary zones can be signed. Private keys are generated on first sign, stored as PKCS#8 DER
under `<zones.dir>/dnssec/<zone>/` (never in zone files or API responses), and reused across
restarts; zones are re-signed automatically after every mutation while signed. Signed records
(DNSKEY/RRSIG/NSEC or NSEC3/NSEC3PARAM) are served when the client sends DO=1 or asks for a DNSSEC
type, and are included in AXFR transfers. Algorithms: `ed25519` (default) and `ecdsa-p256`.

Each signed zone uses one proof mode: NSEC (the default) or NSEC3 (RFC 5155). NSEC3 parameters are
persisted in the DNSSEC key metadata (`<zones.dir>/dnssec/<zone>/meta.json`), not in `tdns.toml`.
Signing caps: iterations at most 50 (upstream parity; the validator accepts up to 100), salt at
most 32 bytes, and Opt-Out off by default (upstream has no Opt-Out; this server supports it). Glue
below delegations is excluded from the denial chain (RFC 5155 section 7.1; upstream includes it).

### `GET /api/zones/{zone}/dnssec`

Returns `{ "status": "unsigned" }`,
`{ "status": "signed-nsec", "algorithm": "ed25519", "ksk_keytag": 12345, "zsk_keytag": 23456 }`
or the same object with `"status": "signed-nsec3"` and an `nsec3` object:

```json
{
  "status": "signed-nsec3",
  "algorithm": "ed25519",
  "ksk_keytag": 12345,
  "zsk_keytag": 23456,
  "nsec3": { "iterations": 0, "salt": "a1b2", "salt_length": 2, "opt_out": false }
}
```

### `POST /api/zones/{zone}/dnssec/sign`

All body fields are optional: `algorithm` (`"ed25519"` default or `"ecdsa-p256"`), `nx_proof`
(`"nsec"` or `"nsec3"`; omitted keeps the zone's current proof mode, NSEC for a new signing),
`iterations`, `salt_length` (random salt length in bytes) or `salt` (explicit hex salt, which wins
over `salt_length`; useful for reproducible tests), and `opt_out`. Idempotent for the same
algorithm; signing an already-signed zone with the other algorithm returns `409`. Non-primary zones
return `400`. The response is the status object above plus `dnskey_ttl` (the apex DNSKEY TTL, 3600).

### `POST /api/zones/{zone}/dnssec/nsec3`

Converts a signed zone to NSEC3 or updates its NSEC3 parameters (a full re-signing). It accepts the
same NSEC3 fields (`iterations`, `salt_length`, `salt`, `opt_out`) and returns the same status
object. `400` when the zone is not signed.

### `POST /api/zones/{zone}/dnssec/nsec`

Converts an NSEC3-signed zone back to NSEC (a full re-signing). `400` when the zone is not signed or
not NSEC3-signed.

### `POST /api/zones/{zone}/dnssec/unsigned`

Removes the signing overlay **and deletes the private keys** (irreversible).

## Users and RBAC

The single hardcoded admin from 0.1.0 is now a user model: users belong to groups
(`Administrators`, `DNS Administrators`, `DHCP Administrators`, `Everyone` — seeded, immutable
names) and permissions are per-section flags (View/Modify/Delete) over the sections Dashboard,
Zones, Cache, Allowed, Blocked, Apps, DnsClient, Settings, DhcpServer, Administration, Logs.
Zones additionally support per-zone sub-item permissions. The legacy single API token principal
keeps full access. Existing auth files (v1) migrate automatically: the old admin password hash
becomes user `admin` in `Administrators`.

`POST /api/login` accepts `{ "username": "alice", "password": "..." }`; `username` is optional
and defaults to `admin`, so 0.1.0 clients keep working.

### `GET /api/users` / `POST /api/users`

Administration-gated (View / Modify). Creation body: `{ "username": "alice", "password": "........", "groups": ["Everyone"], "disabled": false }`
(password ≥ 8 chars; usernames are 1–64 chars of `[a-z0-9._-]`, case-insensitive). Responses
never contain password hashes.

### `DELETE /api/users/{username}`

Refuses to delete the last administrator or yourself. `POST /api/users/{username}/password`
(`{ "password": "..." }`) and `POST /api/users/{username}/groups` (`{ "groups": [...] }`) follow
the same gating. Unknown group names are rejected with `400`.

## DHCP

### `GET /api/dhcp/scopes`

DhcpServer/View. Returns `{ "enabled": bool, "scopes": [...] }` from configuration (scopes are
listed even while the DHCP server is disabled).

### `GET /api/dhcp/leases`

DhcpServer/View. Returns `{ "leases": [{ "client_key", "mac", "ip", "hostname", "expires_unix" }] }`;
an empty list when no DHCP server is running.

### `POST /api/dhcp/leases/release`

DhcpServer/Modify. Body `{ "client_key": "..." }`. `200 { "released": true }`, `404` for an
unknown key, `503` when no DHCP server is running.

## Apps

### `GET /api/apps`

Apps/View. Lists the loaded DNS apps: builtins enabled in `[apps]` plus every external cdylib app found
under `apps.folder` (each directory has an `app.toml` and a `dnsApp.config`). Entries carry the app
name, its DNS app descriptors (class path, capabilities, preference) and whether it came from the
folder.

### `GET/PUT /api/apps/{name}/config`

Apps/View reads `{ "config": string|null }` from the app's `dnsApp.config`; Apps/Modify writes
`{ "config": string }`, reinitializes the app and persists the file atomically (a rejected config keeps
the old one and returns `400`).

### `POST /api/apps/install`

Apps/Delete. Body `{ "zipBase64": "..." }` (and optional `"name"`): installs an app from a zip
containing `app.toml`, the library and optionally `dnsApp.config`. Entries are bounds-checked and
path-sanitized (zip-slip rejected); there is no URL download.

### `DELETE /api/apps/{name}`

Apps/Delete. Uninstalls an app; its `APP` records in zones are left untouched, like upstream.

### `POST /api/apps/reload`

Apps/Modify. Rescans `apps.folder` and swaps the registry atomically.

## Clustering

Cluster routes exist only when `[cluster] enabled = true`. They accept the shared cluster
`api_token` bearer or a sufficiently privileged session/API-token principal. With
`cluster.zone_sync = "catalog"` zones replicate through an RFC 9432 catalog zone instead of the
snapshot; the catalog and its members are ordinary zones, managed through the zone routes. On a
secondary with `cluster.secondary_read_only` (the default), mutating API calls return `409`
except `/api/logout`, `/api/auth/token` and `/api/auth/password`.

### `GET /api/cluster/state`

Returns `{ "role", "config_hash", "zone_count", "exported_unix" }` with an `ETag` carrying the
config hash; a matching `If-None-Match` returns `304`.

### `GET /api/cluster/transferConfig`

Returns the configuration snapshot (zones with text + metadata, global settings, TSIG keys) that
secondaries apply. Auth files, the cluster section itself and DHCP scopes are not included.

### `POST /api/cluster/notify`

On a secondary: wakes the sync loop for an immediate poll (`200 { "notified": true }`). On a
primary: `409`.

## Security notes

- The API binds to loopback (`127.0.0.1:5380`) by default. The container listens on
  `0.0.0.0:5380`; expose it only behind a firewall or reverse proxy.
- Authentication is a bearer header only. Because no cookies are used, there is no CSRF surface.
- No CORS layer is configured: the bundled console is same-origin, and cross-origin browser
  clients are blocked by the browser unless a reverse proxy adds CORS headers.
- There is no TLS in-process on the API listener. Put a reverse proxy in front for HTTPS; DoH is
  served over plain HTTP there. DoH3 is the exception: when `transports.doh3_enabled` is set it
  serves `/dns-query` over HTTP/3 with in-process TLS on `transports.doh3_listen` (default
  443/udp), sharing the DoT/DoQ certificate. Only `/dns-query` is exposed there.
- Request bodies are bounded (8 MiB JSON, 4 KiB login, 65,535 bytes DoH).
- Zone import only creates non-existing zones, and `$INCLUDE` is rejected in all zone/record text
  received over the API, so API input cannot read arbitrary files.
- Zone transfers (AXFR/IXFR) are **not** part of the HTTP API - they are served only on the TCP DNS
  listener and gated by `zones.allow_axfr_from`. DoH cannot transfer zones.
- The auth file stores only hashes (Argon2id for the password, SHA-256 for the API token) and is
  written with mode `0600` on Unix. Sessions live in memory only.
- Login is rate-limited with exponential lockout per client IP.

## Compatibility with the Technitium API

This is a deliberately small subset of the Technitium DNS Server HTTP API: the routes listed above,
with this project's own path names, request bodies and bearer-only authentication. Upstream
Technitium exposes roughly 139 API endpoints; here anything not listed in the route table falls
through to the JSON `404` response. A client or script written against Technitium's API will not
work unchanged against this server; use the endpoints documented here instead.
