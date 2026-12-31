# HTTP API

This document describes the HTTP API of **TechnitiumDNSRust 0.11.3** as implemented by the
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

Server version: `0.11.3` (compiled in from the workspace version and returned by `/health` and
`/api/status`).

## Authentication

Every native `/api/*` route except `POST /api/login` and the `/api/sso/*` routes, and also
`/metrics`, requires a **bearer token** in the `Authorization` header:

```
Authorization: Bearer <token>
```

The scheme name is case-insensitive and surrounding whitespace around the token is trimmed.
For the native API there are **no cookies and no query-string tokens** for authentication; the
only accepted credential is the header. (The SSO callback carries OAuth `code`/`state`
parameters in the query string, but it derives its session server-side and hands it to the
console in the URL fragment.)

Two exceptions exist for compatibility with upstream Technitium (see
[Compatibility with the Technitium API](#compatibility-with-the-technitium-api)):

- The compatibility routes (`/api/user/*`, `/api/dashboard/*`, `/api/settings/*`, `/api/logs/*`,
  `/api/allowed/*`, `/api/blocked/*`, `/api/zones/*`, `/api/apps/*`, `/api/cache/*`)
  also accept a `token` parameter in the query string or form body, and answer errors with HTTP 200
  envelopes instead of HTTP status codes.
- `GET|POST /api/status` answers without a token with a small public object; presenting a token
  (header or `token` parameter) upgrades it to the detailed summary below.
- `GET /api/stress/stream` is a WebSocket upgrade authenticated by a single-use ticket in the query
  string (browsers cannot send an `Authorization` header on WebSocket upgrades). The ticket is
  issued by the bearer-authenticated `POST /api/stress/ticket` route.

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
`400` with the error text; a required TOTP code becomes `401` with `"totpRequired": true`;
everything else becomes `500` with a generic message.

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
| GET | `/api/sso/status` | No | Whether SSO is enabled. |
| GET | `/api/sso/login` | No | Start the OIDC flow (redirect to the provider). |
| GET | `/api/sso/callback` | No | Finish the OIDC flow (redirect to the console). |
| GET | `/dns-query` | No | DNS-over-HTTPS, base64url `dns` parameter. |
| POST | `/dns-query` | No | DNS-over-HTTPS, wire-format body. |
| POST | `/api/logout` | Yes | Revoke the presented session. |
| GET&#124;POST | `/api/status` | Optional | Server status summary; public shape without a token, detailed with a valid token. |
| GET&#124;POST | `/api/user/login`, `/api/user/logout`, `/api/user/session/get` | Compat | Technitium-compatible session routes (flat envelope). |
| GET&#124;POST | `/api/dashboard/metrics/json`, `/api/dashboard/metrics/text` | Compat | Technitium-compatible dashboard metrics (JSON envelope / raw text). |
| GET&#124;POST | `/api/dashboard/stats/get`, `/api/dashboard/stats/getTop` | Compat | Technitium-compatible dashboard history, charts and top lists. |
| GET&#124;POST | `/api/settings/get`, `/api/settings/set`, `/api/settings/temporaryDisableBlocking`, `/api/settings/forceUpdateBlockLists`, `/api/settings/getTsigKeyNames` | Compat | Technitium-compatible settings read/write (live settings plus `restartRequired`; startup-only fields are persisted to the configuration file via the full-config pipeline), temporary blocking disable, block-list refresh and TSIG key names. |
| GET&#124;POST | `/api/logs/query` | Compat | Technitium-compatible query log over the recent-queries ring (last 1000). |
| GET&#124;POST | `/api/allowed/add`, `/api/allowed/delete`, `/api/allowed/list`, `/api/allowed/flush`, `/api/allowed/import`, `/api/allowed/export`, `/api/blocked/add`, `/api/blocked/delete`, `/api/blocked/list`, `/api/blocked/flush`, `/api/blocked/import`, `/api/blocked/export` | Compat | Technitium-compatible manual allow/block overrides, listing, flush, import and export. |
| GET&#124;POST | `/api/cache/list`, `/api/cache/delete` | Compat | Technitium-compatible cache listing and subtree delete. |
| GET&#124;POST | `/api/zones/list`, `/api/zones/create`, `/api/zones/delete`, `/api/zones/enable`, `/api/zones/disable`, `/api/zones/resync`, `/api/zones/export`, `/api/zones/options/get`, `/api/zones/options/set` | Compat | Technitium-compatible zone routes and per-zone options. |
| GET&#124;POST | `/api/zones/records/get`, `/api/zones/records/add`, `/api/zones/records/delete` | Compat | Technitium-compatible record routes. |
| GET&#124;POST | `/api/apps/list`, `/api/apps/config/get`, `/api/apps/config/set`, `/api/apps/uninstall` | Compat | Technitium-compatible app routes. |
| GET | `/api/dashboard/stats` | Yes | Query counters and cache stats. |
| GET | `/api/settings` | Yes | Configured base plus runtime overlay, secrets redacted. |
| POST | `/api/settings` | Yes | Deep-merge a JSON settings patch into the configuration and persist it. |
| GET | `/api/zones` | Yes | List zones. |
| POST | `/api/zones` | Yes | Create a zone. |
| GET | `/api/zones/{zone}` | Yes | Zone metadata and records. |
| DELETE | `/api/zones/{zone}` | Yes | Delete a zone. |
| GET | `/api/zones/{zone}/records` | Yes | List records as text. |
| POST | `/api/zones/{zone}/records` | Yes | Add records (BIND lines). |
| DELETE | `/api/zones/{zone}/records` | Yes | Remove records (BIND lines). |
| GET | `/api/zones/{zone}/export` | Yes | Export the zone file. |
| POST | `/api/zones/{zone}/import` | Yes | Import a zone that does not exist yet. |
| POST | `/api/cache/flush` | Yes | Flush the response cache (native Bearer POST; also accepts compat GET/form/`token`). |
| GET | `/api/blocklist` | Yes | Block-list statistics. |
| POST | `/api/blocklist/reload` | Yes | Reload block lists. |
| GET | `/api/update` | Yes | Cached GitHub release check (`current_version`, `latest_version`, `update_available`, `asset_url`, `checked_at`). |
| POST | `/api/update/apply` | Yes | Download, verify and install the latest release, then restart the server. |
| POST | `/api/restart` | Yes | Stop the server cleanly so its service manager starts it again with the saved settings. Requires Settings MODIFY. Returns `{ "status": "ok", "message": ... }`; sessions are in memory and end on restart. |
| POST | `/api/auth/token` | Yes | Create/rotate the API token. |
| DELETE | `/api/auth/token` | Yes | Revoke the API token. |
| POST | `/api/auth/password` | Yes | Change a password (own, or admin reset). |
| GET | `/api/auth/2fa` | Yes | Whether the caller has TOTP enabled. |
| POST | `/api/auth/2fa/initialize` | Yes | Start TOTP enrollment (secret, otpauth URI, QR SVG). |
| POST | `/api/auth/2fa/enable` | Yes | Confirm a code and enable TOTP. |
| POST | `/api/auth/2fa/disable` | Yes | Disable the caller's TOTP after proving a code. |
| POST | `/api/users/{username}/2fa/disable` | Yes | Administrator reset of a user's TOTP. |
| GET | `/api/dnsClient/resolve` | Yes | Resolve a name through the server pipeline. |
| POST | `/api/stress/ticket` | Yes | Issue a short-lived ticket for the browser DNS stress test (Administration MODIFY). |
| GET | `/api/stress/stream` | Ticket | WebSocket carrying DNS wire queries for the browser DNS stress test. |
| GET | `/metrics` | Yes | Prometheus metrics. |
| GET | `/api/zones/{zone}/dnssec` | Yes | DNSSEC signing status of a primary zone. |
| POST | `/api/zones/{zone}/dnssec/sign` | Yes | Sign a primary zone (generates KSK/ZSK; NSEC or NSEC3). |
| POST | `/api/zones/{zone}/dnssec/nsec3` | Yes | Convert a signed zone to NSEC3 or update its NSEC3 parameters. |
| POST | `/api/zones/{zone}/dnssec/nsec` | Yes | Convert an NSEC3-signed zone back to NSEC. |
| POST | `/api/zones/{zone}/dnssec/unsigned` | Yes | Remove DNSSEC signing and delete keys. |
| GET | `/api/users` | Yes | List API users (Administration section). |
| POST | `/api/users` | Yes | Create a user. |
| PATCH | `/api/users/{username}` | Yes | Enable/disable a user or replace its groups (`disabled`, `groups`). |
| DELETE | `/api/users/{username}` | Yes | Delete a user. |
| POST | `/api/users/{username}/password` | Yes | Set a user's password. |
| POST | `/api/users/{username}/groups` | Yes | Set a user's group memberships. |
| GET | `/api/sessions` | Yes | List active login sessions. |
| DELETE | `/api/sessions/{id}` | Yes | Revoke one login session. |
| GET | `/api/dhcp/scopes` | Yes | DHCP scopes from configured settings (including pending restart changes). |
| POST | `/api/dhcp/scopes` | Yes | Create or replace a DHCP scope. |
| PUT | `/api/dhcp/scopes/{name}` | Yes | Update a DHCP scope (rename via the body `name`). |
| DELETE | `/api/dhcp/scopes/{name}` | Yes | Delete a DHCP scope. |
| GET | `/api/dhcp/leases` | Yes | Active DHCP leases. |
| POST | `/api/dhcp/leases/release` | Yes | Release a lease by client key. |
| GET | `/api/apps` | Yes | Loaded DNS apps. |
| GET | `/api/cluster/state` | Cluster only | Cluster role, config hash (ETag), zone count. |
| GET | `/api/cluster/status` | Cluster only | Runtime role, primary URL, last sync/error, generation. |
| GET | `/api/cluster/transferConfig` | Administration modify | Configuration snapshot for secondaries (contains credential material). |
| POST | `/api/cluster/promote` | Cluster only | Promote this secondary to primary. |
| POST | `/api/cluster/notify` | Cluster only | Wake a secondary's sync loop (optionally repoint it). |
| POST | `/api/cluster/stepDown` | Cluster only | Demote this primary and point it at another primary. |
| POST | `/api/cluster/updatePrimary` | Cluster only | Point a secondary at another primary URL. |

`{zone}` is a DNS zone name, for example `example.com` or `example.com.`; a missing trailing dot is
added automatically. All zone file paths are relative to `zones.dir`.

## Public endpoints

### `GET /`

Returns the embedded single-page web console (`text/html`). It is a static asset; it talks to the
same API with a bearer token.

### `GET /health`

Liveness probe. No authentication.

```json
{   "status": "ok", "version": "0.11.3", "uptime_secs": 1234 }
```

### `POST /api/login`

Exchanges a user's credentials for an expiring session token. No authentication. Body limit 4 KiB.
Local, LDAP and (second-factor-protected) accounts all log in here; SSO accounts use the SSO flow.

Request:

```json
{ "username": "admin", "password": "correct horse battery", "totp": "123456" }
```

`username` defaults to `admin`; `totp` is only needed when the account has two-factor
authentication enabled.

Success (`200`):

```json
{ "status": "ok", "token": "kM3v...base64url..." }
```

Errors:

| Status | Body | Cause |
| --- | --- | --- |
| `400` | `{ "error": "..." }` | Missing/invalid JSON, or missing `password` field. |
| `401` | `{ "error": "..." }` | Wrong credentials, or the client is temporarily locked out. |
| `401` | `{ "error": "a time-based one-time password is required", "totpRequired": true }` | The password was correct but the account needs a TOTP code: resubmit with `totp`. |

The token is a session: it expires after `api.session_ttl_secs` and does not survive a restart.
Use `POST /api/auth/token` for a non-expiring token.

```sh
TOKEN=$(curl -s -X POST http://127.0.0.1:5380/api/login \
  -H 'content-type: application/json' \
  -d '{"password":"correct horse battery"}' | jq -r .token)
```

### `GET /api/sso/status`

Always `200`, whether or not SSO is configured:

```json
{ "enabled": true, "signup": true }
```

### `GET /api/sso/login`

Starts the OpenID Connect authorization-code flow (PKCE S256, `state`, `nonce`) and answers `302`
to the provider. Answers `404` with a JSON error when `[api.sso] enabled` is false or the provider
metadata cannot be reached.

### `GET /api/sso/callback?code=<code>&state=<state>`

Finishes the flow: exchanges the code, verifies the ID token (signature via the provider JWKS,
issuer, audience, expiry, nonce), provisions or updates the local account and creates a session.
It always answers `302` to the console - `/#token=<session token>` on success or
`/#error=<message>` on failure - except when SSO is disabled (`404`). The fragment is never sent to
the server, so the token does not appear in access logs.

## Single sign-on

`[api.sso]` (see [OPERATIONS.md](OPERATIONS.md)) enables the SSO button in the console and the
three routes above. Accounts created through SSO are marked as such in the user list and cannot
log in with a local password. Group membership follows `group_map` when `managed_groups` is on,
and `allow_signup`/`allow_signup_only_for_mapped_users` control first-login provisioning.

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

Changes a password. Existing sessions remain valid. Without `username` the caller's own password changes and `current_password` (plus `totp` when 2FA is enabled) must be supplied; with `username` an administrator resets another account and no current password is needed.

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
| `400` | New password shorter than 8 characters, malformed JSON, or the account's password is managed by LDAP/SSO. |
| `401` | `current_password` is wrong, or the TOTP code is missing/wrong. |

## Two-factor authentication (TOTP)

Any local or LDAP account can add a time-based one-time password as a second factor; SSO accounts are managed by their identity provider instead.

### `GET /api/auth/2fa`

```json
{ "totpEnabled": false }
```

### `POST /api/auth/2fa/initialize`

Generates a pending secret (nothing changes at login until it is confirmed) and returns it with the
`otpauth://` URI and an SVG QR code:

```json
{ "secret": "JBSWY3DPEHPK3PXP...", "otpauthUri": "otpauth://totp/dns-server:admin?secret=...", "qrSvg": "<svg ...>...</svg>" }
```

### `POST /api/auth/2fa/enable`

`{ "totp": "123456" }` - confirms the pending secret with a code (± one 30 s step) and enables it.

### `POST /api/auth/2fa/disable`

`{ "totp": "123456" }` - disables the caller's 2FA after proving a valid code. A used code cannot be
replayed.

### `POST /api/users/{username}/2fa/disable`

Administration `modify` permission. Resets a user's 2FA (lost authenticator). Refused for the
caller's own account: use `/api/auth/2fa/disable` instead.

## Status, settings and metrics

### `GET /api/status`

A summary of the running server. Also accepts `POST`.

Without a token (no `Authorization: Bearer` header and no `token` query parameter) it returns
only the public upstream Technitium status object:

```json
{
  "hasDefaultCredentials": false,
  "ssoEnabled": false,
  "server": "dns-server",
  "status": "ok"
}
```

`hasDefaultCredentials` is always `false`: this server never seeds a known default password. An
invalid token keeps the native `401`/`403` errors. With a valid token (Dashboard view) it
returns the detailed summary below plus `hasDefaultCredentials`, `ssoEnabled`, `server` and
`status`.

```json
{
  "version": "0.11.3",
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
    "avg_latency_us": 410,
    "latency_samples": 25,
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
- `listen` is a socket-address string. `forwarders` lists flat socket addresses; when structured `upstream_endpoints` are configured instead, they appear in `upstream_endpoints` as objects.
- `recursion_mode` uses the camelCase names `allow`, `deny`, `allowOnlyForPrivateNetworks`,
  `useSpecifiedNetworkAcl`.
- `cache` is the same object embedded in `/api/dashboard/stats`, `blocklist` is the same object as
  `/api/blocklist`, and `stats` is the `/api/dashboard/stats` snapshot.
- `upstreams` is the runtime health of each configured forwarder (`protocol`, `address`, `queries`,
  `failures`, `avgLatencyUs`, `lastLatencyUs`, `lastUsedUnix`, `lastError`) since the process
  started. `lastError` holds the most recent failed exchange and clears after the next
  successful exchange on that upstream; it is empty when no forwarders are configured.

### `POST /api/stress/ticket` and `GET /api/stress/stream`

The browser **DNS Stress Test** page uses these routes. `POST /api/stress/ticket` requires
Administration MODIFY and a JSON body `{"connections": n}` (`1..=64`, default 16). It returns
`{"ticket": "...", "expiresInSecs": 30, "connections": n}`. A ticket is bound to the caller's IP,
expires after 30 seconds and allows at most `connections` WebSocket upgrades.

`GET /api/stress/stream?ticket=<ticket>` upgrades to a WebSocket. Each binary client frame is a
big-endian `u16` request id followed by one DNS wire query (at most 4094 bytes). Each binary server
frame is the same two id bytes, a status byte (`0` = response follows, `1` = invalid query, `2` =
dropped) and, when the status is `0`, the DNS wire response. Queries are resolved through
`ServerControl::resolve_transport` with the shared query bound and timeout, bypassing QPM limits;
they are counted in server statistics. At most 64 stress WebSocket connections run at once.

### `GET /api/dashboard/stats`

Query counters, rates and cache statistics.

```json
{
  "started_at_unix": 1766400000,
  "uptime_secs": 3600,
  "total_queries": 25,
  "blocked_queries": 3,
  "dropped_queries": 0,
  "total_clients": 2,
  "stale_served": 0,
  "qpm_limited": 0,
  "qps_1m": 0.05,
  "qps_5m": 0.01,
  "avg_latency_us": 410,
  "latency_samples": 25,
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
`[label, count]` pairs. `total_clients` counts distinct client keys seen since start (client
subnets collapse like the QPM buckets); `dropped_queries` counts queries dropped by QPM limits and
`qpm_limited` counts rate-limiter rejections (including those answered with TC/HTTP 429).

### `GET /api/settings`

Settings/View. Returns the full configured configuration as JSON - the same model as the TOML
file, with defaults and environment overrides applied - plus the runtime overlay for live
settings. Changes that are saved but require a restart already appear here. Every secret
(TSIG shared secrets, LDAP bind password, SSO client secret, proxy password, DNS cookie secret,
cluster API token) is replaced with `************` in the response.

### `POST /api/settings`

Settings/Modify. Body is a JSON object containing any subset of the configuration sections
(`server`, `recursion`, `cache`, `zones`, `blocklist`, `api`, `logging`, `dhcp`, `transports`,
`apps`, `cluster`). The patch is deep-merged into the configured configuration: objects merge
key by key, every other value replaces the existing value. Unknown top-level keys are not
rejected; they are returned in `restartRequired` so a whole document from `GET /api/settings`
can be sent back. Legacy top-level `allow_axfr_from`, `allow_update_from` and `tsig_keys` fold
into `zones`. Redacted or blank secrets keep their stored value. The whole resulting
configuration is validated before anything is applied.

The response is `{ "status": "ok", "changed": [...], "restartRequired": [...],
"persisted": bool }`. Live settings take effect at once through the runtime overlay; fields
that only apply at startup are listed in `restartRequired` under section names (`server`,
`api`, `logging`, `dhcp`, `transports`, `apps`, `cluster`, `zones.dir`,
`zones.autoReload`, `zones.defaultTtl`, `cache.maxEntries`, `cache.maxBytes`,
`cache.persist`, `cache.persistFile`, `blocklist.refreshInterval`, `recursion.rootHints`,
`recursion.dnssecValidation`, `recursion.trustAnchors`, `recursion.qnameMinimisation`). When
the server was started with an explicit configuration file, the configuration is written back
to it atomically (`persisted: true`).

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
    "upstream_endpoints": [],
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

Flushes the response cache. Cache counters are not reset. Requires Cache `MODIFY`
permission.

```json
{ "status": "ok", "server": "dns-server", "response": {} }
```

This route is dual-mode. A `GET`, a form-encoded `POST`, or a request carrying a `token`
parameter uses the Technitium compatibility envelope instead and requires Cache `DELETE`
permission (see [Compatibility with the Technitium API](#compatibility-with-the-technitium-api));
native errors keep their HTTP status codes.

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

Optional parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `rd` | `true` | Recursion desired bit. `false` gives an authoritative-only answer. |
| `do` | `false` | Send the EDNS DNSSEC OK bit, so signed records are returned. |
| `cd` | `false` | Send the Checking Disabled bit, so the recursor trusts upstream data without validating it. |
| `ecs` | none | EDNS Client Subnet, `ip` or `ip/prefix` (IPv4 or IPv6). A bare address uses /24 or /56. The prefix must be 1 to 32 (IPv4) or 1 to 128 (IPv6). |

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:5380/api/dnsClient/resolve?name=www.example.com&type=A'
```

```json
{
  "rcode": "NOERROR",
  "authoritative": true,
  "authenticatedData": false,
  "recursionAvailable": true,
  "answers": ["www.example.com. 300 IN A 192.0.2.1"],
  "authorities": [],
  "additionals": []
}
```

- `rcode` is an uppercase mnemonic (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, ...).
- `authenticatedData` is the AD bit: `true` only for a fully validated, secure answer.
- `recursionAvailable` is the RA bit.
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
keeps full access. Existing auth files migrate automatically: v1 (single admin hash) and v2
(users without account types) become v3, where each user also records its account type
(`local`, `ldap`, `sso`), display name, SSO identity and TOTP state.

`POST /api/login` accepts `{ "username": "alice", "password": "...", "totp": "123456" }`;
`username` is optional and defaults to `admin`, and `totp` is only required for accounts with
two-factor authentication enabled.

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

DhcpServer/View. Returns `{ "enabled": bool, "scopes": [...], "restartRequired": [...],
"persisted": bool }` from the configured settings (scopes are listed even while the DHCP
server is disabled, and include changes pending a restart).

### `POST /api/dhcp/scopes`

DhcpServer/Modify. Body is one scope object (`name`, `enabled`, `bind`, `starting_address`,
`ending_address`, `subnet_mask`, `lease_time_secs`, `domain_name`, `dns_servers`, `router`,
`server_address`, `broadcast_address`, `ntp_servers`, `wins_servers`, `netbios_node_type`,
`renewal_time_secs`, `rebinding_time_secs`, `boot_file`, `domain_search_list`, `exclusions`,
`reservations` (MAC to IPv4 map), `static_routes` (`destination`/`subnet_mask`/`router`),
`allow_only_reserved_leases`, `dns_updates`, `dns_ttl`, `dns_zone`). Creates the scope or
replaces the scope with the same name. The running DHCP server keeps its startup scopes; a new
DHCP server configuration applies on the next restart (`restartRequired: ["dhcp"]`). Returns
`{ "status": "ok", "scope": {...}, "restartRequired": [...], "persisted": bool }`.

### `PUT /api/dhcp/scopes/{name}`

DhcpServer/Modify. Updates the scope `{name}`; when the body `name` is different the scope is
renamed. Returns the updated scope and `restartRequired` like `POST`.

### `DELETE /api/dhcp/scopes/{name}`

DhcpServer/Modify. Deletes a scope. `404` when it does not exist. Returns
`{ "status": "ok", "deleted": name, "restartRequired": [...], "persisted": bool }`.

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
except node-local auth routes and `/api/cluster/promote`.

The role and primary URL in force come from the runtime cluster state, seeded by
`cluster.state_file` (default `data/cluster-state.json`) when it exists - it overrides
`[cluster] role` and `primary_url` from the configuration file, so a promotion or step-down
survives a restart. `GET /api/cluster/status` shows all of it.

### `GET /api/cluster/state`

Returns `{ "role", "config_hash", "zone_count", "exported_unix" }` with an `ETag` carrying the
config hash; a matching `If-None-Match` returns `304`.

### `GET /api/cluster/status`

Returns `{ "role", "primary_url", "cluster_domain", "self_url", "last_sync_unix", "last_error",
"generation" }` for the role and primary URL currently in force.

### `GET /api/cluster/transferConfig`

Administration modify (or the cluster API token). Returns the configuration snapshot (v3: zones with text, metadata and DNSSEC signing key files,
global settings, AXFR/UPDATE ACLs, TSIG keys and the API user table) that secondaries apply.
Sessions, the API token, the cluster section itself and DHCP scopes are not included. The
snapshot carries credential material (password hashes, TOTP secrets, TSIG secrets, DNSSEC
private keys): keep the cluster link authenticated and, ideally, behind TLS.

### `POST /api/cluster/promote`

Administration modify. On a secondary: pulls a final snapshot (unless `{ "force": true }`),
persists the primary role, converts catalog-mode catalog and member zones to primary zones and
best-effort asks the former primary to step down. Returns the new status. `409` when the final
sync fails (unless forced) or the node is not a secondary.

### `POST /api/cluster/notify`

On a secondary: wakes the sync loop for an immediate poll (`200 { "notified": true }`). An
optional `{ "primary_url": "http://..." }` body first repoints the node (like `updatePrimary`).
On a primary: `409`.

### `POST /api/cluster/stepDown`

Body `{ "primary_url": "http://..." }`. Cluster token or Administration modify. On a primary:
demotes it to a secondary of the given primary, persists the state and tells every
`cluster.secondary_urls` peer the new primary.

### `POST /api/cluster/updatePrimary`

Body `{ "primary_url": "http://..." }`. Cluster token or Administration modify. On a secondary:
repoints it at another primary URL, persists the state and wakes the sync loop.

## Security notes

- The API binds to loopback (`127.0.0.1:5380`) by default. The container listens on
  `0.0.0.0:5380`; expose it only behind a firewall or reverse proxy.
- Authentication is a bearer header only for the native API (the SSO callback is one exception:
  it is a browser redirect flow that hands the session to the console in the URL fragment; the
  Technitium-compatible routes additionally accept a `token` parameter, as upstream does — prefer
  the header form, and note that query-string tokens can end up in proxy/access logs on upstream
  deployments too). Because no authentication cookies are used, there is no CSRF surface.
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
- The auth file stores the Argon2id password hash, the SHA-256 API-token hash, the SSO subject
  identifiers and the base32 TOTP secrets (they are needed to verify codes), and is written with
  mode `0600` on Unix. Sessions live in memory only. `GET /api/settings` redacts every secret.
- Login is rate-limited with exponential lockout per client IP; TOTP codes are single-use.

## Compatibility with the Technitium API

On top of the native API above, a subset of the upstream Technitium DNS Server (15.6.2) HTTP API
is implemented in `crates/tdns-api/src/compat.rs`. It provides 30 compatibility routes (the 29
routes in the table below plus the dual-mode `/api/cache/flush`); `/api/status` is also
dual-mode. Everything else uses the native API documented above.

### Request conventions

- Every compatibility route accepts both `GET` and `POST`.
- Parameters come from the query string; for `POST` with
  `Content-Type: application/x-www-form-urlencoded`, they also come from the body, and body
  values override query values.
- The token is read from `Authorization: Bearer <token>` or from the `token` parameter (the
  header is checked first).
- Form bodies larger than 8 MiB are rejected with HTTP `413` and the compatibility error
  envelope.

### Response envelope

- Success is HTTP `200` with `{"response": {...}, "server": "<server.domain>", "status": "ok"}`.
  - `/api/user/login`, `/api/user/logout` and `/api/user/session/get` are flat: `server` and
    `status` are merged into the object and there is no `response` wrapper.
  - `/api/dashboard/metrics/text` returns raw Prometheus-style text and `/api/zones/export`
    returns the zone file as a plain-text attachment.
- Errors are HTTP `200` with
  `{"server": "<server.domain>", "status": "error" | "invalid-token" | "2fa-required", "errorMessage": "..."}`
  (the oversized-body `413` above is the exception). Permission denials use the message
  `Access was denied.`.
- Domain names in JSON carry no trailing dot; the root name is `""`.
- On a read-only cluster secondary, compatibility mutations are refused with the compatibility
  error envelope; reads, login and logout still work.

### Routes

| Path | Parameters and behaviour |
| --- | --- |
| `/api/user/login` | `pass` (required), `user`, `totp`, `includeInfo` (boolean). Flat response; a missing TOTP code returns `status: "2fa-required"`. |
| `/api/user/logout` | Flat response. |
| `/api/user/session/get` | Flat response; `invalid-token` when the session is missing or expired. |
| `/api/dashboard/metrics/json` | Lifetime metrics as JSON, including `totalClients`. |
| `/api/dashboard/metrics/text` | The same metrics as Prometheus-style text (raw body). |
| `/api/dashboard/stats/get` | `type` = `lastHour` (default), `lastDay`, `lastWeek`, `lastMonth`, `lastYear` or `custom`; `start` and `end` (ISO 8601 date/time, UTC or with `Z`/offset) for `custom`; `utc` (boolean: ISO-8601 chart labels instead of formatted labels); `dontTrimQueryTypeData` (boolean, trims beyond 10 slices to `Others` by default). Returns `stats` (counters, `zones`, `cachedEntries`, `allowedZones`/`blockedZones` manual overrides, `allowListZones`/`blockListZones` loaded rules, and the additive console metrics `avgLatencyUs`, `latencySamples`, `qps1m`, `upstreamMode` and `upstreams`), `mainChartData`, `queryResponseChartData`, `queryTypeChartData`, `protocolTypeChartData`, `topClients`, `topDomains`, `topBlockedDomains`. Requires Dashboard VIEW. History is kept at minute/hour/day/month resolutions in memory (persisted with `server.stats_file`); there is no per-query zone/DO/EDNS breakdown. |
| `/api/dashboard/stats/getTop` | `type` and `start`/`end` as above; `statsType` = `TopClients`, `TopDomains` or `TopBlockedDomains`; `limit` clamped to `1..=1000` (default 1000). `TopClients` accepts `noReverseLookup` (accepted for compatibility; no reverse lookups are performed) and `onlyRateLimitedClients`. Returns `topClients`/`topDomains`/`topBlockedDomains`. Requires Dashboard VIEW. |
| `/api/settings/get` | Current effective settings in the upstream shape (`version`, `uptimestamp`, server domain/endpoints, default TTLs, UDP payload size, DNSSEC validation, blocking type/TTL/addresses/sources, allow-list domains, recursion mode/ACL/forwarders/EDNS/ECS options, resolver retries/timeout, cache limits and serve-stale/prefetch settings) plus `temporaryDisableBlockingTill` while a temporary disable is active. `forwarders` holds strings in endpoint syntax (`[udp://|tcp://|https://|tls://|doq://]host[:port][/path] [(pinned-ip)]`) and `forwarderProtocol` holds `Udp`, `Tcp`, `Tls`, `Https` or `Doq`. Requires Settings VIEW. Config-file-only settings with no upstream counterpart are not included. |
| `/api/settings/set` | Accepts the upstream settings parameters returned by `/api/settings/get`. `forwarders` takes one entry per line (or comma-separated plain addresses) using the same endpoint syntax: plain `ip`/`ip:port` keeps the flat list, while URLs, hostnames or pinned IPs become structured upstream endpoints; `forwarderProtocol` sets the transport for entries without a scheme (field order does not matter). Startup-only parameters (`dnsServerDomain`, `defaultRecordTtl`, `defaultNsRecordTtl`, `defaultSoaRecordTtl`, `udpPayloadSize`/`ednsUdpPayloadSize`, `dnssecValidation`, `qnameMinimization`, `saveCache`, `cacheMaximumEntries`, `cacheMaximumBytes`) are persisted into the next configuration; live settings (recursion/forwarders, ACLs, EDNS/ECS including the IPv4/IPv6 overrides, resolver retries/timeout, randomize name, blocking options, block-list update interval, `blockListUrls`/`allowListUrls`/`blockListFilePaths`, allow-list domains, cache TTL bounds, serve-stale and prefetch values, `enableBlocking`) are applied through the runtime overlay; changes to block-list sources reload the lists immediately. Startup-only changes are listed in `response.restartRequired`. Invalid values (including `h3://` upstreams) return an error. Requires Settings MODIFY. |
| `/api/settings/temporaryDisableBlocking` | `minutes` (required, `0..=525600`; `0` disables until the current second elapses). Returns `temporaryDisableBlockingTill` as an ISO-8601 UTC timestamp. Requires Settings MODIFY. |
| `/api/settings/forceUpdateBlockLists` | Refreshes block lists immediately. Requires Settings MODIFY. |
| `/api/settings/getTsigKeyNames` | Returns `tsigKeyNames` from the running configuration. Requires Settings VIEW. |
| `/api/logs/query` | Query log over the in-memory ring of the last 1000 answered/dropped queries. Filters: `pageNumber` (0 is treated as 1), `entriesPerPage` (1..=1000, default 25), `descendingOrder` (default `true`), `start`/`end`, `clientIpAddress` (exact, normalized), `protocol` (`udp`, `tcp`, `https`, `tls`, `quic`), `responseType`, `rcode` (case-insensitive), `qname` (exact, or `*` wildcards with SQL LIKE semantics), `qtype`, `qclass` (only `IN` entries exist). Returns `pageNumber`, `totalPages`, `totalEntries` and `entries` (`rowNumber`, `timestamp`, `clientIpAddress`, `protocol`, `responseType`, `rcode`, `qname`, `qtype`, `qclass`, `answer` is always empty). Requires Logs VIEW. The log is not persisted across restarts and does not include cached/zone answer text. |
| `/api/allowed/add` | `domain`; adds a manual allow override (suffix-matched, wins over loaded block rules). Requires Allowed MODIFY. |
| `/api/allowed/delete` | `domain`; removes a manual allow override. Requires Allowed DELETE. |
| `/api/allowed/list` | Lists manual allow overrides: `{domain, zones, records: [], domains: [...]}` (optional `domain` filter). Requires Allowed VIEW. |
| `/api/allowed/flush` | Clears all manual allow overrides. Requires Allowed DELETE. |
| `/api/allowed/import` | `allowedZones` (whitespace/comma separated); adds each domain as a manual allow override. Requires Allowed MODIFY. |
| `/api/allowed/export` | Returns manual allow overrides as a plain-text list, one domain per line. Requires Allowed VIEW. |
| `/api/blocked/add` | `domain`; adds a manual block override (suffix-matched, takes precedence over loaded rules; response uses the configured blocking mode). Requires Blocked MODIFY. |
| `/api/blocked/delete` | `domain`; removes a manual block override. Requires Blocked DELETE. |
| `/api/blocked/list` | Same shape as `/api/allowed/list`, for manual block overrides. Requires Blocked VIEW. |
| `/api/blocked/flush` | Clears all manual block overrides. Requires Blocked DELETE. |
| `/api/blocked/import` | `blockedZones` (whitespace/comma separated); adds each domain as a manual block override. Requires Blocked MODIFY. |
| `/api/blocked/export` | Returns manual block overrides as a plain-text list, one domain per line. Requires Blocked VIEW. |
| `/api/cache/list` | Optional `domain` filter (suffix match). Returns `{domain, zones, records: [{name, type, class, ttl, stale, dnssecOk, security, records: [...]}]}`. Requires Cache VIEW. |
| `/api/cache/delete` | `domain`; deletes cached entries at and below `domain` (empty `domain` flushes everything) and returns `{deleted}`. Requires Cache DELETE. |
| `/api/zones/list` | `filterName`, `filterType`, `pageNumber`, `zonesPerPage`. Includes disabled zones, marked `"disabled": true`. |
| `/api/zones/create` | `zone` (or `domain`), `type` = `Primary` (default), `Secondary`, `Stub` or `Forwarder`; `primaryNameServerAddresses` for Secondary/Stub; `zoneTransferProtocol` must be `Tcp` if present; `tsigKeyName` (Secondary only, must exist); `forwarder` and `protocol` = `Udp`, `Tcp`, `Tls` or `Https` for Forwarder zones. A literal IPv4/IPv6 `zone` is converted to its reverse zone; IP subnet notation is rejected. |
| `/api/zones/delete` | `zone` (or `domain`), or a comma-separated bulk `zones` list returning `{deleted, failed}`. |
| `/api/zones/enable` | `zone` (or `domain`). |
| `/api/zones/disable` | `zone` (or `domain`). |
| `/api/zones/resync` | `zone` (or `domain`); Secondary and Stub zones only. |
| `/api/zones/options/get` | `zone`; returns the zone type, `dnssecStatus` (primary/secondary), `disabled`, `notify`, `notifyNameServers`, catalog flags, `xfrTsigKeys`/`zoneTransferTsigKeyNames`, `updateAcl`/`dynamicUpdateNetworkACL`, `updateTsigKeys`/`dynamicUpdateTsigKeyNames`, `tsigKeyNames` and the type-specific fields (secondary `primaryNameServerAddresses`/`primaryZoneTransferTsigKeyName`, forwarder `forwarderTargets`). Works for disabled zones via their sidecar. Requires Zones VIEW (zone-aware). |
| `/api/zones/options/set` | `zone` (or `domain`), `disabled`, `notify`, `notifyNameServers` (IP or `ip:port` list), `xfrTsigKeyNames`/`zoneTransferTsigKeyNames`, `updateAcl`/`dynamicUpdateNetworkACL` (validated network ACL entries), `updateTsigKeys`/`dynamicUpdateTsigKeyNames`; unknown parameters are rejected. Requires Zones MODIFY. |
| `/api/zones/export` | `zone`; returns the zone file as a plain-text attachment. |
| `/api/zones/import` | `zone`; zone file text in the `records` parameter or as a `text/plain` request body; `overwrite` (default true), `overwriteZone` (default false), `overwriteSoaSerial` (default false). Imports into an existing zone. Requires Zones MODIFY. |
| `/api/zones/clone` | `zone` (new zone) and `sourceZone`; copies the source records with in-zone owner names and targets re-rooted to the new zone. Requires Zones MODIFY plus source zone VIEW. |
| `/api/zones/convert` | `zone` and the same type parameters as `/api/zones/create`; keeps records when converting to Primary, discards them when converting away from Primary. Requires Zones DELETE. |
| `/api/zones/dnssec/sign` | `zone`, `algorithm` (`RSA`, `ECDSA`, `EDDSA` with `hashAlgorithm`/`curve`, or a direct algorithm name); `nxProof` = `NSEC` (default) or `NSEC3` with `iterations` and `saltLength`. |
| `/api/zones/dnssec/unsign` | `zone`; removes the DNSSEC keys and signatures. |
| `/api/zones/dnssec/viewDS` | `zone`; returns `dnssecStatus` and `dsRecords` (`keyTag`, `dnsKeyState`, `algorithm`, `publicKey`, `digests` with SHA256/SHA384). |
| `/api/zones/dnssec/properties/get` | `zone`; returns `dnssecStatus`, `dnsKeyTtl` and `dnssecPrivateKeys` (KSK/ZSK `keyTag`, `keyType`, `algorithm`, `state`, `stateChangedOn`, `isRetiring`, `rolloverDays`). |
| `/api/zones/dnssec/properties/convertToNSEC` | `zone`; re-signs a signed zone with NSEC. |
| `/api/zones/dnssec/properties/convertToNSEC3` | `zone`, `iterations`, `saltLength`; re-signs a signed zone with NSEC3. |
| `/api/zones/dnssec/properties/updateNSEC3Params` | `zone`, `iterations`, `saltLength`; NSEC3-signed zones only. |
| `/api/zones/records/get` | `domain` (required), `zone` (optional), `listZone` (boolean). |
| `/api/zones/records/add` | `domain` and `type` (required); `ttl` as plain seconds or suffixed (`5m`, `1h30m`, ...); `overwrite` (boolean). Types: `A`, `AAAA`, `ANAME`, `NS`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV`, `CAA`, `DS`, `SSHFP`, `TLSA`, `NAPTR` and APP records via `appName`/`classPath`/`recordData`. `A`/`AAAA` accept `request-ip-address`; `ptr=true` adds a PTR record in the matching reverse zone (and `createPtrZone=true` creates a /24 or /64 reverse zone when missing; deleting the address record removes the PTR). `TXT` accepts `characterStringsBase64` (repeatable or comma-separated) and `splitText`. |
| `/api/zones/records/update` | `domain`, `type`, the old record rdata, `ttl` and the new rdata (`newIpAddress`, `newValue`, `newText`, ...) plus optional `newDomain` within the same zone; returns `{updatedRecord}`. |
| `/api/zones/records/delete` | `domain` and `type`; for `CNAME` and APP types the whole RRset is deleted, otherwise the specific rdata must be supplied. Deleting `A`/`AAAA` also removes a matching PTR record from the reverse zone. |
| `/api/apps/list` | Lists apps. |
| `/api/apps/config/get` | `name`. |
| `/api/apps/config/set` | `name`, `config`. |
| `/api/apps/uninstall` | `name`. |

### Dual-mode routes

- `/api/cache/flush`: a `GET`, a form-encoded `POST`, or a request carrying the `token` parameter
  uses the compatibility envelope and requires Cache `DELETE` permission. A `POST` authenticated
  only with `Authorization: Bearer` keeps the native behaviour (Cache `MODIFY` permission, native
  HTTP 4xx errors). Both return `response: {}` and `status: "ok"` on success.
- `/api/status`: without a token it returns HTTP `200` with the public object
  `{"hasDefaultCredentials": false, "ssoEnabled": <bool>, "server": <server.domain>, "status": "ok"}`.
  With a valid token it returns the detailed native status summary plus those fields. An invalid
  token returns the native HTTP `401`/`403` errors.

### Known gaps

- Upstream Technitium exposes roughly 139 API endpoints; the compatibility routes above and the
  dual-mode `/api/status` are implemented; anything else falls through to the JSON `404` response.
- Not implemented: compatibility routes for DHCP, admin/user/group management (`createToken`
  equivalents, user/group CRUD, sessions), other per-zone options, per-zone stats breakdowns
  (`getZoneStats`, `getZoneTopStats`), and IP-subnet reverse zones. Equivalent functionality
  exists on the native `/api/*` routes used by the console.
- Manual allow/block overrides and the temporary blocking disable are runtime-only and are not
  persisted across restarts.
- `/api/logs/query` serves the last 1000 queries kept in memory (newest first); `answer` is empty,
  there is no per-query zone/DO/EDNS/cache-hit detail, and query logs are not persisted.
- Zone DNSSEC status mapping is partial: only `Unsigned`, `SignedWithNSEC` and
  `SignedWithNSEC3` are reported.
