# Operations guide

This document covers deploying, configuring and running TechnitiumDNSRust
(`tdns`), the Rust rewrite of Technitium DNS Server.

- [Ports](#ports)
- [Files and directories](#files-and-directories)
- [Configuration](#configuration)
- [Docker](#docker)
- [systemd](#systemd)
- [Permissions](#permissions)
- [Health checks](#health-checks)
- [Logs](#logs)
- [Upgrade and rollback](#upgrade-and-rollback)
- [ARM64 notes](#arm64-notes)
- [Troubleshooting](#troubleshooting)

## Ports

| Port | Protocol | Purpose | Default bind |
| ---- | -------- | ------- | ------------ |
| 53 | UDP + TCP | DNS service | `0.0.0.0:53`, `[::]:53` |
| 5380 | TCP | HTTP API and web console | `127.0.0.1:5380` on a host, `0.0.0.0:5380` in the container image |

Outbound connections are also needed for recursion, forwarders, block lists and
DNS-over-TLS/HTTPS upstreams (typically 53, 853 and 443).

Binding port 53 as a non-root user on a host requires `CAP_NET_BIND_SERVICE`
(the systemd unit provides it). Docker normally sets
`net.ipv4.ip_unprivileged_port_start=0`, so the container needs no capability.

## Files and directories

| Path | Contents |
| ---- | -------- |
| `/etc/tdns/tdns.toml` | Main configuration file |
| `/etc/tdns/zones/` | BIND-format zone files (`zones.dir`) |
| `/etc/tdns/auth.json` | Hashed admin password and API token (mode 0600) |
| `/etc/tdns/data/stats.json` | Query statistics and dashboard history, saved on clean shutdown/restart (`server.stats_file`) |
| `/etc/tdns/data/cache.json` | Unexpired cache entries and counters, saved on clean shutdown/restart (`cache.persist_file`) |
| `/var/log/tdns/` | Log files when `logging.file` is set to this directory |

The install script and the container image use the same layout. In Docker the
whole `/etc/tdns` directory is the `tdns-data` named volume.

## Configuration

`tdns` reads a TOML file (`--config /etc/tdns/tdns.toml`, or `TDNS_CONFIG`) and
then applies `TDNS_*` environment variables. `tdns check-config --config <path>`
validates a file without starting the server, and `tdns config-init --config
<path>` writes a sample one (`--force` overwrites). Precedence:

```
built-in defaults  <  TOML file  <  TDNS_* environment variables
```

Sections are optional; omitted sections use their defaults. Unknown keys are
rejected, so a typo in the configuration file makes startup fail instead of
being silently ignored.

### Example `tdns.toml`

```toml
[server]
# Identity used in SOA MNAME and the API.
domain = "dns-server"
# DNS listeners. Use specific interface addresses if port 53 is already taken.
listen = ["0.0.0.0:53", "[::]:53"]
udp_workers = 0                     # 0 = one per CPU
tcp_max_connections = 1024
tcp_max_connections_per_ip = 32
tcp_idle_timeout_secs = 30
max_udp_payload = 1232
max_concurrent_queries = 4096
query_timeout_ms = 10000             # overall budget per client query
# EDNS Client Cookies (RFC 7873/9018): off by default (upstream never sends
# cookies). When on, clients carrying a cookie get a server cookie back.
edns_cookies_enabled = false
# Optional shared 128-bit SipHash key (32 hex chars) so several nodes can
# verify each other's cookies; unset = random per-process secret.
# cookie_secret = "00000000000000000000000000000000"
# EDNS Padding (RFC 7830/8467) on encrypted transports when requested.
edns_padding_enabled = true
edns_padding_block_size = 468
# Query statistics persist across restarts (default data/stats.json; set an
# empty string to disable). Saved once on clean shutdown or update restart.
stats_file = "data/stats.json"

[recursion]
# allow | deny | allowOnlyForPrivateNetworks | useSpecifiedNetworkAcl
mode = "allowOnlyForPrivateNetworks"
network_acl = []
# Upstream resolvers; leave empty for iterative resolution.
forwarders = ["1.1.1.1:53", "9.9.9.9:53"]
forwarder_protocol = "udp"           # udp | tcp | tls | https (httpsJson coerces to https)
# Encrypted/mixed upstreams use structured endpoints instead (mutually
# exclusive with `forwarders`): each entry pins its own protocol, host and
# optional dial IP; the port defaults to 53/853/443 per protocol and the
# DoH path to /dns-query. SNI/certificate checks always use the host.
# The WebUI Proxy & Forwarders page writes the same model from a list of
# endpoint strings (one per line), for example:
#   https://dns.quad9.net/dns-query (9.9.9.9)
#   tls://cloudflare-dns.com (1.1.1.1)
#   doq://dns.adguard-dns.com (94.140.15.15)
# upstream_endpoints = [
#   { protocol = "tls",   host = "cloudflare-dns.com", ip = "1.1.1.1" },
#   { protocol = "https", host = "dns.quad9.net",      ip = "9.9.9.9" },
# ]
timeout_ms = 2000
retries = 2
prefer_ipv6 = false
# root_hints = "/etc/tdns/root.hints"

[cache]
enabled = true
max_entries = 100000
max_bytes = 268435456               # approximate memory budget
min_ttl = 0
max_ttl = 86400
negative_ttl = 300
# Cache snapshot persistence across restarts (default on, data/cache.json).
persist = true
# persist_file = "data/cache.json"

[zones]
dir = "/etc/tdns/zones"
auto_reload = true
default_ttl = 300
allow_axfr_from = []                # empty denies AXFR/IXFR

[blocklist]
enabled = false
files = []
urls = []
allowlist = []
allowlist_urls = []
cache_dir = "/etc/tdns/blocklist-cache"  # cached downloads used on failure
block_ttl = 30
mode = "nxDomain"                   # nxDomain | address | refused
block_a = "0.0.0.0"
block_aaaa = "::"
refresh_interval_secs = 86400
txt_report = false

[api]
enabled = true
listen = "127.0.0.1:5380"
auth_file = "/etc/tdns/auth.json"
session_ttl_secs = 28800
trusted_proxies = []

[logging]
level = "info"                      # tracing filter, e.g. "info,tdns_core=debug"
console = true
file = "/var/log/tdns"               # a directory enables daily rotation
format = "text"                     # text | json
query_log = false                   # privacy-sensitive
max_file_days = 30                  # delete rotated logs older than this (0 = keep)
```

### Environment variables

| Variable | Overrides |
| -------- | --------- |
| `TDNS_LISTEN` | `server.listen` (comma-separated addresses) |
| `TDNS_SERVER_DOMAIN` | `server.domain` |
| `TDNS_UDP_WORKERS` | `server.udp_workers` |
| `TDNS_MAX_UDP_PAYLOAD` | `server.max_udp_payload` |
| `TDNS_EDNS_COOKIES_ENABLED` | `server.edns_cookies_enabled` |
| `TDNS_COOKIE_SECRET` | `server.cookie_secret` (32 hex chars) |
| `TDNS_EDNS_PADDING_ENABLED` | `server.edns_padding_enabled` |
| `TDNS_EDNS_PADDING_BLOCK_SIZE` | `server.edns_padding_block_size` |
| `TDNS_QUERY_TIMEOUT_MS` | `server.query_timeout_ms` |
| `TDNS_RECURSION` | `recursion.mode` |
| `TDNS_RECURSION_NETWORK_ACL` | `recursion.network_acl` (comma-separated) |
| `TDNS_FORWARDERS` | `recursion.forwarders` (comma-separated) |
| `TDNS_FORWARDER_PROTOCOL` | `recursion.forwarder_protocol` (`udp`, `tcp`, `tls`, `https`) |
| `TDNS_UPSTREAM_ENDPOINTS` | `recursion.upstream_endpoints` (comma-separated `host (ip:port)` / `https://host/path (ip)` entries) |
| `TDNS_CACHE_ENABLED` | `cache.enabled` |
| `TDNS_CACHE_PERSIST` | `cache.persist` (default `true`) |
| `TDNS_CACHE_PERSIST_FILE` | `cache.persist_file` |
| `TDNS_STATS_FILE` | `server.stats_file` (default `data/stats.json`) |
| `TDNS_ZONES_DIR` | `zones.dir` |
| `TDNS_BLOCKLIST_ENABLED` | `blocklist.enabled` |
| `TDNS_BLOCKLIST_FILES` | `blocklist.files` (comma-separated) |
| `TDNS_BLOCKLIST_URLS` | `blocklist.urls` (comma-separated) |
| `TDNS_BLOCKLIST_ALLOWLIST_URLS` | `blocklist.allowlist_urls` (comma-separated) |
| `TDNS_UPDATE_CHECK` | `server.update_check` |
| `TDNS_API_ENABLED` | `api.enabled` |
| `TDNS_API_LISTEN` | `api.listen` |
| `TDNS_LDAP_ENABLED` | `api.ldap.enabled` |
| `TDNS_LDAP_SERVER` | `api.ldap.server` |
| `TDNS_LDAP_PORT` | `api.ldap.port` |
| `TDNS_LDAP_SSL` | `api.ldap.ssl` (`none`, `starttls`, `ldaps`) |
| `TDNS_LDAP_IGNORE_CERTIFICATE_ERRORS` | `api.ldap.ignore_certificate_errors` |
| `TDNS_LDAP_BIND_USERNAME` / `TDNS_LDAP_BIND_PASSWORD` | LDAP service account |
| `TDNS_LDAP_SEARCH_BASE` | `api.ldap.search_base` |
| `TDNS_LDAP_USER_SEARCH_FILTER` | `api.ldap.user_search_filter` |
| `TDNS_LDAP_GROUP_ATTRIBUTE` | `api.ldap.group_attribute` |
| `TDNS_LDAP_ALLOW_SIGNUP` | `api.ldap.allow_signup` |
| `TDNS_LDAP_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS` | `api.ldap.allow_signup_only_for_mapped_users` |
| `TDNS_SSO_ENABLED` | `api.sso.enabled` |
| `TDNS_SSO_AUTHORITY` | `api.sso.authority` |
| `TDNS_SSO_CLIENT_ID` / `TDNS_SSO_CLIENT_SECRET` | OIDC client credentials |
| `TDNS_SSO_METADATA_ADDRESS` | `api.sso.metadata_address` |
| `TDNS_SSO_SCOPES` | `api.sso.scopes` (comma-separated) |
| `TDNS_SSO_REDIRECT_URL` | `api.sso.redirect_url` |
| `TDNS_SSO_ALLOW_SIGNUP` | `api.sso.allow_signup` |
| `TDNS_SSO_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS` | `api.sso.allow_signup_only_for_mapped_users` |
| `TDNS_SSO_MANAGED_GROUPS` | `api.sso.managed_groups` |
| `TDNS_LOG_LEVEL` | `logging.level` |
| `TDNS_LOG_MAX_FILE_DAYS` | `logging.max_file_days` |
| `TDNS_ADMIN_PASSWORD` | Sets the admin password at startup and persists its hash |

There is no environment override for `api.auth_file` or `logging.file`; edit
the TOML file instead.

### Admin password

- If `TDNS_ADMIN_PASSWORD` is set, it becomes the admin password on startup.
- Otherwise, if `auth.json` has no password yet, a random one is generated and
  printed in the startup logs.
- `auth.json` only stores hashes. To reset a forgotten password, stop the
  service, back up/remove `auth.json` (or set `TDNS_ADMIN_PASSWORD`) and start
  again.

### Two-factor authentication (TOTP)

Any local or LDAP account can enable a time-based one-time password:

- The console's **Security** panel (or `POST /api/auth/2fa/initialize`)
  returns a base32 secret, an `otpauth://` URI and a QR SVG; scan it with any
  authenticator app.
- Confirm one code with `POST /api/auth/2fa/enable` (`{"totp": "123456"}`).
- Logins then require the code: the API answers the password-only login with
  `401` and `{"totpRequired": true}`, and the client resubmits with `totp`.
- Codes are single-use (a replayed code within its 30 s window is rejected).
  Disabling needs a valid code; an administrator can reset a lost
  authenticator with `POST /api/users/{username}/2fa/disable`.
- SSO accounts cannot enable TOTP here: the identity provider manages their
  second factor.

### LDAP authentication

`[api.ldap]` (or the `TDNS_LDAP_*` variables) lets a directory authenticate
users. The server binds with the service account, searches
`user_search_filter` under `search_base`, then re-binds as the user to check
the password. `group_map` maps directory group CNs to local groups
(`Administrators`, `DNS Administrators`, `DHCP Administrators`, `Everyone`).

```toml
[api.ldap]
enabled = true
server = "dc1.example.local"
port = 636
ssl = "ldaps"                     # none | starttls | ldaps
bind_username = "CN=tdns,OU=Service,DC=example,DC=local"
bind_password = "..."             # prefer TDNS_LDAP_BIND_PASSWORD
search_base = "DC=example,DC=local"
user_search_filter = "(sAMAccountName={0})"
group_attribute = "memberOf"
allow_signup = true
allow_signup_only_for_mapped_users = true
[api.ldap.group_map]
"DNS Admins" = "Administrators"
```

- Certificate validation is on by default; `ignore_certificate_errors` exists
  only for lab servers.
- LDAP users are created on first login when `allow_signup` is set and have no
  local password: the directory is the source of truth.
- Group memberships are re-synced on every login when `group_map` is not
  empty.

### Single sign-on (OpenID Connect)

`[api.sso]` enables an OIDC login button in the console:

```toml
[api.sso]
enabled = true
authority = "https://login.example.com/realms/lan"
client_id = "tdns"
client_secret = "..."             # prefer TDNS_SSO_CLIENT_SECRET
# redirect_url = "https://dns.example.com/api/sso/callback"
allow_signup = true
allow_signup_only_for_mapped_users = true
[api.sso.group_map]
"dns-admins" = "Administrators"
```

- The callback URL registered at the provider is
  `<api scheme>://<host>/api/sso/callback`; set `redirect_url` explicitly when
  the server sits behind a proxy.
- The flow uses the authorization code grant with PKCE, state and nonce.
  Pending logins are kept in memory for 10 minutes and are single use.
- The console receives the session token in the URL fragment (`/#token=...`),
  stores it and clears the address bar; the fragment never reaches the server
  or a proxy log.
- Sign-up creates a local account linked to the provider's `sub`; group
  membership follows `group_map` when `managed_groups` is on.
- Accounts created through SSO cannot log in with a local password.

## Docker

The image supports `linux/amd64` and `linux/arm64`, runs as uid/gid `10001` and
exposes 53/udp, 53/tcp and 5380/tcp.

Releases are tagged automatically: when a push to `master` changes the
`[workspace.package]` version in `Cargo.toml`, the `Tag release` workflow
(`.github/workflows/tag.yml`) creates the matching annotated `v<version>` tag
if it is missing and starts the `Release` workflow for that tag. On every push
to `master` it also checks that the release has both Linux install archives
and their `.sha256` files; if the release is missing or incomplete, it starts
the Release workflow again (unless one is already queued or running). When the
release is complete, the workflow does nothing, so merging other commits never
re-tags an old version. To release, bump the version, update `CHANGELOG.md` and
merge to `master`; no manual `git tag` or `git push --tags` is needed. The
Linux ARM64 archive is built on a native arm64 runner. Releases build Linux
(amd64 and arm64) and Windows only, so an unavailable runner does not mark the
release as failed. The macOS archives (`macos-aarch64` and `macos-x86_64`) are
opt-in: start the Release workflow manually with `include_macos=true` when a
macOS runner is available. The same switch exists for the CI workflow, whose
macOS test job runs only on manual dispatch.

Images are published to GHCR by the release workflow (`ghcr.io/gabryca/dnsserverrust`,
tagged `latest` and with the git tag, e.g. `v0.6.1`). A Docker Hub mirror is optional:
set the repository variable `DOCKERHUB_ENABLED=true` and the `DOCKERHUB_TOKEN` secret
(`DOCKERHUB_USERNAME` defaults to `anonymousgca`) to also push
`docker.io/<user>/dnsserverrust` on every release. Locally, an uncommitted
`build.ps1` at the repository root does the same from Windows (`.\build.ps1`,
`-Check`, `-Load` for a local single-arch test, `-Force` to republish a tag).

### Compose

```sh
docker compose up -d --build
docker compose logs -f tdns
docker compose down            # keeps the tdns-data volume
```

`docker-compose.yml` publishes 53/udp, 53/tcp and `127.0.0.1:5380/tcp`, mounts the
`tdns-data` volume at `/etc/tdns`, drops all capabilities and defines the health
check. Set `TDNS_ADMIN_PASSWORD` in the `environment` section (or let tdns
generate one) before exposing the API.

### docker run

```sh
docker run -d --name tdns \
  --restart unless-stopped \

  -p 53:53/udp -p 53:53/tcp -p 127.0.0.1:5380:5380 \
  -v tdns-data:/etc/tdns \
  ghcr.io/gabryca/dnsserverrust:latest
```

The API listens on `0.0.0.0:5380` inside the image so the published port works.
Because of that, protect port 5380 with a firewall or a reverse proxy and set a
strong admin password. If you change `api.listen` to loopback inside the
container, the published API port stops working.

The image contains a seed `/etc/tdns/tdns.toml`; Docker copies it into the
named volume the first time the volume is used. To change it, copy it out,
edit it and copy it back:

```sh
docker cp tdns:/etc/tdns/tdns.toml ./tdns.toml
# edit ./tdns.toml
docker cp ./tdns.toml tdns:/etc/tdns/tdns.toml
docker restart tdns
```

Keep the file readable by the container user (uid 10001), for example mode
`0644`. If it ends up owned by another uid with `0600`, fix it with
`docker exec -u 0 tdns chown 10001:10001 /etc/tdns/tdns.toml`.

Alternatively start a throwaway container with an editor:
`docker run --rm -it -v tdns-data:/etc/tdns debian:bookworm-slim sh`.

## systemd

The unit is in `packaging/systemd/tdns.service` and is installed by
`scripts/install.sh`. Manual installation:

```sh
sudo install -m 0755 target/release/tdns /usr/local/bin/tdns
getent group tdns >/dev/null || sudo groupadd --system tdns
id -u tdns >/dev/null 2>&1 || sudo useradd --system --gid tdns --home-dir /etc/tdns --shell /usr/sbin/nologin tdns
sudo install -d -m 0750 -o tdns -g tdns /etc/tdns /etc/tdns/zones /var/log/tdns
sudo /usr/local/bin/tdns config-init --config /etc/tdns/tdns.toml
sudo chown root:tdns /etc/tdns/tdns.toml && sudo chmod 0640 /etc/tdns/tdns.toml
sudo install -m 0644 packaging/systemd/tdns.service /etc/systemd/system/tdns.service
sudo systemctl daemon-reload
sudo systemctl enable --now tdns
```

The unit runs as `User=tdns` / `Group=tdns`, grants only
`CAP_NET_BIND_SERVICE` (both bounding and ambient), and uses `ProtectSystem=strict`
with `LogsDirectory=tdns` and `ReadWritePaths=/etc/tdns`. It restarts on failure and allows
65536 open file descriptors.

Useful commands:

```sh
systemctl status tdns
systemctl restart tdns
journalctl -u tdns -f
systemctl cat tdns
```

## Permissions

- **Port 53:** `CAP_NET_BIND_SERVICE` is required for a non-root process on a
  host. The systemd unit uses `AmbientCapabilities`. Docker normally sets
  `net.ipv4.ip_unprivileged_port_start=0`, so the container binds 53 without
  capabilities; if your runtime does not, add
  `--sysctl net.ipv4.ip_unprivileged_port_start=0` or make tdns listen on a
  high port. Do not set file capabilities on the binary as well.
- **Host files:** `/etc/tdns` is `0750 tdns:tdns`, `tdns.toml` is
  `0640 root:tdns`, `auth.json` is `0600` and written by tdns.
- **Container:** uid/gid `10001`. The named volume is seeded from the image
  with the right ownership. If an old volume is root-owned, fix it once:
  `docker run --rm -v tdns-data:/etc/tdns --user 0 debian:bookworm-slim chown -R 10001:10001 /etc/tdns`.

## Health checks

The health endpoint is `GET /health` on the API listener:

```sh
tdns healthcheck --url http://127.0.0.1:5380/health
curl -fsS http://127.0.0.1:5380/health
```

- Docker: the image defines `HEALTHCHECK` with the same command. Check it with
  `docker inspect --format '{{.State.Health.Status}}' tdns`.
- systemd: `systemctl is-active tdns` and `journalctl -u tdns`.
- DNS: `dig @127.0.0.1 example.com` (or `nslookup example.com 127.0.0.1`).

If the API is disabled, the health check cannot succeed; enable the API or use a
different liveness check.

## Logs

- **Console:** stdout/stderr. systemd captures it in the journal
  (`journalctl -u tdns`), Docker in `docker logs tdns`.
- **File:** set `logging.file`. If it points to a directory such as
  `/var/log/tdns`, logs rotate daily and files older than
  `logging.max_file_days` (default 30) are deleted automatically; a file path
  writes a single file.
- **Format:** `text` for humans, `json` for log shippers.
- **Query log:** `logging.query_log = true` logs every query. It is
  privacy-sensitive and off by default.
- **Level:** `logging.level` or `TDNS_LOG_LEVEL`, e.g.
  `"info,tdns_core=debug"`.

## Upgrade and rollback

### Install script (systemd)

```sh
# Upgrade to the latest release (configuration is preserved, the running
# service is restarted automatically)
sudo sh install.sh

# Upgrade to a specific release
sudo VERSION=v0.6.4 sh install.sh

# Roll back to an older release
sudo VERSION=v0.6.3 sh install.sh
```

Without `VERSION`, the script installs the latest GitHub release. It never
overwrites an existing `/etc/tdns/tdns.toml`. On an update it checks the
current config with the new binary before it changes anything, refreshes the
systemd unit and restarts a running `tdns` service. If the service does not
stay active, it restores the previous binary and unit. A stopped service
stays stopped; start it with `sudo systemctl start tdns`. The restart is a
clean stop: query statistics and the cache snapshot are written to
`/etc/tdns/data/` before the old process exits and loaded by the new one.

### Docker

```sh
# Back up state first
docker run --rm -v tdns-data:/etc/tdns -v "$PWD":/backup debian:bookworm-slim \
  tar -czf /backup/tdns-backup.tar.gz -C /etc/tdns .

docker compose build --pull
docker compose up -d

# Or, when docker-compose.yml pins a published image tag:
# docker compose pull
# docker compose up -d
```

Roll back by pinning an older tag in `docker-compose.yml` (or `docker run`),
for example `ghcr.io/gabryca/dnsserverrust:0.6.1`, and running
`docker compose up -d` again. The `tdns-data` volume is untouched.

### Manual backup/restore

```sh
sudo systemctl stop tdns
sudo tar -czf tdns-backup.tar.gz /etc/tdns
sudo systemctl start tdns

# restore
sudo systemctl stop tdns
sudo tar -xzf tdns-backup.tar.gz -C /
sudo systemctl start tdns
```

## ARM64 notes

- Published images are multi-arch (`linux/amd64` and `linux/arm64`). Docker
  selects the right one automatically; force it with
  `docker pull --platform linux/arm64 ghcr.io/gabryca/dnsserverrust:latest`.
- `scripts/install.sh` detects `aarch64`/`arm64` and downloads the
  `linux-aarch64` release archive (or the older `aarch64-unknown-linux-gnu`
  name for releases before 0.6.4).
- Release binaries are linked against glibc 2.36 (Debian 12). Older
  distributions need the container image or a build from source.
- Building locally on ARM64 is native and fast. Building `linux/amd64` from an
  ARM64 host (or the reverse) uses QEMU emulation and is much slower:
  `docker buildx build --platform linux/arm64 -t tdns:arm64 .`
- Raspberry Pi: use a 64-bit OS (Raspberry Pi OS 64-bit, Ubuntu arm64) with a
  Pi 4/5 or better; `armv7` 32-bit is not supported by the release artifacts.

## Troubleshooting

### Port 53 already in use

Symptom: `Error: cannot bind 0.0.0.0:53: ...` (often `address already in use`).

```sh
sudo ss -lntup | grep ':53 '
```

Common culprits are `systemd-resolved` (stub listener on 127.0.0.53),
`dnsmasq`, `unbound`, or Docker with another DNS container. Either stop the
other resolver or disable the systemd-resolved stub listener:

```sh
sudo sed -i 's/^#\?DNSStubListener=.*/DNSStubListener=no/' /etc/systemd/resolved.conf
sudo systemctl restart systemd-resolved
sudo systemctl reset-failed tdns
sudo systemctl start tdns
```

If the file has no `DNSStubListener=` line yet, add it under `[Resolve]`.
After the stub listener is off, the host loses the 127.0.0.53 resolver; point
`/etc/resolv.conf` at `127.0.0.1` (tdns) or keep another resolver on the LAN.
Instead of changing the host resolver, you can bind tdns to another address
or port with `server.listen` in `/etc/tdns/tdns.toml`.

### Permission denied binding port 53

- systemd: make sure the unit is the one from this repository
  (`systemctl cat tdns | grep Capability`).
- Docker: Docker normally allows unprivileged binding to 53. If not, run with
  `--sysctl net.ipv4.ip_unprivileged_port_start=0`.
- Alternatively keep the host mapping on 53 and change the *container* port:
  `TDNS_LISTEN=0.0.0.0:5353` with `-p 53:5353/udp -p 53:5353/tcp` (changing only
  the host side of `-p` is not enough).

### API unreachable (connection refused)

- On a host install the API binds `127.0.0.1:5380` by default, so other
  devices on the LAN get `connection refused`. Test on the server with
  `curl http://127.0.0.1:5380/health`, then set `api.listen = "0.0.0.0:5380"`,
  restart `tdns` and open tcp/5380 in the firewall if one is active. Keep it on
  loopback behind a reverse proxy when possible.
- Check that the service runs: `systemctl status tdns` and
  `journalctl -u tdns -n 50 --no-pager`. A startup failure (for example port 53
  already taken) also causes `connection refused`.
- In Docker, keep `api.listen = "0.0.0.0:5380"` and publish 5380.
- Check `api.enabled = true` and the firewall.

### Forgot the admin password

```sh
sudo systemctl stop tdns
sudo mv /etc/tdns/auth.json /etc/tdns/auth.json.bak
sudo systemctl start tdns   # a new password is generated and logged
# or add Environment=TDNS_ADMIN_PASSWORD=... via: sudo systemctl edit tdns
```

### Container restarts or is unhealthy

```sh
docker compose logs tdns
docker inspect --format '{{.State.Health.Status}}' tdns
docker compose exec tdns ls -la /etc/tdns
```

Frequent causes: an invalid TOML file, a root-owned volume
(see [Permissions](#permissions)), port 53 already bound on the host, or the
API disabled while the health check still expects it.

### Zones do not resolve

- Confirm `zones.dir` contains BIND-format zone files and the directory is
  readable by the `tdns` user.
- Watch the logs for parse errors; a broken zone file is usually reported at
  startup or on reload.
- `allow_axfr_from` must list the client for zone transfers; empty denies them.

### Recursion is refused

The default `allowOnlyForPrivateNetworks` only recurses for loopback, private,
link-local and ULA clients. Public clients get REFUSED. Use
`useSpecifiedNetworkAcl` with `recursion.network_acl` or `allow`, but never
expose an open resolver to the internet.

### Clock/TLS errors for block lists

HTTPS block-list downloads fail if the system clock is wrong or
`ca-certificates` is missing. Sync the clock and install `ca-certificates`
(the container image already includes it).

### High CPU or memory

- Lower `cache.max_entries` if memory grows.
- Keep `query_log = false` unless needed.
- Reduce `server.max_concurrent_queries` on small devices.
- Check block-list refresh intervals and log level (`debug` is expensive).
