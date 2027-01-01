# Changelog

All notable changes to TechnitiumDNSRust are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- GitHub Pages showcase and documentation site under `site/` (deployed by
  `.github/workflows/pages.yml` with `actions/deploy-pages`): landing page with
  real console screenshots in Light, Dark and Amber themes, quick-install tabs,
  feature highlights, a query-pipeline diagram and a comparison table against
  Technitium DNS Server 15.6.2. The docs hub mirrors installation,
  configuration (a searchable `tdns.example.toml` reference), operations,
  clustering, compatibility and the HTTP API.
- `llms.txt` and `llms-full.txt` in the repository root and at the site root, a
  `robots.txt`, `sitemap.xml`, canonical/OpenGraph/Twitter metadata and JSON-LD
  `SoftwareApplication` + `SourceCode` structured data for search engines and AI
  agents.
- README: standardized on **DnsServerRust (tdns)**, added badges and links for the
  docs site and `llms.txt`, embedded screenshots of the redesigned web console,
  and a comparison table against Technitium DNS Server.

### Changed

- Version bumped to 0.11.4 in the README status line.
- Showcase and documentation site layout: editorial style with serif
  headings, hairline rules and flat surfaces. Text across the site, README and
  `llms*.txt` now avoids em dashes, middle-dot separators and `vs.`.

## [0.11.4] - 2026-12-31

### Fixed

- The dashboard Top Clients table no longer shows a lone `.` on a second line
  below a client address. The reverse-DNS line now appears only when the
  console has a domain for the client.
- Long names and values in the web console tables and lists now truncate to
  one line with an ellipsis. Hover the value to see it in full, or click it to
  expand it inline. This covers Top Clients, Top Domains, Top Blocked Domains,
  cache entries and their records list, zone names and records, allowed and
  blocked overrides, apps, DHCP scopes and leases, users, query logs and the
  dashboard forwarders panel.
- The TOTP replay API test now computes its time-step codes once, so a clock
  step boundary during the test no longer turns the replay check into a fresh
  valid code and fails the suite on CI.

### Changed

- CI: the macOS test job runs only on manual `workflow_dispatch` runs, so a
  queued or unavailable `macos-latest` runner no longer delays or flags the
  workflow on pushes and pull requests.
- Release: macOS archives (`macos-aarch64`, `macos-x86_64`) are opt-in on
  manual Release dispatches (`include_macos=true`). Automatic releases build
  Linux amd64/arm64 and Windows only, so an unavailable macOS runner no longer
  blocks or fails a release run.
- Version bumped to 0.11.4.

## [0.11.3] - 2026-12-31

### Security

- Disabling the last enabled administrator account is now refused. Before,
  an API token or a delegated account with Administration modify access could
  disable every administrator and lock the server out of its own API.
- Login timing no longer reveals disabled, credential-less and SSO accounts:
  the response path runs one Argon2 verification, like an enabled local
  account with a wrong password.
- The failed-login map is capped at 4096 `(client, user name)` entries and
  evicts the least recently active entry, so a flood of random user names
  cannot grow memory without bound. Active lockouts stay in force.
- Self-update downloads now reject every redirect hop that leaves HTTPS or a
  GitHub release host, and stop after five redirects. Before, only the first
  asset URL was checked and the HTTP client followed redirects anywhere.

### Fixed

- The DNSSEC sign error for an unknown algorithm now lists all four supported
  algorithms (`ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-sha256`).
- Version bumped to 0.11.3.

## [0.11.2] - 2026-12-30

### Security

- Failed LDAP directory logins now count toward the per-client, per-user login
  lockout. Before, wrong directory passwords never locked out, so LDAP accounts
  could be brute-forced without limit.
- Login responses for unknown user names now run one Argon2 verification, so the
  response time no longer reveals whether an account exists.
- Changing your password and turning off two-factor authentication now apply
  the login failure lockout to wrong TOTP codes. Before, a stolen session could
  guess TOTP codes without a limit.
- `GET /api/cluster/transferConfig` now requires Administration modify instead
  of Administration view, because its snapshot contains password hashes, TOTP
  secrets, TSIG secrets and DNSSEC private keys.
- The self-update download now rejects asset URLs that are not HTTPS on a
  GitHub release host, and unpacks into a random private temporary directory
  instead of a predictable one.

### Changed

- Docs and web console text: tightened wording across README, docs and console
  messages, removed filler phrases, and updated stale notes (DNSSEC validation,
  stats/cache persistence, API version, install examples).
- Version bumped to 0.11.2.

## [0.11.1] - 2026-12-30

### Fixed

- Web console: page titles no longer stick to the top and overlap the top bar.
  The sticky/backdrop styles now apply only to the top bar, not to every page
  header.
- Web console: the top bar hides while scrolling down and returns when you
  scroll up or reach the top, on desktop and mobile. Open row menus and the
  blocking-options menu close when the page scrolls, and row menus close on
  window resize.
- Version bumped to 0.11.1.

## [0.11.0] - 2026-12-29

### Added

- Web console: restart the server from the console with the new
  `POST /api/restart` endpoint (Settings MODIFY). Restart server buttons sit on
  the Dashboard, Settings, and the top bar, and alerts that report a pending
  restart now include a Restart now action. A restart overlay waits for
  `/health`, explains when the server is still running or did not return, and
  returns to sign-in because sessions live in memory. The update flow uses the
  same reconnect overlay.
- Windows service: `tdns service install` now sets SCM failure recovery
  actions (restart after 5 s, then 5 s, then 10 s) and enables failure actions
  for non-crash exits, so `POST /api/restart` and the self-update restart come
  back up automatically on Windows too.

### Changed

- Web console: the main sidebar and the Settings and Administration sub-tab
  bars now show a pill that glides smoothly to the selected tab. Active tabs
  keep the same text weight so the labels do not reflow.

### Fixed

- Web console: the sidebar no longer shifts sideways when moving between pages
  of different heights. The page reserves the scrollbar gutter, and the
  sidebar reserves its own scrollbar slot.
- Web console: the Settings and Administration sub-tabs now update
  `aria-selected` and expose the tab role for assistive technology.
- Web console: the sidebar server-domain value no longer shows extra
  parentheses and a leading space.
- Version bumped to 0.11.0.

## [0.10.1] - 2026-12-29

### Changed

- Web console: reworked the **Stress Test** page with a compact settings form,
  a score ring that shows the grade at a glance, colour-coded score breakdown
  bars and shorter labels and help text.
- Version bumped to 0.10.1.

### Fixed

- Web console: removed horizontal page overflow on phones across tabs and
  subtabs. Inline forms and two-factor fields can shrink, grid sections use a
  minimum that fits the viewport, permission rows stack on small screens, the
  header brand truncates, fixed-width inputs respect their panel, and the
  dashboard top lists scroll inside their panels.
- Web console/Upstreams: the **Last error** message on a forwarder row now
  clears after the next successful reply instead of staying until restart.
  `lastError` in the dashboard stats response and `/api/status` reports only the
  most recent failed exchange.

## [0.10.0] - 2026-12-27

### Added

- Web console: an **Upstreams** panel below **Server performance** on the
  dashboard lists the configured forwarders (or explains that iterative
  resolution is in use) with per-upstream queries, success rate, average
  response time, failures and health status, plus the last error. The data
  comes from the new process-lifetime forwarder counters exposed as additive
  `upstreamMode` and `upstreams` fields in the compat dashboard stats response
  and as `upstreams` in native `/api/status`.
- Web console: a **Stress Test** page (System section) runs a timed DNS load
  test driven entirely by the browser. The user sets the target domain, query
  type, duration (up to 300 seconds) and number of connections; the browser
  opens WebSocket workers that send real DNS wire queries, measures latency
  end-to-end and reports a score (reliability, throughput and p95 latency),
  throughput, success rate, failures/timeouts and p50/p95/p99 latency. The
  server side is a new authenticated ticket endpoint (`POST /api/stress/ticket`)
  and a single-use-ticket WebSocket (`GET /api/stress/stream`) that resolves
  each frame through the shared query pipeline; stress traffic bypasses QPM
  limits but still respects the global query bound, recursion policy, cache,
  blocking, zones and query timeout.

### Changed

- Stats and cache persistence are now enabled by default. Query statistics are
  saved to `data/stats.json` (`server.stats_file`, empty path disables) and the
  cache snapshot to `data/cache.json` (`cache.persist = true`, `cache.persist_file`
  overrides), so counters, dashboard history and cached entries survive
  restarts and `install.sh` updates. State is written once on a clean shutdown
  or before a self-update restart instead of every 60 seconds, which avoids
  periodic disk writes on weak machines.
- Self-update now shuts the server down cleanly before exiting so the final
  stats/cache snapshot is written; the installer and Docker image create
  `/etc/tdns/data` for the default state files.
- Version bumped to 0.10.0.

## [0.9.0] - 2026-12-27

### Changed

- Web console: refreshed every page beyond the dashboard. Navigation is now a
  grouped, sticky sidebar (Overview, DNS, System) with icons instead of the
  horizontal tab bar, all tabs share a page-header layout, and the dark,
  light and amber palettes, cards, buttons, tables, forms, modals and focus
  states were retuned for a calmer, less cluttered look. The layout adapts
  from wide screens down to phones, with the sidebar collapsing to a scroll
  strip.
- Web console: zones show kind and disabled badges and render records as
  structured rows with colour-coded type badges; cache, query logs, DHCP,
  users, groups, apps and zone metadata use typed badges and monospaced
  identifiers; list pages show clear empty-state messages.
- Web console: settings and administration fields are grouped into labelled
  sections with descriptions, restart-only fields carry a `restart` tag,
  boolean options use toggle switches, security panels sit in a responsive
  grid, and LDAP, SSO and cluster forms are split into readable sections.
- Web console: query-log advanced filters (page size, order, date range) fold
  behind a **More filters** disclosure; the DNS client has an intro and
  shared answer styling; the DHCP scope editor is grouped by section.
- README and compatibility docs describe the refreshed console; version
  bumped to 0.9.0.

## [0.8.0] - 2026-12-27

### Added

- Web console: a **Server performance** panel under Top Clients shows the mean
  end-to-end response time, queries per second over the last minute, cache hit
  rate and drop rate for the selected range. Response time is measured once per
  query in the shared `ServerControl::resolve_transport` path and reported by
  `/api/dashboard/stats` (`avg_latency_us`, `latency_samples`) and the compat
  `/api/dashboard/stats/get` response (`avgLatencyUs`, `latencySamples`,
  `qps1m`).

### Changed

- Web console: the dashboard metrics are now a six-column grid of tinted cards
  with colour-coded accents instead of a dense row of solid blocks. Navigation
  uses a segmented pill bar, typography uses tabular numerals and a tighter
  scale, and the dark, light and amber palettes were retuned for contrast.
  The mobile header stacks and the tab bar scrolls horizontally, so the console
  no longer overflows on narrow screens.

## [0.7.2] - 2026-12-27

### Changed

- CI: the macOS test job is now an optional job (`continue-on-error`), so an
  unavailable or capacity-cancelled `macos-latest` runner no longer fails the
  whole workflow; Linux and Windows still gate the build. Release builds keep
  publishing the other platforms when a macOS runner is unavailable, and the
  release run is not marked failed by it.
- CI: the Docker job no longer waits for the MSRV check, and pull requests
  build `linux/amd64` only; master pushes and tags build both architectures.
  The unused QEMU setup step is gone (the Dockerfile cross-compiles arm64).
- CI and Release: Cargo caches are saved even when a job fails, and
  `CARGO_INCREMENTAL=0` keeps CI build artifacts smaller.
- README: updated version and test counts, install/update instructions, the
  configuration example, the API route table, the crate layout, the testing
  commands and the security notes (auto-update, remote allow lists, cache
  persistence, 12-tab console, installer API listen address).

## [0.7.1] - 2026-12-27

### Fixed

- Web console: inline `code` examples are no longer rendered as full-width
  bordered blocks (`code` had a global block rule intended only for copyable
  token boxes). The forwarder examples and supported schemes are now inside a
  collapsible **Examples and supported schemes** dropdown, and copyable token
  fields keep their block layout.
- Web console: the Logging subtab exposes `logging.max_file_days` as **Log
  Retention** with a hint that a directory path enables daily rotation; the
  `/api/settings/get` compat response now includes `maxLogFileDays`.
- Web console: the update banner uses the info style and aligns its update
  button to the right.

## [0.7.0] - 2026-12-27

### Added

- Auto-update check: the server polls GitHub releases in the background
  (`server.update_check`, `server.update_check_interval_secs`, env
  `TDNS_UPDATE_CHECK`) and the web console shows a banner with an **Update
  now** button when a newer release exists. `GET /api/update` returns the
  cached release check and `POST /api/update/apply` downloads the archive for
  the current platform, verifies its SHA-256 checksum, checks that the new
  binary runs, replaces the executable (or stages it in `/etc/tdns` for the
  systemd unit to install as root on restart) and restarts the server.
- Remote allow lists: `blocklist.allowlist_urls` (settings `allowListUrls`,
  env `TDNS_BLOCKLIST_ALLOWLIST_URLS`) downloads allow-list URLs in plain
  domain, hosts or Adblock format. Remote block lists and allow lists can be
  cached on disk (`blocklist.cache_dir`); a failed download falls back to the
  cached copy, so lists keep working during an outage and after a restart.
- Log cleanup: `logging.max_file_days` (default 30, env
  `TDNS_LOG_MAX_FILE_DAYS`) deletes rotated daily log files older than the
  configured number of days (0 keeps them).
- Systemd unit: optional `/etc/tdns/tdns.env` for the one-time admin password
  seed, and a root pre-start helper that installs a staged self-update.

### Changed

- Saving block list URLs, file paths, allow lists or the Enable Blocking
  switch in Settings now reloads the block list immediately instead of waiting
  for the next refresh interval. The refresh interval itself applies live
  without a restart.
- `scripts/install.sh` now defaults to `API_LISTEN=0.0.0.0:5380` so the web
  console is reachable on the network right after install, enables and starts
  the service on a fresh install, generates the admin password once, prints it
  at the end of the install and removes the one-time seed file after the hash
  is stored in `auth.json`. The sample configuration enables the block-list
  cache in `/etc/tdns/blocklist-cache` and sets `max_file_days = 30`.

### Fixed

- Recursor: root glue for TLD delegations (for example `com.` to
  `a.gtld-servers.net`) is now accepted as in-bailiwick of the delegating
  zone, so resolving no longer fails with "delegation for com. has no usable
  nameserver addresses" when no forwarders are configured.
- Recursor: nameserver addresses are looked up for both A and AAAA, and
  upstream queries try the preferred address family first (IPv4 by default)
  before the other family. This stops unreachable IPv6 root servers from
  consuming the whole query timeout on IPv4-only or broken-IPv6 networks,
  which caused repeated `query timed out` warnings.

## [0.6.4] - 2026-12-27

### Changed

- GitHub Actions workflows now use Node.js 24 releases of every action:
  `actions/checkout@v7`, `actions/upload-artifact@v7`,
  `actions/download-artifact@v8`, `docker/setup-buildx-action@v4`,
  `docker/setup-qemu-action@v4`, `docker/login-action@v4`,
  `docker/metadata-action@v6`, `docker/build-push-action@v7`,
  `softprops/action-gh-release@v3`, `peter-evans/create-pull-request@v8` and
  `step-security/setup-nasm@v1` in place of `ilammy/setup-nasm@v1`.
- Release archives now use platform names instead of the Rust target triple,
  so the "unknown" vendor field is gone: `tdns-<version>-linux-x86_64.tar.gz`,
  `tdns-<version>-linux-aarch64.tar.gz`, `tdns-<version>-windows-x86_64.zip`,
  `tdns-<version>-macos-x86_64.tar.gz` and
  `tdns-<version>-macos-aarch64.tar.gz`. `scripts/install.sh` downloads the
  new names and falls back to the old target-triple names for older releases.
  The tag workflow accepts either set of Linux assets.
- `scripts/install.sh` now updates an existing installation in one run. The
  script validates the current `/etc/tdns/tdns.toml` with the new binary
  before it changes anything, replaces the binary atomically, refreshes the
  systemd unit and restarts a running `tdns` service with the new release.
  If the service does not stay active, the previous binary and unit are
  restored and the script exits non-zero. Configuration, auth state, zones
  and logs are kept. A stopped service stays stopped; the script prints the
  restart command. The script also reports the old and new version after the
  update.

## [0.6.3] - 2026-12-27

### Added

- Web console theme menu with System, Light, Dark and Amber options (upstream's
  amber mode), remembered per browser; the default follows the system theme.
- Web console zone list paging: zones per page and previous/next controls,
  persisted per browser, on top of the compat pagination parameters.
- Web console zone records: a text filter and a "Hide DNSSEC records" toggle,
  persisted per browser.
- Web console query logs: logs per page, oldest/newest order and From/To time
  range, persisted per browser.
- DNS Client options: recursion desired, DNSSEC validation (EDNS DO bit),
  checking disabled and EDNS Client Subnet; the result shows the AD and RA
  bits. `GET /api/dnsClient/resolve` accepts `rd`, `do`, `cd` and `ecs`.
- Native settings API (`POST /api/settings`) now accepts a deep-merged JSON
  patch of any configuration section, validates the whole document, applies
  live settings at once, reports startup-only changes in `restartRequired` and
  persists the configuration atomically to the file the server was started
  with (`persisted`). `GET /api/settings` and backup now return the configured
  base plus the runtime overlay with all secrets redacted (including the
  outbound proxy password). Secrets sent back redacted or blank keep their
  stored value, including proxy password, LDAP bind password, SSO client
  secret and the cluster API token.
- Compat `POST /api/settings/set` now persists startup-only fields instead of
  dropping them, and accepts the ECS IPv4/IPv6 overrides, the block-list
  update interval and cache maximum bytes.
- DHCP scope management from the API: `POST /api/dhcp/scopes`, `PUT
  /api/dhcp/scopes/{name}` and `DELETE /api/dhcp/scopes/{name}`; scope lists,
  upserts, updates and deletes read and write the configured settings and
  report `restartRequired` and `persisted`.
- Compat zone options now cover `notifyNameServers`, `xfrTsigKeyNames`,
  `updateAcl` and `updateTsigKeys` (with their upstream aliases) in both `get`
  and `set`.
- Web console: Settings General, Web Service, Optional Protocols, TSIG, Proxy
  and Logging subtabs are editable and save to `tdns.toml`; the DHCP tab can
  enable/disable DHCP and add, edit and delete scopes with every scope field;
  Administration gains LDAP, SSO and Cluster subtabs (status, configuration,
  Promote, Step Down, Update Primary); zone options expose update ACL/TSIG
  keys, transfer TSIG keys and extra NOTIFY peers; DNSSEC signing lets you
  pick algorithm, NSEC/NSEC3 proof, iterations, salt length and opt-out.
- Web console Proxy & Forwarders: the forwarders box now accepts one entry
  per line with a plain IP, `ip:port`, hostname or URL scheme (`https://`,
  `tls://`, `doq://`, `tcp://`, `udp://`), an optional HTTPS path and an
  optional pinned IP in parentheses (for example
  `https://dns.quad9.net/dns-query (149.112.112.10)`). A new Forwarder
  Protocol selector sets the protocol for entries without a scheme. The
  settings API (`/api/settings/get` and `/api/settings/set`) returns and
  accepts the same syntax plus `forwarderProtocol`, so a console round-trip
  keeps per-endpoint protocols and pinned addresses. DoH3 (`h3://`) upstreams
  are rejected with a clear error.
- `scripts/uninstall.sh` removes an installed `tdns`: it stops and disables the
  systemd unit, deletes the binary, the unit file, `/etc/tdns` (configuration,
  auth state, zones), `/var/log/tdns` and the `tdns` user and group.
  `--keep-config` removes only the service and the binary.

### Fixed

- `tdns-core` upstream endpoint parsing also accepts `doq://`, `quic://`,
  `tcp://` and `udp://` scheme prefixes, and endpoints format back to the
  same string syntax.
- `scripts/install.sh` checks port 53 after installing and warns, with the
  `systemd-resolved` fix, when another process already listens there.
- `docs/OPERATIONS.md`: the port 53 troubleshooting section now gives the exact
  commands to disable the `systemd-resolved` stub listener and notes that the
  host must keep a resolver after it is off.
- `scripts/install.sh` now explains that the default web console address
  `127.0.0.1:5380` is loopback only and prints how to reach it from the LAN;
  `API_LISTEN` (for example `API_LISTEN=0.0.0.0:5380`) sets the address written
  to a new sample configuration.
- `scripts/install.sh` no longer overwrites the release tag: it read
  `/etc/os-release` in the same shell, which sets `VERSION` (for example
  `24.04.5 LTS`), so a plain `sudo sh install.sh` built a broken download URL
  and failed instead of installing the latest release.

### Changed

- `scripts/install.sh`: when the GitHub API does not answer (the
  unauthenticated rate limit is shared per IP), the latest release tag now
  comes from the redirect of `/releases/latest` with `curl` or `wget` instead
  of failing. The script also rejects release tags that are not plain
  `vX.Y.Z` values, so a tag can never change the download URL.
- Docker image build: the Dockerfile now cross-compiles `linux/arm64` on the
  build host (`$BUILDPLATFORM`) with the GNU `aarch64-linux-gnu` toolchain
  instead of running Cargo under QEMU emulation. The runtime stage copies the
  CA trust store from the build stage instead of running `apt-get` under QEMU.
  A multi-arch build dropped from about 38 minutes to about 2.5 minutes with a
  warm layer cache. CMake is no longer installed in the builder because
  `aws-lc-sys` uses its `cc` builder (`AWS_LC_SYS_CMAKE_BUILDER=0`). The
  Release workflow no longer sets up QEMU for the Docker jobs.

## [0.6.2] - 2026-12-26

### Changed

- Release builds run the Linux ARM64 job on a native arm64 GitHub runner
  (`ubuntu-24.04-arm`) instead of slow QEMU emulation, and build the macOS
  Intel archive on an Intel runner (`macos-15-intel`), so releases finish
  reliably.
- The Release workflow publishes the artifacts that were built even when one
  platform job fails or is cancelled by runner capacity, so the Ubuntu/Debian
  installer assets are not blocked by an unrelated platform failure.
- The Tag release workflow now checks on every push to `master` that the
  release for the workspace version has the Linux install archives and their
  SHA-256 files. If the release or assets are missing, it starts the Release
  workflow again without queueing duplicates; otherwise it does nothing.

### Fixed

- `scripts/install.sh`: replaces the binary atomically (upgrades work while
  the service is running), requires the exact
  `tdns-<version>-<target>/tdns` archive entry, and verifies that the installed
  binary runs before it changes the systemd unit.
- Automatic releases self-heal: a failed, cancelled or incomplete release is
  retried by the next push to `master`.
- Recursor mock-hierarchy tests no longer bind the loopback aliases
  `127.0.0.2`–`127.0.0.4`, which macOS does not configure (this failed CI on
  macOS with `EADDRNOTAVAIL`); the mock server now plays all three roles on
  `127.0.0.1`.

## [0.6.1] - 2026-12-26

### Added

- Automatic release tagging: `.github/workflows/tag.yml` reads the workspace
  version from `Cargo.toml` on every push to `master` and, when the `v<version>`
  tag does not exist yet, creates it and starts the Release workflow for it.
  The Release workflow also accepts manual runs (`workflow_dispatch`).

### Fixed

- Docker image build: the dependency-cache layer now copies the manifests and
  creates placeholder sources for every workspace member (`tdns-app-autoptr`,
  `tdns-app-nodata`, `tdns-app-whatismydns`, `tdns-app-wildip`), so the
  workspace resolves.

## [0.6.0] - 2026-12-26

### Added

- Compatibility API additions for Technitium 15.6.2 parity:
  `/api/zones/records/add` now supports `CAA`, `DS`, `SSHFP`, `TLSA`,
  `NAPTR` and `ANAME` records, TXT `characterStringsBase64` and `splitText`,
  and the `ptr`/`createPtrZone` auto-PTR options (deleting an A/AAAA record
  also removes the matching PTR); new `/api/zones/records/update`,
  `/api/zones/import`, `/api/zones/clone`, `/api/zones/convert`,
  `/api/zones/dnssec/sign`, `/api/zones/dnssec/unsign`,
  `/api/zones/dnssec/viewDS`, `/api/zones/dnssec/properties/get`,
  `/api/zones/dnssec/properties/convertToNSEC`,
  `/api/zones/dnssec/properties/convertToNSEC3` and
  `/api/zones/dnssec/properties/updateNSEC3Params` routes. Core gained
  `ZoneStore::import_records` and `ZoneStore::dnssec_ds_records`.
- Web console dashboard parity with Technitium 15.6.2: the console now has
  the upstream 12-tab layout (Dashboard, Zones, Cache, Allowed, Blocked, Apps,
  DNS Client, Settings, DHCP, Administration, Logs, About) plus a light/dark
  theme toggle saved in `localStorage`. New console pages: Cache (filter,
  zone shortcuts, entry table, subtree delete, query shortcut), Allowed and
  Blocked (list, add, delete, allow-from-blocked, import, export, flush),
  Apps (list, raw config get/save, install zip, uninstall, reload), DNS
  Client (was a modal), Logs/Query Logs (was a modal), Settings with 9
  subtabs (General, Web Service, Optional Protocols, TSIG, Recursion, Cache,
  Blocking, Proxy & Forwarders, Logging) that save live settings and report
  restart-only fields, DHCP (scopes, leases, release), Administration
  (Users with create/enable/disable/password/2FA reset/delete, Groups with
  create/delete and a 11-section × View/Modify/Delete permissions editor,
  Sessions list/revoke, Security password change/2FA/API token create/revoke)
  and About; Zones gained zone-type creation (primary, secondary, stub,
  forwarder), enable/disable/resync, clone/convert, per-zone `notify`/`disabled`
  options, DNSSEC sign/convert/unsign and ZSK rollover actions, and disabled
  zones now appear in the zone list.
- Compatibility and native API additions behind the console: compat
  `/api/cache/list`, `/api/cache/delete` (subtree delete), `/api/allowed/list|flush|import|export`,
  `/api/blocked/list|flush|import|export`, `/api/settings/forceUpdateBlockLists`,
  `/api/settings/getTsigKeyNames`, `/api/zones/options/get|set`, expanded
  `/api/settings/get` fields (allow-list domains, ECS options, resolver
  retries/timeout, cache limits, serve-stale and prefetch values,
  `temporaryDisableBlockingTill`), and `/api/settings/set` now applies all
  live settings (recursion/forwarders, ACLs, EDNS/ECS, resolver tuning,
  randomize name, blocking options, allow-list domains, cache TTL bounds,
  serve-stale, prefetch, `enableBlocking`) and reports startup-only fields
  in `restartRequired` instead of rejecting them. Native
  `PATCH /api/users/{username}` (`disabled`, `groups`), `GET /api/sessions`
  and `DELETE /api/sessions/{id}` were added; core gained cache entry
  listing/subtree delete, `ZoneStore::zone_meta` and auth session listing.
- Drop Requests builtin (enabled with `[apps] enabled = ["drop-requests"]`):
  request controller silently dropping queries from `blockedNetworks` or
  matching `blockedQuestions` (optional `name`, `blockZone` for suffix
  matching, and qtype `type` where `ANY` matches ANY queries only);
  `allowedNetworks` are checked before blocks and win. `dropMalformedRequests`
  is accepted for config compatibility but has no effect (malformed packets
  are handled before app hooks), and a non-empty `allowedLocalEndPoints`
  fails closed because requests carry no local-endpoint metadata.
- NX Domain builtin (enabled with `[apps] enabled = ["nx-domain"]`):
  blocks configured domains and subdomains with NXDOMAIN and a synthesized
  SOA (upstream's serial/timers, TTL 60, owned by the blocked domain's
  parent), with the `source=nx-domain-app; domain=...` TXT report when
  enabled; `appPreference` is honored. The EDE option is omitted (the
  modelled app response has no EDNS options). Apps now receive the server
  domain at registry build (`DnsApp::set_server_domain`).
- NX Domain Override builtin (enabled with `[apps]
  enabled = ["nxdomain-override"]`): NXDOMAIN answers become NOERROR —
  NODATA with sections kept for non-A/AAAA qtypes, or appended with the
  mapped set's addresses at `defaultTtl` for A/AAAA (owner follows a CNAME
  target when present; authority/additional dropped, like upstream).
  Domain mapping walks the qname, `*.parent` entries and parents, then
  `*`; DO queries are never overridden.
- EDNS Client Cookies (RFC 7873/9018, opt-in) and EDNS Padding (RFC
  7830/8467). Cookies: `server.edns_cookies_enabled` (off by default, as
  upstream never sends them) issues RFC 9018 v1 server cookies
  (SipHash-2-4 over client cookie + version/reserved/timestamp + client
  IP; 1 h past / 5 min future acceptance, renewal after 30 min), answers
  normally with a fresh cookie for client-only or invalid cookies, and
  FORMERRs malformed lengths; `server.cookie_secret` (32 hex chars,
  redacted) optionally shares verification across nodes, otherwise a
  random per-process secret is used. Padding: responses on encrypted
  transports (DoT/DoH/DoQ) are zero-padded to 468-byte blocks
  (`server.edns_padding_block_size`) when the client sent the Padding
  option, never on UDP/plain TCP, never past the negotiated payload, and
  never on TSIG-signed responses.
- DNS Rebinding Protection builtin (enabled with
  `[apps] enabled = ["dns-rebinding-protection"]`): post-processor stripping
  private-network A/AAAA answers from non-authoritative responses, exempting
  configured private domains (default `home.arpa`, matched by parent walk)
  and `bypassNetworks` clients; empty configuration uses upstream's default
  private ranges. Blocked responses cannot be exempted (the modelled
  response has no blocked tag).
- Wild IP DNS app full port (`crates/tdns-app-wildip`, `WildIp.App`):
  sslip.io-style answers for IPs embedded in the subdomain — dotted or
  dashed decimal IPv4, compact 8-hex IPv4 labels, dashed IPv6 and compact
  32-hex IPv6 labels — with the optional per-record `allowedNetworks`
  restriction, NODATA for family mismatches and non-A/AAAA qtypes, and
  abstention for unparseable names. Four-group dashed labels read as IPv4
  (upstream's IPv6-first parse reads them as IPv6 groups). The
  `tdns-app-example` crate stays as the minimal ABI demo.
- Weighted Round Robin DNS app (builtin, enabled with
  `[apps] enabled = ["weighted-round-robin"]`): `WeightedRoundRobin.Address`
  answers A/AAAA and `WeightedRoundRobin.CNAME` answers CNAME from per-record
  JSON address/domain lists with upstream's weighted 1..100 selection
  (disabled or malformed entries are skipped). DNS apps may now register
  several APP class paths (`DnsApp::app_class_paths`), the dynamic loader
  only rejects same-name apps with overlapping class paths, and the apps API
  reports all class paths. At the zone apex CNAME is answered instead of
  upstream's ANAME, which this server does not implement.
- What Is My Dns and NO DATA DNS app ports: `crates/tdns-app-whatismydns`
  (`WhatIsMyDns.App`) answers A/AAAA/TXT at the APP owner (or wildcard) with
  the client's own address, and `crates/tdns-app-nodata` (`NoData.App`)
  answers blocked record types from the per-record `blockedTypes` list with
  an empty NOERROR. The pipeline now treats an explicit empty NOERROR APP
  answer as terminal in forwarder zones too (it is not forwarded upstream),
  while an abstention still falls through to the FWD upstreams.
- Auto PTR DNS app port (`crates/tdns-app-autoptr`, `AutoPtr.App`): an APP
  record in a reverse zone generates PTR answers for IPv4 (`in-addr.arpa`)
  and IPv6 (`ip6.arpa`) queries from the per-record JSON template
  (`prefix`/`suffix`/`ipSeparator`), so reverse names like
  `1.0.168.192.in-addr.arpa` answer `192-168-0-1.example.com` without
  per-address PTR records. Non-PTR queries return an explicit empty
  authoritative answer, which the pipeline now turns into NODATA with the
  zone SOA even below the APP owner (an abstention still yields NXDOMAIN
  there, as before). Invalid templates and unparseable reverse names fall
  through to normal zone behaviour.
- Technitium-compatible HTTP API subset in `crates/tdns-api/src/compat.rs`:
  `GET`/`POST` routes for `user/login`, `user/logout`,
  `user/session/get`, `dashboard/metrics/json|text`,
  `zones/list|create|delete|enable|disable|resync|export`,
  `zones/records/get|add|delete` and
  `apps/list|config/get|config/set|uninstall`, plus dual-mode
  `/api/cache/flush` and `/api/status`. Parameters are read from the query
  string or an `application/x-www-form-urlencoded` body (body values
  override query values); the token comes from `Authorization: Bearer` or
  the `token` parameter. Responses follow Technitium's HTTP 200 envelope
  (`response`/`server`/`status`, with flat session routes and raw-text
  metrics and zone export), errors use `status` `error`, `invalid-token` or
  `2fa-required` (form bodies over 8 MiB get HTTP 413), JSON names carry no
  trailing dot, and read-only cluster secondaries refuse compat mutations
  with the compat error envelope. Zone creation handles Primary, Secondary,
  Stub and Forwarder zones (literal IPs become reverse zones, subnets are
  rejected), records handle A/AAAA/NS/CNAME/PTR/MX/TXT/SRV and APP types
  with suffixed TTLs and overwrite. `/api/cache/flush` keeps native
  Bearer-only POST behaviour (compat GET/form/`token` requires Cache DELETE;
  native POST requires Cache MODIFY), and `/api/status` answers without a
  token with the public fields while a valid token gets the native summary.
  Partial subset of upstream's roughly 139 endpoints: DHCP, admin/user
  management (`createToken`, ...), DNSSEC management, zone
  options/import/clone/convert, other record types (CAA, DS, ...), TXT
  `characterStringsBase64`/`splitText`, the `ptr` parameter and IP-subnet
  reverse zones are not implemented (the dashboard/stats, settings,
  query-log and allow/block override compat routes are listed below).
- Technitium-compatible dashboard and management routes plus the rebuilt web
  console. New compat routes (Technitium envelope, token parameter or
  Bearer, RBAC sections, read-only secondary guard):
  `/api/dashboard/stats/get` (per-range counters, main chart series,
  response/query-type/protocol doughnut charts plus top clients/domains/
  blocked domains for `lastHour|lastDay|lastWeek|lastMonth|lastYear|custom`
  with `start`/`end`), `/api/dashboard/stats/getTop` (`TopClients`,
  `TopDomains`, `TopBlockedDomains`, `limit` clamped to 1..=1000,
  `onlyRateLimitedClients`), `/api/settings/get`, `/api/settings/set`
  (`enableBlocking` only), `/api/settings/temporaryDisableBlocking`
  (`minutes` 0..=525600), `/api/logs/query` (filters for client,
  protocol, response type, rcode, qname exact or `*` wildcard, qtype,
  qclass, time range; pagination like upstream), and
  `/api/allowed/add|delete` + `/api/blocked/add|delete` for suffix-matched
  manual overrides. The stats engine now keeps minute/hour/day/month
  history (persisted with `server.stats_file`), dropped and unique-client
  counters (`dropped_queries`/`total_clients` in `/api/dashboard/stats`,
  `/api/status`, `/metrics` and compat metrics), top-domain/top-client
  tracking and an in-memory ring of the last 1000 answered/dropped queries
  (newest first, not persisted). Manual allow/block overrides take
  precedence over loaded rules (block beats allow at the same suffix) and
  the temporary-disable deadline suppresses blocking until it expires. The
  embedded console is rebuilt as a tabbed SPA (Dashboard, Zones, Security,
  Server) whose Dashboard matches upstream's layout: range selector with
  custom datetime range, 11 stat tiles with percentages, main line chart
  and three doughnut charts drawn by a self-hosted inline canvas renderer
  with hover tooltips and legend toggles persisted in `localStorage`, zone
  stats, Top Clients / Top Domains / Top Blocked Domains tables with row
  menus, More top-stats modal, Query Logs modal, DNS Client modal and the
  Blocking dropdown including temporary disable. Gap: Top Clients
  reverse-DNS `domain` is only filled for loopback (`localhost`), query
  logs have empty `answer` text, and the other upstream tabs are not
  rebuilt as full pages.
- Windows service support (`tdns service ...`): `install` registers the
  binary with the Service Control Manager (elevated prompt required;
  `--config` is validated and stored as an absolute path, start type `auto`
  by default, `LocalSystem`), `uninstall` stops and removes it, `start`,
  `stop`, `restart` and `status` drive it through the SCM with a 45 s state
  wait, and `service run` is the internal SCM entry point. The service runs
  the same DNS server with the SCM stop/shutdown control cancelling the
  graceful-shutdown token (so persistence and task shutdown still run) and
  switches to the configuration directory so relative data paths resolve
  next to the config instead of `System32`. Non-Windows builds keep the
  subcommand but report that service management is Windows-only. The
  upstream WinForms tray companion is not ported yet.
- Stats and cache persistence across restarts. `server.stats_file` (or
  `TDNS_STATS_FILE`) stores the lifetime query counters, per-rcode, per-source
  and per-qtype breakdowns, the QPS ring, the dashboard interval history
  (`minute_stats`/`hour_stats`/`day_stats`/`month_stats`; absent fields
  default so older state files still load) and the uptime origin in a JSON
  file that is reloaded at startup, so dashboard stats, history charts,
  top lists and Prometheus counters continue instead of resetting.
  `cache.persist = true` (env
  `TDNS_CACHE_PERSIST`, optional `cache.persist_file`, default
  `data/cache.json`) snapshots unexpired cache entries and cache counters
  every 60 s and on clean shutdown, storing expiry deadlines as wall-clock
  Unix seconds; entries are restored at startup with deadlines clamped to the
  current `max_ttl` and serve-stale window and bounded by `max_entries`, while
  malformed, expired or corrupt snapshots are skipped with a warning instead
  of blocking startup. Both files are written atomically, capped in size, and
  off by default; the settings API reports `cache.persist` changes as
  requiring a restart.
- Outbound proxy for upstream recursion traffic: `recursion.proxy` with
  `enabled`, `url` (`http://`, `https://`, `socks5://` or `socks5h://`) and
  optional `username`/`password` (HTTP Basic, and SOCKS5 username/password
  auth). Plain TCP and DoT dials tunnel through HTTP `CONNECT` or SOCKS5
  (RFC 1928/1929) before the DNS framing starts, DoH applies the same proxy
  through the HTTP client, and the TCP retry after a truncated UDP answer is
  tunnelled too. A configured proxy is never bypassed: a handshake,
  authentication or refusal failure becomes an upstream error and fails over
  to the next endpoint. DoQ cannot be tunnelled, so a proxy combined with a
  `doq` endpoint is refused at startup rather than sent in the clear;
  credential material stays in the dedicated fields, so URLs with embedded
  `user:pass@` are rejected. Malformed proxy URLs fail at startup.
- DNS-over-QUIC (RFC 9250) upstreams for `recursion.upstream_endpoints`:
  `protocol = "doq"` (default port 853) dials QUIC with ALPN `doq`,
  verifies the peer against the endpoint's `host`/`sni` with the same
  webpki roots as DoT/DoH, and sends each query on its own bidirectional
  stream using the RFC's 2-byte length framing with the DNS message ID
  zeroed on the wire. A failing DoQ endpoint fails over to the next
  upstream and never downgrades to plaintext. The legacy flat `forwarders`
  list rejects `forwarder_protocol = "doq"` because it carries no
  per-endpoint TLS identity; configure DoQ through `upstream_endpoints`.
- DNSSEC manual pre-publish ZSK rollover (RFC 6781 §4.1.1.1):
  `POST /api/zones/{zone}/dnssec/rollover` publishes a fresh ZSK beside the
  active one, so the DNSKEY RRset carries both while the old key keeps
  signing and validators learn the new key before it is used.
  `.../rollover/switch` moves signing to the new key with both still
  published, `.../rollover/retire` drops the old key once its RRSIGs have
  expired, and `DELETE .../rollover` aborts before the switch. `GET
  .../rollover` reports the current phase. The phase is stored in the zone's
  key metadata, so it survives a restart and the zone keeps signing with the
  right key; every step re-signs the zone. Timer-driven automatic rollover is
  not implemented.
- DNSSEC signing algorithms ECDSAP384SHA384 (14) and RSASHA256 (8), alongside
  the existing Ed25519 (15) and ECDSAP256SHA256 (13). The algorithm is chosen
  with `algorithm` on `POST /api/zones/{zone}/dnssec/sign` (`ed25519`,
  `ecdsa-p256`, `ecdsa-p384`, `rsa-sha256`); RSA keys are 2048-bit. Keys are
  generated and persisted in the same PKCS#8 layout, so existing zones keep
  loading unchanged and a zone can be re-signed with a different algorithm.
- DHCPINFORM (RFC 2131 §4.3.5): clients that already own an address and
  only ask for configuration parameters get an ACK carrying the scope's
  options without an address assignment or a lease time, so static-IP hosts
  receive DNS, gateway, NTP and WINS settings without taking a lease.
- Extended DHCP options: broadcast address (28), NTP servers (42), WINS
  servers (44), NetBIOS node type (46), renewal/T1 (58), rebinding/T2 (59)
  and boot file (67). Broadcast is derived from the pool's network address
  and subnet mask when unset, T1/T2 default to 50 % and 87.5 % of the lease
  time, and all of them honour the client's parameter request list. A
  configured T1/T2 pair must satisfy `0 < T1 < T2 < lease time` and the
  NetBIOS node type must be 1, 2, 4 or 8; both are refused at startup
  otherwise.
- Runtime settings API: `POST /api/settings` accepts a settings patch (or a
  whole effective-settings document) and applies everything a running server
  can change — recursion mode/ACLs/forwarders, AXFR and dynamic-update ACLs,
  TSIG keys, cache bounds and block-list settings — atomically through the
  runtime overlay, so a rejected value changes nothing. Operations are gated
  on the Settings section with MODIFY. Fields that need a restart are named
  in `restartRequired` rather than silently ignored, and a redacted TSIG key
  sent back unchanged keeps its stored secret.
- Settings backup and restore: `GET /api/settings/backup` returns a
  downloadable `tdns-settings-backup-v1` document with secrets redacted, and
  `POST /api/settings/restore` validates it with the same checks the server
  runs at startup, applies the live sections immediately and reports which
  sections take effect on the next start. Redacted or blank secrets (TSIG
  keys, LDAP bind password, SSO client secret, cluster token) keep their
  current values, so restoring a backup cannot wipe credentials.
- Zone lifecycle operations: `POST /api/zones/{zone}/disable` and `.../enable`
  persist the zone's `disabled` flag and take it in or out of service
  immediately (a disabled zone also stays down across restarts), while
  `.../resync` wakes a secondary or stub zone's refresher for an immediate
  SOA check instead of waiting for its timer.
- `POST /api/zones/{zone}/clone` copies a zone to a new origin, re-rooting
  owner names and in-zone CNAME/NS/MX/SRV/PTR targets while leaving
  out-of-zone targets untouched; DNSSEC and APP records are deliberately not
  copied because they are origin specific.
- `POST /api/zones/{zone}/convert` changes a zone's kind. Converting to
  primary keeps the current records (a transferred secondary becomes an
  editable primary, and a recordless zone gets a fresh apex SOA/NS), while
  converting away from primary discards records only when `force: true` is
  set.
- DHCP classless static routes (option 121, RFC 3442): every scope accepts a
  `static_routes` list of `{ destination, subnet_mask, router }` entries, the
  mask must be a contiguous prefix (rejected at startup otherwise) and the
  option is emitted in OFFER/ACK replies, gated by the client's
  parameter-request list. DHCP option values longer than 255 bytes are now
  split into repeated option headers as RFC 3396 requires, which also fixes
  long domain-search lists (option 119). `GET /api/dhcp/scopes` reports the
  configured routes.
- Encrypted upstream forwarding: `recursion.forwarder_protocol` now accepts
  `tls` (DoT, RFC 7858) and `https` (DoH, RFC 8484, POST), and the new
  `recursion.upstream_endpoints` list gives every upstream its own protocol,
  hostname identity, pinned dial IP, port (default 53/853/443), DoH path
  (default `/dns-query`) and SNI override — the same model as upstream's
  `NameServerAddress` (`cloudflare-dns.com (1.1.1.1:853)`). Encrypted
  endpoints verify certificates against webpki roots and pinned IPs are
  never used as SNI; a TLS/HTTPS failure fails over to the next endpoint and
  never downgrades to plaintext. The legacy `httpsJson` spelling is coerced
  to plain HTTPS wire format, exactly like upstream. DoT and DoH are also
  available per target of a forwarder zone. `TDNS_UPSTREAM_ENDPOINTS`
  configures the list from one environment variable, and
  `GET /api/status` reports the effective endpoints.
- IXFR journal persistence: zone deltas are journaled under
  `<zones.dir>/ixfr/` and replayed after a restart, so IXFR clients keep
  receiving deltas instead of falling back to AXFR. The journal is bounded
  (64 sequences, 64 MiB, SOA-derived age), lineage-checked against the zone
  serial and the zone file's length/mtime, and cleared whenever a transfer,
  import or delete replaces the zone.
- EDNS EXPIRE (RFC 7314): authoritative SOA answers and AXFR/IXFR responses
  advertise the zone's remaining lifetime when the request carries the empty
  EXPIRE option, and a secondary sends it on probes/transfers and honours the
  primary's value as its authority deadline (upstream arithmetic, saturating
  deadline, runtime-only).

### Fixed

- Console fixes found in dashboard testing: disabled zones now appear in the
  Zones list (`ZoneStore::list_all`, used by compat `/api/zones/list`) so they
  can be re-enabled or deleted from the console; the status message now clears
  on sign-out, sign-in and tab change instead of showing stale text such as
  "Session expired" after login; built-in groups no longer show an empty
  action menu or a Delete Group entry; deleting a user refreshes the group
  membership display. Light/dark theme contrast fixes: buttons, alerts,
  table hover and rules, menus, tooltips and chart axes, labels and points
  now use theme tokens instead of fixed dark colors; stat tiles use opaque
  high-contrast colors in both themes; the theme toggle redraws chart
  legends and colors.
- `cargo deny check` passes again: the workspace crates are marked `publish = false`
  (inherited through `[workspace.package]`) and `allow-wildcard-paths = true` lets the
  internal path dependencies through the wildcard check, and RUSTSEC-2023-0071
  (`rsa` 0.9 via `openidconnect`, used only for public-key signature verification)
  is ignored with a documented rationale.
- Documentation accuracy: the architecture and compatibility notes now describe the
  persisted IXFR journal, the implemented NOTIFY/IXFR support, the custom-group CRUD
  (auth file v4) and the encrypted upstream transports instead of the older roadmap
  and gap text. The security policy now reflects the implemented DNSSEC validation,
  encrypted transports, TSIG, QPM rate limiting and known limitations.
- Release licensing cleanup: added a NOTICE file with upstream attribution and a
  trademark disclaimer, and aligned version references to 0.6.0.

## [0.5.0] - 2026-12-23

Clustering milestone completed - promotion/step-down, DNSSEC key transfer and push-based
sync - plus a hot-path performance pass on the UDP query path.

### Added

- Cluster promotion and step-down: `POST /api/cluster/promote` (final sync unless
  forced, catalog zone and members converted to primary zones, former primary asked
  to step down), `POST /api/cluster/stepDown`, `POST /api/cluster/updatePrimary`,
  `GET /api/cluster/status`, and `notify` accepting a new `primary_url`.
- Durable cluster state (`cluster.state_file`, default `data/cluster-state.json`)
  that records a promotion or step-down and overrides `[cluster] role` and
  `primary_url` at startup; the role is applied at runtime (read-only enforcement,
  sync supervisor) without a restart.
- Cluster snapshot v3 carries DNSSEC signing key material, so a promoted secondary
  can sign the zones it now serves.
- Debounced primary-side push: zone changes notify `cluster.secondary_urls`
  immediately instead of waiting for the next poll.
- New cluster settings `state_file`, `self_url` and `secondary_urls`.
- End-to-end performance comparison against Technitium DNS Server 15.6.2
  (dnsperf, identical zones and feature settings) recorded in
  `docs/PERFORMANCE.md`: comparable throughput, 6-10x lower average latency at
  equal offered load, and a lower idle memory footprint.

### Changed

- UDP hot path: allocation-free `Name` canonicalization (already-lowercase
  names are a cheap clone), allocation-free subdomain checks, no per-query
  parsing of the built-in zone names, no repeated canonicalization inside a
  zone lookup, delegation and APP-record walks skipped when a zone has none,
  and response materialization that moves the record sections instead of
  cloning them. Longest-suffix zone matching is O(labels) for large zone sets.
  Criterion hot-path benchmarks improved 2.6x (full packet path) to 165x
  (1000-zone lookup).
- UDP listener: datagrams are drained in batches per wakeup, a query that
  never waits is answered inline instead of allocating a task and paying a
  scheduler round trip (only genuinely pending work is spawned), sockets get
  larger datagram buffers (1 MiB receive, 256 KiB send) instead of the 64 KiB
  OS default, and a Windows connection-reset report no longer stalls a receive
  loop for 10 ms.
- QPM limiter: the state mutex is taken once per query instead of once per
  matching rule, and the wall clock is not read when the limiter is disabled.
- OpenID Connect SSO accepts ES256 (P-256) and ES384 (P-384) signed ID
  tokens in addition to RS256, matching the algorithms mainstream providers
  use by default. HMAC, RSA-PSS and EdDSA stay refused; ES512/P-521 is not
  supported by the verifier.

## [0.4.0] - 2026-12-23

Auth backends and cluster completeness: the remaining gaps listed in `docs/COMPATIBILITY.md`
(after 0.3.0) are closed - LDAP, SSO and TOTP authentication, cluster auth/user sync and runtime
application of synced settings.

### Added

- LDAP authentication (`[api.ldap]`): service-account bind, subtree user search
  with RFC 4515-escaped filters, UPN-or-DN user re-bind, group CNs from
  `memberOf` with a reverse `member`/`uniqueMember`/`memberUid` fallback,
  mapping of directory groups onto local groups, and first-login account
  provisioning with the upstream signup policy. Supports plain LDAP, StartTLS
  and LDAPS with certificate validation on by default, bounded timeouts and
  search limits, and no referral chasing. Covered by a BER-speaking mock
  LDAP server (plain and TLS).
- OpenID Connect single sign-on (`[api.sso]`): authorization code flow with
  PKCE (S256), state and nonce, RS256 ID tokens verified against the provider
  JWKS, discovery with a one hour cache, bounded single-use pending logins,
  group mapping, managed groups and the upstream signup policy. New public
  routes `GET /api/sso/status`, `/api/sso/login` and `/api/sso/callback`; the
  console receives the session token in the URL fragment and clears it.
- Two-factor authentication (TOTP, RFC 6238) for local and LDAP accounts:
  `GET /api/auth/2fa`, `POST /api/auth/2fa/{initialize,enable,disable}` and an
  administrator reset at `POST /api/users/{username}/2fa/disable`. Codes are
  single-use (replay of an accepted step is rejected); enrollment returns the
  secret, the `otpauth://` URI and a QR SVG. Changing a password requires the
  code when 2FA is enabled.
- Cluster snapshot v2: the API user table (hashes, groups, permissions, TOTP
  secrets) is now synced to secondaries, and the snapshot settings are
  applied to the running node - recursion mode/ACL, forwarder and ECS
  settings, AXFR/UPDATE ACLs, TSIG keys, cache behaviour and block-list
  settings - through a lock-free runtime overlay (`ServerControl::runtime`,
  `effective_config`, `apply_runtime_settings`). An empty user list is never
  applied, a table without an enabled administrator is refused, and the
  secondary keeps its API token and sessions. Recursor-owned fields
  (`root_hints`, `dnssec_validation`, `trust_anchors`, `qname_minimisation`)
  and moka cache capacity still need a restart.
- Web console: username field, automatic TOTP challenge, SSO sign-in button,
  SSO fragment handling and a Security panel to enroll or disable 2FA.
- Auth file format v3 (account type, SSO identity, TOTP state); v1 and v2
  files are migrated on load.

### Changed

- `POST /api/login` accepts an optional `username` and `totp`; a correct
  password on a 2FA account answers `401 {"totpRequired": true}`.
- `POST /api/auth/password` takes an optional `totp` and an optional
  `username` for administrative resets.
- `GET /api/settings` returns the effective runtime configuration and
  redacts secrets (TSIG secrets, LDAP bind password, SSO client secret,
  cluster API token) with `************`.
- The cluster configuration snapshot is version 2; a v1 snapshot is still
  accepted by secondaries (it just does not carry users or the UPDATE ACL).

### Security

- TOTP codes are single-use; SSO uses PKCE, state and nonce with a bounded
  single-use state store, and always redirects to a relative console URL so a
  poisoned `Host` header cannot leak the session token.
- One rustls crypto provider (aws-lc-rs) is installed per process: the
  dependency graph compiles both providers (ring comes in through the OIDC
  HTTP client) and rustls panics when it has to choose implicitly.
- A v2 cluster snapshot carries credential material and must only travel over
  authenticated, ideally TLS, cluster links.

## [0.3.0] - 2026-12-23

Catalog-zone clustering, dynamic app loading and DoH3: the remaining 0.2.0 parity gaps listed in `docs/COMPATIBILITY.md` are closed except auth backends (LDAP/SSO/TOTP), cluster auth/user sync and runtime application of synced settings.

### Added

- DNSSEC NSEC3 signing (RFC 5155) for primary zones: per-zone proof mode
  (NSEC by default or NSEC3) with parameters persisted in the DNSSEC key
  metadata (`<zones.dir>/dnssec/<zone>/meta.json`, not `tdns.toml`),
  Opt-Out support (off by default), signing caps (iterations at most 50,
  salt at most 32 bytes) and glue below delegations excluded from the chain.
  `POST
  /api/zones/{zone}/dnssec/sign` accepts `nx_proof`, `iterations`,
  `salt_length`, `salt` (hex) and `opt_out`; new `.../dnssec/nsec3` and
  `.../dnssec/nsec` endpoints convert the proof mode. `GET
  /api/zones/{zone}/dnssec` reports `signed-nsec3` plus the parameters.
- DNSSEC validation: full RFC 5155 section 8.3 closest-encloser proof for
  NSEC3 NXDOMAIN and section 8.7 wildcard NODATA; Opt-Out proofs never yield
  Secure/AD.
- DNS-over-HTTPS/3 serving (RFC 8484 over HTTP/3, RFC 9114) on
  `transports.doh3_listen` (default 443/udp), sharing the DoT/DoQ PEM
  certificate and the DoH request path (recursion ACL, QPM, global query
  bound), with bounds on connections, streams, headers and bodies. The h3
  stack is still pre-1.0 (documented risk).
- Catalog-zone clustering (RFC 9432): `[cluster] zone_sync` (`"snapshot"`
  default or `"catalog"`), `catalog_zone`, `catalog_include_all`,
  `primary_dns`, `secondary_dns`, `transfer_tsig_key` and
  `secondary_read_only`. The primary maintains the catalog as an ordinary
  primary zone; secondaries transfer it and reconcile member zones
  (provision, adopt legacy zones, honour coo, remove departed members,
  never remove on parse failure). Snapshot sync skips catalog-managed
  zones. Mutating API calls on a read-only secondary return 409.

## [0.2.0] - 2026-12-23

Technitium parity release: this closes most of the 0.1.0 roadmap against
upstream Technitium DNS Server 15.6.2. Remaining known gaps are tracked in
`docs/COMPATIBILITY.md` (DoH3 serving, NSEC3 signing, dynamic app loading,
catalog-zone clustering, LDAP/SSO).

### Added

- DNSSEC signing of primary zones: Ed25519/ECDSAP256 KSK+ZSK generated with
  aws-lc-rs, PKCS#8 keys stored under `zones.dir/dnssec/<zone>/`, RRSIG +
  NSEC overlay (never written into zone text), re-signing on every mutation
  and reload, `GET/POST /api/zones/{zone}/dnssec[/sign|/unsigned]`.
- DNSSEC validation in the iterative recursor: DS→DNSKEY→RRSIG chain per zone
  cut, NSEC/NSEC3 denial-of-existence proofs, KeyTrap-style caps (key-tag
  collisions, crypto failures, 100-query budget), built-in root anchors
  (20326/38696) plus custom `recursion.trust_anchors`, locally signed zones
  injected as anchors. AD is set only for fully validated answers; bogus
  answers fail with SERVFAIL; CD bypasses validation.
- Encrypted transports: DNS-over-TLS on `[transports] dot_listen` (default
  853/tcp, rustls, PEM certificate/key — upstream uses PKCS#12) and
  DNS-over-QUIC (853/udp, quinn, ALPN `doq`, RFC 9250 framing) sharing the
  TCP connection/QPM/AXFR machinery. `doh3_enabled` is accepted in config
  but not served yet.
- Secondary, stub and forwarder (conditional forwarding) zones with
  `<zone>.meta.json` sidecars; secondary refresh (IXFR-first, AXFR fallback,
  SOA refresh/retry/expire floored at 300s), stub iterative resolution from
  stub name servers, signed zones transfer DNSKEY/RRSIG/NSEC over AXFR and
  secondaries keep transferred signatures across restarts.
- NOTIFY: debounced sending after primary commits and secondary refreshes;
  receiving gated to secondaries' primaries/AXFR ACL with serial comparison
  and TSIG verification when present.
- IXFR serving from an in-memory diff-history ring (RFC 1995 framing);
  signed zones fall back to AXFR for IXFR.
- TSIG (RFC 8945, HMAC-SHA256 via hickory) for zone transfers and dynamic
  updates: `zones.tsig_keys` config, per-zone `xfr_tsig_keys` /
  `update_tsig_keys`, chained response signing, NOTAUTH on bad MAC.
- Dynamic updates (RFC 2136) for primary zones: full prerequisite matrix,
  add/delete RR/RRset/name, apex protections, deny-by-default ACL+TSIG
  authorization (`zones.allow_update_from`, per-zone meta ACL), single
  serial bump with NOTIFY and re-signing.
- Multi-user RBAC: users/groups, 11 permission sections × View/Modify/Delete,
  per-zone sub-item permissions, optional `username` on login (defaults to
  `admin`), AuthFile v1→v2 migration, `/api/users` CRUD, per-route API
  gating with 403s. Seeded groups match upstream names/grants.
- Cache serve-stale (RFC 8767 defaults: 259200s retention, answer TTL 30,
  reset TTL 30, 1800ms max wait) and prefetch (trigger 9s / eligibility 2s)
  with singleflight background refresh.
- Per-client-subnet QPM rate limiting (upstream table: v4 /32:600, /24:6000;
  v6 /128:600, /64:1200, /56:6000 per minute): UDP TC-slip/drop, TCP refuse,
  DoH HTTP 429, now also covering zone transfers; Prometheus counters.
- DHCPv4 server: scopes, DISCOVER→OFFER / REQUEST→ACK-NAK / RELEASE /
  DECLINE, reservations, exclusions, allow-only-reserved mode, lease
  persistence, DNS A/PTR publication (TTL 900), and
  `GET /api/dhcp/scopes`, `GET /api/dhcp/leases`,
  `POST /api/dhcp/leases/release`.
- EDNS Client Subnet (RFC 7871, off by default) with ECS-partitioned cache
  keys and response echo; QNAME minimisation (RFC 9156, on by default);
  0x20 name randomisation with strict-case response validation.
- Minimal clustering: primary/secondary roles, `GET /api/cluster/state`
  (ETag/304), `GET /api/cluster/transferConfig` snapshot sync of zones and
  settings to secondaries (auth and DHCP scopes intentionally excluded),
  poll/heartbeat loop and notify receiver.
- Plugin apps: `DnsApp` trait mirroring upstream hooks (request controller,
  authoritative handler, blocking handler, post-processor, query logger)
  with panic isolation; builtin `synthesizer`, `refuse-list` and
  `query-logger` apps; `[apps]` config; `GET /api/apps`. Dynamic assembly
  loading is reserved (no stable Rust ABI) — see COMPATIBILITY.

### Security

- Recursion still defaults to private networks; zone transfers remain
  ACL-gated and can additionally require TSIG. Dynamic updates deny by
  default. DNSSEC private keys are never returned by the API or written to
  zone files; `unsigned` deletes them irreversibly.
- Query paths are bounded by the new QPM limiter on UDP/TCP/DoT/DoQ/DoH and
  zone transfers.
- Cluster `api_token` and TSIG secrets live in the config file: restrict its
  permissions and prefer environment overrides (`TDNS_CLUSTER_API_TOKEN`).

[0.2.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.2.0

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

[Unreleased]: https://github.com/GABRYCA/DnsServerRust/compare/v0.6.4...HEAD
[0.6.4]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.6.4
[0.6.3]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.6.3
[0.6.2]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.6.2
[0.6.1]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.6.1
[0.6.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.6.0
[0.5.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.5.0
[0.4.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.4.0
[0.3.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.3.0
[0.1.0]: https://github.com/GABRYCA/DnsServerRust/releases/tag/v0.1.0
