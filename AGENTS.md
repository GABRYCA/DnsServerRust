# AGENTS.md

Rust rewrite of Technitium DNS Server (target parity with upstream **15.6.2**). GPL-3.0-or-later, edition 2024, MSRV 1.88. `rust-toolchain.toml` pins stable; CI separately checks 1.88.

## Commands

A C toolchain and CMake are required (`aws-lc-rs`). Build the server with `cargo build --release -p tdns` (binary: `tdns`).

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
cargo deny check          # deny.toml; CI runs this
cargo bench -p tdns-core --no-run
```

Single test: `cargo test -p tdns-core --test server <name>` (integration suites: `tdns-core/tests/{server,apps,persistence}.rs`, `tdns-api/tests/*.rs`, `tdns/tests/cli.rs`).

Plugin tests in `crates/tdns-core/tests/apps.rs` silently skip unless the cdylib is built for the current target dir. Run `cargo build -p tdns-app-example && cargo test -p tdns-core` (same for `tdns-app-autoptr`, `tdns-app-wildip`).

Workspace commands via `xtask` (alias in `.cargo/config.toml`):

```sh
cargo xtask upstream-sync        # fetch C# reference, update upstream.lock.json, docs/upstream-changes.md, root hints
cargo xtask upstream-sync --check  # exits 1 if upstream moved
cargo xtask upstream-status
```

## Layout

- `crates/tdns-proto`: thin helpers over `hickory-proto` (request/response views, EDNS, truncation, TTL ageing).
- `crates/tdns-core`: all engine logic — config, zones, cache, blocklist, forwarder, recursor, DNSSEC, DHCP, clustering, XFR/TSIG, auth/RBAC, apps, stats, `pipeline`, `server`, `control::ServerControl`.
- `crates/tdns-api`: axum JSON API, DoH/DoH3, `/metrics`, embedded console; `compat.rs` hosts Technitium-compatible legacy routes.
- `crates/tdns`: CLI `tdns` (`serve`, `check-config`, `config-init`, `version`, `healthcheck`, Windows `service`).
- `crates/tdns-app-abi`: dependency-free `no_std` C ABI for cdylib DNS plugins; `tdns-app-*` crates are example/builtin plugins. ABI rules (no cross-freeing, no retained pointers except host API table, plugins never unloaded, host re-validates every plugin reply) are contractual — see its README.
- `xtask`: upstream sync automation. `docs/`: architecture, API, compatibility matrix, operations, upstream sync.

## Non-obvious rules

- All DNS wire parsing of untrusted bytes goes through `hickory-proto` / `tdns-proto`; never hand-roll it. Use shared `thiserror` errors; avoid `unwrap`/`expect` outside tests.
- Every transport (UDP/TCP/DoT/DoQ/DoH/DoH3) must enter `ServerControl::resolve` so policy/cache/backpressure stay shared. New pipeline stages go in `pipeline::resolve_after_builtin` plus a `QuerySource` variant. Zone/blocklist snapshots are `ArcSwap`; keep the query path non-blocking.
- The dependency graph pulls in two rustls crypto providers; call `tdns_core::util::install_crypto_provider()` before any TLS initialization (the CLI already does).
- Config: TOML with precedence defaults < file < `TDNS_*` env, unknown keys rejected. `TDNS_CONFIG` selects the file; `TDNS_ADMIN_PASSWORD` seeds the admin password (hash persisted to `api.auth_file`). Do not commit runtime state: `data/`, `tdns.toml`, `auth.json`, keys/certs, or `.upstream/` (also never edit the C# reference checkout, read-only).
- Root `build.ps1` is intentionally gitignored and machine-specific; don't commit or depend on it.
- User-visible changes need an `Unreleased` entry in `CHANGELOG.md` (Keep a Changelog). Intentional divergence from upstream goes in `docs/COMPATIBILITY.md`; new/changed HTTP routes in `docs/API.md`. Docs prose can lag the code (e.g. parts of `docs/ARCHITECTURE.md`), so verify behavior against source and `docs/COMPATIBILITY.md`.
- Conventional commits (`feat:`, `fix:`, `docs:`, ...).

See `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, and `docs/UPSTREAM_SYNC.md` for details.
