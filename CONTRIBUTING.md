# Contributing

Thanks for helping. This is a Rust rewrite of Technitium DNS Server; correctness and protocol
behaviour matter more than raw feature count.

## Before you start

- Rust 1.88+ (see `rust-toolchain.toml`). The workspace uses edition 2024.
- Open an issue (or comment on an existing one) before large changes or new features.
- Security issues go through [SECURITY.md](SECURITY.md), never public issues.

## Style

- `cargo fmt` is mandatory; CI will check formatting.
- `cargo clippy --workspace --all-targets -- -D warnings` must be clean.
- Prefer small, focused functions and modules; document public items.
- Errors use the shared `thiserror` types (`tdns_core::Error`, `tdns_proto::ProtoError`); avoid
  `unwrap`/`expect` outside tests and clearly infallible cases.
- DNS parsing must go through `tdns-proto`/hickory-proto; do not hand-roll wire parsing on untrusted
  bytes.

## Tests

- Add unit tests next to the code for new behaviour.
- End-to-end behaviour (transports, pipeline, ACLs) belongs in `crates/tdns-core/tests/server.rs` or a
  new integration test file.
- Before pushing:

  ```sh
  cargo test --workspace
  cargo clippy --workspace --all-targets -- -D warnings
  cargo fmt --all -- --check
  ```

## Commits and pull requests

- Use conventional commit subjects: `feat:`, `fix:`, `docs:`, `refactor:`, `perf:`, `test:`,
  `chore:`, `build:`. Keep one logical change per commit.
- Describe what changed and why; reference the issue.
- Keep PRs reviewable; split unrelated changes.

## Changelog

The changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Every user-visible
change needs an entry under `Unreleased` in CHANGELOG.md: `Added`, `Changed`, `Deprecated`, `Removed`,
`Fixed`, `Security`. Do not edit released sections.

## Upstream reference

- The original C# source lives in `.upstream/reference` (or `.upstream/DnsServer`), checked out locally
  and **never committed** (git-ignored, read-only).
- Use it to understand behaviour, not to copy code: this rewrite is original Rust, and the project is
  GPL-3.0 like upstream, but a clean-room-ish reimplementation with clear provenance is the goal.
- When behaviour intentionally differs from upstream 15.6.2, document it in docs/COMPATIBILITY.md.
- Upstream version tracking goes through `cargo xtask upstream-sync` (see docs/UPSTREAM_SYNC.md).

## Do not commit

- Secrets or credentials: `data/`, `tdns.toml`, `auth.json`, keys, certificates.
- Build artifacts (`target/`), the upstream checkout (`.upstream/`), logs.

## AI-assisted contributions

AI-assisted work is welcome, but the human submitting it owns it: review the code, run the tests,
and make sure you can explain every change. Subagents or assistants must not be the sole reviewer of
their own output.

## License

By contributing you agree that your changes are licensed under GPL-3.0-or-later, the license of the
project (see LICENSE).
