# Tracking upstream Technitium DNS Server

TechnitiumDNSRust is an independent Rust implementation. It does not vendor or
merge the C# codebase, but we track the upstream project so that behaviour and
feature parity stay deliberate:

- Upstream repository: <https://github.com/TechnitiumSoftware/DnsServer>
- Reference checkout: `.upstream/DnsServer` (git-ignored, never committed)
- Lock file: `upstream.lock.json` (version, commit, sync time)
- Change report: `docs/upstream-changes.md` (generated)

## Commands

```sh
# Fetch upstream and update the lock file + change report (if changed)
cargo xtask upstream-sync

# Check whether upstream moved; exits 1 when an update is available
cargo xtask upstream-sync --check

# Show locked vs latest upstream version/commit
cargo xtask upstream-status
```

The commands shell out to `git` with argument arrays (never a shell). The
first sync performs a partial clone (`--filter=blob:none`) so later fetches are
cheap. The reference checkout is only used for reading C# source, zone files,
root hints and documentation while porting behaviour.

`upstream-sync` also refreshes the embedded root hints
(`crates/tdns-core/assets/root.hints`) from the upstream `named.root`, so root
server address changes arrive with the same automated PR.

## Automated PRs

`.github/workflows/upstream-sync.yml` runs weekly (and on demand). When
upstream changes it opens a pull request containing the updated
`upstream.lock.json` and `docs/upstream-changes.md`. A maintainer then:

1. Reads the generated commit list and changed-file summary.
2. Checks `docs/COMPATIBILITY.md` for affected feature areas.
3. Ports meaningful behaviour changes (with tests) or records a deliberate
   decision not to.
4. Merges the PR and updates `CHANGELOG.md` when the change is user-visible.

## Why not merge upstream directly?

The upstream tree is C#/.NET and GPL-3.0. This project is an independent Rust
implementation with a different architecture; merging would make the tree
unbuildable. Tracking commits plus a parity matrix gives the benefit of
"staying current" without the merge cost.
