//! Development automation for TechnitiumDNSRust.
//!
//! Commands:
//!
//! - `cargo xtask upstream-sync [--check]` - update the local upstream checkout,
//!   compare it with `upstream.lock.json`, and regenerate `docs/upstream-changes.md`.
//! - `cargo xtask upstream-status` - show the locked upstream revision next to the
//!   latest one available in the local checkout.
//! - `cargo xtask --help` - print usage.
//!
//! Exit codes: `0` on success (or when `--check` finds no update), `1` when
//! `--check` finds an update, `2` on errors.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Official upstream repository (C# Technitium DNS Server).
const UPSTREAM_URL: &str = "https://github.com/TechnitiumSoftware/DnsServer";
/// Upstream checkout, relative to the workspace root.
const UPSTREAM_DIR: &str = ".upstream/DnsServer";
/// Lock file, relative to the workspace root.
const LOCK_FILE: &str = "upstream.lock.json";
const ROOT_HINTS_FILE: &str = "crates/tdns-core/assets/root.hints";
/// Generated report, relative to the workspace root.
const REPORT_FILE: &str = "docs/upstream-changes.md";
/// Parity matrix referenced by the generated report.
const COMPATIBILITY_FILE: &str = "docs/COMPATIBILITY.md";
/// Maximum number of `git log` lines kept in the report.
const MAX_LOG_LINES: usize = 200;

const EXIT_UPDATE_AVAILABLE: i32 = 1;
const EXIT_ERROR: i32 = 2;

/// Tracked upstream revision, stored in `upstream.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UpstreamLock {
    repository: String,
    commit: String,
    version: String,
    synced_at: String,
}

/// Aggregated `git diff --stat` numbers for one top-level area.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct AreaSummary {
    files: usize,
    changed_lines: u64,
    binary_files: usize,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            EXIT_ERROR
        }
    };
    std::process::exit(code);
}

fn run(raw_args: &[String]) -> Result<i32> {
    let root = workspace_root()?;
    let args: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => {
            print_usage();
            Ok(0)
        }
        ["--help"] | ["-h"] | ["help"] => {
            print_usage();
            Ok(0)
        }
        ["upstream-sync"] => upstream_sync(&root, false),
        ["upstream-sync", "--check"] => upstream_sync(&root, true),
        ["upstream-status"] => upstream_status(&root),
        other => bail!("unknown command: `{}`\n\n{}", other.join(" "), usage()),
    }
}

fn usage() -> String {
    format!(
        "Usage: cargo xtask <command>

Commands:
  upstream-sync [--check]  Update {UPSTREAM_DIR} and sync {LOCK_FILE} + {REPORT_FILE}
                           + the embedded root hints.
                           With --check, only report whether an update is available.
  upstream-status          Compare the locked upstream revision with the local checkout.
  --help, -h, help          Print this message.

Exit codes: 0 success (or no update with --check), 1 update available with --check, 2 error."
    )
}

fn print_usage() {
    println!("{}", usage());
}

/// Workspace root derived from this crate's manifest directory (`xtask/..`).
fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .with_context(|| format!("`{}` has no parent directory", manifest_dir.display()))
}

fn upstream_dir(root: &Path) -> PathBuf {
    root.join(UPSTREAM_DIR)
}

// ---------------------------------------------------------------------------
// upstream-sync
// ---------------------------------------------------------------------------

fn upstream_sync(root: &Path, check: bool) -> Result<i32> {
    let dir = upstream_dir(root);
    ensure_checkout(root, &dir, !check)?;

    let branch = detect_default_branch(&dir)?;
    let latest = latest_commit(&dir, &branch)?;
    let version = upstream_version_at(&dir, &latest)?;

    let lock_path = root.join(LOCK_FILE);
    let previous = read_lock(&lock_path)?;

    match &previous {
        Some(lock) => println!(
            "Locked:  {} @ {} (synced {})",
            lock.version,
            short_commit(&lock.commit),
            lock.synced_at
        ),
        None => println!("Locked:  none (no `{LOCK_FILE}`)"),
    }
    println!(
        "Latest:  {version} @ {} (origin/{branch})",
        short_commit(&latest)
    );

    if previous
        .as_ref()
        .is_some_and(|lock| is_current(lock, &latest, &version))
    {
        println!("Status:  up to date");
        return Ok(0);
    }

    println!("Status:  update available");
    if check {
        return Ok(EXIT_UPDATE_AVAILABLE);
    }

    let previous_commit = previous.as_ref().map(|lock| lock.commit.as_str());
    let (commits, total_commits) = git_log(&dir, previous_commit, &latest)?;
    let areas = match previous_commit {
        Some(previous_commit) => parse_diff_stat(&git_diff_stat(&dir, previous_commit, &latest)?),
        // No baseline: a diff against the empty tree would fetch every blob of
        // the filtered clone, so the initial report only lists commits.
        None => BTreeMap::new(),
    };

    let new_lock = UpstreamLock {
        repository: UPSTREAM_URL.to_string(),
        commit: latest.clone(),
        version,
        synced_at: utc_now_rfc3339(),
    };
    let report = render_report(
        &previous,
        &new_lock,
        &branch,
        &commits,
        total_commits,
        &areas,
    );

    let report_path = root.join(REPORT_FILE);
    write_text(&report_path, &report)?;
    write_text(
        &lock_path,
        &format!("{}\n", serde_json::to_string_pretty(&new_lock)?),
    )?;

    // Keep the embedded root hints in step with upstream. Read from the commit
    // (not the working tree, which stays on the old revision after fetch).
    match git_stdout(
        &dir,
        ["show", &format!("{latest}:DnsServerCore/named.root")],
    ) {
        Ok(hints) => {
            let hints_path = root.join(ROOT_HINTS_FILE);
            let current = fs::read_to_string(&hints_path).unwrap_or_default();
            if current != hints {
                write_text(&hints_path, &hints)?;
                println!("Wrote `{}`", hints_path.display());
            }
        }
        Err(error) => eprintln!("warning: could not refresh root hints: {error}"),
    }

    println!("Wrote `{}`", lock_path.display());
    println!("Wrote `{}`", report_path.display());
    Ok(0)
}

/// Makes sure `.upstream/DnsServer` is a standalone clone, then refreshes it.
fn ensure_checkout(root: &Path, dir: &Path, verbose: bool) -> Result<()> {
    if dir.join(".git").exists() {
        ensure_standalone_checkout(dir)?;
        if verbose {
            println!("Fetching origin in `{}`", dir.display());
        }
        git_stdout(dir, ["fetch", "origin"])
            .with_context(|| format!("failed to fetch origin in `{}`", dir.display()))?;
        return Ok(());
    }

    if dir.exists() {
        let mut entries =
            fs::read_dir(dir).with_context(|| format!("failed to read `{}`", dir.display()))?;
        if entries.next().is_some() {
            bail!(
                "`{}` exists but is not a git checkout; remove it and retry",
                dir.display()
            );
        }
    }

    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }

    if verbose {
        println!("Cloning {UPSTREAM_URL} into `{}`", dir.display());
    }
    let output = git(
        root,
        [
            OsStr::new("clone"),
            OsStr::new("--filter=blob:none"),
            OsStr::new(UPSTREAM_URL),
            dir.as_os_str(),
        ],
    )?;
    if !output.status.success() {
        bail!(
            "`git clone --filter=blob:none {UPSTREAM_URL}` failed:\n{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Refuses to operate when `dir` is not its own repository: git would otherwise
/// walk up into the workspace checkout and fetch into it.
fn ensure_standalone_checkout(dir: &Path) -> Result<()> {
    let toplevel = git_stdout(dir, ["rev-parse", "--show-toplevel"])
        .with_context(|| format!("`{}` is not a usable git checkout", dir.display()))?;
    let toplevel = fs::canonicalize(toplevel.trim())
        .with_context(|| format!("failed to resolve `{}`", toplevel.trim()))?;
    let expected =
        fs::canonicalize(dir).with_context(|| format!("failed to resolve `{}`", dir.display()))?;
    if toplevel != expected {
        bail!(
            "`{}` is not a standalone git clone (it belongs to the work tree `{}`); \
             remove it and run `cargo xtask upstream-sync` again",
            dir.display(),
            toplevel.display()
        );
    }
    Ok(())
}

/// Detects the default branch of `origin` from the remote itself (never assumes
/// `master`).
fn detect_default_branch(dir: &Path) -> Result<String> {
    let output = git_stdout(dir, ["ls-remote", "--symref", "origin", "HEAD"])
        .context("failed to query the upstream default branch")?;
    output
        .lines()
        .find_map(|line| {
            let reference = line.strip_prefix("ref: ")?;
            let name = reference.split_whitespace().next()?;
            name.strip_prefix("refs/heads/").map(str::to_string)
        })
        .with_context(|| {
            format!(
                "could not detect the default branch from `git ls-remote --symref origin HEAD` \
                 ({UPSTREAM_URL})"
            )
        })
}

fn latest_commit(dir: &Path, branch: &str) -> Result<String> {
    let reference = format!("refs/remotes/origin/{branch}");
    let revision = format!("{reference}^{{commit}}");
    let output = git_stdout(dir, ["rev-parse", "--verify", &revision]).with_context(|| {
        format!("failed to resolve `{reference}`; did `git fetch origin` succeed?")
    })?;
    Ok(output.trim().to_string())
}

/// Reads the `<Version>` element at `commit`, falling back from DnsServerApp to
/// DnsServerCore.
fn upstream_version_at(dir: &Path, commit: &str) -> Result<String> {
    let mut problems = Vec::new();
    for path in [
        "DnsServerApp/DnsServerApp.csproj",
        "DnsServerCore/DnsServerCore.csproj",
    ] {
        let spec = format!("{commit}:{path}");
        let output = git(dir, ["show", &spec])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            problems.push(format!("{path}: {}", stderr.trim().replace('\n', " ")));
            continue;
        }
        let contents = String::from_utf8_lossy(&output.stdout);
        match parse_csproj_version(&contents) {
            Ok(Some(version)) => return Ok(version),
            Ok(None) => problems.push(format!("{path}: no <Version> element")),
            Err(error) => problems.push(format!("{path}: {error:#}")),
        }
    }
    bail!(
        "could not read the upstream version at {}: {}",
        short_commit(commit),
        problems.join("; ")
    )
}

fn read_lock(path: &Path) -> Result<Option<UpstreamLock>> {
    match fs::read_to_string(path) {
        Ok(contents) => parse_lock(&contents)
            .with_context(|| format!("failed to parse `{}`", path.display()))
            .map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read `{}`", path.display())),
    }
}

/// Parses lock JSON, ignoring a UTF-8 BOM that some Windows editors prepend.
fn parse_lock(contents: &str) -> Result<UpstreamLock> {
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    Ok(serde_json::from_str(contents)?)
}

fn is_current(lock: &UpstreamLock, commit: &str, version: &str) -> bool {
    lock.commit == commit && lock.version == version
}

fn write_text(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }
    fs::write(path, contents).with_context(|| format!("failed to write `{}`", path.display()))
}

// ---------------------------------------------------------------------------
// upstream-status
// ---------------------------------------------------------------------------

fn upstream_status(root: &Path) -> Result<i32> {
    let dir = upstream_dir(root);
    if !dir.join(".git").exists() {
        bail!(
            "no upstream checkout at `{}`; run `cargo xtask upstream-sync` first",
            dir.display()
        );
    }
    ensure_standalone_checkout(&dir)?;

    let branch = local_default_branch(&dir)?;
    let latest = latest_commit(&dir, &branch)?;
    let lock = read_lock(&root.join(LOCK_FILE))?;

    println!("Checkout: {}", dir.display());
    match &lock {
        Some(lock) => println!(
            "Locked:   {} @ {} (synced {})",
            lock.version,
            short_commit(&lock.commit),
            lock.synced_at
        ),
        None => println!("Locked:   none (no `{LOCK_FILE}`)"),
    }
    match upstream_version_at(&dir, &latest) {
        Ok(version) => println!(
            "Latest:   {version} @ {} (origin/{branch})",
            short_commit(&latest)
        ),
        Err(_) => println!(
            "Latest:   ? @ {} (origin/{branch}; version not available locally)",
            short_commit(&latest)
        ),
    }

    let up_to_date = lock.as_ref().is_some_and(|lock| lock.commit == latest);
    println!(
        "Status:   {}",
        if up_to_date {
            "up to date"
        } else {
            "update available (run `cargo xtask upstream-sync`)"
        }
    );
    Ok(0)
}

/// Default branch of the existing clone without touching the network.
fn local_default_branch(dir: &Path) -> Result<String> {
    let output = git_stdout(dir, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
        .context("cannot determine the default branch from the local checkout; run `cargo xtask upstream-sync`")?;
    let name = output.trim();
    Ok(name.strip_prefix("origin/").unwrap_or(name).to_string())
}

// ---------------------------------------------------------------------------
// git helpers
// ---------------------------------------------------------------------------

/// Runs `git` with an argument array (never through a shell) in `dir`.
fn git<I, S>(dir: &Path, args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args: Vec<OsString> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    Command::new("git")
        .args(args.iter())
        .current_dir(dir)
        .output()
        .with_context(|| {
            format!(
                "failed to run `git {}` in `{}` (is git installed?)",
                display_args(&args),
                dir.display()
            )
        })
}

/// Like [`git`], but fails on a non-zero exit status and returns stdout.
fn git_stdout<I, S>(dir: &Path, args: I) -> Result<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args: Vec<OsString> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    let output = git(dir, args.iter())?;
    if !output.status.success() {
        bail!(
            "`git {}` failed in `{}`:\n{}",
            display_args(&args),
            dir.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn display_args(args: &[OsString]) -> String {
    args.iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Report data
// ---------------------------------------------------------------------------

/// Returns `(commit lines, total commits)` for `previous..latest` (or the whole
/// history of `latest` when there is no previous lock), capped at
/// [`MAX_LOG_LINES`].
fn git_log(dir: &Path, previous: Option<&str>, latest: &str) -> Result<(Vec<String>, usize)> {
    let range = match previous {
        Some(previous) => format!("{previous}..{latest}"),
        None => latest.to_string(),
    };
    let total = git_stdout(dir, ["rev-list", "--count", &range])?
        .trim()
        .parse::<usize>()
        .with_context(|| format!("unexpected output from `git rev-list --count {range}`"))?;
    let limit = format!("--max-count={MAX_LOG_LINES}");
    let log = git_stdout(dir, ["log", "--oneline", &limit, &range])?;
    Ok((log.lines().map(str::to_string).collect(), total))
}

fn git_diff_stat(dir: &Path, previous: &str, latest: &str) -> Result<String> {
    git_stdout(
        dir,
        [
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-renames",
            "--no-color",
            "--stat=500",
            previous,
            latest,
        ],
    )
}

/// Groups the per-file lines of `git diff --stat` by top-level directory.
fn parse_diff_stat(stat: &str) -> BTreeMap<String, AreaSummary> {
    let mut areas: BTreeMap<String, AreaSummary> = BTreeMap::new();
    for line in stat.lines() {
        let Some((path, details)) = line.split_once(" | ") else {
            continue;
        };
        let path = path.trim();
        if path.is_empty() {
            continue;
        }
        let area = match path.split_once('/') {
            Some((area, _)) => area.to_string(),
            None => "(root)".to_string(),
        };
        let summary = areas.entry(area).or_default();
        summary.files += 1;
        let details = details.trim();
        if details.starts_with("Bin") {
            summary.binary_files += 1;
        } else if let Some(changed) = details
            .split_whitespace()
            .next()
            .and_then(|changed| changed.parse::<u64>().ok())
        {
            summary.changed_lines += changed;
        }
    }
    areas
}

fn render_report(
    previous: &Option<UpstreamLock>,
    latest: &UpstreamLock,
    branch: &str,
    commits: &[String],
    total_commits: usize,
    areas: &BTreeMap<String, AreaSummary>,
) -> String {
    let mut out = String::new();
    out.push_str("# Upstream changes\n\n");
    out.push_str(&format!(
        "Generated by `cargo xtask upstream-sync` at `{}`.\n\n",
        latest.synced_at
    ));
    out.push_str(&format!("- Repository: <{}>\n", latest.repository));
    out.push_str(&format!("- Default branch: `origin/{branch}`\n\n"));

    out.push_str("## Revision\n\n");
    out.push_str("| | Version | Commit |\n| --- | --- | --- |\n");
    match previous {
        Some(previous) => {
            out.push_str(&format!(
                "| Before | `{}` | `{}` |\n",
                previous.version,
                short_commit(&previous.commit)
            ));
            out.push_str(&format!(
                "| After | `{}` | `{}` |\n\n",
                latest.version,
                short_commit(&latest.commit)
            ));
            out.push_str(&format!(
                "Full range: `git log --oneline {}..{}` (run it in `{}`).\n\n",
                previous.commit, latest.commit, UPSTREAM_DIR
            ));
        }
        None => {
            out.push_str("| Before | _(none)_ | _(initial sync)_ |\n");
            out.push_str(&format!(
                "| After | `{}` | `{}` |\n\n",
                latest.version,
                short_commit(&latest.commit)
            ));
            out.push_str(&format!(
                "Initial lock: there is no previous revision to diff against. \
                 Full history: `git log --oneline {}`.\n\n",
                latest.commit
            ));
        }
    }

    out.push_str("## Commits\n\n");
    if commits.is_empty() {
        out.push_str("_No commits._\n\n");
    } else {
        out.push_str("```text\n");
        for commit in commits {
            out.push_str(commit);
            out.push('\n');
        }
        out.push_str("```\n\n");
        if total_commits > commits.len() {
            out.push_str(&format!(
                "Showing {} of {} commits.\n\n",
                commits.len(),
                total_commits
            ));
        }
    }

    out.push_str("## Changed files by area\n\n");
    if areas.is_empty() {
        out.push_str("_No file changes to summarize._\n\n");
    } else {
        out.push_str("| Area | Files | Changed lines | Binary files |\n");
        out.push_str("| --- | ---: | ---: | ---: |\n");
        let mut files: usize = 0;
        let mut changed_lines: u64 = 0;
        let mut binary_files: usize = 0;
        for (area, summary) in areas {
            out.push_str(&format!(
                "| `{area}` | {} | {} | {} |\n",
                summary.files, summary.changed_lines, summary.binary_files
            ));
            files += summary.files;
            changed_lines += summary.changed_lines;
            binary_files += summary.binary_files;
        }
        out.push_str(&format!(
            "| **Total** | {files} | {changed_lines} | {binary_files} |\n\n"
        ));
    }

    out.push_str("## Parity review checklist\n\n");
    out.push_str(
        "- [ ] Read the upstream `CHANGELOG.md` entries covered above and list user-visible behavior changes.\n",
    );
    out.push_str(&format!(
        "- [ ] Update `{COMPATIBILITY_FILE}` for every affected area (status, notes, tests).\n"
    ));
    out.push_str(
        "- [ ] Check protocol, API and config changes (`APIDOCS.md`, `EnvironmentVariables.md`, zone file layout, HTTP API) and mirror them in the Rust crates and docs.\n",
    );
    out.push_str("- [ ] Re-run `cargo test --workspace` and the upstream interop tests.\n");
    if !areas.is_empty() {
        out.push_str("\nPer area:\n\n");
        for (area, summary) in areas {
            out.push_str(&format!(
                "- [ ] `{area}` - files: {}, changed lines: {}, binary files: {}: review against `{COMPATIBILITY_FILE}`.\n",
                summary.files, summary.changed_lines, summary.binary_files
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Parsing and formatting helpers
// ---------------------------------------------------------------------------

/// Extracts `<Version>` from a csproj file.
///
/// Returns `Ok(None)` when the project has no `<Version>` element, and an error
/// when the element exists but is malformed.
fn parse_csproj_version(contents: &str) -> Result<Option<String>> {
    let Some(start) = contents.find("<Version>") else {
        return Ok(None);
    };
    let rest = &contents[start + "<Version>".len()..];
    let Some(end) = rest.find("</Version>") else {
        bail!("malformed csproj: `<Version>` has no closing `</Version>`");
    };
    let version = rest[..end].trim();
    if version.is_empty() {
        bail!("malformed csproj: `<Version>` is empty");
    }
    if !version.starts_with(|c: char| c.is_ascii_digit())
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        bail!("malformed csproj: invalid version `{version}`");
    }
    Ok(Some(version.to_string()))
}

fn short_commit(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

fn utc_now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_utc(seconds)
}

/// Formats seconds since the Unix epoch as `YYYY-MM-DDThh:mm:ssZ`.
fn format_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

/// Converts days since 1970-01-01 to `(year, month, day)`.
///
/// Algorithm from Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (year + i64::from(month <= 2), month as u32, day as u32)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_lock() -> UpstreamLock {
        UpstreamLock {
            repository: UPSTREAM_URL.to_string(),
            commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
            version: "15.6.2".to_string(),
            synced_at: "2026-12-22T12:00:00Z".to_string(),
        }
    }

    #[test]
    fn parses_version_from_csproj_with_crlf() {
        let csproj = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
                      <Project Sdk=\"Microsoft.NET.Sdk\">\r\n\
                      \t<PropertyGroup>\r\n\
                      \t\t<TargetFramework>net8.0</TargetFramework>\r\n\
                      \t\t<Version> 15.6.2 </Version>\r\n\
                      \t</PropertyGroup>\r\n\
                      </Project>\r\n";
        assert_eq!(
            parse_csproj_version(csproj).unwrap().as_deref(),
            Some("15.6.2")
        );
    }

    #[test]
    fn missing_version_element_is_none() {
        let csproj = "<Project>\n  <PropertyGroup>\n    \
                      <VersionPrefix>1.2.3</VersionPrefix>\n  \
                      </PropertyGroup>\n</Project>\n";
        assert_eq!(parse_csproj_version(csproj).unwrap(), None);
    }

    #[test]
    fn malformed_version_element_is_an_error() {
        for csproj in [
            "<Version>15.6.2",
            "<Version></Version>",
            "<Version>not a version</Version>",
            "<Version>v15.6.2</Version>",
        ] {
            assert!(
                parse_csproj_version(csproj).is_err(),
                "`{csproj}` should be rejected"
            );
        }
    }

    #[test]
    fn lock_roundtrips_through_json() {
        let lock = sample_lock();
        let json = serde_json::to_string_pretty(&lock).unwrap();
        for field in ["repository", "commit", "version", "synced_at"] {
            assert!(json.contains(field), "`{field}` missing from {json}");
        }
        let parsed: UpstreamLock = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, lock);
    }

    #[test]
    fn parses_lock_with_bom_and_crlf() {
        let json = format!(
            "\u{feff}{}\r\n",
            serde_json::to_string_pretty(&sample_lock()).unwrap()
        );
        assert_eq!(parse_lock(&json).unwrap(), sample_lock());
    }

    #[test]
    fn rejects_invalid_lock_json() {
        assert!(parse_lock("not json").is_err());
        assert!(parse_lock(r#"{"repository": "x"}"#).is_err());
    }

    #[test]
    fn compares_lock_commit_and_version() {
        let lock = sample_lock();
        assert!(is_current(&lock, &lock.commit, &lock.version));
        assert!(!is_current(&lock, "ffffffff", &lock.version));
        assert!(!is_current(&lock, &lock.commit, "0.0.1"));
    }

    #[test]
    fn groups_diff_stat_by_top_level_area() {
        let stat = r" DnsServerCore/Dns/DnsServer.cs | 10 +++++-----
 DnsServerCore/www/js/main.js | 4 ++--
 DnsServerApp/Program.cs | 2 +-
 README.md | 1 +
 DnsServerCore/logo.png | Bin 0 -> 1234 bytes
 5 files changed, 12 insertions(+), 5 deletions(-)
";
        let areas = parse_diff_stat(stat);
        assert_eq!(areas.len(), 3);
        assert_eq!(
            areas["DnsServerCore"],
            AreaSummary {
                files: 3,
                changed_lines: 14,
                binary_files: 1,
            }
        );
        assert_eq!(
            areas["DnsServerApp"],
            AreaSummary {
                files: 1,
                changed_lines: 2,
                binary_files: 0,
            }
        );
        assert_eq!(
            areas["(root)"],
            AreaSummary {
                files: 1,
                changed_lines: 1,
                binary_files: 0,
            }
        );
    }

    #[test]
    fn diff_stat_without_file_lines_is_empty() {
        let stat = " 5 files changed, 12 insertions(+), 5 deletions(-)\n";
        assert!(parse_diff_stat(stat).is_empty());
    }

    #[test]
    fn renders_update_report() {
        let previous = UpstreamLock {
            version: "15.6.1".to_string(),
            commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            synced_at: "2026-12-01T08:00:00Z".to_string(),
            ..sample_lock()
        };
        let commits = vec![
            "aaaaaaa update resolver cache".to_string(),
            "0123456 add DHCP option".to_string(),
        ];
        let mut areas = BTreeMap::new();
        areas.insert(
            "DnsServerApp".to_string(),
            AreaSummary {
                files: 1,
                changed_lines: 3,
                binary_files: 1,
            },
        );
        areas.insert(
            "DnsServerCore".to_string(),
            AreaSummary {
                files: 2,
                changed_lines: 42,
                binary_files: 0,
            },
        );

        let report = render_report(
            &Some(previous),
            &sample_lock(),
            "master",
            &commits,
            2,
            &areas,
        );

        assert!(report.starts_with("# Upstream changes\n"));
        assert!(report.contains("| Before | `15.6.1` | `aaaaaaa` |"));
        assert!(report.contains("| After | `15.6.2` | `0123456` |"));
        assert!(report.contains("Full range: `git log --oneline aaaaaaa"));
        assert!(report.contains("aaaaaaa update resolver cache"));
        assert!(report.contains("0123456 add DHCP option"));
        assert!(report.contains("| `DnsServerApp` | 1 | 3 | 1 |"));
        assert!(report.contains("| **Total** | 3 | 45 | 1 |"));
        assert!(
            report.contains("- [ ] `DnsServerCore` - files: 2, changed lines: 42, binary files: 0")
        );
        assert!(report.contains(&format!("review against `{COMPATIBILITY_FILE}`")));
        assert!(!report.contains("Showing"));
    }

    #[test]
    fn renders_initial_report() {
        let report = render_report(
            &None,
            &sample_lock(),
            "master",
            &["0123456 initial".to_string()],
            1,
            &BTreeMap::new(),
        );
        assert!(report.contains("| Before | _(none)_ | _(initial sync)_ |"));
        assert!(report.contains("Initial lock"));
        assert!(report.contains("_No file changes to summarize._"));
    }

    #[test]
    fn report_notes_capped_commit_listing() {
        let commits = vec!["aaaaaaa one".to_string(), "bbbbbbb two".to_string()];
        let report = render_report(
            &None,
            &sample_lock(),
            "master",
            &commits,
            523,
            &BTreeMap::new(),
        );
        assert!(report.contains("Showing 2 of 523 commits."));
    }

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_797_897_600), "2026-12-22T00:00:00Z");
        assert_eq!(format_utc(1_797_897_600 + 3661), "2026-12-22T01:01:01Z");
    }

    #[test]
    fn converts_days_to_civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn shortens_commit_hashes() {
        assert_eq!(short_commit("0123456789abcdef"), "0123456");
        assert_eq!(short_commit("abc"), "abc");
        assert_eq!(short_commit(""), "");
    }
}
