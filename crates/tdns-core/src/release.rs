//! Release check and self-update from the project's GitHub releases.
//!
//! The check only reads the latest release metadata. Applying an update
//! downloads the archive for this platform, verifies its published SHA-256
//! checksum, extracts the new `tdns` binary, checks that it runs, and
//! replaces the current executable atomically (on the next start the new
//! version is in use).

use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::error::{Error, Result};

/// GitHub repository that publishes the releases.
pub const REPO: &str = "GABRYCA/DnsServerRust";
/// Largest release archive accepted (the archives are a few megabytes).
const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Cached result of the latest release check, also returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub notes: Option<String>,
    pub published_at: Option<String>,
    /// Browser download URL of the archive for this platform.
    pub asset_url: Option<String>,
    /// Unix time of the check.
    pub checked_at: u64,
}

impl Default for ReleaseInfo {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            latest_version: env!("CARGO_PKG_VERSION").to_owned(),
            update_available: false,
            release_url: None,
            notes: None,
            published_at: None,
            asset_url: None,
            checked_at: 0,
        }
    }
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("TechnitiumDNSRust/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| Error::Config(format!("cannot create HTTP client: {error}")))
}

/// Hosts GitHub uses to serve release assets.
const UPDATE_HOSTS: [&str; 3] = [
    "github.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// True when `url` is an HTTPS URL on a GitHub release host.
fn is_allowed_update_url(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    url.host_str()
        .map(str::to_ascii_lowercase)
        .is_some_and(|host| UPDATE_HOSTS.contains(&host.as_str()))
}

/// HTTP client for update downloads. Every redirect hop must stay on HTTPS
/// and on a GitHub release host, so a redirect cannot move the download away
/// from the checked origin.
fn download_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("TechnitiumDNSRust/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects while downloading the update");
            }
            if is_allowed_update_url(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("update download redirected away from GitHub")
            }
        }))
        .build()
        .map_err(|error| Error::Config(format!("cannot create HTTP client: {error}")))
}

/// Archive name for this build platform, matching the release workflow.
pub fn platform_asset_name(tag: &str) -> Option<String> {
    let platform = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x86_64.tar.gz"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-aarch64.tar.gz"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x86_64.zip"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-aarch64.tar.gz"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x86_64.tar.gz"
    } else {
        return None;
    };
    Some(format!("tdns-{tag}-{platform}"))
}

/// Compare two dotted version strings (`v0.6.4` or `0.6.4`).
pub fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let parse = |value: &str| -> Vec<u64> {
        value
            .trim()
            .trim_start_matches('v')
            .split(['.', '-', '+'])
            .map(|part| {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                digits.parse::<u64>().unwrap_or(0)
            })
            .collect()
    };
    let mut left = parse(left);
    let mut right = parse(right);
    let len = left.len().max(right.len());
    left.resize(len, 0);
    right.resize(len, 0);
    left.cmp(&right)
}

/// Fetch the latest release metadata from GitHub.
pub async fn check_latest(current_version: &str) -> Result<ReleaseInfo> {
    let client = client()?;
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let response = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|error| Error::Config(format!("release check failed: {error}")))?
        .error_for_status()
        .map_err(|error| Error::Config(format!("release check failed: {error}")))?;
    let text = response
        .text()
        .await
        .map_err(|error| Error::Config(format!("invalid release response: {error}")))?;
    let body: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| Error::Config(format!("invalid release response: {error}")))?;
    parse_release(&body, current_version)
}

fn parse_release(body: &serde_json::Value, current_version: &str) -> Result<ReleaseInfo> {
    let tag = body
        .get("tag_name")
        .and_then(|value| value.as_str())
        .ok_or_else(|| Error::Config("release response has no tag_name".into()))?;
    let latest = tag.trim().trim_start_matches('v').to_owned();
    let asset_name = platform_asset_name(tag.trim());
    let asset_url = asset_name.as_deref().and_then(|wanted| {
        body.get("assets")
            .and_then(|assets| assets.as_array())
            .and_then(|assets| {
                assets.iter().find_map(|asset| {
                    let name = asset.get("name").and_then(|value| value.as_str())?;
                    (name == wanted)
                        .then(|| {
                            asset
                                .get("browser_download_url")?
                                .as_str()
                                .map(str::to_owned)
                        })
                        .flatten()
                })
            })
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Ok(ReleaseInfo {
        current_version: current_version.to_owned(),
        update_available: compare_versions(&latest, current_version) == std::cmp::Ordering::Greater,
        latest_version: latest,
        release_url: body
            .get("html_url")
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        notes: body
            .get("body")
            .and_then(|value| value.as_str())
            .map(|text| text.chars().take(4000).collect()),
        published_at: body
            .get("published_at")
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        asset_url,
        checked_at: now,
    })
}

/// Download, verify and install the release binary.
///
/// The current process keeps its old executable mapping; the new binary
/// takes over when the service restarts (the API handler schedules the
/// restart after the response is sent).
/// Parse the release asset URL and make sure the download stays on HTTPS and
/// on GitHubs release hosts, so a tampered API response cannot redirect the
/// update (and its checksum) to another server.
fn validate_asset_url(asset_url: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(asset_url)
        .map_err(|error| Error::Config(format!("invalid release asset URL: {error}")))?;
    if parsed.scheme() != "https" {
        return Err(Error::Config("release archive URL must use https".into()));
    }
    if !is_allowed_update_url(&parsed) {
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        return Err(Error::Config(format!(
            "release archive URL host {host:?} is not a GitHub release host"
        )));
    }
    Ok(parsed)
}

pub async fn apply_update(info: &ReleaseInfo, fallback_dir: Option<&Path>) -> Result<()> {
    let asset_url = info
        .asset_url
        .as_deref()
        .ok_or_else(|| Error::Config("no release archive for this platform".into()))?;
    validate_asset_url(asset_url)?;
    let client = download_client()?;
    let response = client
        .get(asset_url)
        .send()
        .await
        .map_err(|error| Error::Config(format!("update download failed: {error}")))?
        .error_for_status()
        .map_err(|error| Error::Config(format!("update download failed: {error}")))?;
    if let Some(length) = response.content_length()
        && length > MAX_ARCHIVE_BYTES as u64
    {
        return Err(Error::Config("release archive is too large".into()));
    }
    let mut response = response;
    let mut archive = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Error::Config(format!("cannot read update archive: {error}")))?
    {
        if archive.len() + chunk.len() > MAX_ARCHIVE_BYTES {
            return Err(Error::Config("release archive is too large".into()));
        }
        archive.extend_from_slice(&chunk);
    }

    // The release workflow publishes a `.sha256` file next to every archive.
    let checksum_url = format!("{asset_url}.sha256");
    let checksum_text = client
        .get(&checksum_url)
        .send()
        .await
        .map_err(|error| Error::Config(format!("checksum download failed: {error}")))?
        .error_for_status()
        .map_err(|error| Error::Config(format!("checksum download failed: {error}")))?
        .text()
        .await
        .map_err(|error| Error::Config(format!("cannot read checksum: {error}")))?;
    let expected = checksum_text
        .split_whitespace()
        .next()
        .map(str::to_ascii_lowercase)
        .filter(|value| value.len() == 64)
        .ok_or_else(|| Error::Config("release checksum file is malformed".into()))?;
    let actual = hex::encode(Sha256::digest(&archive));
    if actual != expected {
        return Err(Error::Config(
            "release archive checksum does not match; update aborted".into(),
        ));
    }

    // A random directory prevents another local user from pre-creating or
    // racing the unpack directory in a shared temp folder.
    let temp = std::env::temp_dir().join(format!(
        "tdns-update-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&temp)
        .map_err(|error| Error::Config(format!("cannot create update directory: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o700));
    }
    let archive_path = temp.join("release.archive");
    std::fs::write(&archive_path, &archive)
        .map_err(|error| Error::Config(format!("cannot write update archive: {error}")))?;
    let is_zip = asset_url.ends_with(".zip");
    let mut command = std::process::Command::new("tar");
    if is_zip {
        command.arg("-xf");
    } else {
        command.arg("-xzf");
    }
    command.arg(&archive_path).arg("-C").arg(&temp);
    let status = command
        .status()
        .map_err(|error| Error::Config(format!("cannot run tar to unpack the update: {error}")))?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&temp);
        return Err(Error::Config("unpacking the update archive failed".into()));
    }
    let binary_name = if cfg!(windows) { "tdns.exe" } else { "tdns" };
    let extracted = find_file(&temp, binary_name)
        .ok_or_else(|| Error::Config("release archive has no tdns binary".into()))?;
    // Make sure the new binary runs before replacing a working server.
    let check = std::process::Command::new(&extracted)
        .arg("version")
        .output();
    if !check.map(|output| output.status.success()).unwrap_or(false) {
        let _ = std::fs::remove_dir_all(&temp);
        return Err(Error::Config(
            "the new binary cannot run on this system".into(),
        ));
    }

    let current = std::env::current_exe()
        .map_err(|error| Error::Config(format!("cannot locate the running binary: {error}")))?;
    let staged = current.with_file_name(format!(".{binary_name}.update"));
    let stage_result = std::fs::copy(&extracted, &staged)
        .map_err(|error| Error::Config(format!("cannot stage the new binary: {error}")))
        .and_then(|_| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
            }
            if cfg!(windows) {
                // Windows cannot replace a running executable in one step.
                let old = current.with_extension("old.exe");
                let _ = std::fs::remove_file(&old);
                let _ = std::fs::rename(&current, &old);
            }
            std::fs::rename(&staged, &current).map_err(|error| {
                let _ = std::fs::remove_file(&staged);
                Error::Config(format!("cannot replace the binary: {error}"))
            })
        });
    if let Err(error) = stage_result {
        // A service running as an unprivileged user cannot write to the
        // binary directory. Stage the verified binary in the configuration
        // directory instead; the systemd unit swaps it in as root on the
        // next start (see packaging/systemd/tdns.service).
        let Some(dir) = fallback_dir else {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(error);
        };
        let target = dir.join("tdns.update");
        std::fs::copy(&extracted, &target).map_err(|copy_error| {
            let _ = std::fs::remove_dir_all(&temp);
            Error::Config(format!(
                "cannot replace the binary ({error}) or stage an update in {} ({copy_error})",
                dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_dir_all(&temp);
        info!(
            version = %info.latest_version,
            path = %target.display(),
            "update staged; the service will install it on restart"
        );
        return Ok(());
    }
    let _ = std::fs::remove_dir_all(&temp);
    info!(version = %info.latest_version, "update installed; restart to run the new version");
    Ok(())
}

fn find_file(dir: &Path, wanted: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|name| name.to_str()) == Some(wanted) {
                return Some(path);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_dotted_versions() {
        assert_eq!(
            compare_versions("0.6.4", "0.6.4"),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_versions("v0.6.4", "0.6.3"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("0.10.0", "0.9.9"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_versions("0.6.4", "0.7.0"), std::cmp::Ordering::Less);
    }

    #[test]
    fn release_asset_url_must_be_https_on_github() {
        assert!(
            validate_asset_url(
                "https://github.com/GABRYCA/DnsServerRust/releases/download/v0.12.0/tdns.tar.gz"
            )
            .is_ok()
        );
        assert!(
            validate_asset_url(
                "https://objects.githubusercontent.com/github-production-release-asset/1"
            )
            .is_ok()
        );
        assert!(validate_asset_url("http://github.com/asset").is_err());
        assert!(validate_asset_url("https://evil.example/asset").is_err());
        assert!(validate_asset_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn redirect_hops_must_stay_on_https_github_hosts() {
        let parse = |value| reqwest::Url::parse(value).unwrap();
        assert!(is_allowed_update_url(&parse(
            "https://github.com/GABRYCA/DnsServerRust/releases/download/v1/x.tar.gz"
        )));
        assert!(is_allowed_update_url(&parse(
            "https://objects.githubusercontent.com/github-production-release-asset/1"
        )));
        assert!(!is_allowed_update_url(&parse("http://github.com/asset")));
        assert!(!is_allowed_update_url(&parse("https://evil.example/asset")));
        assert!(!is_allowed_update_url(&parse(
            "https://api.github.com/repos/x"
        )));
    }

    #[test]
    fn parses_release_metadata_and_picks_platform_asset() {
        let Some(asset) = platform_asset_name("v0.7.0") else {
            return;
        };
        let body = serde_json::json!({
            "tag_name": "v0.7.0",
            "html_url": "https://example.invalid/release",
            "body": "notes",
            "published_at": "2026-12-27T00:00:00Z",
            "assets": [
                { "name": "other.txt", "browser_download_url": "https://example.invalid/other" },
                { "name": asset, "browser_download_url": "https://example.invalid/asset" }
            ]
        });
        let info = parse_release(&body, "0.6.4").unwrap();
        assert_eq!(info.latest_version, "0.7.0");
        assert!(info.update_available);
        assert_eq!(
            info.asset_url.as_deref(),
            Some("https://example.invalid/asset")
        );
    }
}
