//! Block-list parsing and hot-swappable suffix matching.
//!
//! Supports hosts files, plain domain lists, `*.example.com` wildcards and
//! the most common Adblock syntax (`||example.com^`, `@@||example.com^`).

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use hickory_proto::rr::Name;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;

use crate::{
    config::BlocklistConfig,
    error::{Error, Result},
};

const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_RULES: usize = 5_000_000;

#[derive(Debug, Clone)]
pub struct BlockMatch {
    pub rule: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BlocklistStats {
    pub sources: usize,
    pub blocked_rules: usize,
    pub allowed_rules: usize,
    pub last_updated: Option<u64>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default)]
struct BlocklistData {
    block_suffix: HashMap<String, String>,
    block_wildcard: HashMap<String, String>,
    allow_suffix: HashSet<String>,
    allow_wildcard: HashSet<String>,
}

impl BlocklistData {
    fn rules(&self) -> usize {
        self.block_suffix.len() + self.block_wildcard.len()
    }
}

/// Manual dashboard allow/block overrides (the upstream Allowed/Blocked zone
/// managers). They are independent of the loaded list rules and are kept
/// across block-list reloads; they are runtime-only.
#[derive(Debug, Default)]
struct BlockOverrides {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
}

#[derive(Debug)]
pub struct BlockList {
    /// Hot-swappable settings; the loaded rules in `data` are replaced only
    /// by [`BlockList::reload`].
    config: ArcSwap<BlocklistConfig>,
    data: ArcSwap<BlocklistData>,
    stats: RwLock<BlocklistStats>,
    /// Unix time until which blocking is temporarily disabled (0 = never).
    temporary_disable_until: AtomicU64,
    overrides: RwLock<BlockOverrides>,
    client: reqwest::Client,
}

impl BlockList {
    pub fn new(config: BlocklistConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(concat!("TechnitiumDNSRust/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| Error::Config(format!("cannot create HTTP client: {error}")))?;
        Ok(Self {
            config: ArcSwap::from_pointee(config),
            data: ArcSwap::from_pointee(BlocklistData::default()),
            stats: RwLock::new(BlocklistStats::default()),
            temporary_disable_until: AtomicU64::new(0),
            overrides: RwLock::new(BlockOverrides::default()),
            client,
        })
    }

    pub fn config(&self) -> Arc<BlocklistConfig> {
        self.config.load_full()
    }

    /// Replace the block-list settings of a running list.
    ///
    /// The `enabled` flag, blocking mode and response settings apply to the
    /// next query immediately. Sources (`files`, `urls`), `allowlist` and the
    /// refresh interval only affect the next [`reload`](Self::reload): the
    /// loaded rules are kept until then, so a failed fetch never empties a
    /// working block list.
    pub fn reconfigure(&self, config: BlocklistConfig) {
        self.config.store(Arc::new(config));
    }

    pub fn enabled(&self) -> bool {
        self.config.load().enabled
    }

    /// Temporarily disable blocking for `minutes` minutes (0 disables it until
    /// the current second elapses). Returns the Unix deadline.
    pub fn temporary_disable(&self, minutes: u64) -> u64 {
        let until = unix_now().saturating_add(minutes.saturating_mul(60));
        self.temporary_disable_until.store(until, Ordering::Relaxed);
        until
    }

    /// The active temporary-disable deadline, if one is in force.
    pub fn temporary_disabled_until(&self) -> Option<u64> {
        let until = self.temporary_disable_until.load(Ordering::Relaxed);
        (until > unix_now()).then_some(until)
    }

    /// Clear any active temporary-disable deadline.
    pub fn clear_temporary_disable(&self) {
        self.temporary_disable_until.store(0, Ordering::Relaxed);
    }

    /// Whether blocking is active right now (enabled and not temporarily
    /// disabled).
    pub fn blocking_active(&self) -> bool {
        self.enabled() && self.temporary_disabled_until().is_none()
    }

    /// Add a manual block override. Returns `false` when it was already
    /// present.
    pub fn block_domain(&self, domain: &str) -> Result<bool> {
        let domain = normalize_domain(domain)
            .ok_or_else(|| Error::Config(format!("invalid domain name: {domain:?}")))?;
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        overrides.allowed.remove(&domain);
        Ok(overrides.blocked.insert(domain))
    }

    /// Remove a manual block override.
    pub fn unblock_domain(&self, domain: &str) -> Result<bool> {
        let domain = normalize_domain(domain)
            .ok_or_else(|| Error::Config(format!("invalid domain name: {domain:?}")))?;
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(overrides.blocked.remove(&domain))
    }

    /// Add a manual allow override. Returns `false` when it was already
    /// present.
    pub fn allow_domain(&self, domain: &str) -> Result<bool> {
        let domain = normalize_domain(domain)
            .ok_or_else(|| Error::Config(format!("invalid domain name: {domain:?}")))?;
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        overrides.blocked.remove(&domain);
        Ok(overrides.allowed.insert(domain))
    }

    /// Remove a manual allow override.
    pub fn unallow_domain(&self, domain: &str) -> Result<bool> {
        let domain = normalize_domain(domain)
            .ok_or_else(|| Error::Config(format!("invalid domain name: {domain:?}")))?;
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(overrides.allowed.remove(&domain))
    }

    pub fn blocked_overrides(&self) -> Vec<String> {
        let overrides = self
            .overrides
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut list: Vec<String> = overrides.blocked.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn allowed_overrides(&self) -> Vec<String> {
        let overrides = self
            .overrides
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut list: Vec<String> = overrides.allowed.iter().cloned().collect();
        list.sort();
        list
    }

    /// Check `name` against the current rules. Manual overrides take
    /// precedence, then allow rules, then block rules.
    pub fn check(&self, name: &Name) -> Option<BlockMatch> {
        if !self.blocking_active() {
            return None;
        }
        let canonical = name.canonical();
        {
            let overrides = self
                .overrides
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(domain) = match_suffix(&canonical, &overrides.blocked, false) {
                return Some(BlockMatch {
                    rule: domain,
                    source: "blocked-zone".into(),
                });
            }
            if match_suffix(&canonical, &overrides.allowed, false).is_some() {
                return None;
            }
        }
        let data = self.data.load();
        if match_suffix(&canonical, &data.allow_suffix, false).is_some()
            || match_suffix(&canonical, &data.allow_wildcard, true).is_some()
        {
            return None;
        }
        if let Some(rule) = match_map(&canonical, &data.block_wildcard, true) {
            return Some(BlockMatch {
                rule: format!("*.{rule}"),
                source: data.block_wildcard.get(&rule).cloned().unwrap_or_default(),
            });
        }
        match_map(&canonical, &data.block_suffix, false).map(|rule| {
            let source = data.block_suffix.get(&rule).cloned().unwrap_or_default();
            BlockMatch { rule, source }
        })
    }

    pub fn stats(&self) -> BlocklistStats {
        self.stats
            .read()
            .map(|stats| stats.clone())
            .unwrap_or_default()
    }

    /// Fetch and parse every configured source, then atomically swap the rules.
    pub async fn reload(&self) -> Result<BlocklistStats> {
        // A full Arc (not a Guard) so the future stays Send across awaits.
        let config = self.config.load_full();
        let mut data = BlocklistData::default();
        let mut errors = Vec::new();
        let mut sources = 0usize;

        for entry in &config.allowlist {
            if let Some(domain) = normalize_domain(entry) {
                data.allow_suffix.insert(domain);
            }
        }

        for path in &config.files {
            let metadata = match tokio::fs::metadata(path).await {
                Ok(metadata) => metadata,
                Err(error) => {
                    errors.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if metadata.len() > MAX_SOURCE_BYTES as u64 {
                errors.push(format!("{}: file is too large", path.display()));
                continue;
            }
            match tokio::fs::read_to_string(path).await {
                Ok(text) if text.len() <= MAX_SOURCE_BYTES => {
                    sources += 1;
                    parse_text(&text, &path.display().to_string(), &mut data);
                }
                Ok(_) => errors.push(format!("{}: file is too large", path.display())),
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }

        for url in &config.urls {
            match self.fetch_cached(url, config.cache_dir.as_deref()).await {
                Ok(text) => {
                    sources += 1;
                    parse_text(&text, url, &mut data);
                }
                Err(error) => errors.push(format!("{url}: {error}")),
            }
        }

        for url in &config.allowlist_urls {
            match self.fetch_cached(url, config.cache_dir.as_deref()).await {
                Ok(text) => {
                    sources += 1;
                    parse_allow_text(&text, &mut data);
                }
                Err(error) => errors.push(format!("{url}: {error}")),
            }
        }

        if data.rules() > MAX_RULES {
            return Err(Error::Config(format!(
                "block list contains more than {MAX_RULES} rules"
            )));
        }

        let previous = self.stats();
        let had_previous_rules = previous.blocked_rules > 0;
        if data.rules() == 0 && had_previous_rules && !errors.is_empty() {
            let mut stats = previous;
            stats.errors = errors;
            self.store_stats(stats.clone());
            return Ok(stats);
        }

        let stats = BlocklistStats {
            sources,
            blocked_rules: data.rules(),
            allowed_rules: data.allow_suffix.len() + data.allow_wildcard.len(),
            last_updated: Some(unix_now()),
            errors,
        };
        self.data.store(Arc::new(data));
        self.store_stats(stats.clone());
        Ok(stats)
    }

    /// Fetch a remote list, caching the body in `cache_dir` when configured.
    /// A failed download falls back to the cached copy so a temporary outage
    /// (or a restart while offline) keeps the last known list active.
    async fn fetch_cached(&self, url: &str, cache_dir: Option<&Path>) -> Result<String> {
        let cache_path = cache_dir.map(|dir| cache_path_for(dir, url));
        match self.fetch(url).await {
            Ok(text) => {
                if let Some(path) = &cache_path {
                    write_cache(path, &text).await;
                }
                Ok(text)
            }
            Err(error) => {
                if let Some(path) = &cache_path
                    && let Ok(cached) = tokio::fs::read_to_string(path).await
                {
                    return Ok(cached);
                }
                Err(error)
            }
        }
    }

    async fn fetch(&self, url: &str) -> Result<String> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|error| Error::Config(format!("invalid block list URL {url:?}: {error}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(Error::Config(format!(
                "block list URL must use http or https: {url}"
            )));
        }
        let response = self
            .client
            .get(parsed)
            .send()
            .await
            .map_err(|error| Error::Config(format!("request failed: {error}")))?
            .error_for_status()
            .map_err(|error| Error::Config(format!("request failed: {error}")))?;
        if let Some(length) = response.content_length()
            && length > MAX_SOURCE_BYTES as u64
        {
            return Err(Error::Config(format!(
                "block list is too large ({length} bytes)"
            )));
        }
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| Error::Config(format!("cannot read response: {error}")))?
        {
            if body.len() + chunk.len() > MAX_SOURCE_BYTES {
                return Err(Error::Config("block list is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    fn store_stats(&self, stats: BlocklistStats) {
        if let Ok(mut guard) = self.stats.write() {
            *guard = stats;
        }
    }
}

fn cache_path_for(cache_dir: &Path, url: &str) -> std::path::PathBuf {
    let digest = Sha256::digest(url.as_bytes());
    cache_dir.join(format!("{}.txt", hex::encode(digest)))
}

async fn write_cache(path: &Path, text: &str) {
    if let Some(dir) = path.parent() {
        let _ = tokio::fs::create_dir_all(dir).await;
    }
    let tmp = path.with_extension("txt.tmp");
    if tokio::fs::write(&tmp, text).await.is_ok() && tokio::fs::rename(&tmp, path).await.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
}

/// Parse an allow list (plain domains, hosts format or Adblock `@@||...^`)
/// and add every valid entry to the allow set.
fn parse_allow_text(text: &str, data: &mut BlocklistData) {
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let candidate = if let Some(rest) = line.strip_prefix("@@||") {
            rest.trim_end_matches(['^', '$'])
        } else if let Some(rest) = line.strip_prefix("||") {
            rest.trim_end_matches(['^', '$'])
        } else {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            match tokens.as_slice() {
                [first, second, ..] if first.parse::<IpAddr>().is_ok() => *second,
                [first, ..] => *first,
                [] => continue,
            }
        };
        let candidate = candidate.strip_prefix("*.").unwrap_or(candidate);
        if let Some(domain) = normalize_domain(candidate) {
            data.allow_suffix.insert(domain);
        }
    }
}

fn parse_text(text: &str, source: &str, data: &mut BlocklistData) {
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('!') || line.starts_with('[') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("@@||") {
            if let Some(domain) = normalize_domain(rest.trim_end_matches(['^', '$'])) {
                data.allow_suffix.insert(domain);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            if let Some(domain) = normalize_domain(rest.trim_end_matches(['^', '$'])) {
                data.block_suffix.insert(domain, source.to_owned());
            }
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let domain = match tokens.as_slice() {
            [first, second, ..] if first.parse::<IpAddr>().is_ok() => *second,
            [first, ..] => *first,
            [] => continue,
        };
        if domain.parse::<IpAddr>().is_ok() {
            continue;
        }

        if let Some(rest) = domain.strip_prefix("*.") {
            if let Some(domain) = normalize_domain(rest) {
                data.block_wildcard.insert(domain, source.to_owned());
            }
        } else if let Some(domain) = normalize_domain(domain) {
            data.block_suffix.insert(domain, source.to_owned());
        }
    }
}

fn normalize_domain(value: &str) -> Option<String> {
    let value = value
        .trim()
        .trim_matches(|ch: char| ch == '^' || ch == '$')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        return None;
    }
    if value.parse::<IpAddr>().is_ok() {
        return None;
    }
    const IGNORED: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
    ];
    if IGNORED.contains(&value.as_str()) {
        return None;
    }
    Name::from_ascii(format!("{value}.")).ok()?;
    Some(value)
}

fn suffixes(name: &Name) -> impl Iterator<Item = (usize, String)> + '_ {
    let labels: Vec<String> = name
        .iter()
        .map(|label| String::from_utf8_lossy(label).to_ascii_lowercase())
        .collect();
    (0..labels.len()).map(move |index| (index, labels[index..].join(".")))
}

fn match_suffix(name: &Name, set: &HashSet<String>, strict: bool) -> Option<String> {
    suffixes(&name.canonical())
        .filter(|(depth, _)| !strict || *depth > 0)
        .find_map(|(_, suffix)| set.contains(&suffix).then_some(suffix))
}

fn match_map(name: &Name, map: &HashMap<String, String>, strict: bool) -> Option<String> {
    suffixes(&name.canonical())
        .filter(|(depth, _)| !strict || *depth > 0)
        .find_map(|(_, suffix)| map.contains_key(&suffix).then_some(suffix))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn blocklist(config: BlocklistConfig) -> BlockList {
        BlockList::new(config).unwrap()
    }

    fn config_with_files(files: Vec<std::path::PathBuf>) -> BlocklistConfig {
        BlocklistConfig {
            enabled: true,
            files,
            ..BlocklistConfig::default()
        }
    }

    #[test]
    fn parses_hosts_plain_and_wildcard_entries() {
        let mut data = BlocklistData::default();
        parse_text(
            "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.example.net\nplain.example.org\n*.wild.example.com\n||adblock.example.com^\n@@||good.example.com^\n",
            "test",
            &mut data,
        );
        assert!(data.block_suffix.contains_key("ads.example.com"));
        assert!(data.block_suffix.contains_key("tracker.example.net"));
        assert!(data.block_suffix.contains_key("plain.example.org"));
        assert!(data.block_wildcard.contains_key("wild.example.com"));
        assert!(data.block_suffix.contains_key("adblock.example.com"));
        assert!(data.allow_suffix.contains("good.example.com"));
    }

    #[test]
    fn suffix_matching_is_label_aware() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_suffix
                .insert("example.com".into(), "test".into());
            data
        }));
        assert!(list.check(&name("example.com.")).is_some());
        assert!(list.check(&name("a.b.example.com.")).is_some());
        assert!(list.check(&name("notexample.com.")).is_none());
        assert!(list.check(&name("example.com.evil.")).is_none());
    }

    #[test]
    fn wildcard_does_not_match_the_apex() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_wildcard
                .insert("example.com".into(), "test".into());
            data
        }));
        assert!(list.check(&name("example.com.")).is_none());
        assert!(list.check(&name("a.example.com.")).is_some());
    }

    #[test]
    fn allowlist_wins() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_suffix
                .insert("example.com".into(), "test".into());
            data.allow_suffix.insert("ok.example.com".into());
            data
        }));
        assert!(list.check(&name("bad.example.com.")).is_some());
        assert!(list.check(&name("ok.example.com.")).is_none());
        assert!(list.check(&name("deep.ok.example.com.")).is_none());
    }

    #[tokio::test]
    async fn reloads_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.txt");
        tokio::fs::write(&path, "0.0.0.0 blocked.example\n")
            .await
            .unwrap();
        let list = blocklist(config_with_files(vec![path]));
        let stats = list.reload().await.unwrap();
        assert_eq!(stats.sources, 1);
        assert_eq!(stats.blocked_rules, 1);
        assert!(list.check(&name("blocked.example.")).is_some());
    }

    #[tokio::test]
    async fn keeps_previous_rules_when_every_source_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.txt");
        tokio::fs::write(&path, "blocked.example\n").await.unwrap();
        let list = blocklist(config_with_files(vec![path.clone()]));
        list.reload().await.unwrap();
        tokio::fs::remove_file(&path).await.unwrap();
        let stats = list.reload().await.unwrap();
        assert!(!stats.errors.is_empty());
        assert!(list.check(&name("blocked.example.")).is_some());
    }

    #[tokio::test]
    async fn downloads_remote_lists() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            use tokio::io::AsyncReadExt;
            let _ = stream.read(&mut buffer).await;
            let body = "||remote.example^\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let list = blocklist(BlocklistConfig {
            enabled: true,
            urls: vec![format!("http://{address}/list.txt")],
            ..BlocklistConfig::default()
        });
        let stats = list.reload().await.unwrap();
        assert_eq!(stats.blocked_rules, 1);
        assert!(list.check(&name("remote.example.")).is_some());
    }

    #[tokio::test]
    async fn caches_remote_lists_and_uses_cache_when_download_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            let body = "||cached.example^\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let config = BlocklistConfig {
            enabled: true,
            urls: vec![format!("http://{address}/list.txt")],
            cache_dir: Some(dir.path().to_path_buf()),
            ..BlocklistConfig::default()
        };
        let list = blocklist(config.clone());
        let stats = list.reload().await.unwrap();
        assert_eq!(stats.blocked_rules, 1);
        assert!(stats.errors.is_empty());
        server.await.unwrap();
        // The server is gone: a fresh list (for example after a restart)
        // falls back to the cached copy.
        let fresh = blocklist(config);
        let stats = fresh.reload().await.unwrap();
        assert_eq!(stats.blocked_rules, 1);
        assert!(stats.errors.is_empty());
        assert!(fresh.check(&name("cached.example.")).is_some());
    }

    #[tokio::test]
    async fn downloads_allowlist_urls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [
                "||blocked.example^\n",
                "0.0.0.0 good.example.com\nplain.example.org\n",
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let list = blocklist(BlocklistConfig {
            enabled: true,
            urls: vec![format!("http://{address}/block.txt")],
            allowlist_urls: vec![format!("http://{address}/allow.txt")],
            ..BlocklistConfig::default()
        });
        let stats = list.reload().await.unwrap();
        server.await.unwrap();
        assert_eq!(stats.allowed_rules, 2);
        assert!(stats.errors.is_empty());
        assert!(list.check(&name("blocked.example.")).is_some());
        assert!(list.check(&name("good.example.com.")).is_none());
        assert!(list.check(&name("plain.example.org.")).is_none());
    }

    #[tokio::test]
    async fn rejects_non_http_urls() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            urls: vec!["file:///etc/passwd".into()],
            ..BlocklistConfig::default()
        });
        let stats = list.reload().await.unwrap();
        assert_eq!(stats.blocked_rules, 0);
        assert!(!stats.errors.is_empty());
    }

    #[test]
    fn normalization_rejects_invalid_names() {
        assert_eq!(normalize_domain("Example.COM."), Some("example.com".into()));
        assert_eq!(normalize_domain("0.0.0.0"), None);
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("bad name"), None);
        assert_eq!(normalize_domain(&format!("{}.com", "a".repeat(300))), None);
    }

    #[test]
    fn disabled_list_never_blocks() {
        let list = blocklist(BlocklistConfig {
            enabled: false,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_suffix
                .insert("example.com".into(), "test".into());
            data
        }));
        assert!(list.check(&name("example.com.")).is_none());
    }

    #[test]
    fn reconfigure_takes_effect_immediately() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_suffix
                .insert("example.com".into(), "test".into());
            data
        }));
        assert!(list.check(&name("example.com.")).is_some());

        // Disabling stops matching without dropping the loaded rules.
        list.reconfigure(BlocklistConfig {
            enabled: false,
            ..BlocklistConfig::default()
        });
        assert!(!list.enabled());
        assert!(list.check(&name("example.com.")).is_none());

        // Re-enabling with the rules still loaded blocks again.
        list.reconfigure(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        assert!(list.check(&name("example.com.")).is_some());
    }

    #[test]
    fn manual_overrides_take_precedence_and_can_be_removed() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        list.data.store(Arc::new({
            let mut data = BlocklistData::default();
            data.block_suffix
                .insert("example.com".into(), "test".into());
            data
        }));
        assert!(list.block_domain("manual.example").unwrap());
        assert!(list.check(&name("manual.example.")).is_some());
        assert!(list.check(&name("sub.manual.example.")).is_some());
        assert_eq!(list.blocked_overrides(), vec!["manual.example".to_owned()]);

        assert!(list.allow_domain("manual.example").unwrap());
        // Block overrides and allow overrides are disjoint.
        assert!(list.blocked_overrides().is_empty());
        assert!(list.check(&name("manual.example.")).is_none());
        assert!(list.check(&name("example.com.")).is_some());

        assert!(list.unallow_domain("manual.example").unwrap());
        assert!(!list.unallow_domain("manual.example").unwrap());
        assert!(list.check(&name("manual.example.")).is_none());
        assert!(list.block_domain("manual.example").unwrap());
        assert!(list.unblock_domain("manual.example").unwrap());
        assert!(!list.unblock_domain("manual.example").unwrap());
        // A manual allow override beats a loaded list rule.
        assert!(list.allow_domain("ok.example.com").unwrap());
        assert!(list.check(&name("ok.example.com.")).is_none());
        assert!(list.unallow_domain("ok.example.com").unwrap());
        assert!(list.check(&name("ok.example.com.")).is_some());
        assert!(list.block_domain("bad name").is_err());
    }

    #[test]
    fn temporary_disable_suppresses_blocking_until_deadline() {
        let list = blocklist(BlocklistConfig {
            enabled: true,
            ..BlocklistConfig::default()
        });
        assert!(list.block_domain("blocked.example").unwrap());
        assert!(list.check(&name("blocked.example.")).is_some());
        let until = list.temporary_disable(5);
        assert_eq!(list.temporary_disabled_until(), Some(until));
        assert!(!list.blocking_active());
        assert!(list.check(&name("blocked.example.")).is_none());
        // Simulate deadline expiry.
        list.temporary_disable_until.store(0, Ordering::Relaxed);
        assert!(list.check(&name("blocked.example.")).is_some());
    }
}
