//! Configuration model, TOML loading and environment overrides.
//!
//! Precedence: built-in defaults < TOML file < `TDNS_*` environment variables.

use std::{
    env,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::{
    acl::NetworkAcl,
    error::{Error, Result},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub recursion: RecursionConfig,
    pub cache: CacheConfig,
    pub zones: ZonesConfig,
    pub blocklist: BlocklistConfig,
    pub api: ApiConfig,
    pub logging: LoggingConfig,
}

impl Config {
    /// Load configuration from `path` (if given) and apply environment
    /// overrides. Missing file is an error when a path was explicitly given.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut config = match path {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|err| {
                    Error::Config(format!("cannot read {}: {err}", path.display()))
                })?;
                toml::from_str(&text).map_err(|err| {
                    Error::Config(format!("invalid TOML in {}: {err}", path.display()))
                })?
            }
            None => Self::default(),
        };
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Apply `TDNS_*` environment overrides.
    pub fn apply_env(&mut self) -> Result<()> {
        if let Some(value) = env_str("TDNS_LISTEN") {
            self.server.listen = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_SERVER_DOMAIN") {
            self.server.domain = value;
        }
        if let Some(value) = env_str("TDNS_UDP_WORKERS") {
            self.server.udp_workers = parse_value(&value, "TDNS_UDP_WORKERS")?;
        }
        if let Some(value) = env_str("TDNS_MAX_UDP_PAYLOAD") {
            self.server.max_udp_payload = parse_value(&value, "TDNS_MAX_UDP_PAYLOAD")?;
        }
        if let Some(value) = env_str("TDNS_QUERY_TIMEOUT_MS") {
            self.server.query_timeout_ms = parse_value(&value, "TDNS_QUERY_TIMEOUT_MS")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION") {
            self.recursion.mode = RecursionMode::from_str(&value)
                .map_err(|err| Error::Config(format!("TDNS_RECURSION: {err}")))?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_NETWORK_ACL") {
            self.recursion.network_acl = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_FORWARDERS") {
            self.recursion.forwarders = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_FORWARDER_PROTOCOL") {
            self.recursion.forwarder_protocol = ForwarderProtocol::from_str(&value)
                .map_err(|err| Error::Config(format!("TDNS_FORWARDER_PROTOCOL: {err}")))?;
        }
        if let Some(value) = env_str("TDNS_CACHE_ENABLED") {
            self.cache.enabled = parse_value(&value, "TDNS_CACHE_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_ZONES_DIR") {
            self.zones.dir = PathBuf::from(value);
        }
        if let Some(value) = env_str("TDNS_BLOCKLIST_ENABLED") {
            self.blocklist.enabled = parse_value(&value, "TDNS_BLOCKLIST_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_BLOCKLIST_FILES") {
            self.blocklist.files = split_csv(&value).into_iter().map(PathBuf::from).collect();
        }
        if let Some(value) = env_str("TDNS_BLOCKLIST_URLS") {
            self.blocklist.urls = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_API_ENABLED") {
            self.api.enabled = parse_value(&value, "TDNS_API_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_API_LISTEN") {
            self.api.listen = parse_value(&value, "TDNS_API_LISTEN")?;
        }
        if let Some(value) = env_str("TDNS_LOG_LEVEL") {
            self.logging.level = value;
        }
        Ok(())
    }

    /// Check invariants that serde cannot express.
    pub fn validate(&self) -> Result<()> {
        if self.server.listen.is_empty() {
            return Err(Error::Config("server.listen must not be empty".into()));
        }
        if self.server.max_udp_payload < 512 {
            return Err(Error::Config(
                "server.max_udp_payload must be at least 512".into(),
            ));
        }
        if self.server.tcp_max_connections == 0 {
            return Err(Error::Config(
                "server.tcp_max_connections must be greater than zero".into(),
            ));
        }
        if self.server.tcp_max_connections_per_ip == 0 {
            return Err(Error::Config(
                "server.tcp_max_connections_per_ip must be greater than zero".into(),
            ));
        }
        if self.server.query_timeout_ms == 0 {
            return Err(Error::Config(
                "server.query_timeout_ms must be greater than zero".into(),
            ));
        }
        if self.recursion.mode == RecursionMode::UseSpecifiedNetworkAcl {
            NetworkAcl::parse(&self.recursion.network_acl)?;
        }
        if self.cache.enabled && self.cache.max_entries == 0 {
            return Err(Error::Config(
                "cache.max_entries must be greater than zero when caching is enabled".into(),
            ));
        }
        if self.cache.enabled && self.cache.max_bytes == 0 {
            return Err(Error::Config(
                "cache.max_bytes must be greater than zero when caching is enabled".into(),
            ));
        }
        if self.cache.min_ttl > self.cache.max_ttl {
            return Err(Error::Config(
                "cache.min_ttl must not exceed cache.max_ttl".into(),
            ));
        }
        if self.api.enabled && self.api.session_ttl_secs == 0 {
            return Err(Error::Config(
                "api.session_ttl_secs must be greater than zero".into(),
            ));
        }
        if self.server.domain.trim().is_empty() {
            return Err(Error::Config("server.domain must not be empty".into()));
        }
        Ok(())
    }

    /// A commented sample configuration.
    pub fn sample_toml() -> String {
        toml::to_string_pretty(&Self::default()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Identity used in SOA MNAME and the API.
    pub domain: String,
    /// Addresses to bind for DNS service.
    pub listen: Vec<SocketAddr>,
    /// UDP receive loops. `0` selects the number of available CPUs.
    pub udp_workers: usize,
    /// Maximum simultaneous TCP connections.
    pub tcp_max_connections: usize,
    /// Maximum simultaneous TCP connections from one client address.
    pub tcp_max_connections_per_ip: usize,
    /// Idle timeout for TCP connections.
    pub tcp_idle_timeout_secs: u64,
    /// Advertised EDNS UDP payload size (RFC 9715 recommends 1232).
    pub max_udp_payload: u16,
    /// Upper bound on queries processed concurrently.
    pub max_concurrent_queries: usize,
    /// Overall time budget for resolving one client query.
    pub query_timeout_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            domain: "dns-server".into(),
            listen: vec![
                "0.0.0.0:53".parse().expect("valid default"),
                "[::]:53".parse().expect("valid default"),
            ],
            udp_workers: 0,
            tcp_max_connections: 1024,
            tcp_max_connections_per_ip: 32,
            tcp_idle_timeout_secs: 30,
            max_udp_payload: 1232,
            max_concurrent_queries: 4096,
            query_timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum RecursionMode {
    /// Recursion allowed for every client.
    Allow,
    /// Recursion never provided.
    Deny,
    /// Only loopback, private, link-local and ULA clients (the safe default).
    #[default]
    AllowOnlyForPrivateNetworks,
    /// Use `network_acl`.
    UseSpecifiedNetworkAcl,
}

impl FromStr for RecursionMode {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "allowonlyforprivatenetworks" | "private" => Ok(Self::AllowOnlyForPrivateNetworks),
            "usespecifiednetworkacl" | "acl" => Ok(Self::UseSpecifiedNetworkAcl),
            other => Err(format!("unknown recursion mode {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ForwarderProtocol {
    #[default]
    Udp,
    Tcp,
}

impl FromStr for ForwarderProtocol {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            other => Err(format!("unknown forwarder protocol {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RecursionConfig {
    pub mode: RecursionMode,
    /// Ordered ACL entries, only used with `useSpecifiedNetworkAcl`.
    pub network_acl: Vec<String>,
    /// Upstream recursive resolvers. When empty, iterative resolution is used.
    pub forwarders: Vec<SocketAddr>,
    pub forwarder_protocol: ForwarderProtocol,
    pub timeout_ms: u64,
    pub retries: u8,
    /// Prefer AAAA upstream addresses when both are configured.
    pub prefer_ipv6: bool,
    /// Root hints file for iterative resolution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_hints: Option<PathBuf>,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        Self {
            mode: RecursionMode::AllowOnlyForPrivateNetworks,
            network_acl: Vec::new(),
            forwarders: Vec::new(),
            forwarder_protocol: ForwarderProtocol::Udp,
            timeout_ms: 2_000,
            retries: 2,
            prefer_ipv6: false,
            root_hints: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: u64,
    /// Approximate memory budget for cached responses.
    pub max_bytes: u64,
    /// Lower bound applied to cached TTLs.
    pub min_ttl: u32,
    /// Upper bound applied to cached TTLs.
    pub max_ttl: u32,
    /// Cap for negative answers, in addition to the SOA minimum.
    pub negative_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 100_000,
            max_bytes: 256 * 1024 * 1024,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_ttl: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ZonesConfig {
    /// Directory containing one BIND-format file per zone.
    pub dir: PathBuf,
    /// Reload zone files when they change on disk.
    pub auto_reload: bool,
    /// TTL used for synthesized records.
    pub default_ttl: u32,
    /// ACL for AXFR/IXFR requests. Empty denies transfers.
    pub allow_axfr_from: Vec<String>,
}

impl Default for ZonesConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("data/zones"),
            auto_reload: true,
            default_ttl: 300,
            allow_axfr_from: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum BlockingMode {
    /// Return NXDOMAIN with an SOA (the classic block-list behaviour).
    #[default]
    NxDomain,
    /// Return `0.0.0.0` / `::` A/AAAA answers.
    Address,
    /// Return REFUSED.
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistConfig {
    pub enabled: bool,
    /// Local block-list files (hosts format or one domain per line).
    pub files: Vec<PathBuf>,
    /// Remote block-list URLs.
    pub urls: Vec<String>,
    /// Domains (and their subdomains) that are never blocked.
    pub allowlist: Vec<String>,
    pub block_ttl: u32,
    pub mode: BlockingMode,
    pub block_a: Ipv4Addr,
    pub block_aaaa: Ipv6Addr,
    /// `0` disables periodic refresh.
    pub refresh_interval_secs: u64,
    /// Return a TXT record explaining the block for TXT queries.
    pub txt_report: bool,
}

impl Default for BlocklistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            files: Vec::new(),
            urls: Vec::new(),
            allowlist: Vec::new(),
            block_ttl: 30,
            mode: BlockingMode::NxDomain,
            block_a: Ipv4Addr::UNSPECIFIED,
            block_aaaa: Ipv6Addr::UNSPECIFIED,
            refresh_interval_secs: 86_400,
            txt_report: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    /// File storing the admin password hash and API token hash.
    pub auth_file: PathBuf,
    pub session_ttl_secs: u64,
    /// Proxies whose `X-Forwarded-For` header is trusted.
    pub trusted_proxies: Vec<std::net::IpAddr>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:5380".parse().expect("valid default"),
            auth_file: PathBuf::from("data/auth.json"),
            session_ttl_secs: 8 * 60 * 60,
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// `tracing` filter directive, e.g. `info,tdns_core=debug`.
    pub level: String,
    pub console: bool,
    /// Optional log file; daily rotation when it ends in a directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    pub format: LogFormat,
    /// Log every DNS query (privacy-sensitive, off by default).
    pub query_log: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            console: true,
            file: None,
            format: LogFormat::Text,
            query_log: false,
        }
    }
}

fn env_str(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.trim().is_empty())
}

fn parse_value<T>(value: &str, key: &str) -> Result<T>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    value
        .trim()
        .parse()
        .map_err(|err| Error::Config(format!("{key}: {err}")))
}

fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_csv<T>(value: &str) -> Result<Vec<T>>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    split_csv(value)
        .iter()
        .map(|item| {
            item.parse()
                .map_err(|err| Error::Config(format!("invalid value {item:?}: {err}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn toml_roundtrip() {
        let config = Config::default();
        let text = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(config, parsed);
    }

    #[test]
    fn sample_config_is_not_empty() {
        let sample = Config::sample_toml();
        assert!(sample.contains("[server]"));
        assert!(sample.contains("[recursion]"));
        toml::from_str::<Config>(&sample).unwrap();
    }

    #[test]
    fn rejects_unknown_fields() {
        let result: std::result::Result<Config, _> = toml::from_str("[server]\nbogus = 1\n");
        assert!(result.is_err());
    }

    #[test]
    fn rejects_bad_udp_payload() {
        let mut config = Config::default();
        config.server.max_udp_payload = 128;
        assert!(config.validate().is_err());
    }

    #[test]
    fn acl_mode_requires_valid_acl() {
        let mut config = Config::default();
        config.recursion.mode = RecursionMode::UseSpecifiedNetworkAcl;
        config.recursion.network_acl = vec!["not-a-network".into()];
        assert!(config.validate().is_err());
        config.recursion.network_acl = vec!["127.0.0.1".into()];
        config.validate().unwrap();
    }

    #[test]
    fn parses_recursion_modes() {
        assert_eq!(
            "allow".parse::<RecursionMode>().unwrap(),
            RecursionMode::Allow
        );
        assert_eq!(
            "private".parse::<RecursionMode>().unwrap(),
            RecursionMode::AllowOnlyForPrivateNetworks
        );
        assert!("bogus".parse::<RecursionMode>().is_err());
    }
}
