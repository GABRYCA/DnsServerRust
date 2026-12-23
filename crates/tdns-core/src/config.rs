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
use tdns_proto::name::NameExt;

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
    pub dhcp: DhcpConfig,
    pub transports: TransportsConfig,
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
        if let Some(value) = env_str("TDNS_RECURSION_DNSSEC_VALIDATION") {
            self.recursion.dnssec_validation =
                parse_value(&value, "TDNS_RECURSION_DNSSEC_VALIDATION")?;
        }
        if let Some(value) = env_str("TDNS_CACHE_ENABLED") {
            self.cache.enabled = parse_value(&value, "TDNS_CACHE_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_CACHE_SERVE_STALE") {
            self.cache.serve_stale = parse_value(&value, "TDNS_CACHE_SERVE_STALE")?;
        }
        if let Some(value) = env_str("TDNS_CACHE_PREFETCH") {
            self.cache.prefetch_enabled = parse_value(&value, "TDNS_CACHE_PREFETCH")?;
        }
        if let Some(value) = env_str("TDNS_QPM_ENABLED") {
            self.server.qpm_enabled = parse_value(&value, "TDNS_QPM_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_QPM_BYPASS") {
            self.server.qpm_bypass = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_QPM_SAMPLE_MINUTES") {
            self.server.qpm_sample_minutes = parse_value(&value, "TDNS_QPM_SAMPLE_MINUTES")?;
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
        if let Some(value) = env_str("TDNS_DOT_ENABLED") {
            self.transports.dot_enabled = parse_value(&value, "TDNS_DOT_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_DOT_LISTEN") {
            self.transports.dot_listen = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_DOQ_ENABLED") {
            self.transports.doq_enabled = parse_value(&value, "TDNS_DOQ_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_DOQ_LISTEN") {
            self.transports.doq_listen = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_TLS_CERTIFICATE") {
            self.transports.tls_certificate = Some(PathBuf::from(value));
        }
        if let Some(value) = env_str("TDNS_TLS_PRIVATE_KEY") {
            self.transports.tls_private_key = Some(PathBuf::from(value));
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
        // Parse every trust anchor so a typo is reported at startup.
        for line in &self.recursion.trust_anchors {
            if !line.trim().is_empty() {
                crate::dnssec_validate::parse_anchor_line(line)?;
            }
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
        if self.cache.serve_stale_ttl_secs > 604_800 {
            return Err(Error::Config(
                "cache.serve_stale_ttl_secs must not exceed 604800 (7 days)".into(),
            ));
        }
        if !(10..=900).contains(&self.cache.serve_stale_reset_ttl_secs) {
            return Err(Error::Config(
                "cache.serve_stale_reset_ttl_secs must be between 10 and 900".into(),
            ));
        }
        if self.cache.serve_stale_max_wait_ms > 10_000 {
            return Err(Error::Config(
                "cache.serve_stale_max_wait_ms must not exceed 10000".into(),
            ));
        }
        if !(1..=60).contains(&self.server.qpm_sample_minutes) {
            return Err(Error::Config(
                "server.qpm_sample_minutes must be between 1 and 60".into(),
            ));
        }
        // Parses every QPM CIDR, so a typo is reported at startup.
        crate::ratelimit::RateLimiter::new(&self.server)?;
        if self.api.enabled && self.api.session_ttl_secs == 0 {
            return Err(Error::Config(
                "api.session_ttl_secs must be greater than zero".into(),
            ));
        }
        if self.server.domain.trim().is_empty() {
            return Err(Error::Config("server.domain must not be empty".into()));
        }
        self.dhcp.validate()?;
        self.transports.validate()?;
        self.zones.validate()?;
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
    /// Enforce the per-client query-per-minute limits.
    pub qpm_enabled: bool,
    /// QPM limit tuples. Empty selects the built-in Technitium-style
    /// defaults (see `ratelimit`).
    pub qpm_limits: Vec<QpmLimitConfig>,
    /// Client networks exempt from QPM limiting.
    pub qpm_bypass: Vec<String>,
    /// Averaging window for QPM limits, in minutes.
    pub qpm_sample_minutes: u32,
}

/// One query-per-minute limit tuple.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QpmLimitConfig {
    /// Client network in CIDR form. An unspecified address (`0.0.0.0`,
    /// `::`) matches the whole address family and buckets clients by the
    /// prefix length.
    pub network: String,
    /// Queries per minute allowed for UDP clients of this network. `0` is
    /// unlimited.
    pub udp_per_min: u64,
    /// Queries per minute allowed for TCP and DoH clients. `0` is unlimited.
    pub tcp_per_min: u64,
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
            qpm_enabled: true,
            qpm_limits: Vec::new(),
            qpm_bypass: Vec::new(),
            qpm_sample_minutes: 5,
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
    /// Validate DNSSEC for iterative (and stub-zone) resolution.
    pub dnssec_validation: bool,
    /// DS records as text lines (`"example.com. IN DS 12345 13 2 AB..CD"`).
    /// Empty selects the built-in root anchors.
    pub trust_anchors: Vec<String>,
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
            dnssec_validation: true,
            trust_anchors: Vec::new(),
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
    /// Keep expired answers for a while and serve them when upstreams fail
    /// (RFC 8767).
    pub serve_stale: bool,
    /// How long an expired answer may still be served, capped at 7 days.
    pub serve_stale_ttl_secs: u64,
    /// TTL written into stale answers before they are served.
    pub serve_stale_answer_ttl_secs: u32,
    /// TTL given back to a stale entry when its refresh fails.
    pub serve_stale_reset_ttl_secs: u64,
    /// Longest wait for a refresh before a stale answer is served anyway.
    pub serve_stale_max_wait_ms: u64,
    /// Refresh entries that are about to expire while serving them.
    pub prefetch_enabled: bool,
    /// Entries whose original TTL is below this are not prefetched.
    pub prefetch_eligibility_secs: u64,
    /// Prefetch once the remaining TTL drops to this value. `0` disables it.
    pub prefetch_trigger_secs: u64,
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
            serve_stale: true,
            serve_stale_ttl_secs: 259_200,
            serve_stale_answer_ttl_secs: 30,
            serve_stale_reset_ttl_secs: 30,
            serve_stale_max_wait_ms: 1_800,
            prefetch_enabled: true,
            prefetch_eligibility_secs: 2,
            prefetch_trigger_secs: 9,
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
    /// ACL for dynamic updates (RFC 2136). Empty denies updates.
    pub allow_update_from: Vec<String>,
    /// TSIG keys used to authenticate zone transfers and NOTIFY messages.
    pub tsig_keys: Vec<TsigKeyConfig>,
}

impl Default for ZonesConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("data/zones"),
            auto_reload: true,
            default_ttl: 300,
            allow_axfr_from: Vec::new(),
            allow_update_from: Vec::new(),
            tsig_keys: Vec::new(),
        }
    }
}

impl ZonesConfig {
    /// Check invariants that serde cannot express: TSIG key names must be
    /// valid and unique, and their secrets must decode to at least 16 bytes.
    pub fn validate(&self) -> Result<()> {
        // Parse the update ACL so a typo is reported at startup.
        NetworkAcl::parse(&self.allow_update_from)?;
        let mut seen = std::collections::HashSet::new();
        for key in &self.tsig_keys {
            let name = crate::tsig::parse_key_name(&key.name)?;
            if !seen.insert(name.canonical()) {
                return Err(Error::Config(format!("duplicate TSIG key {name}")));
            }
            let secret = crate::tsig::decode_secret(&key.secret_base64)?;
            if secret.len() < 16 {
                return Err(Error::Config(format!(
                    "TSIG key {name}: secret must decode to at least 16 bytes"
                )));
            }
        }
        Ok(())
    }
}

/// One TSIG key in the configuration file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TsigKeyConfig {
    /// Key name, e.g. `"xfr-key."`.
    pub name: String,
    /// Shared secret, base64 encoded.
    pub secret_base64: String,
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

/// DHCPv4 server settings (`[dhcp]` in the configuration file).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DhcpConfig {
    pub enabled: bool,
    pub scopes: Vec<DhcpScopeConfig>,
    /// JSON file mirroring the lease table across restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leases_file: Option<PathBuf>,
}

impl DhcpConfig {
    /// Check invariants that serde cannot express.
    pub fn validate(&self) -> Result<()> {
        for scope in &self.scopes {
            scope.validate()?;
        }
        Ok(())
    }
}

/// One DHCPv4 address pool served on a single interface address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DhcpScopeConfig {
    /// Unique scope name, also used as the round-robin cursor key.
    pub name: String,
    pub enabled: bool,
    /// UDP address the scope listens on, e.g. `192.168.1.1:67`.
    pub bind: SocketAddr,
    pub starting_address: Ipv4Addr,
    pub ending_address: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub lease_time_secs: u64,
    /// Domain handed out via option 15.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    /// DNS servers handed out via option 6.
    pub dns_servers: Vec<Ipv4Addr>,
    /// Default gateway handed out via option 3.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router: Option<Ipv4Addr>,
    /// Server identifier (option 54 / `siaddr`); defaults to the bind address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_address: Option<Ipv4Addr>,
    /// Domains handed out via option 119.
    pub domain_search_list: Vec<String>,
    /// Addresses inside the range that are never leased.
    pub exclusions: Vec<Ipv4Addr>,
    /// MAC address (e.g. `aa:bb:cc:dd:ee:ff`) to fixed address mappings.
    pub reservations: std::collections::HashMap<String, Ipv4Addr>,
    /// Only hand out addresses that have a reservation for the client MAC.
    pub allow_only_reserved_leases: bool,
    /// Publish A/PTR records for acknowledged leases.
    pub dns_updates: bool,
    pub dns_ttl: u32,
    /// Forward zone for dynamic records; defaults to `domain_name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_zone: Option<String>,
}

impl Default for DhcpScopeConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            bind: SocketAddr::from(([0, 0, 0, 0], 67)),
            starting_address: Ipv4Addr::UNSPECIFIED,
            ending_address: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Ipv4Addr::UNSPECIFIED,
            lease_time_secs: 86_400,
            domain_name: None,
            dns_servers: Vec::new(),
            router: None,
            server_address: None,
            domain_search_list: Vec::new(),
            exclusions: Vec::new(),
            reservations: std::collections::HashMap::new(),
            allow_only_reserved_leases: false,
            dns_updates: true,
            dns_ttl: 900,
            dns_zone: None,
        }
    }
}

impl DhcpScopeConfig {
    /// Check invariants that serde cannot express.
    pub fn validate(&self) -> Result<()> {
        if self.bind.port() == 0 {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: bind port must be greater than zero",
                self.name
            )));
        }
        if self.starting_address > self.ending_address {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: starting_address {} must not be greater than ending_address {}",
                self.name, self.starting_address, self.ending_address
            )));
        }
        if self.subnet_mask == Ipv4Addr::UNSPECIFIED {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: subnet_mask must not be 0.0.0.0",
                self.name
            )));
        }
        for (mac, address) in &self.reservations {
            if crate::dhcp::parse_mac(mac).is_none() {
                return Err(Error::Config(format!(
                    "dhcp scope {:?}: invalid reservation MAC address {mac:?}",
                    self.name
                )));
            }
            if !(self.starting_address..=self.ending_address).contains(address) {
                return Err(Error::Config(format!(
                    "dhcp scope {:?}: reservation {address} for {mac} is outside {}..{}",
                    self.name, self.starting_address, self.ending_address
                )));
            }
        }
        Ok(())
    }
}

/// Encrypted DNS listener settings (`[transports]` in the configuration
/// file): DNS-over-TLS (RFC 7858) and DNS-over-QUIC (RFC 9250).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportsConfig {
    pub dot_enabled: bool,
    /// Addresses bound for DNS-over-TLS.
    pub dot_listen: Vec<SocketAddr>,
    pub doq_enabled: bool,
    /// Addresses bound for DNS-over-QUIC.
    pub doq_listen: Vec<SocketAddr>,
    /// Accepted for forward compatibility; DNS-over-HTTP/3 is not served yet.
    pub doh3_enabled: bool,
    /// PEM certificate chain. Compatibility note: upstream Technitium uses a
    /// single PKCS#12 file (`certificate.pfx`) plus a password; we accept a
    /// PEM certificate and key instead because RustCrypto's PKCS#12 support
    /// would add another dependency.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_certificate: Option<PathBuf>,
    /// PEM private key (PKCS#8, SEC1 or PKCS#1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_private_key: Option<PathBuf>,
}

impl TransportsConfig {
    /// Check invariants that serde cannot express.
    pub fn validate(&self) -> Result<()> {
        if self.dot_enabled {
            for address in &self.dot_listen {
                if address.port() == 53 {
                    return Err(Error::Config(format!(
                        "transports.dot_listen {address} must not use port 53 (plain DNS)"
                    )));
                }
            }
        }
        if self.doq_enabled {
            for address in &self.doq_listen {
                if address.port() == 53 {
                    return Err(Error::Config(format!(
                        "transports.doq_listen {address} must not use port 53 (plain DNS)"
                    )));
                }
            }
        }
        if (self.dot_enabled || self.doq_enabled)
            && (self.tls_certificate.is_none() || self.tls_private_key.is_none())
        {
            return Err(Error::Config(
                "transports.tls_certificate and transports.tls_private_key are required when DoT or DoQ is enabled"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl Default for TransportsConfig {
    fn default() -> Self {
        Self {
            dot_enabled: false,
            dot_listen: vec![
                "0.0.0.0:853".parse().expect("valid default"),
                "[::]:853".parse().expect("valid default"),
            ],
            doq_enabled: false,
            doq_listen: vec![
                "0.0.0.0:853".parse().expect("valid default"),
                "[::]:853".parse().expect("valid default"),
            ],
            doh3_enabled: false,
            tls_certificate: None,
            tls_private_key: None,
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
    fn update_acl_is_validated() {
        let mut config = Config::default();
        config.zones.allow_update_from = vec!["not-an-ip".into()];
        assert!(config.validate().is_err());

        config.zones.allow_update_from = vec!["127.0.0.1/32".into()];
        config.validate().unwrap();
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
    fn serve_stale_defaults_and_bounds() {
        let config = Config::default();
        assert!(config.cache.serve_stale);
        assert_eq!(config.cache.serve_stale_ttl_secs, 259_200);
        assert_eq!(config.cache.serve_stale_answer_ttl_secs, 30);
        assert_eq!(config.cache.serve_stale_reset_ttl_secs, 30);
        assert_eq!(config.cache.serve_stale_max_wait_ms, 1800);
        assert!(config.cache.prefetch_enabled);
        assert_eq!(config.cache.prefetch_eligibility_secs, 2);
        assert_eq!(config.cache.prefetch_trigger_secs, 9);

        let mut config = Config::default();
        config.cache.serve_stale_ttl_secs = 604_801;
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.cache.serve_stale_reset_ttl_secs = 9;
        assert!(config.validate().is_err());
        config.cache.serve_stale_reset_ttl_secs = 901;
        assert!(config.validate().is_err());
        config.cache.serve_stale_reset_ttl_secs = 900;
        config.validate().unwrap();

        let mut config = Config::default();
        config.cache.serve_stale_max_wait_ms = 10_001;
        assert!(config.validate().is_err());
    }

    #[test]
    fn qpm_defaults_and_validation() {
        let config = Config::default();
        assert!(config.server.qpm_enabled);
        assert!(config.server.qpm_limits.is_empty());
        assert!(config.server.qpm_bypass.is_empty());
        assert_eq!(config.server.qpm_sample_minutes, 5);

        let mut config = Config::default();
        config.server.qpm_limits = vec![QpmLimitConfig {
            network: "not-a-network".into(),
            udp_per_min: 1,
            tcp_per_min: 1,
        }];
        assert!(config.validate().is_err());
        config.server.qpm_limits = vec![QpmLimitConfig {
            network: "10.0.0.0/8".into(),
            udp_per_min: 1,
            tcp_per_min: 1,
        }];
        config.validate().unwrap();

        let mut config = Config::default();
        config.server.qpm_bypass = vec!["nope".into()];
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.server.qpm_sample_minutes = 0;
        assert!(config.validate().is_err());
        config.server.qpm_sample_minutes = 61;
        assert!(config.validate().is_err());
        config.server.qpm_sample_minutes = 60;
        config.validate().unwrap();
    }

    #[test]
    fn parses_qpm_limit_toml() {
        let config: Config = toml::from_str(
            r#"
            [[server.qpm_limits]]
            network = "10.0.0.0/8"
            udp_per_min = 600
            tcp_per_min = 300
            "#,
        )
        .unwrap();
        assert_eq!(config.server.qpm_limits.len(), 1);
        assert_eq!(config.server.qpm_limits[0].tcp_per_min, 300);
    }

    #[test]
    fn transports_default_to_disabled() {
        let config = Config::default();
        assert!(!config.transports.dot_enabled);
        assert!(!config.transports.doq_enabled);
        assert!(!config.transports.doh3_enabled);
        assert_eq!(
            config.transports.dot_listen[0],
            "0.0.0.0:853".parse().unwrap()
        );
        assert_eq!(
            config.transports.doq_listen[0],
            "0.0.0.0:853".parse().unwrap()
        );
        assert!(config.transports.tls_certificate.is_none());
        assert!(config.transports.tls_private_key.is_none());
    }

    #[test]
    fn transports_reject_port_53() {
        let mut config = Config::default();
        config.transports.dot_enabled = true;
        config.transports.dot_listen = vec!["127.0.0.1:53".parse().unwrap()];
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.transports.doq_enabled = true;
        config.transports.doq_listen = vec!["127.0.0.1:53".parse().unwrap()];
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn transports_require_certificate_when_enabled() {
        let mut config = Config::default();
        config.transports.dot_enabled = true;
        assert!(config.validate().is_err());

        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        assert!(config.validate().is_err());
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        config.validate().unwrap();

        let mut config = Config::default();
        config.transports.doq_enabled = true;
        assert!(config.validate().is_err());
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        config.validate().unwrap();
    }

    #[test]
    fn parses_transports_toml() {
        let config: Config = toml::from_str(
            r#"
            [transports]
            dot_enabled = true
            dot_listen = ["127.0.0.1:8853"]
            doq_enabled = true
            doq_listen = ["127.0.0.1:8854"]
            doh3_enabled = true
            tls_certificate = "cert.pem"
            tls_private_key = "key.pem"
            "#,
        )
        .unwrap();
        assert!(config.transports.dot_enabled);
        assert_eq!(config.transports.dot_listen.len(), 1);
        assert!(config.transports.doq_enabled);
        assert!(config.transports.doh3_enabled);
        assert_eq!(
            config.transports.tls_certificate.as_deref(),
            Some(Path::new("cert.pem"))
        );
        config.validate().unwrap();

        let result: std::result::Result<Config, _> = toml::from_str("[transports]\nbogus = true\n");
        assert!(result.is_err());
    }

    #[test]
    fn dnssec_validation_defaults_and_trust_anchors() {
        let config = Config::default();
        assert!(config.recursion.dnssec_validation);
        assert!(config.recursion.trust_anchors.is_empty());

        let mut config = Config::default();
        config.recursion.trust_anchors = vec!["not a ds record".into()];
        assert!(config.validate().is_err());

        config.recursion.trust_anchors = vec!["example.com. IN DS 12345 13 2 AB".into()];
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

    #[test]
    fn tsig_keys_are_validated() {
        let mut config = Config::default();
        config.zones.tsig_keys = vec![TsigKeyConfig {
            name: "k1.".into(),
            secret_base64: "c29tZS1zdXBlci1zZWNyZXQtc2VjcmV0".into(),
        }];
        config.validate().unwrap();

        // Duplicate names are rejected.
        let mut duplicate = config.clone();
        duplicate.zones.tsig_keys.push(TsigKeyConfig {
            name: "K1".into(),
            secret_base64: "c29tZS1zdXBlci1zZWNyZXQtc2VjcmV0".into(),
        });
        assert!(duplicate.validate().is_err());

        // Secrets must be base64 and at least 16 bytes.
        let mut short = config.clone();
        short.zones.tsig_keys[0].secret_base64 = "c2hvcnQ=".into();
        assert!(short.validate().is_err());
        let mut not_base64 = config.clone();
        not_base64.zones.tsig_keys[0].secret_base64 = "not base64!".into();
        assert!(not_base64.validate().is_err());

        // Names must be valid DNS names.
        let mut bad_name = config.clone();
        bad_name.zones.tsig_keys[0].name = "bad name".into();
        assert!(bad_name.validate().is_err());
    }
}
