//! Configuration model, TOML loading and environment overrides.
//!
//! Precedence: built-in defaults < TOML file < `TDNS_*` environment variables.

use std::{
    collections::BTreeMap,
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use tdns_proto::name::NameExt;

use crate::{
    acl::{NetworkAcl, is_private_address},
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
    pub apps: AppsConfig,
    pub cluster: ClusterConfig,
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
        if let Some(value) = env_str("TDNS_EDNS_COOKIES_ENABLED") {
            self.server.edns_cookies_enabled = parse_value(&value, "TDNS_EDNS_COOKIES_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_COOKIE_SECRET") {
            self.server.cookie_secret = Some(value);
        }
        if let Some(value) = env_str("TDNS_EDNS_PADDING_ENABLED") {
            self.server.edns_padding_enabled = parse_value(&value, "TDNS_EDNS_PADDING_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_EDNS_PADDING_BLOCK_SIZE") {
            self.server.edns_padding_block_size =
                parse_value(&value, "TDNS_EDNS_PADDING_BLOCK_SIZE")?;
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
        if let Some(value) = env_str("TDNS_UPSTREAM_ENDPOINTS") {
            let mut endpoints = Vec::new();
            for part in value.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                endpoints.push(parse_upstream_endpoint(
                    part,
                    self.recursion.forwarder_protocol,
                )?);
            }
            self.recursion.upstream_endpoints = endpoints;
        }
        if let Some(value) = env_str("TDNS_RECURSION_DNSSEC_VALIDATION") {
            self.recursion.dnssec_validation =
                parse_value(&value, "TDNS_RECURSION_DNSSEC_VALIDATION")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_ECS_ENABLED") {
            self.recursion.ecs_enabled = parse_value(&value, "TDNS_RECURSION_ECS_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_ECS_IPV4_PREFIX") {
            self.recursion.ecs_ipv4_prefix = parse_value(&value, "TDNS_RECURSION_ECS_IPV4_PREFIX")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_ECS_IPV6_PREFIX") {
            self.recursion.ecs_ipv6_prefix = parse_value(&value, "TDNS_RECURSION_ECS_IPV6_PREFIX")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_ECS_IPV4_OVERRIDE") {
            self.recursion.ecs_ipv4_override =
                Some(parse_value(&value, "TDNS_RECURSION_ECS_IPV4_OVERRIDE")?);
        }
        if let Some(value) = env_str("TDNS_RECURSION_ECS_IPV6_OVERRIDE") {
            self.recursion.ecs_ipv6_override =
                Some(parse_value(&value, "TDNS_RECURSION_ECS_IPV6_OVERRIDE")?);
        }
        if let Some(value) = env_str("TDNS_RECURSION_QNAME_MINIMISATION") {
            self.recursion.qname_minimisation =
                parse_value(&value, "TDNS_RECURSION_QNAME_MINIMISATION")?;
        }
        if let Some(value) = env_str("TDNS_RECURSION_RANDOMIZE_NAME") {
            self.recursion.randomize_name = parse_value(&value, "TDNS_RECURSION_RANDOMIZE_NAME")?;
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
        if let Some(value) = env_str("TDNS_CACHE_PERSIST") {
            self.cache.persist = parse_value(&value, "TDNS_CACHE_PERSIST")?;
        }
        if let Some(value) = env_str("TDNS_CACHE_PERSIST_FILE") {
            self.cache.persist_file = Some(PathBuf::from(value));
        }
        if let Some(value) = env_str("TDNS_STATS_FILE") {
            self.server.stats_file = Some(PathBuf::from(value));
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
        if let Some(value) = env_str("TDNS_BLOCKLIST_ALLOWLIST_URLS") {
            self.blocklist.allowlist_urls = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_UPDATE_CHECK") {
            self.server.update_check = parse_value(&value, "TDNS_UPDATE_CHECK")?;
        }
        if let Some(value) = env_str("TDNS_API_ENABLED") {
            self.api.enabled = parse_value(&value, "TDNS_API_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_API_LISTEN") {
            self.api.listen = parse_value(&value, "TDNS_API_LISTEN")?;
        }
        if let Some(value) = env_str("TDNS_LDAP_ENABLED") {
            self.api.ldap.enabled = parse_value(&value, "TDNS_LDAP_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_LDAP_SERVER") {
            self.api.ldap.server = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_PORT") {
            self.api.ldap.port = parse_value(&value, "TDNS_LDAP_PORT")?;
        }
        if let Some(value) = env_str("TDNS_LDAP_SSL") {
            self.api.ldap.ssl = LdapSslMode::from_str(&value)
                .map_err(|err| Error::Config(format!("TDNS_LDAP_SSL: {err}")))?;
        }
        if let Some(value) = env_str("TDNS_LDAP_IGNORE_CERTIFICATE_ERRORS") {
            self.api.ldap.ignore_certificate_errors =
                parse_value(&value, "TDNS_LDAP_IGNORE_CERTIFICATE_ERRORS")?;
        }
        if let Some(value) = env_str("TDNS_LDAP_BIND_USERNAME") {
            self.api.ldap.bind_username = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_BIND_PASSWORD") {
            self.api.ldap.bind_password = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_SEARCH_BASE") {
            self.api.ldap.search_base = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_USER_SEARCH_FILTER") {
            self.api.ldap.user_search_filter = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_GROUP_ATTRIBUTE") {
            self.api.ldap.group_attribute = value;
        }
        if let Some(value) = env_str("TDNS_LDAP_ALLOW_SIGNUP") {
            self.api.ldap.allow_signup = parse_value(&value, "TDNS_LDAP_ALLOW_SIGNUP")?;
        }
        if let Some(value) = env_str("TDNS_LDAP_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS") {
            self.api.ldap.allow_signup_only_for_mapped_users =
                parse_value(&value, "TDNS_LDAP_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS")?;
        }
        if let Some(value) = env_str("TDNS_SSO_ENABLED") {
            self.api.sso.enabled = parse_value(&value, "TDNS_SSO_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_SSO_AUTHORITY") {
            self.api.sso.authority = value;
        }
        if let Some(value) = env_str("TDNS_SSO_CLIENT_ID") {
            self.api.sso.client_id = value;
        }
        if let Some(value) = env_str("TDNS_SSO_CLIENT_SECRET") {
            self.api.sso.client_secret = value;
        }
        if let Some(value) = env_str("TDNS_SSO_METADATA_ADDRESS") {
            self.api.sso.metadata_address = value;
        }
        if let Some(value) = env_str("TDNS_SSO_SCOPES") {
            self.api.sso.scopes = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_SSO_REDIRECT_URL") {
            self.api.sso.redirect_url = value;
        }
        if let Some(value) = env_str("TDNS_SSO_ALLOW_SIGNUP") {
            self.api.sso.allow_signup = parse_value(&value, "TDNS_SSO_ALLOW_SIGNUP")?;
        }
        if let Some(value) = env_str("TDNS_SSO_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS") {
            self.api.sso.allow_signup_only_for_mapped_users =
                parse_value(&value, "TDNS_SSO_ALLOW_SIGNUP_ONLY_FOR_MAPPED_USERS")?;
        }
        if let Some(value) = env_str("TDNS_SSO_MANAGED_GROUPS") {
            self.api.sso.managed_groups = parse_value(&value, "TDNS_SSO_MANAGED_GROUPS")?;
        }
        if let Some(value) = env_str("TDNS_LOG_LEVEL") {
            self.logging.level = value;
        }
        if let Some(value) = env_str("TDNS_LOG_MAX_FILE_DAYS") {
            self.logging.max_file_days = parse_value(&value, "TDNS_LOG_MAX_FILE_DAYS")?;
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
        if let Some(value) = env_str("TDNS_DOH3_ENABLED") {
            self.transports.doh3_enabled = parse_value(&value, "TDNS_DOH3_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_DOH3_LISTEN") {
            self.transports.doh3_listen = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_TLS_CERTIFICATE") {
            self.transports.tls_certificate = Some(PathBuf::from(value));
        }
        if let Some(value) = env_str("TDNS_TLS_PRIVATE_KEY") {
            self.transports.tls_private_key = Some(PathBuf::from(value));
        }
        if let Some(value) = env_str("TDNS_APPS_ENABLED") {
            self.apps.enabled = split_csv(&value);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_ENABLED") {
            self.cluster.enabled = parse_value(&value, "TDNS_CLUSTER_ENABLED")?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_ROLE") {
            self.cluster.role = value
                .trim()
                .parse()
                .map_err(|err| Error::Config(format!("TDNS_CLUSTER_ROLE: {err}")))?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_PRIMARY_URL") {
            self.cluster.primary_url = Some(value);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_DOMAIN") {
            self.cluster.cluster_domain = Some(value);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_POLL_INTERVAL_SECS") {
            self.cluster.poll_interval_secs =
                parse_value(&value, "TDNS_CLUSTER_POLL_INTERVAL_SECS")?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_HEARTBEAT_INTERVAL_SECS") {
            self.cluster.heartbeat_interval_secs =
                parse_value(&value, "TDNS_CLUSTER_HEARTBEAT_INTERVAL_SECS")?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_API_TOKEN") {
            self.cluster.api_token = Some(value);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_ZONE_SYNC") {
            self.cluster.zone_sync = value
                .trim()
                .parse()
                .map_err(|err| Error::Config(format!("TDNS_CLUSTER_ZONE_SYNC: {err}")))?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_CATALOG_ZONE") {
            self.cluster.catalog_zone = Some(value);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_PRIMARY_DNS") {
            self.cluster.primary_dns = Some(parse_value(&value, "TDNS_CLUSTER_PRIMARY_DNS")?);
        }
        if let Some(value) = env_str("TDNS_CLUSTER_SECONDARY_DNS") {
            self.cluster.secondary_dns = parse_csv(&value)?;
        }
        if let Some(value) = env_str("TDNS_CLUSTER_TRANSFER_TSIG_KEY") {
            self.cluster.transfer_tsig_key = Some(value);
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
        if self.server.update_check && self.server.update_check_interval_secs == 0 {
            return Err(Error::Config(
                "server.update_check_interval_secs must be greater than zero".into(),
            ));
        }
        if let Some(secret) = &self.server.cookie_secret
            && decode_cookie_secret(secret).is_none()
        {
            return Err(Error::Config(
                "server.cookie_secret must be 32 hex characters (128-bit key)".into(),
            ));
        }
        if self.server.edns_padding_block_size < 16 {
            return Err(Error::Config(
                "server.edns_padding_block_size must be at least 16".into(),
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
        if self.recursion.ecs_ipv4_prefix > 32 {
            return Err(Error::Config(
                "recursion.ecs_ipv4_prefix must be between 0 and 32".into(),
            ));
        }
        if self.recursion.ecs_ipv6_prefix > 128 {
            return Err(Error::Config(
                "recursion.ecs_ipv6_prefix must be between 0 and 128".into(),
            ));
        }
        // Endpoint syntax (SNI parse, path rules, list exclusivity) is
        // checked so a typo is reported at startup, not per-query.
        validate_upstream_endpoints(&self.recursion)?;
        // A malformed proxy URL must fail at startup: the forwarder never
        // silently bypasses a configured tunnel.
        if self.recursion.proxy.parse()?.is_some()
            && self
                .recursion
                .upstream_endpoints
                .iter()
                .any(|endpoint| endpoint.protocol == ForwarderProtocol::Doq)
        {
            return Err(Error::Config(
                "recursion.proxy cannot tunnel DNS-over-QUIC upstreams; remove the doq endpoint \
                 or disable the proxy"
                    .into(),
            ));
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
        if self
            .cache
            .persist_file
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(Error::Config("cache.persist_file must not be empty".into()));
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
        self.apps.validate()?;
        self.cluster.validate()?;
        self.api.ldap.validate()?;
        self.api.sso.validate()?;
        Ok(())
    }

    /// Write this configuration to `path` atomically: the TOML document is
    /// written to a temporary file in the same directory and then renamed
    /// over the destination. The configuration is validated first so a bad
    /// document is never written.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let text = toml::to_string_pretty(self)
            .map_err(|err| Error::Config(format!("cannot serialize configuration: {err}")))?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                Error::Config(format!("cannot create {}: {err}", parent.display()))
            })?;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("tdns.toml");
        let tmp = path.with_file_name(format!(".{file_name}.tmp"));
        std::fs::write(&tmp, text)
            .map_err(|err| Error::Config(format!("cannot write {}: {err}", tmp.display())))?;
        std::fs::rename(&tmp, path).map_err(|err| {
            let _ = std::fs::remove_file(&tmp);
            Error::Config(format!("cannot replace {}: {err}", path.display()))
        })?;
        Ok(())
    }

    /// A copy of this configuration with every secret replaced by
    /// [`REDACTED`], for API responses and logs.
    pub fn redacted(&self) -> Config {
        let mut copy = self.clone();
        let redact = |value: &mut String| {
            if !value.is_empty() {
                *value = REDACTED.to_owned();
            }
        };
        redact(&mut copy.api.ldap.bind_password);
        redact(&mut copy.api.sso.client_secret);
        if let Some(password) = &mut copy.recursion.proxy.password {
            redact(password);
        }
        if let Some(secret) = &mut copy.server.cookie_secret {
            redact(secret);
        }
        if let Some(token) = &mut copy.cluster.api_token {
            redact(token);
        }
        for key in &mut copy.zones.tsig_keys {
            redact(&mut key.secret_base64);
        }
        copy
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
    /// Answer EDNS Client Cookies (RFC 7873/9018): issue a server cookie to
    /// clients carrying an 8-byte client cookie (`TDNS_EDNS_COOKIES_ENABLED`).
    /// Off by default for upstream parity (Technitium never sends cookies).
    pub edns_cookies_enabled: bool,
    /// 128-bit SipHash key for server cookies, as 32 hex characters
    /// (`TDNS_COOKIE_SECRET`). When unset a random secret is generated per
    /// process, so cookies stop verifying across restarts (permitted by
    /// RFC 9018: clients re-learn). Several anycast nodes sharing a secret
    /// validate each other's cookies. Redacted in settings output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie_secret: Option<String>,
    /// Pad responses to `edns_padding_block_size` on encrypted transports
    /// when the client sent the EDNS Padding option (RFC 7830/8467)
    /// (`TDNS_EDNS_PADDING_ENABLED`). Padding is never used on UDP or plain
    /// TCP.
    pub edns_padding_enabled: bool,
    /// Response padding block size in octets (RFC 8467 recommends 468).
    pub edns_padding_block_size: u16,
    /// File where lifetime query statistics are persisted across restarts.
    /// Defaults to `data/stats.json`; an empty path disables persistence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats_file: Option<PathBuf>,
    /// Check GitHub for a newer release in the background and show it in the
    /// web console (`TDNS_UPDATE_CHECK`).
    pub update_check: bool,
    /// How often the release check runs, in seconds.
    pub update_check_interval_secs: u64,
}

/// Default stats state file when `server.stats_file` is not configured.
pub const DEFAULT_STATS_FILE: &str = "data/stats.json";

impl ServerConfig {
    /// Where lifetime query statistics are persisted, or `None` when
    /// persistence is disabled with an empty `stats_file`.
    pub fn stats_path(&self) -> Option<PathBuf> {
        self.stats_file
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty())
            .cloned()
    }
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

/// Decode a configured cookie secret: exactly 32 hex characters (16 bytes).
pub(crate) fn decode_cookie_secret(secret: &str) -> Option<[u8; 16]> {
    let bytes = secret.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[index] = ((hi << 4) | lo) as u8;
    }
    Some(out)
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
            edns_cookies_enabled: false,
            cookie_secret: None,
            edns_padding_enabled: true,
            edns_padding_block_size: 468,
            stats_file: Some(PathBuf::from(DEFAULT_STATS_FILE)),
            update_check: true,
            update_check_interval_secs: 21_600,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ForwarderProtocol {
    #[default]
    Udp,
    Tcp,
    /// DNS-over-TLS (RFC 7858) to port 853 unless an endpoint pins a port.
    Tls,
    /// DNS-over-HTTPS (RFC 8484, wire format) to port 443 unless pinned.
    /// Upstream coerces its legacy `HttpsJson` to `Https` at every config
    /// boundary (`DnsServer.cs:566-567`); the alias keeps old config files
    /// that say `httpsJson` loading as `Https`.
    #[serde(alias = "httpsJson")]
    Https,
    /// DNS-over-QUIC (RFC 9250) to port 853 unless an endpoint pins a port.
    /// Structured endpoints only: the legacy flat `forwarders` list keeps the
    /// UDP/TCP/DoT/DoH transports.
    Doq,
}

impl ForwarderProtocol {
    /// Default port when an endpoint does not pin one.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Doq => 853,
            Self::Https => 443,
        }
    }
}

impl FromStr for ForwarderProtocol {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "tls" | "dot" => Ok(Self::Tls),
            "doq" | "quic" => Ok(Self::Doq),
            // `httpsjson`/`doh-json` mirror upstream's coercion of the legacy
            // JSON transport to plain HTTPS (see the enum docs above).
            "https" | "doh" | "httpsjson" | "dohjson" | "doh-json" => Ok(Self::Https),
            other => Err(format!("unknown forwarder protocol {other:?}")),
        }
    }
}

/// One structured upstream resolver endpoint (upstream's `NameServerAddress`
/// model): a protocol, a host (hostname or IP literal), an optional pinned
/// IP to dial, and optional port/path/SNI overrides.
///
/// ```toml
/// upstream_endpoints = [
///   { protocol = "tls",   host = "cloudflare-dns.com", ip = "1.1.1.1" },
///   { protocol = "https", host = "dns.quad9.net",      ip = "9.9.9.9" },
/// ]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamEndpointConfig {
    /// Transport for this endpoint. Unlike the legacy `forwarders` list,
    /// every endpoint carries its own protocol, so transports can be mixed.
    pub protocol: ForwarderProtocol,
    /// Hostname or IP literal. For `tls`/`https` this is the TLS identity
    /// (SNI and certificate name) unless `sni` overrides it.
    pub host: String,
    /// Pinned dial address (upstream's `(1.1.1.1)` syntax). The connection
    /// is made here while SNI/cert verification still use `host`/`sni`.
    /// Only meaningful with a hostname `host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// Listen port. `None` selects the protocol default (53/853/443).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTPS only: request path. `None` selects `/dns-query`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// TLS server name (SNI). `None` uses `host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

impl UpstreamEndpointConfig {
    /// Format the endpoint in the same string syntax that
    /// [`parse_upstream_endpoint`] accepts: `[scheme://]host[:port][/path]
    /// [(pinned-ip)]`. Used by the settings API so a WebUI round-trip keeps
    /// the per-endpoint protocol and pinned address.
    pub fn to_endpoint_string(&self) -> String {
        let mut out = String::new();
        match self.protocol {
            ForwarderProtocol::Udp => out.push_str("udp://"),
            ForwarderProtocol::Tcp => out.push_str("tcp://"),
            ForwarderProtocol::Tls => out.push_str("tls://"),
            ForwarderProtocol::Https => out.push_str("https://"),
            ForwarderProtocol::Doq => out.push_str("doq://"),
        }
        let host = self.host.as_str();
        if host.contains(':') && !host.starts_with('[') {
            out.push('[');
            out.push_str(host);
            out.push(']');
        } else {
            out.push_str(host);
        }
        if let Some(port) = self.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        if self.protocol == ForwarderProtocol::Https
            && let Some(path) = &self.path
        {
            out.push_str(path);
        }
        if let Some(ip) = self.ip {
            out.push_str(" (");
            if ip.is_ipv6() {
                out.push('[');
                out.push_str(&ip.to_string());
                out.push(']');
            } else {
                out.push_str(&ip.to_string());
            }
            out.push(')');
        }
        out
    }
}

impl Default for UpstreamEndpointConfig {
    fn default() -> Self {
        Self {
            protocol: ForwarderProtocol::Udp,
            host: String::new(),
            ip: None,
            port: None,
            path: None,
            sni: None,
        }
    }
}

/// Parse one upstream endpoint in upstream's string format
/// (`APIDOCS.md`): `host[:port] [(pinned-ip[:port])]`, with `https://`,
/// `tls://`/`dot://` scheme prefixes selecting the protocol and an
/// optional `/path` for HTTPS. Scheme-less entries use
/// `default_protocol`. IPv6 literals must be bracketed when a port is
/// present. Plain `http://` is rejected: encrypted forwarding never
/// downgrades to plaintext.
pub fn parse_upstream_endpoint(
    value: &str,
    default_protocol: ForwarderProtocol,
) -> Result<UpstreamEndpointConfig> {
    let err = |msg: String| Error::Config(format!("invalid upstream endpoint {value:?}: {msg}"));
    let mut rest = value.trim();

    // Optional pinned dial address in trailing parentheses: "( 1.1.1.1:853 )".
    let mut pin_ip: Option<IpAddr> = None;
    let mut pin_port: Option<u16> = None;
    if let Some(stripped) = rest.strip_suffix(')')
        && let Some(open) = stripped.rfind('(')
    {
        let pin = stripped[open + 1..].trim();
        if let Ok(socket) = pin.parse::<SocketAddr>() {
            pin_ip = Some(socket.ip());
            pin_port = Some(socket.port());
        } else if let Ok(ip) = pin.parse::<IpAddr>() {
            pin_ip = Some(ip);
        } else {
            return Err(err("bad pinned address in parentheses".into()));
        }
        rest = stripped[..open].trim_end();
    }

    let (protocol, authority_and_path) = if let Some(r) = rest.strip_prefix("https://") {
        (ForwarderProtocol::Https, r)
    } else if let Some(r) = rest.strip_prefix("tls://") {
        (ForwarderProtocol::Tls, r)
    } else if let Some(r) = rest.strip_prefix("dot://") {
        (ForwarderProtocol::Tls, r)
    } else if let Some(r) = rest.strip_prefix("doq://") {
        (ForwarderProtocol::Doq, r)
    } else if let Some(r) = rest.strip_prefix("quic://") {
        (ForwarderProtocol::Doq, r)
    } else if let Some(r) = rest.strip_prefix("tcp://") {
        (ForwarderProtocol::Tcp, r)
    } else if let Some(r) = rest.strip_prefix("udp://") {
        (ForwarderProtocol::Udp, r)
    } else if rest.starts_with("h3://") || rest.starts_with("http3://") {
        return Err(err(
            "DoH3 (h3://) upstreams are not supported; use https:// for DoH or doq:// for DoQ"
                .into(),
        ));
    } else if rest.starts_with("http://") {
        return Err(err(
            "plain http:// is not allowed; use https:// for DNS-over-HTTPS".into(),
        ));
    } else {
        (default_protocol, rest)
    };

    let (authority, path) = if protocol == ForwarderProtocol::Https {
        match authority_and_path.find('/') {
            Some(index) => (
                &authority_and_path[..index],
                Some(authority_and_path[index..].to_owned()),
            ),
            None => (authority_and_path, None),
        }
    } else {
        (authority_and_path, None)
    };

    let (host, authority_port) = parse_endpoint_authority(authority).map_err(err)?;
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || "/@#?\\".contains(ch))
    {
        return Err(err("bad host".into()));
    }
    let port = match (authority_port, pin_port) {
        (Some(a), Some(b)) if a != b => {
            return Err(err(
                "conflicting ports in authority and pinned address".into()
            ));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };
    if pin_ip.is_some() && host.parse::<IpAddr>().is_ok() {
        return Err(err(
            "a pinned address requires a hostname host, not an IP literal".into(),
        ));
    }

    Ok(UpstreamEndpointConfig {
        protocol,
        host,
        ip: pin_ip,
        port,
        path,
        sni: None,
    })
}

/// Split an endpoint authority into `(host, port)`: `[v6]:port`, `[v6]`,
/// `host:port`, `host`, an IPv4 literal, or a bare IPv6 literal (no port).
fn parse_endpoint_authority(authority: &str) -> std::result::Result<(String, Option<u16>), String> {
    let parse_port = |text: &str| -> std::result::Result<u16, String> {
        text.parse::<u16>()
            .map_err(|_| format!("bad port {text:?}"))
    };
    if let Some(inner) = authority.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| "unterminated '[' in host".to_owned())?;
        return match tail.strip_prefix(':') {
            Some(port) => Ok((host.to_owned(), Some(parse_port(port)?))),
            None if tail.is_empty() => Ok((host.to_owned(), None)),
            _ => Err("unexpected characters after ']' in host".into()),
        };
    }
    if authority.parse::<IpAddr>().is_ok() {
        // IPv4 or bare IPv6 literal without a port.
        return Ok((authority.to_owned(), None));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Ok((host.to_owned(), Some(parse_port(port)?)))
        }
        _ => Ok((authority.to_owned(), None)),
    }
}

/// Validate the upstream endpoint selection of a [`RecursionConfig`]:
/// the legacy socket list and the structured endpoints are mutually
/// exclusive, and every endpoint must be dialable and, for encrypted
/// transports, present a parseable TLS identity. Used by startup
/// validation and by the live settings reload, so a bad endpoint can
/// never be installed into a running server.
pub(crate) fn validate_upstream_endpoints(recursion: &RecursionConfig) -> Result<()> {
    if !recursion.forwarders.is_empty() && !recursion.upstream_endpoints.is_empty() {
        return Err(Error::Config(
            "recursion.forwarders and recursion.upstream_endpoints are mutually exclusive; \
             configure one upstream list or the other"
                .into(),
        ));
    }
    // The flat list has no per-endpoint identity, so DoQ (which needs SNI and
    // certificate verification against a hostname) is structured-only.
    if recursion.forwarder_protocol == ForwarderProtocol::Doq && !recursion.forwarders.is_empty() {
        return Err(Error::Config(
            "recursion.forwarder_protocol = \"doq\" is not supported for the flat forwarders list; \
             configure DoQ upstreams through recursion.upstream_endpoints instead"
                .into(),
        ));
    }
    for endpoint in &recursion.upstream_endpoints {
        let host = endpoint.host.trim().trim_end_matches('.');
        if host.is_empty() {
            return Err(Error::Config(
                "recursion.upstream_endpoints: host must not be empty".into(),
            ));
        }
        if endpoint.port == Some(0) {
            return Err(Error::Config(
                "recursion.upstream_endpoints: port 0 is invalid".into(),
            ));
        }
        let host_is_ip = host.parse::<IpAddr>().is_ok();
        if endpoint.ip.is_some() && host_is_ip {
            return Err(Error::Config(
                "recursion.upstream_endpoints: an ip pin requires a hostname host, not an IP literal"
                    .into(),
            ));
        }
        match endpoint.protocol {
            ForwarderProtocol::Tls | ForwarderProtocol::Https | ForwarderProtocol::Doq => {
                let server_name = endpoint
                    .sni
                    .as_deref()
                    .unwrap_or(host)
                    .trim()
                    .trim_end_matches('.');
                if server_name.parse::<IpAddr>().is_err() {
                    // A DNS name must be acceptable to rustls as an SNI value
                    // at startup, not fail per-query. (IP literals are fine:
                    // webpki verifies them against iPAddress SANs.)
                    rustls::pki_types::DnsName::try_from(server_name).map_err(|error| {
                        Error::Config(format!(
                            "recursion.upstream_endpoints: invalid TLS server name {server_name:?}: {error}"
                        ))
                    })?;
                }
            }
            ForwarderProtocol::Udp | ForwarderProtocol::Tcp => {
                if endpoint.sni.is_some() {
                    return Err(Error::Config(
                        "recursion.upstream_endpoints: sni is only valid for tls/https endpoints"
                            .into(),
                    ));
                }
            }
        }
        if let Some(path) = &endpoint.path {
            if endpoint.protocol != ForwarderProtocol::Https {
                return Err(Error::Config(
                    "recursion.upstream_endpoints: path is only valid for https endpoints".into(),
                ));
            }
            if !path.starts_with('/')
                || path.contains(['?', '#', '\\'])
                || path.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(Error::Config(format!(
                    "recursion.upstream_endpoints: invalid https path {path:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Outbound proxy used for encrypted upstream transports.
///
/// Both plain HTTP `CONNECT` and SOCKS5 tunnels are supported for TCP-based
/// transports (TCP, DoT). DoH uses the proxy natively through the HTTP
/// client; DoQ cannot be proxied and is refused at startup when both are
/// configured, instead of silently bypassing the proxy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    pub enabled: bool,
    /// Proxy URL: `http://host:port`, `https://host:port`,
    /// `socks5://host:port` or `socks5h://host:port`.
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Proxy protocol parsed from [`ProxyConfig::url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Socks5,
}

impl ProxyConfig {
    /// Parse the configured proxy, or `None` when it is disabled.
    ///
    /// Only the scheme and `host:port` are read; credentials come from the
    /// dedicated fields so they never end up in logs or the URL.
    pub fn parse(&self) -> Result<Option<(ProxyScheme, SocketAddr)>> {
        if !self.enabled {
            return Ok(None);
        }
        let url = self.url.trim();
        if url.is_empty() {
            return Err(Error::Config(
                "recursion.proxy.url must be set when the proxy is enabled".into(),
            ));
        }
        let (scheme, rest) = if let Some(rest) = url.strip_prefix("socks5h://") {
            (ProxyScheme::Socks5, rest)
        } else if let Some(rest) = url.strip_prefix("socks5://") {
            (ProxyScheme::Socks5, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (ProxyScheme::Http, rest)
        } else if let Some(rest) = url.strip_prefix("https://") {
            (ProxyScheme::Http, rest)
        } else {
            return Err(Error::Config(format!(
                "recursion.proxy.url {url:?} must start with http://, https://, socks5:// or socks5h://"
            )));
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.is_empty() || authority.contains('@') {
            return Err(Error::Config(format!(
                "recursion.proxy.url {url:?} must carry host:port (put credentials in username/password)"
            )));
        }
        if let Some((user, _)) = authority.split_once(':')
            && user.parse::<std::net::IpAddr>().is_err()
            && authority.matches(':').count() > 1
        {
            return Err(Error::Config(format!(
                "recursion.proxy.url {url:?}: put credentials in username/password, not in the URL"
            )));
        }
        let address = authority.parse::<SocketAddr>().map_err(|_| {
            Error::Config(format!(
                "recursion.proxy.url {url:?} must contain host:port (e.g. http://127.0.0.1:3128); hostnames are not resolved"
            ))
        })?;
        if address.port() == 0 {
            return Err(Error::Config(
                "recursion.proxy.url: proxy port must not be 0".into(),
            ));
        }
        Ok(Some((scheme, address)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RecursionConfig {
    pub mode: RecursionMode,
    /// Ordered ACL entries, only used with `useSpecifiedNetworkAcl`.
    pub network_acl: Vec<String>,
    /// Upstream recursive resolvers as socket addresses, all spoken to with
    /// `forwarder_protocol`. When empty (and no `upstream_endpoints`),
    /// iterative resolution is used. Mutually exclusive with
    /// `upstream_endpoints`.
    pub forwarders: Vec<SocketAddr>,
    pub forwarder_protocol: ForwarderProtocol,
    /// Structured upstream endpoints (per-endpoint protocol, hostname pins).
    /// Empty selects the legacy `forwarders` × `forwarder_protocol` list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_endpoints: Vec<UpstreamEndpointConfig>,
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
    /// Send EDNS Client Subnet (RFC 7871) to upstream resolvers.
    pub ecs_enabled: bool,
    /// Maximum IPv4 prefix length forwarded as ECS.
    pub ecs_ipv4_prefix: u8,
    /// Maximum IPv6 prefix length forwarded as ECS.
    pub ecs_ipv6_prefix: u8,
    /// Use this address for ECS instead of the client address (IPv4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs_ipv4_override: Option<Ipv4Addr>,
    /// Use this address for ECS instead of the client address (IPv6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs_ipv6_override: Option<Ipv6Addr>,
    /// Ask for the next label only while descending (RFC 9156, QNAME
    /// minimisation).
    pub qname_minimisation: bool,
    /// Randomise the case of upstream query names (0x20 encoding).
    pub randomize_name: bool,
    /// Outbound proxy for encrypted upstream transports.
    pub proxy: ProxyConfig,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        Self {
            mode: RecursionMode::AllowOnlyForPrivateNetworks,
            network_acl: Vec::new(),
            forwarders: Vec::new(),
            forwarder_protocol: ForwarderProtocol::Udp,
            upstream_endpoints: Vec::new(),
            timeout_ms: 2_000,
            retries: 2,
            prefer_ipv6: false,
            root_hints: None,
            dnssec_validation: true,
            trust_anchors: Vec::new(),
            ecs_enabled: false,
            ecs_ipv4_prefix: 24,
            ecs_ipv6_prefix: 56,
            ecs_ipv4_override: None,
            ecs_ipv6_override: None,
            qname_minimisation: true,
            randomize_name: false,
            proxy: ProxyConfig::default(),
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
    /// Persist unexpired cache entries (and cache counters) to
    /// `persist_file` across restarts. Enabled by default; saves happen on
    /// clean shutdown and before an update restart.
    pub persist: bool,
    /// File used for the cache snapshot when `persist` is enabled; `None`
    /// selects `data/cache.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persist_file: Option<PathBuf>,
}

/// Default cache snapshot location when `cache.persist` is on and no file is
/// configured.
pub const DEFAULT_CACHE_PERSIST_FILE: &str = "data/cache.json";

impl CacheConfig {
    /// Where the cache snapshot is stored, or `None` when persistence is off.
    pub fn persist_path(&self) -> Option<PathBuf> {
        if !self.persist {
            return None;
        }
        Some(
            self.persist_file
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CACHE_PERSIST_FILE)),
        )
    }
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
            persist: true,
            persist_file: None,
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
    /// Remote allow-list URLs (plain domain lists or hosts format).
    pub allowlist_urls: Vec<String>,
    /// Directory where downloaded block lists are cached. A cached copy is
    /// used when a download fails and survives restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<PathBuf>,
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
            allowlist_urls: Vec::new(),
            cache_dir: None,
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
    /// LDAP authentication backend (`[api.ldap]`).
    pub ldap: LdapConfig,
    /// OpenID Connect single sign-on (`[api.sso]`).
    pub sso: SsoConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:5380".parse().expect("valid default"),
            auth_file: PathBuf::from("data/auth.json"),
            session_ttl_secs: 8 * 60 * 60,
            trusted_proxies: Vec::new(),
            ldap: LdapConfig::default(),
            sso: SsoConfig::default(),
        }
    }
}

/// Placeholder written over secrets in API responses.
pub const REDACTED: &str = "************";

/// Transport security for the LDAP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LdapSslMode {
    /// Plain LDAP (usually port 389).
    #[default]
    None,
    /// Plain connection upgraded with StartTLS.
    StartTls,
    /// TLS from the first byte (usually port 636).
    Ldaps,
}

impl FromStr for LdapSslMode {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "starttls" | "start_tls" | "start-tls" => Ok(Self::StartTls),
            "ldaps" => Ok(Self::Ldaps),
            other => Err(format!("unknown LDAP SSL mode {other:?}")),
        }
    }
}

/// LDAP authentication backend (`[api.ldap]`).
///
/// Mirrors upstream Technitium's LDAP settings: a service account binds and
/// searches for the user, then the user's own credentials are validated with a
/// second bind. Group memberships are mapped onto local groups with
/// `group_map`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LdapConfig {
    pub enabled: bool,
    /// LDAP host name or IP address.
    pub server: String,
    pub port: u16,
    pub ssl: LdapSslMode,
    /// Skip certificate validation (only for self-signed lab servers).
    pub ignore_certificate_errors: bool,
    /// Distinguished name of the service account used for searches.
    pub bind_username: String,
    pub bind_password: String,
    /// Base DN under which users and groups are searched.
    pub search_base: String,
    /// RFC 4515 filter with `{0}` for the escaped user name.
    pub user_search_filter: String,
    /// Attribute holding a user's group DNs (e.g. `memberOf`).
    pub group_attribute: String,
    /// Create a local account for an LDAP user on first login.
    pub allow_signup: bool,
    /// Only create accounts whose directory groups map to a local group.
    pub allow_signup_only_for_mapped_users: bool,
    /// Directory group name to local group name.
    pub group_map: BTreeMap<String, String>,
    /// Connection and search timeout.
    pub timeout_ms: u64,
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server: String::new(),
            port: 389,
            ssl: LdapSslMode::None,
            ignore_certificate_errors: false,
            bind_username: String::new(),
            bind_password: String::new(),
            search_base: String::new(),
            user_search_filter: "(sAMAccountName={0})".into(),
            group_attribute: "memberOf".into(),
            allow_signup: true,
            allow_signup_only_for_mapped_users: true,
            group_map: BTreeMap::new(),
            timeout_ms: 15_000,
        }
    }
}

impl LdapConfig {
    /// Check invariants that serde cannot express. A disabled backend accepts
    /// incomplete settings so it can be prepared in the file.
    pub fn validate(&self) -> Result<()> {
        for target in self.group_map.values() {
            if !crate::auth::is_builtin_group(target) {
                return Err(Error::Config(format!(
                    "api.ldap.group_map maps to unknown group {target:?}"
                )));
            }
        }
        if !self.enabled {
            return Ok(());
        }
        if self.server.trim().is_empty() {
            return Err(Error::Config(
                "api.ldap.server is required when LDAP is enabled".into(),
            ));
        }
        if self.port == 0 {
            return Err(Error::Config("api.ldap.port must be greater than 0".into()));
        }
        if self.search_base.trim().is_empty() {
            return Err(Error::Config(
                "api.ldap.search_base is required when LDAP is enabled".into(),
            ));
        }
        if !self.user_search_filter.contains("{0}") {
            return Err(Error::Config(
                "api.ldap.user_search_filter must contain {0} for the user name".into(),
            ));
        }
        if self.group_attribute.trim().is_empty() {
            return Err(Error::Config(
                "api.ldap.group_attribute must not be empty".into(),
            ));
        }
        if !(1_000..=120_000).contains(&self.timeout_ms) {
            return Err(Error::Config(
                "api.ldap.timeout_ms must be between 1000 and 120000".into(),
            ));
        }
        Ok(())
    }
}

/// OpenID Connect single sign-on (`[api.sso]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SsoConfig {
    pub enabled: bool,
    /// Issuer/authority base URL, e.g. `https://login.example.com/realms/lan`.
    pub authority: String,
    pub client_id: String,
    pub client_secret: String,
    /// Explicit discovery document URL; defaults to
    /// `<authority>/.well-known/openid-configuration`.
    pub metadata_address: String,
    /// Scopes requested from the provider. Must contain `openid`.
    pub scopes: Vec<String>,
    /// Explicit redirect URI; defaults to the address the request came in on
    /// plus `/api/sso/callback`.
    pub redirect_url: String,
    /// Create a local account for an SSO user on first login.
    pub allow_signup: bool,
    /// Only create accounts whose provider groups map to a local group.
    pub allow_signup_only_for_mapped_users: bool,
    /// Provider group (or role) to local group name.
    pub group_map: BTreeMap<String, String>,
    /// Replace a user's local groups with the mapped provider groups on every
    /// login (upstream's "managed groups" switch).
    pub managed_groups: bool,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            authority: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            metadata_address: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            redirect_url: String::new(),
            allow_signup: true,
            allow_signup_only_for_mapped_users: true,
            group_map: BTreeMap::new(),
            managed_groups: true,
        }
    }
}

impl SsoConfig {
    pub fn validate(&self) -> Result<()> {
        for target in self.group_map.values() {
            if !crate::auth::is_builtin_group(target) {
                return Err(Error::Config(format!(
                    "api.sso.group_map maps to unknown group {target:?}"
                )));
            }
        }
        if !self.enabled {
            return Ok(());
        }
        if self.authority.trim().is_empty() && self.metadata_address.trim().is_empty() {
            return Err(Error::Config(
                "api.sso.authority or api.sso.metadata_address is required when SSO is enabled"
                    .into(),
            ));
        }
        for (key, value) in [
            ("authority", &self.authority),
            ("metadata_address", &self.metadata_address),
            ("redirect_url", &self.redirect_url),
        ] {
            if value.trim().is_empty() {
                continue;
            }
            let url = reqwest::Url::parse(value.trim()).map_err(|error| {
                Error::Config(format!("invalid api.sso.{key} {value:?}: {error}"))
            })?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(Error::Config(format!(
                    "api.sso.{key} must use http or https"
                )));
            }
        }
        if self.client_id.trim().is_empty() {
            return Err(Error::Config(
                "api.sso.client_id is required when SSO is enabled".into(),
            ));
        }
        if !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(Error::Config(
                "api.sso.scopes must contain \"openid\"".into(),
            ));
        }
        if self.scopes.iter().any(|scope| scope.trim().is_empty()) {
            return Err(Error::Config(
                "api.sso.scopes must not contain empty entries".into(),
            ));
        }
        Ok(())
    }

    /// Discovery document URL: `metadata_address` when set, else derived from
    /// the authority.
    pub fn discovery_url(&self) -> Option<String> {
        let metadata = self.metadata_address.trim();
        if !metadata.is_empty() {
            return Some(metadata.to_owned());
        }
        let authority = self.authority.trim().trim_end_matches('/');
        (!authority.is_empty()).then(|| format!("{authority}/.well-known/openid-configuration"))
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
    /// Rotated log files older than this many days are deleted by the
    /// background cleanup (0 keeps every file).
    pub max_file_days: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            console: true,
            file: None,
            format: LogFormat::Text,
            query_log: false,
            max_file_days: 30,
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
    /// Classless static routes handed out via option 121 (RFC 3442).
    pub static_routes: Vec<DhcpStaticRouteConfig>,
    /// Broadcast address handed out via option 28. When unset it is derived
    /// from `starting_address` and `subnet_mask`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcast_address: Option<Ipv4Addr>,
    /// NTP servers handed out via option 42.
    pub ntp_servers: Vec<Ipv4Addr>,
    /// NetBIOS name servers handed out via option 44.
    pub wins_servers: Vec<Ipv4Addr>,
    /// NetBIOS node type handed out via option 46 (1=B, 2=P, 4=M, 8=H);
    /// `None` omits the option.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netbios_node_type: Option<u8>,
    /// Renewal time (T1) handed out via option 58; defaults to half the
    /// lease time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewal_time_secs: Option<u64>,
    /// Rebinding time (T2) handed out via option 59; defaults to 87.5 % of
    /// the lease time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebinding_time_secs: Option<u64>,
    /// Boot file name handed out via option 67.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_file: Option<String>,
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
            static_routes: Vec::new(),
            broadcast_address: None,
            ntp_servers: Vec::new(),
            wins_servers: Vec::new(),
            netbios_node_type: None,
            renewal_time_secs: None,
            rebinding_time_secs: None,
            boot_file: None,
            exclusions: Vec::new(),
            reservations: std::collections::HashMap::new(),
            allow_only_reserved_leases: false,
            dns_updates: true,
            dns_ttl: 900,
            dns_zone: None,
        }
    }
}

/// One classless static route handed out via DHCP option 121 (RFC 3442).
///
/// Wire shape: `prefix-length`, `ceil(prefix/8)` destination octets, then the
/// router address. The destination keeps any host bits exactly as configured
/// (upstream does not mask them either); the prefix length is recomputed from
/// the mask, which must therefore be contiguous.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpStaticRouteConfig {
    /// Destination network address, e.g. `10.20.0.0`.
    pub destination: Ipv4Addr,
    /// Destination mask; must be contiguous, e.g. `255.255.0.0` (a `/16`).
    pub subnet_mask: Ipv4Addr,
    /// Next hop used to reach the destination.
    pub router: Ipv4Addr,
}

impl Default for DhcpStaticRouteConfig {
    fn default() -> Self {
        Self {
            destination: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Ipv4Addr::UNSPECIFIED,
            router: Ipv4Addr::UNSPECIFIED,
        }
    }
}

/// Prefix length of a contiguous IPv4 mask, or `None` when the mask has a
/// gap (`255.0.255.0`). `0.0.0.0` is a valid `/0`.
pub fn mask_prefix_length(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let prefix = bits.count_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (bits == expected).then_some(prefix)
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
        for route in &self.static_routes {
            if mask_prefix_length(route.subnet_mask).is_none() {
                return Err(Error::Config(format!(
                    "dhcp scope {:?}: static route mask {} is not a contiguous prefix",
                    self.name, route.subnet_mask
                )));
            }
            if route.router == Ipv4Addr::UNSPECIFIED {
                return Err(Error::Config(format!(
                    "dhcp scope {:?}: static route to {} has no router",
                    self.name, route.destination
                )));
            }
        }
        if let Some(node_type) = self.netbios_node_type
            && !matches!(node_type, 1 | 2 | 4 | 8)
        {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: netbios_node_type {node_type} must be 1 (B), 2 (P), 4 (M) or 8 (H)",
                self.name
            )));
        }
        let renewal = self.renewal_time_secs.unwrap_or(self.lease_time_secs / 2);
        let rebinding = self
            .rebinding_time_secs
            .unwrap_or(self.lease_time_secs * 7 / 8);
        if !(renewal > 0 && renewal < rebinding && rebinding < self.lease_time_secs) {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: renewal ({renewal}s) and rebinding ({rebinding}s) times must satisfy 0 < T1 < T2 < lease time ({}s)",
                self.name, self.lease_time_secs
            )));
        }
        if let Some(boot_file) = &self.boot_file
            && boot_file.is_empty()
        {
            return Err(Error::Config(format!(
                "dhcp scope {:?}: boot_file must not be empty when set",
                self.name
            )));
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
    /// Whether DNS-over-HTTPS/3 (RFC 9114 carrying RFC 8484) is served.
    pub doh3_enabled: bool,
    /// Addresses bound for DNS-over-HTTPS/3 (QUIC/UDP, ALPN `h3`).
    pub doh3_listen: Vec<SocketAddr>,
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
        if self.doh3_enabled {
            for address in &self.doh3_listen {
                if address.port() == 53 {
                    return Err(Error::Config(format!(
                        "transports.doh3_listen {address} must not use port 53 (plain DNS)"
                    )));
                }
                if address.port() == 853 {
                    return Err(Error::Config(format!(
                        "transports.doh3_listen {address} must not use port 853 (upstream reserves it for DoT/DoQ)"
                    )));
                }
            }
            if self.doq_enabled
                && let Some(overlap) = self
                    .doh3_listen
                    .iter()
                    .find(|address| self.doq_listen.contains(address))
            {
                return Err(Error::Config(format!(
                    "transports.doh3_listen {overlap} overlaps transports.doq_listen; \
                     DoH3 and DoQ need distinct QUIC addresses"
                )));
            }
        }
        if (self.dot_enabled || self.doq_enabled || self.doh3_enabled)
            && (self.tls_certificate.is_none() || self.tls_private_key.is_none())
        {
            return Err(Error::Config(
                "transports.tls_certificate and transports.tls_private_key are required when DoT, DoQ or DoH3 is enabled"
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
            doh3_listen: vec![
                "0.0.0.0:443".parse().expect("valid default"),
                "[::]:443".parse().expect("valid default"),
            ],
            tls_certificate: None,
            tls_private_key: None,
        }
    }
}

/// DNS app settings (`[apps]` in the configuration file).
///
/// Upstream Technitium loads apps as .NET assemblies from
/// `<config>/apps/<Name>/`. This implementation keeps the same folder layout
/// and loads native plugins through the stable C ABI of `tdns-app-abi`
/// (`app.toml` per folder), alongside the built-in apps named by `enabled`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AppsConfig {
    /// Built-in app names to enable, e.g. `["synthesizer", "query-logger"]`.
    pub enabled: Vec<String>,
    /// Directory containing installed app folders. Each subdirectory has an
    /// `app.toml` manifest (see `crate::apps::loader`); a missing directory
    /// simply means no dynamic apps.
    pub folder: PathBuf,
    /// Per-app configuration string, keyed by app name (built-ins) or folder
    /// name (dynamic apps). Highest precedence over `dnsApp.config` and the
    /// manifest's `config` field.
    pub configs: BTreeMap<String, String>,
}

impl Default for AppsConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            folder: PathBuf::from("data/apps"),
            configs: BTreeMap::new(),
        }
    }
}

impl AppsConfig {
    /// Check invariants that serde cannot express: non-empty folder and
    /// unique, non-empty enabled names. Unknown names are not an error here:
    /// they are skipped with a warning when the registry is built, so a
    /// config written for a newer build still boots.
    pub fn validate(&self) -> Result<()> {
        if self.folder.as_os_str().is_empty() {
            return Err(Error::Config("apps.folder must not be empty".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for name in &self.enabled {
            if name.trim().is_empty() {
                return Err(Error::Config(
                    "apps.enabled entries must not be empty".into(),
                ));
            }
            if !seen.insert(name.as_str()) {
                return Err(Error::Config(format!(
                    "duplicate app {name:?} in apps.enabled"
                )));
            }
        }
        Ok(())
    }
}

/// Role of this node in a Technitium-style cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRole {
    /// The source of truth; serves configuration to secondaries.
    #[default]
    Primary,
    /// A read-only replica pulling configuration from the primary.
    Secondary,
}

impl FromStr for ClusterRole {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "primary" => Ok(Self::Primary),
            "secondary" => Ok(Self::Secondary),
            other => Err(format!("unknown cluster role {other:?}")),
        }
    }
}

/// How cluster nodes replicate zones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ClusterZoneSync {
    /// The secondary pulls a whole configuration snapshot over the HTTP API.
    #[default]
    Snapshot,
    /// The primary maintains an RFC 9432 catalog zone that secondaries
    /// transfer as a secondary zone and reconcile into member zones.
    Catalog,
}

impl FromStr for ClusterZoneSync {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "snapshot" => Ok(Self::Snapshot),
            "catalog" => Ok(Self::Catalog),
            other => Err(format!("unknown cluster zone sync {other:?}")),
        }
    }
}

/// Cluster settings (`[cluster]` in the configuration file).
///
/// A cluster is exactly one primary plus any number of secondaries. The
/// secondary pulls the primary's configuration snapshot over the HTTP API,
/// authenticating with `api_token`, and/or replicates zones through an
/// RFC 9432 catalog zone (`zone_sync = "catalog"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub role: ClusterRole,
    /// Base URL of the primary's HTTP API, e.g. `https://dns1.example:5380`.
    /// Required on an enabled secondary and ignored on a primary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_url: Option<String>,
    /// Durable cluster state file. It records the role and primary URL after
    /// a promotion or a step-down and, when present, overrides `role` and
    /// `primary_url` at startup. Defaults to `data/cluster-state.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_file: Option<PathBuf>,
    /// This node's own API base URL, e.g. `https://dns2.example:5380`. It is
    /// announced to the former primary when this node is promoted, and to the
    /// secondaries when a primary steps down.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_url: Option<String>,
    /// API base URLs of the secondary nodes. A primary pushes cluster
    /// notifications (and a new primary URL after a step-down) to them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secondary_urls: Vec<String>,
    /// Informational cluster name in v1; it is not used for discovery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_domain: Option<String>,
    /// How often the secondary polls the primary, in seconds.
    pub poll_interval_secs: u64,
    /// How often the secondary checks the primary is reachable, in seconds.
    pub heartbeat_interval_secs: u64,
    /// Bearer token used by the secondary to authenticate to the primary, and
    /// by the primary (if it pushes) to authenticate to the notify endpoint.
    ///
    /// SECURITY: this value is a plaintext secret in the configuration file.
    /// Prefer `TDNS_CLUSTER_API_TOKEN` (environment) and keep the file readable
    /// only by the service account. Unlike upstream Technitium, which creates
    /// short-lived `ClusterApiToken` sessions, this v1 sends the configured
    /// token directly (documented deviation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
    /// Zone replication mechanism: direct snapshot (default) or catalog.
    pub zone_sync: ClusterZoneSync,
    /// Catalog zone name; defaults to `cluster-catalog.<cluster_domain>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_zone: Option<String>,
    /// On the primary, list every zone in the catalog (default) instead of
    /// only zones explicitly assigned to it.
    pub catalog_include_all: bool,
    /// On a secondary, DNS address (`ip:port`) of the primary for
    /// catalog/member transfers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_dns: Option<SocketAddr>,
    /// On the primary, DNS addresses of the secondaries: NOTIFY targets for
    /// catalog and member changes.
    pub secondary_dns: Vec<SocketAddr>,
    /// TSIG key name (from `[zones].tsig_keys`) shared by all nodes for
    /// catalog and member transfers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_tsig_key: Option<String>,
    /// Reject mutating API calls on a cluster secondary.
    pub secondary_read_only: bool,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            role: ClusterRole::Primary,
            primary_url: None,
            state_file: None,
            self_url: None,
            secondary_urls: Vec::new(),
            cluster_domain: None,
            poll_interval_secs: 900,
            heartbeat_interval_secs: 30,
            api_token: None,
            zone_sync: ClusterZoneSync::Snapshot,
            catalog_zone: None,
            catalog_include_all: true,
            primary_dns: None,
            secondary_dns: Vec::new(),
            transfer_tsig_key: None,
            secondary_read_only: true,
        }
    }
}

impl ClusterConfig {
    /// The effective catalog zone name, from `catalog_zone` or
    /// `cluster-catalog.<cluster_domain>`.
    pub fn catalog_zone_name(&self) -> Option<hickory_proto::rr::Name> {
        let text = match (&self.catalog_zone, &self.cluster_domain) {
            (Some(name), _) => name.clone(),
            (None, Some(domain)) => format!("cluster-catalog.{domain}"),
            (None, None) => return None,
        };
        hickory_proto::rr::Name::from_ascii(text).ok()
    }
}

impl ClusterConfig {
    /// Check invariants that serde cannot express: interval bounds and, for
    /// an enabled secondary, a reachable primary URL.
    pub fn validate(&self) -> Result<()> {
        if !(10..=86_400).contains(&self.poll_interval_secs) {
            return Err(Error::Config(
                "cluster.poll_interval_secs must be between 10 and 86400".into(),
            ));
        }
        if !(5..=3_600).contains(&self.heartbeat_interval_secs) {
            return Err(Error::Config(
                "cluster.heartbeat_interval_secs must be between 5 and 3600".into(),
            ));
        }
        if !self.enabled {
            // A dormant secondary may keep an incomplete or stale URL.
            return Ok(());
        }
        if let Some(url) = &self.self_url {
            validate_api_url("cluster.self_url", url)?;
        }
        for url in &self.secondary_urls {
            validate_api_url("cluster.secondary_urls", url)?;
        }
        if self.zone_sync == ClusterZoneSync::Catalog {
            if self.catalog_zone_name().is_none() {
                return Err(Error::Config(
                    "cluster.zone_sync = \"catalog\" requires cluster.catalog_zone or \
                     cluster.cluster_domain"
                        .into(),
                ));
            }
            if self.role == ClusterRole::Secondary && self.primary_dns.is_none() {
                return Err(Error::Config(
                    "cluster.primary_dns is required for a catalog secondary".into(),
                ));
            }
        }
        match (self.role, self.primary_url.as_deref()) {
            (ClusterRole::Secondary, None) => Err(Error::Config(
                "cluster.primary_url is required when cluster is enabled with role \"secondary\""
                    .into(),
            )),
            (_, Some(url)) => validate_api_url("cluster.primary_url", url),
            (ClusterRole::Primary, None) => Ok(()),
        }
    }
}

/// Validate a peer API base URL and refuse plain HTTP to a non-local host,
/// which would leak the API token and zone data over the network in clear
/// text. `key` names the configuration field in errors.
pub fn validate_api_url(key: &str, value: &str) -> Result<()> {
    let url = reqwest::Url::parse(value.trim())
        .map_err(|error| Error::Config(format!("invalid {key} {value:?}: {error}")))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(Error::Config(format!(
                "{key} must use http or https, got {other:?}"
            )));
        }
    }
    if url.scheme() == "http" {
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let local = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(is_private_address)
                .unwrap_or(false);
        if !local {
            return Err(Error::Config(format!(
                "{key} {value:?} uses plain HTTP to a non-local host; use https"
            )));
        }
    }
    Ok(())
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
    fn dhcp_scope_timers_and_node_type_are_validated() {
        let mut scope = DhcpScopeConfig {
            name: "lan".into(),
            starting_address: "192.168.1.100".parse().unwrap(),
            ending_address: "192.168.1.200".parse().unwrap(),
            subnet_mask: "255.255.255.0".parse().unwrap(),
            lease_time_secs: 3600,
            ..DhcpScopeConfig::default()
        };
        // Defaults derive 1800 < 3150 < 3600.
        scope.validate().unwrap();

        // T2 must stay below the lease time.
        scope.rebinding_time_secs = Some(3600);
        assert!(scope.validate().is_err());
        // T1 must stay below T2.
        scope.rebinding_time_secs = Some(1800);
        scope.renewal_time_secs = Some(1800);
        assert!(scope.validate().is_err());
        // A zero renewal time is refused.
        scope.renewal_time_secs = Some(0);
        scope.rebinding_time_secs = Some(3000);
        assert!(scope.validate().is_err());
        // A sane pair is accepted.
        scope.renewal_time_secs = Some(900);
        scope.rebinding_time_secs = Some(2700);
        scope.validate().unwrap();

        // NetBIOS node types are 1 (B), 2 (P), 4 (M) or 8 (H).
        for valid in [1u8, 2, 4, 8] {
            scope.netbios_node_type = Some(valid);
            scope.validate().unwrap();
        }
        for invalid in [0u8, 3, 16] {
            scope.netbios_node_type = Some(invalid);
            assert!(scope.validate().is_err(), "{invalid} was accepted");
        }
        scope.netbios_node_type = None;

        // An empty boot file is a configuration mistake.
        scope.boot_file = Some(String::new());
        assert!(scope.validate().is_err());
        scope.boot_file = Some("pxelinux.0".into());
        scope.validate().unwrap();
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
        assert!(config.cache.persist);
        assert_eq!(
            config.cache.persist_path().unwrap(),
            PathBuf::from("data/cache.json")
        );

        let mut config = Config::default();
        config.cache.persist = false;
        assert!(config.cache.persist_path().is_none());
        config.cache.persist = true;
        config.cache.persist_file = Some(PathBuf::from("snap/cache.json"));
        assert_eq!(
            config.cache.persist_path().unwrap(),
            PathBuf::from("snap/cache.json")
        );
        config.cache.persist_file = Some(PathBuf::new());
        assert!(config.validate().is_err());

        let mut config = Config::default();
        assert_eq!(
            config.server.stats_path().unwrap(),
            PathBuf::from("data/stats.json")
        );
        config.server.stats_file = Some(PathBuf::new());
        assert!(config.server.stats_path().is_none());
        config.validate().unwrap();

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
        assert_eq!(
            config.transports.doh3_listen[0],
            "0.0.0.0:443".parse().unwrap()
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
    fn doh3_validates_listen_addresses() {
        let mut config = Config::default();
        config.transports.doh3_enabled = true;
        config.transports.doh3_listen = vec!["127.0.0.1:53".parse().unwrap()];
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        assert!(config.validate().is_err(), "port 53 is plain DNS");

        let mut config = Config::default();
        config.transports.doh3_enabled = true;
        config.transports.doh3_listen = vec!["127.0.0.1:853".parse().unwrap()];
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        assert!(config.validate().is_err(), "port 853 is reserved");

        // DoH3 and DoQ are both QUIC/UDP: overlapping addresses must fail.
        let mut config = Config::default();
        config.transports.doh3_enabled = true;
        config.transports.doh3_listen = vec!["127.0.0.1:9443".parse().unwrap()];
        config.transports.doq_enabled = true;
        config.transports.doq_listen = vec!["127.0.0.1:9443".parse().unwrap()];
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        assert!(config.validate().is_err(), "DoQ/DoH3 address overlap");

        let mut config = Config::default();
        config.transports.doh3_enabled = true;
        assert!(config.validate().is_err(), "certificate is required");
        config.transports.tls_certificate = Some(PathBuf::from("cert.pem"));
        config.transports.tls_private_key = Some(PathBuf::from("key.pem"));
        config.validate().unwrap();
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
    fn apps_default_to_disabled() {
        let config = Config::default();
        assert!(config.apps.enabled.is_empty());
        assert!(config.apps.configs.is_empty());
        assert_eq!(config.apps.folder, PathBuf::from("data/apps"));
        config.validate().unwrap();
    }

    #[test]
    fn apps_reject_duplicates_and_empty_folder() {
        let mut config = Config::default();
        config.apps.enabled = vec!["synthesizer".into(), "synthesizer".into()];
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.apps.folder = PathBuf::new();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parses_apps_toml() {
        let config: Config = toml::from_str(
            r#"
            [apps]
            enabled = ["synthesizer", "query-logger"]
            folder = "apps"
            [apps.configs]
            synthesizer = '{"suffix":"synth.example.com"}'
            query-logger = '{"path":"queries.log"}'
            "#,
        )
        .unwrap();
        assert_eq!(config.apps.enabled.len(), 2);
        assert_eq!(config.apps.folder, PathBuf::from("apps"));
        assert_eq!(
            config.apps.configs.get("synthesizer").map(String::as_str),
            Some(r#"{"suffix":"synth.example.com"}"#)
        );
        config.validate().unwrap();

        let result: std::result::Result<Config, _> = toml::from_str("[apps]\nbogus = true\n");
        assert!(result.is_err());
    }

    #[test]
    fn cluster_defaults_and_validation() {
        let config = Config::default();
        assert!(!config.cluster.enabled);
        assert_eq!(config.cluster.role, ClusterRole::Primary);
        assert_eq!(config.cluster.poll_interval_secs, 900);
        assert_eq!(config.cluster.heartbeat_interval_secs, 30);
        config.validate().unwrap();

        // An enabled secondary needs a primary URL.
        let mut config = Config::default();
        config.cluster.enabled = true;
        config.cluster.role = ClusterRole::Secondary;
        assert!(config.validate().is_err());
        config.cluster.primary_url = Some("not a url".into());
        assert!(config.validate().is_err());

        // Plain HTTP is only accepted to loopback/private/localhost hosts.
        config.cluster.primary_url = Some("http://dns1.example.com:5380".into());
        assert!(config.validate().is_err());
        config.cluster.primary_url = Some("https://dns1.example.com:5380".into());
        config.validate().unwrap();
        config.cluster.primary_url = Some("http://127.0.0.1:5380".into());
        config.validate().unwrap();
        config.cluster.primary_url = Some("http://localhost:5380".into());
        config.validate().unwrap();
        config.cluster.primary_url = Some("ftp://127.0.0.1".into());
        assert!(config.validate().is_err());

        // An enabled primary has no URL requirement.
        let mut config = Config::default();
        config.cluster.enabled = true;
        config.validate().unwrap();

        // A dormant secondary may keep an incomplete URL.
        let mut config = Config::default();
        config.cluster.role = ClusterRole::Secondary;
        config.validate().unwrap();

        // Interval bounds.
        let mut config = Config::default();
        config.cluster.poll_interval_secs = 9;
        assert!(config.validate().is_err());
        config.cluster.poll_interval_secs = 86_401;
        assert!(config.validate().is_err());
        config.cluster.poll_interval_secs = 10;
        config.cluster.heartbeat_interval_secs = 4;
        assert!(config.validate().is_err());
        config.cluster.heartbeat_interval_secs = 3_601;
        assert!(config.validate().is_err());
        config.cluster.heartbeat_interval_secs = 5;
        config.validate().unwrap();
    }

    #[test]
    fn parses_cluster_toml() {
        let config: Config = toml::from_str(
            r#"
            [cluster]
            enabled = true
            role = "secondary"
            primary_url = "https://dns1.example:5380"
            cluster_domain = "cluster.example"
            poll_interval_secs = 300
            heartbeat_interval_secs = 15
            api_token = "secret-token"
            "#,
        )
        .unwrap();
        assert!(config.cluster.enabled);
        assert_eq!(config.cluster.role, ClusterRole::Secondary);
        assert_eq!(
            config.cluster.primary_url.as_deref(),
            Some("https://dns1.example:5380")
        );
        assert_eq!(config.cluster.poll_interval_secs, 300);
        assert_eq!(config.cluster.api_token.as_deref(), Some("secret-token"));
        config.validate().unwrap();

        assert_eq!(
            "secondary".parse::<ClusterRole>().unwrap(),
            ClusterRole::Secondary
        );
        assert!("bogus".parse::<ClusterRole>().is_err());

        let result: std::result::Result<Config, _> = toml::from_str("[cluster]\nbogus = true\n");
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
    fn ecs_and_qname_options_default_and_validate() {
        let config = Config::default();
        assert!(!config.recursion.ecs_enabled);
        assert_eq!(config.recursion.ecs_ipv4_prefix, 24);
        assert_eq!(config.recursion.ecs_ipv6_prefix, 56);
        assert!(config.recursion.ecs_ipv4_override.is_none());
        assert!(config.recursion.ecs_ipv6_override.is_none());
        assert!(config.recursion.qname_minimisation, "on by default");
        assert!(!config.recursion.randomize_name);

        let mut config = Config::default();
        config.recursion.ecs_ipv4_prefix = 33;
        assert!(config.validate().is_err());
        config.recursion.ecs_ipv4_prefix = 32;
        config.validate().unwrap();

        let mut config = Config::default();
        config.recursion.ecs_ipv6_prefix = 129;
        assert!(config.validate().is_err());
        config.recursion.ecs_ipv6_prefix = 128;
        config.validate().unwrap();
    }

    #[test]
    fn parses_ecs_toml() {
        let config: Config = toml::from_str(
            r#"
            [recursion]
            ecs_enabled = true
            ecs_ipv4_prefix = 20
            ecs_ipv6_prefix = 48
            ecs_ipv4_override = "203.0.113.7"
            ecs_ipv6_override = "2001:db8::7"
            qname_minimisation = false
            randomize_name = true
            "#,
        )
        .unwrap();
        assert!(config.recursion.ecs_enabled);
        assert_eq!(config.recursion.ecs_ipv4_prefix, 20);
        assert_eq!(config.recursion.ecs_ipv6_prefix, 48);
        assert_eq!(
            config.recursion.ecs_ipv4_override,
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            config.recursion.ecs_ipv6_override,
            Some("2001:db8::7".parse().unwrap())
        );
        assert!(!config.recursion.qname_minimisation);
        assert!(config.recursion.randomize_name);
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
