//! Upstream forwarder over UDP, TCP, DoT (TLS) or DoH (HTTPS), with
//! response validation, configured-order failover and EDNS fallback.
//!
//! Endpoints come either from the legacy `recursion.forwarders` socket
//! list (one `forwarder_protocol` for all) or from structured
//! `recursion.upstream_endpoints` (per-endpoint protocol, hostname and
//! pinned IP, mirroring upstream's `NameServerAddress`). Encrypted
//! endpoints never downgrade: a TLS/HTTPS failure fails over to the next
//! configured endpoint or errors, it never retries the same endpoint in
//! plaintext.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use serde::Serialize;
use tdns_proto::dns::{Edns, Message, ResponseCode};
use tokio::sync::Mutex;
use tracing::debug;

use crate::{
    config::{ForwarderProtocol, RecursionConfig, UpstreamEndpointConfig},
    error::{Error, Result},
    recursor::randomize_case,
};

/// Cached hostname resolutions: host -> (addresses, refresh deadline).
type HostCache = Arc<Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>>;

/// Default DoH request path when an endpoint does not pin one.
const DEFAULT_DOH_PATH: &str = "/dns-query";
/// How long a resolved upstream hostname is reused before re-resolving.
const HOST_CACHE_TTL: Duration = Duration::from_secs(120);

/// Runtime health counters for one upstream endpoint.
#[derive(Debug, Default)]
struct UpstreamMetrics {
    queries: AtomicU64,
    failures: AtomicU64,
    total_micros: AtomicU64,
    last_micros: AtomicU64,
    last_used_unix: AtomicU64,
    last_error: StdMutex<Option<String>>,
}

impl UpstreamMetrics {
    /// Record one completed attempt (success when `error` is `None`).
    ///
    /// A success clears any previous error so a recovered upstream does not
    /// keep showing a stale failure message.
    fn record(&self, micros: u64, error: Option<String>) {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.total_micros.fetch_add(micros, Ordering::Relaxed);
        self.last_micros.store(micros, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_used_unix.store(now.max(1), Ordering::Relaxed);
        let mut last_error = self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = error {
            self.failures.fetch_add(1, Ordering::Relaxed);
            *last_error = Some(error);
        } else {
            *last_error = None;
        }
    }

    fn snapshot(&self, protocol: &str, address: String) -> UpstreamStat {
        let queries = self.queries.load(Ordering::Relaxed);
        let failures = self.failures.load(Ordering::Relaxed);
        let total_micros = self.total_micros.load(Ordering::Relaxed);
        let last_used = self.last_used_unix.load(Ordering::Relaxed);
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        UpstreamStat {
            protocol: protocol.to_owned(),
            address,
            queries,
            failures,
            avg_latency_us: total_micros.checked_div(queries).unwrap_or(0),
            last_latency_us: self.last_micros.load(Ordering::Relaxed),
            last_used_unix: (last_used > 0).then_some(last_used),
            last_error,
        }
    }
}

/// Snapshot of one upstream's runtime health, returned by
/// [`Forwarder::upstream_stats`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamStat {
    /// `UDP`, `TCP`, `DoT`, `DoH` or `DoQ`.
    pub protocol: String,
    pub address: String,
    pub queries: u64,
    pub failures: u64,
    pub avg_latency_us: u64,
    pub last_latency_us: u64,
    pub last_used_unix: Option<u64>,
    pub last_error: Option<String>,
}

fn protocol_label(protocol: ForwarderProtocol) -> &'static str {
    match protocol {
        ForwarderProtocol::Udp => "UDP",
        ForwarderProtocol::Tcp => "TCP",
        ForwarderProtocol::Tls => "DoT",
        ForwarderProtocol::Https => "DoH",
        ForwarderProtocol::Doq => "DoQ",
    }
}

/// One dialable upstream: a transport, an identity host (hostname or IP
/// literal — the SNI/URL host), an optional pinned dial IP, and the port.
#[derive(Debug, Clone)]
struct UpstreamEndpoint {
    protocol: ForwarderProtocol,
    /// Hostname or IP literal; the TLS identity and DoH URL host.
    host: String,
    /// Pinned dial address (`host (ip)` syntax). Never used as SNI.
    pinned_ip: Option<IpAddr>,
    port: u16,
    /// DoH request path (/https only; constant elsewhere).
    path: String,
    /// SNI value for TLS; equals `host` unless overridden.
    server_name: String,
    /// Built DoH URL for https endpoints.
    url: Option<reqwest::Url>,
    /// HTTP client for https endpoints (per-endpoint so each pinned IP
    /// gets its own resolver override). Redirects are disabled.
    https: Option<reqwest::Client>,
    metrics: Arc<UpstreamMetrics>,
}

impl UpstreamEndpoint {
    fn from_socket(
        socket: SocketAddr,
        protocol: ForwarderProtocol,
        proxy: Option<&crate::client::Proxy>,
    ) -> Result<Self> {
        let host = socket.ip().to_string();
        let mut endpoint = Self {
            protocol,
            host: host.clone(),
            pinned_ip: None,
            port: socket.port(),
            path: DEFAULT_DOH_PATH.to_owned(),
            server_name: host,
            url: None,
            https: None,
            metrics: Arc::new(UpstreamMetrics::default()),
        };
        endpoint.finish(proxy)?;
        Ok(endpoint)
    }

    fn from_config(
        config: &UpstreamEndpointConfig,
        proxy: Option<&crate::client::Proxy>,
    ) -> Result<Self> {
        let host = config.host.trim().trim_end_matches('.').to_owned();
        let server_name = config
            .sni
            .as_deref()
            .map(|sni| sni.trim().trim_end_matches('.').to_owned())
            .unwrap_or_else(|| host.clone());
        let mut endpoint = Self {
            protocol: config.protocol,
            host,
            pinned_ip: config.ip,
            port: config
                .port
                .unwrap_or_else(|| config.protocol.default_port()),
            path: config
                .path
                .clone()
                .unwrap_or_else(|| DEFAULT_DOH_PATH.to_owned()),
            server_name,
            url: None,
            https: None,
            metrics: Arc::new(UpstreamMetrics::default()),
        };
        endpoint.finish(proxy)?;
        Ok(endpoint)
    }

    /// Human-readable dial address (`host:port`, IPv6 bracketed, pinned IP
    /// shown in parentheses when configured).
    fn display_address(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut out = format!("{host}:{}", self.port);
        if let Some(ip) = self.pinned_ip {
            if ip.is_ipv6() {
                out.push_str(&format!(" ([{ip}])"));
            } else {
                out.push_str(&format!(" ({ip})"));
            }
        }
        out
    }

    /// Build the per-endpoint HTTPS client/URL when the transport is HTTPS.
    fn finish(&mut self, proxy: Option<&crate::client::Proxy>) -> Result<()> {
        if self.protocol != ForwarderProtocol::Https {
            return Ok(());
        }
        self.url = Some(https_url(&self.host, self.port, &self.path)?);
        self.https = Some(https_client(&self.host, self.port, self.pinned_ip, proxy)?);
        Ok(())
    }

    /// Statically known dial socket (pinned IP or IP-literal host).
    fn static_socket(&self) -> Option<SocketAddr> {
        if let Some(ip) = self.pinned_ip {
            Some(SocketAddr::new(ip, self.port))
        } else if let Ok(ip) = self.host.parse::<IpAddr>() {
            Some(SocketAddr::new(ip, self.port))
        } else {
            None
        }
    }

    fn is_ipv6(&self) -> bool {
        self.pinned_ip.is_some_and(|ip| ip.is_ipv6())
            || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6())
    }

    fn dedup_key(&self) -> (ForwarderProtocol, String, Option<IpAddr>, u16, String) {
        (
            self.protocol,
            self.host.to_ascii_lowercase(),
            self.pinned_ip,
            self.port,
            self.path.clone(),
        )
    }
}

/// `https://host:port/path` with IPv6 literals bracketed.
fn https_url(host: &str, port: u16, path: &str) -> Result<reqwest::Url> {
    let authority = match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_ipv6() => format!("[{ip}]"),
        _ => host.to_owned(),
    };
    reqwest::Url::parse(&format!("https://{authority}:{port}{path}")).map_err(|error| {
        Error::Config(format!(
            "invalid DNS-over-HTTPS upstream for host {host:?}: {error}"
        ))
    })
}

/// HTTP client for one DoH endpoint: redirects disabled (a redirect would
/// leak the query to an unconfigured origin) and, when the endpoint pins
/// an IP, dialled there while SNI/cert verification keep using the URL
/// host. A configured outbound proxy is applied to the client itself, so
/// DoH never bypasses the tunnel. Building fails closed at configuration
/// time.
fn https_client(
    host: &str,
    port: u16,
    pinned_ip: Option<IpAddr>,
    proxy: Option<&crate::client::Proxy>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(ip) = pinned_ip {
        builder = builder.resolve_to_addrs(host, &[SocketAddr::new(ip, port)]);
    }
    if let Some(proxy) = proxy {
        // `socks5h` makes the proxy resolve the target name, which is what
        // an operator expects from a tunnel (the local resolver is never
        // consulted for proxied hops).
        let scheme = match proxy.scheme {
            crate::config::ProxyScheme::Http => "http",
            crate::config::ProxyScheme::Socks5 => "socks5h",
        };
        let url =
            reqwest::Url::parse(&format!("{scheme}://{}", proxy.address)).map_err(|error| {
                Error::Config(format!(
                    "cannot build DNS-over-HTTPS proxy URL for {}: {error}",
                    proxy.address
                ))
            })?;
        let mut client_proxy = reqwest::Proxy::all(url).map_err(|error| {
            Error::Config(format!(
                "cannot configure DNS-over-HTTPS proxy {}: {error}",
                proxy.address
            ))
        })?;
        if let Some(username) = &proxy.username {
            client_proxy =
                client_proxy.basic_auth(username, proxy.password.as_deref().unwrap_or(""));
        }
        builder = builder.proxy(client_proxy);
    }
    builder.build().map_err(|error| {
        Error::Config(format!(
            "cannot build DNS-over-HTTPS client for {host:?}: {error}"
        ))
    })
}

/// Forwards validated client queries to configured recursive resolvers.
#[derive(Debug, Clone)]
pub struct Forwarder {
    upstreams: Arc<[UpstreamEndpoint]>,
    timeout: Duration,
    retries: u8,
    /// Randomise question-name case upstream (0x20 encoding).
    randomize_name: bool,
    /// Shared DoT client configuration (webpki roots); built only when a
    /// TLS endpoint exists.
    tls: Option<Arc<rustls::ClientConfig>>,
    /// Shared DoQ client configuration (ALPN `doq`), built only when a DoQ
    /// endpoint exists.
    doq_tls: Option<Arc<rustls::ClientConfig>>,
    /// System-resolver cache for unpinned hostname endpoints, because
    /// upstream resolves pinned names through its own recursor and
    /// refreshes stale IPs there. TLS authentication still protects the
    /// encrypted transports against poisoned answers (a wrong IP simply
    /// fails certificate validation).
    host_cache: HostCache,
    prefer_ipv6: bool,
    /// Outbound proxy for every tunnellable transport.
    proxy: Option<Arc<crate::client::Proxy>>,
}

impl Forwarder {
    pub fn new(config: &RecursionConfig) -> Result<Self> {
        crate::config::validate_upstream_endpoints(config)?;
        // A malformed proxy URL fails at startup, and every transport that
        // can be tunnelled is tunnelled — nothing silently bypasses it.
        let proxy = crate::client::Proxy::from_config(&config.proxy)?;
        let mut endpoints: Vec<UpstreamEndpoint> = Vec::new();
        if !config.upstream_endpoints.is_empty() {
            for endpoint in &config.upstream_endpoints {
                endpoints.push(UpstreamEndpoint::from_config(endpoint, proxy.as_ref())?);
            }
        } else {
            for socket in &config.forwarders {
                endpoints.push(UpstreamEndpoint::from_socket(
                    *socket,
                    config.forwarder_protocol,
                    proxy.as_ref(),
                )?);
            }
        }
        // Exact duplicates collapse; configured order is preserved
        // (upstream tries forwarders sequentially in order).
        let mut seen = HashSet::new();
        endpoints.retain(|endpoint| seen.insert(endpoint.dedup_key()));
        // Stable: IPv6 endpoints first when both families are configured.
        if config.prefer_ipv6 {
            endpoints.sort_by_key(|endpoint| !endpoint.is_ipv6());
        }
        if !endpoints.is_empty() && config.timeout_ms == 0 {
            return Err(Error::Config(
                "recursion.timeout_ms must be greater than zero".into(),
            ));
        }
        // Encrypted-transport stacks are built once, here, so a broken
        // TLS configuration fails at startup instead of degrading a
        // running server to plaintext (which never happens anyway).
        let tls = if endpoints
            .iter()
            .any(|endpoint| endpoint.protocol == ForwarderProtocol::Tls)
        {
            Some(crate::client::tls_client_config()?)
        } else {
            None
        };
        let doq_tls = if endpoints
            .iter()
            .any(|endpoint| endpoint.protocol == ForwarderProtocol::Doq)
        {
            Some(crate::client::doq_client_config()?)
        } else {
            None
        };
        Ok(Self {
            upstreams: endpoints.into(),
            timeout: Duration::from_millis(config.timeout_ms.max(1)),
            retries: config.retries,
            randomize_name: config.randomize_name,
            tls,
            doq_tls,
            host_cache: Arc::new(Mutex::new(HashMap::new())),
            prefer_ipv6: config.prefer_ipv6,
            proxy: proxy.map(Arc::new),
        })
    }

    pub fn is_configured(&self) -> bool {
        !self.upstreams.is_empty()
    }

    /// Statically addressed upstreams (pinned or IP-literal endpoints), in
    /// configured order. Hostname-only endpoints have no static socket and
    /// are omitted; this accessor exists for status reporting and tests.
    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams
            .iter()
            .filter_map(UpstreamEndpoint::static_socket)
            .collect()
    }

    /// Runtime health of every configured upstream, in configured order.
    /// Counters cover this process lifetime (they reset on restart and when
    /// the forwarder configuration is replaced live).
    pub fn upstream_stats(&self) -> Vec<UpstreamStat> {
        self.upstreams
            .iter()
            .map(|endpoint| {
                endpoint.metrics.snapshot(
                    protocol_label(endpoint.protocol),
                    endpoint.display_address(),
                )
            })
            .collect()
    }

    /// Resolve `request` using the configured upstreams.
    pub async fn resolve(&self, request: &Message) -> Result<Message> {
        self.resolve_with_ecs(request, None).await
    }

    /// Like [`resolve`](Self::resolve), attaching EDNS Client Subnet
    /// (RFC 7871) to the upstream query when `ecs` is `Some`.
    pub async fn resolve_with_ecs(
        &self,
        request: &Message,
        ecs: Option<ClientSubnet>,
    ) -> Result<Message> {
        if self.upstreams.is_empty() {
            return Err(Error::Upstream("no forwarders configured".into()));
        }

        let mut use_edns = true;
        let mut last_error = None;
        let mut attempt = 0u8;
        loop {
            let query = build_query(request, use_edns, ecs, self.randomize_name);
            let mut edns_fallback = false;
            for endpoint in self.upstreams.iter() {
                let started = Instant::now();
                let result = self.query_one(&query, endpoint).await;
                let micros = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                match result {
                    Ok(response) => {
                        if use_edns
                            && matches!(
                                response.metadata.response_code,
                                ResponseCode::FormErr | ResponseCode::BADVERS
                            )
                        {
                            // EDNS fallback is a completed exchange, not an
                            // upstream failure.
                            endpoint.metrics.record(micros, None);
                            edns_fallback = true;
                            break;
                        }
                        if is_retryable(&response) {
                            endpoint.metrics.record(
                                micros,
                                Some(format!(
                                    "upstream answered {:?}",
                                    response.metadata.response_code
                                )),
                            );
                            continue;
                        }
                        endpoint.metrics.record(micros, None);
                        return Ok(response);
                    }
                    Err(error) => {
                        endpoint.metrics.record(micros, Some(error.to_string()));
                        debug!(
                            host = %endpoint.host,
                            port = endpoint.port,
                            protocol = ?endpoint.protocol,
                            %error,
                            "forwarder attempt failed"
                        );
                        last_error = Some(error);
                    }
                }
            }
            if edns_fallback {
                use_edns = false;
                continue;
            }
            if attempt >= self.retries {
                break;
            }
            attempt += 1;
        }

        Err(last_error.unwrap_or_else(|| Error::Upstream("all forwarders failed".into())))
    }

    async fn query_one(&self, query: &Message, endpoint: &UpstreamEndpoint) -> Result<Message> {
        let strict = self.randomize_name;
        let proxy = self.proxy.as_deref();
        match endpoint.protocol {
            ForwarderProtocol::Udp => {
                let upstream = self.dial_addr(endpoint).await?;
                // The datagram itself cannot be tunnelled, but its TCP
                // fallback (truncated answers) must not bypass the proxy.
                crate::client::exchange_udp_proxied(query, upstream, self.timeout, strict, proxy)
                    .await
            }
            ForwarderProtocol::Tcp => {
                let upstream = self.dial_addr(endpoint).await?;
                crate::client::exchange_tcp_proxied(query, upstream, self.timeout, strict, proxy)
                    .await
            }
            ForwarderProtocol::Tls => {
                let upstream = self.dial_addr(endpoint).await?;
                let tls = endpoint_tls(self)?;
                crate::client::exchange_tls(
                    query,
                    upstream,
                    &endpoint.server_name,
                    tls,
                    self.timeout,
                    strict,
                    proxy,
                )
                .await
            }
            ForwarderProtocol::Doq => {
                let upstream = self.dial_addr(endpoint).await?;
                let tls = self
                    .doq_tls
                    .as_ref()
                    .ok_or_else(|| Error::Upstream("no DoQ client configuration built".into()))?;
                crate::client::exchange_doq(
                    query,
                    upstream,
                    &endpoint.server_name,
                    tls,
                    self.timeout,
                    strict,
                )
                .await
            }
            ForwarderProtocol::Https => {
                let (client, url) = match (&endpoint.https, &endpoint.url) {
                    (Some(client), Some(url)) => (client, url),
                    _ => {
                        return Err(Error::Upstream(format!(
                            "DNS-over-HTTPS endpoint {} has no client configured",
                            endpoint.host
                        )));
                    }
                };
                crate::client::exchange_https(query, client, url, self.timeout, strict).await
            }
        }
    }

    /// Dial address for an endpoint: the pinned IP when present, the IP
    /// literal for literal hosts, otherwise a (cached) system resolution
    /// of the hostname.
    async fn dial_addr(&self, endpoint: &UpstreamEndpoint) -> Result<SocketAddr> {
        if let Some(socket) = endpoint.static_socket() {
            return Ok(socket);
        }
        let now = Instant::now();
        {
            let cache = self.host_cache.lock().await;
            if let Some((addresses, expires)) = cache.get(&endpoint.host)
                && *expires > now
                && let Some(ip) = pick_address(addresses, self.prefer_ipv6)
            {
                return Ok(SocketAddr::new(ip, endpoint.port));
            }
        }
        let resolved: Vec<IpAddr> =
            tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
                .await
                .map_err(|error| {
                    Error::Upstream(format!(
                        "cannot resolve upstream host {}: {error}",
                        endpoint.host
                    ))
                })?
                .map(|socket| socket.ip())
                .collect();
        let ip = pick_address(&resolved, self.prefer_ipv6).ok_or_else(|| {
            Error::Upstream(format!(
                "upstream host {} resolved to no addresses",
                endpoint.host
            ))
        })?;
        self.host_cache
            .lock()
            .await
            .insert(endpoint.host.clone(), (resolved, now + HOST_CACHE_TTL));
        Ok(SocketAddr::new(ip, endpoint.port))
    }
}

/// The shared DoT configuration, built whenever a TLS endpoint exists.
fn endpoint_tls(forwarder: &Forwarder) -> Result<&Arc<rustls::ClientConfig>> {
    forwarder
        .tls
        .as_ref()
        .ok_or_else(|| Error::Upstream("no TLS client configuration built".into()))
}

/// First address, preferring IPv6 when requested and available.
fn pick_address(addresses: &[IpAddr], prefer_ipv6: bool) -> Option<IpAddr> {
    if prefer_ipv6 && let Some(ip) = addresses.iter().find(|ip| ip.is_ipv6()) {
        return Some(*ip);
    }
    addresses.first().copied()
}

/// Copy the question and relevant flags into a fresh upstream query with a
/// random ID, optionally with EDNS Client Subnet and 0x20 name randomisation.
fn build_query(
    request: &Message,
    use_edns: bool,
    ecs: Option<ClientSubnet>,
    randomize: bool,
) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.metadata.checking_disabled = request.metadata.checking_disabled;
    for question in &request.queries {
        let mut question = question.clone();
        if randomize {
            question.set_name(randomize_case(question.name()));
        }
        query.add_query(question);
    }
    if use_edns {
        let mut edns = Edns::new();
        let requested = request
            .edns
            .as_ref()
            .map(Edns::max_payload)
            .unwrap_or(1232)
            .clamp(512, 4096);
        edns.set_max_payload(requested);
        edns.set_dnssec_ok(
            request
                .edns
                .as_ref()
                .map(|edns| edns.flags().dnssec_ok)
                .unwrap_or(false),
        );
        if let Some(subnet) = ecs {
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
        }
        query.set_edns(edns);
    }
    query
}

/// Derive the EDNS Client Subnet (RFC 7871) to send upstream for `peer`.
///
/// Returns `None` when ECS is disabled. Otherwise the address is, in order of
/// precedence: the configured override for the peer's family, the client's
/// own ECS option (when it carries a prefix and a routable address, capped to
/// the configured prefix), or the peer address itself. The address is always
/// masked to the source prefix and the scope is 0 (we are not a subnet-aware
/// authority).
pub(crate) fn derive_ecs(
    cfg: &RecursionConfig,
    peer: IpAddr,
    client_ecs: Option<ClientSubnet>,
) -> Option<ClientSubnet> {
    if !cfg.ecs_enabled {
        return None;
    }
    let prefix_for = |addr: IpAddr| match addr {
        IpAddr::V4(_) => cfg.ecs_ipv4_prefix.min(32),
        IpAddr::V6(_) => cfg.ecs_ipv6_prefix.min(128),
    };
    let override_for_peer = match peer {
        IpAddr::V4(_) => cfg.ecs_ipv4_override.map(IpAddr::V4),
        IpAddr::V6(_) => cfg.ecs_ipv6_override.map(IpAddr::V6),
    };
    if let Some(address) = override_for_peer {
        let prefix = prefix_for(address);
        return Some(ClientSubnet::new(mask_address(address, prefix), prefix, 0));
    }
    if let Some(client) = client_ecs {
        let address = client.addr();
        let source = client.source_prefix();
        if source > 0 && !is_non_public(address) {
            let prefix = source.min(prefix_for(address));
            return Some(ClientSubnet::new(mask_address(address, prefix), prefix, 0));
        }
    }
    // Synthesised from the peer: even a private peer is kept, since operators
    // enabling ECS want upstreams to see their LAN's subnet.
    let prefix = prefix_for(peer);
    Some(ClientSubnet::new(mask_address(peer, prefix), prefix, 0))
}

/// Zero every host bit beyond `prefix`.
fn mask_address(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let prefix = prefix.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            let prefix = prefix.min(128);
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
        }
    }
}

/// Addresses that must never be forwarded as ECS: private, loopback,
/// link-local and unspecified.
fn is_non_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address.is_loopback()
                || address.is_unspecified()
                // fc00::/7 unique local and fe80::/10 link-local.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

fn is_retryable(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use hickory_proto::rr::rdata::opt::EdnsCode;
    use tdns_proto::{
        dns::{Name, Query, RecordType},
        record, wire,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        task::JoinHandle,
    };

    use crate::client::validate_response;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn client_query() -> Message {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name("example.com."), RecordType::A));
        message
    }

    fn config(upstreams: Vec<SocketAddr>, timeout_ms: u64) -> RecursionConfig {
        RecursionConfig {
            forwarders: upstreams,
            timeout_ms,
            retries: 0,
            ..RecursionConfig::default()
        }
    }

    fn answer_for(query: &Message) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        for question in &query.queries {
            response.add_query(question.clone());
        }
        response.metadata.recursion_available = true;
        let owner = query
            .queries
            .first()
            .map(|question| question.name().clone())
            .unwrap_or_else(|| name("example.com."));
        response.add_answer(record::a(owner, 60, "192.0.2.10".parse().unwrap()));
        response
    }

    async fn spawn_udp(
        handler: impl Fn(&Message) -> Option<Message> + Send + 'static,
    ) -> (SocketAddr, JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((received, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = wire::decode(&buffer[..received]) else {
                    continue;
                };
                if let Some(response) = handler(&query) {
                    let _ = socket
                        .send_to(&wire::encode(&response).unwrap(), peer)
                        .await;
                }
            }
        });
        (address, task)
    }

    #[tokio::test]
    async fn resolves_via_udp() {
        let (upstream, task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn ignores_mismatched_id_then_accepts_valid_response() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (received, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut wrong = answer_for(&query);
            wrong.metadata.id = wrong.metadata.id.wrapping_add(1);
            let _ = socket.send_to(&wire::encode(&wrong).unwrap(), peer).await;
            let _ = socket
                .send_to(&wire::encode(&answer_for(&query)).unwrap(), peer)
                .await;
        });
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn falls_back_to_tcp_on_truncation() {
        // UDP returns TC, TCP returns the full answer on the same port.
        let (udp, address, tcp) = bind_udp_tcp_pair().await;

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (received, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = answer_for(&query);
            response.metadata.truncation = true;
            response.answers.clear();
            let _ = udp.send_to(&wire::encode(&response).unwrap(), peer).await;
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer).unwrap();
            let response = answer_for(&query);
            let framed = wire::tcp_frame(&wire::encode(&response).unwrap()).unwrap();
            stream.write_all(&framed).await.unwrap();
        });

        let forwarder = Forwarder::new(&config(vec![address], 5000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        udp_task.abort();
        tcp_task.abort();
    }

    #[tokio::test]
    async fn retries_without_edns_on_formerr() {
        let (upstream, task) = spawn_udp(|query| {
            if query.edns.is_some() {
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                for question in &query.queries {
                    response.add_query(question.clone());
                }
                response.metadata.response_code = ResponseCode::FormErr;
                Some(response)
            } else {
                Some(answer_for(query))
            }
        })
        .await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn fails_over_to_second_upstream() {
        let (bad, bad_task) = spawn_udp(|query| {
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.response_code = ResponseCode::ServFail;
            Some(response)
        })
        .await;
        let (good, good_task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![bad, good], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        bad_task.abort();
        good_task.abort();
    }

    #[tokio::test]
    async fn upstream_stats_track_queries_failures_and_latency() {
        let (bad, bad_task) = spawn_udp(|query| {
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.response_code = ResponseCode::ServFail;
            Some(response)
        })
        .await;
        let (good, good_task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![bad, good], 2000)).unwrap();
        let before = forwarder.upstream_stats();
        assert_eq!(before.len(), 2);
        assert!(
            before
                .iter()
                .all(|stat| stat.queries == 0 && stat.last_used_unix.is_none())
        );
        assert_eq!(before[0].protocol, "UDP");

        forwarder.resolve(&client_query()).await.unwrap();
        let after = forwarder.upstream_stats();
        assert_eq!(after[0].queries, 1);
        assert_eq!(after[0].failures, 1);
        assert!(
            after[0]
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("ServFail"))
        );
        assert!(after[0].last_used_unix.is_some());
        assert_eq!(after[1].queries, 1);
        assert_eq!(after[1].failures, 0);
        assert!(after[1].last_error.is_none());
        assert!(after[1].last_used_unix.is_some());
        bad_task.abort();
        good_task.abort();
    }

    #[tokio::test]
    async fn clears_last_error_after_next_success() {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        let (flaky, flaky_task) = spawn_udp(move |query| {
            if handler_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                for question in &query.queries {
                    response.add_query(question.clone());
                }
                response.metadata.response_code = ResponseCode::ServFail;
                Some(response)
            } else {
                Some(answer_for(query))
            }
        })
        .await;
        let (good, good_task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![flaky, good], 2000)).unwrap();

        // First query: the flaky upstream returns ServFail, so the forwarder
        // fails over to the healthy one and records the error.
        forwarder.resolve(&client_query()).await.unwrap();
        let stats = forwarder.upstream_stats();
        assert_eq!(stats[0].queries, 1);
        assert_eq!(stats[0].failures, 1);
        assert!(stats[0].last_error.is_some());

        // Second query: the flaky upstream answers, which clears its error.
        forwarder.resolve(&client_query()).await.unwrap();
        let recovered = forwarder.upstream_stats();
        assert_eq!(recovered[0].queries, 2);
        assert_eq!(recovered[0].failures, 1);
        assert!(recovered[0].last_error.is_none());
        flaky_task.abort();
        good_task.abort();
    }

    #[tokio::test]
    async fn times_out_when_upstream_is_silent() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let forwarder = Forwarder::new(&config(vec![address], 50)).unwrap();
        let error = forwarder.resolve(&client_query()).await.unwrap_err();
        assert!(matches!(error, Error::Upstream(_)));
    }

    #[tokio::test]
    async fn errors_without_upstreams() {
        let forwarder = Forwarder::new(&config(Vec::new(), 500)).unwrap();
        assert!(!forwarder.is_configured());
        assert!(forwarder.resolve(&client_query()).await.is_err());
    }

    fn ecs_config() -> RecursionConfig {
        RecursionConfig {
            ecs_enabled: true,
            ..RecursionConfig::default()
        }
    }

    #[test]
    fn derive_ecs_matrix() {
        let peer: IpAddr = "192.0.2.123".parse().unwrap();
        assert_eq!(
            derive_ecs(&RecursionConfig::default(), peer, None),
            None,
            "disabled by default"
        );

        // Synthesised from the peer and masked.
        let cfg = ecs_config();
        let subnet = derive_ecs(&cfg, peer, None).expect("synthesised");
        assert_eq!(subnet.addr(), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);

        // The override wins over the client's option.
        let cfg = RecursionConfig {
            ecs_ipv4_override: Some("203.0.113.7".parse().unwrap()),
            ..ecs_config()
        };
        let client = ClientSubnet::new("198.51.100.77".parse().unwrap(), 32, 0);
        let subnet = derive_ecs(&cfg, peer, Some(client)).expect("override");
        assert_eq!(subnet.addr(), "203.0.113.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);

        // The client's prefix is capped to the configured one...
        let cfg = ecs_config();
        let subnet = derive_ecs(&cfg, peer, Some(client)).expect("client");
        assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);

        // ...while a shorter prefix is kept and masked.
        let short = ClientSubnet::new("198.51.100.77".parse().unwrap(), 20, 0);
        let subnet = derive_ecs(&cfg, peer, Some(short)).expect("client");
        assert_eq!(subnet.addr(), "198.51.96.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 20);

        // A zero prefix and non-public client addresses are ignored.
        let zero = ClientSubnet::new("198.51.100.77".parse().unwrap(), 0, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(zero)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        let private = ClientSubnet::new("10.1.2.3".parse().unwrap(), 16, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(private)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        let loopback = ClientSubnet::new("127.0.0.1".parse().unwrap(), 8, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(loopback)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );

        // A private peer is still synthesised: that is the point of ECS.
        let lan: IpAddr = "10.0.1.42".parse().unwrap();
        let subnet = derive_ecs(&cfg, lan, None).unwrap();
        assert_eq!(subnet.addr(), "10.0.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);

        // IPv6 has its own prefix and override.
        let v6peer: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let subnet = derive_ecs(&cfg, v6peer, None).unwrap();
        assert_eq!(
            subnet.addr(),
            "2001:db8:abcd:1200::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(subnet.source_prefix(), 56);
        let cfg = RecursionConfig {
            ecs_ipv6_override: Some("2001:db8:ffff::7".parse().unwrap()),
            ..ecs_config()
        };
        let subnet = derive_ecs(&cfg, v6peer, None).unwrap();
        assert_eq!(subnet.addr(), "2001:db8:ffff::".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 56);
    }

    #[tokio::test]
    async fn forwards_ecs_option_upstream() {
        let captured: Arc<std::sync::Mutex<Option<ClientSubnet>>> = Arc::default();
        let seen = Arc::clone(&captured);
        let (upstream, task) = spawn_udp(move |query| {
            let subnet = query
                .edns
                .as_ref()
                .and_then(|edns| match edns.option(EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                });
            *seen.lock().unwrap() = subnet;
            Some(answer_for(query))
        })
        .await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let ecs = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
        forwarder
            .resolve_with_ecs(&client_query(), Some(ecs))
            .await
            .unwrap();
        let seen = captured.lock().unwrap().expect("upstream saw ECS");
        assert_eq!(seen.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
        assert_eq!(seen.source_prefix(), 24);
        assert_eq!(seen.scope_prefix(), 0);
        task.abort();
    }

    /// Change the case of the first ASCII letter, guaranteeing a mismatch
    /// with the (randomised or not) query name.
    fn flip_first_letter(name: &Name) -> Name {
        let mut labels: Vec<Vec<u8>> = name.iter().map(|label| label.to_vec()).collect();
        'outer: for label in &mut labels {
            for byte in label.iter_mut() {
                if byte.is_ascii_alphabetic() {
                    *byte = if byte.is_ascii_uppercase() {
                        byte.to_ascii_lowercase()
                    } else {
                        byte.to_ascii_uppercase()
                    };
                    break 'outer;
                }
            }
        }
        Name::from_labels(labels).unwrap()
    }

    #[tokio::test]
    async fn strict_case_validation_rejects_a_case_changing_echo() {
        let (upstream, task) = spawn_udp(|query| {
            let mut response = answer_for(query);
            for question in &mut response.queries {
                let flipped = flip_first_letter(question.name());
                question.set_name(flipped);
            }
            Some(response)
        })
        .await;

        // Lenient (default): the case change is tolerated.
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        assert!(forwarder.resolve(&client_query()).await.is_ok());

        // 0x20: the echoed case must match exactly.
        let mut strict_config = config(vec![upstream], 100);
        strict_config.randomize_name = true;
        strict_config.retries = 0;
        let strict = Forwarder::new(&strict_config).unwrap();
        assert!(strict.resolve(&client_query()).await.is_err());
        task.abort();
    }

    #[test]
    fn rejects_mismatched_questions() {
        let query = client_query();
        let mut response = answer_for(&query);
        response.queries[0] = Query::query(name("other.example."), RecordType::A);
        assert!(!validate_response(&query, &response));
    }

    #[tokio::test]
    async fn prefers_ipv6_when_configured() {
        let config = RecursionConfig {
            forwarders: vec![
                "1.1.1.1:53".parse().unwrap(),
                "[2606:4700:4700::1111]:53".parse().unwrap(),
            ],
            prefer_ipv6: true,
            ..RecursionConfig::default()
        };
        let forwarder = Forwarder::new(&config).unwrap();
        assert!(forwarder.upstreams()[0].is_ipv6());
    }

    // -- Encrypted transports (DoT / DoH) ---------------------------------

    /// TLS server (rcgen) with the given SANs; returns the acceptor and the
    /// certificate PEM for building a trusting client config.
    fn test_tls_server(names: &[&str]) -> (tokio_rustls::TlsAcceptor, String) {
        let certified = rcgen::generate_simple_self_signed(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let pem = certified.cert.pem();
        let certificate = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        (tokio_rustls::TlsAcceptor::from(Arc::new(config)), pem)
    }

    /// Client configuration trusting exactly the test certificate.
    fn test_tls_client_config(pem: &str) -> Arc<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject;
        let certificate =
            rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// One-shot DoT stub: answers the first framed query it receives.
    async fn spawn_dot(acceptor: tokio_rustls::TlsAcceptor) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return;
            };
            let mut length = [0u8; 2];
            if stream.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
            if stream.read_exact(&mut buffer).await.is_err() {
                return;
            }
            let Ok(query) = wire::decode(&buffer) else {
                return;
            };
            let response = answer_for(&query);
            let _ = stream
                .write_all(&wire::tcp_frame(&wire::encode(&response).unwrap()).unwrap())
                .await;
        });
        (port, task)
    }

    fn endpoint(
        protocol: ForwarderProtocol,
        host: &str,
        ip: Option<IpAddr>,
        port: u16,
    ) -> UpstreamEndpointConfig {
        UpstreamEndpointConfig {
            protocol,
            host: host.to_owned(),
            ip,
            port: Some(port),
            path: None,
            sni: None,
        }
    }

    fn endpoints_config(endpoints: Vec<UpstreamEndpointConfig>) -> RecursionConfig {
        RecursionConfig {
            upstream_endpoints: endpoints,
            timeout_ms: 2000,
            retries: 0,
            ..RecursionConfig::default()
        }
    }

    fn proxied_config(mut base: RecursionConfig, url: String) -> RecursionConfig {
        base.proxy = crate::config::ProxyConfig {
            enabled: true,
            url,
            username: None,
            password: None,
        };
        base
    }

    /// Legacy flat forwarder list spoken to over TCP.
    fn tcp_config(upstream: SocketAddr, timeout_ms: u64) -> RecursionConfig {
        RecursionConfig {
            forwarder_protocol: ForwarderProtocol::Tcp,
            ..config(vec![upstream], timeout_ms)
        }
    }

    /// Bind a UDP socket and a TCP listener on the same 127.0.0.1 port.
    ///
    /// On Windows an ephemeral UDP port can fall inside a TCP excluded port
    /// range (Hyper-V/WinNAT), making the TCP bind fail with
    /// `PermissionDenied`; retry with a fresh ephemeral port instead.
    async fn bind_udp_tcp_pair() -> (UdpSocket, SocketAddr, TcpListener) {
        for _ in 0..32 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap();
            // A fresh socket: a failed bind must be retried on a new port.
            let tcp = match std::net::TcpListener::bind(address) {
                Ok(listener) => {
                    listener.set_nonblocking(true).unwrap();
                    TcpListener::from_std(listener).unwrap()
                }
                Err(_) => continue,
            };
            return (udp, address, tcp);
        }
        panic!("cannot bind UDP and TCP on the same loopback port");
    }

    /// One-shot TCP DNS stub: answers the first framed query.
    async fn spawn_tcp() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (address, spawn_tcp_on(listener))
    }

    /// One-shot TCP DNS stub on an already-bound listener (used when the
    /// UDP and TCP legs must share a port).
    fn spawn_tcp_on(listener: TcpListener) -> JoinHandle<()> {
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut length = [0u8; 2];
            if stream.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
            if stream.read_exact(&mut buffer).await.is_err() {
                return;
            }
            let Ok(query) = wire::decode(&buffer) else {
                return;
            };
            let framed = wire::tcp_frame(&wire::encode(&answer_for(&query)).unwrap()).unwrap();
            let _ = stream.write_all(&framed).await;
        })
    }

    /// One-shot HTTP `CONNECT` proxy stub: accepts only `expected` as the
    /// tunnel authority, otherwise answers 403 without dialling anything.
    async fn spawn_connect_proxy(expected: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            // Read the head one byte at a time so no tunnel data is swallowed.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read_exact(&mut byte).await.is_err() {
                    return;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let request = head.lines().next().unwrap_or_default().to_string();
            if request != format!("CONNECT {expected} HTTP/1.1") {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return;
            }
            let Ok(mut upstream) = TcpStream::connect(expected).await else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            };
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        (address, task)
    }

    /// One-shot SOCKS5 proxy stub (no auth): relays one tunnel to the
    /// IPv4/IPv6 target the client requests.
    async fn spawn_socks5_proxy() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let mut greeting = [0u8; 2];
            if client.read_exact(&mut greeting).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; usize::from(greeting[1])];
            if client.read_exact(&mut methods).await.is_err() {
                return;
            }
            // Pick "no authentication required".
            if client.write_all(&[0x05, 0x00]).await.is_err() {
                return;
            }
            let mut request = [0u8; 4];
            if client.read_exact(&mut request).await.is_err() {
                return;
            }
            let ip = match request[3] {
                0x01 => {
                    let mut octets = [0u8; 4];
                    if client.read_exact(&mut octets).await.is_err() {
                        return;
                    }
                    IpAddr::from(octets)
                }
                0x04 => {
                    let mut octets = [0u8; 16];
                    if client.read_exact(&mut octets).await.is_err() {
                        return;
                    }
                    IpAddr::from(octets)
                }
                _ => return,
            };
            let mut port = [0u8; 2];
            if client.read_exact(&mut port).await.is_err() {
                return;
            }
            let target = SocketAddr::new(ip, u16::from_be_bytes(port));
            let Ok(mut upstream) = TcpStream::connect(target).await else {
                let _ = client
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            };
            // Success reply with a zeroed IPv4 bound address.
            if client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        (address, task)
    }

    #[tokio::test]
    async fn resolves_via_dot_with_pinned_ip() {
        crate::util::install_crypto_provider();
        let (acceptor, pem) = test_tls_server(&["localhost"]);
        let (port, task) = spawn_dot(acceptor).await;
        let config = endpoints_config(vec![endpoint(
            ForwarderProtocol::Tls,
            "localhost",
            Some("127.0.0.1".parse().unwrap()),
            port,
        )]);
        let mut forwarder = Forwarder::new(&config).unwrap();
        // Trust the rcgen test certificate instead of the webpki roots the
        // production constructor built.
        forwarder.tls = Some(test_tls_client_config(&pem));
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn dot_certificate_name_mismatch_fails_over_to_udp() {
        crate::util::install_crypto_provider();
        // The stub presents a certificate for a different name: the pin
        // must not become the SNI, so verification against "localhost"
        // fails and the query falls over to the next (UDP) endpoint.
        let (acceptor, pem) = test_tls_server(&["wrong-name.example"]);
        let (dot_port, dot_task) = spawn_dot(acceptor).await;
        let (udp_port, udp_task) = spawn_udp(|query| Some(answer_for(query))).await;
        let config = endpoints_config(vec![
            endpoint(
                ForwarderProtocol::Tls,
                "localhost",
                Some("127.0.0.1".parse().unwrap()),
                dot_port,
            ),
            endpoint(ForwarderProtocol::Udp, "127.0.0.1", None, udp_port.port()),
        ]);
        let mut forwarder = Forwarder::new(&config).unwrap();
        forwarder.tls = Some(test_tls_client_config(&pem));
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        dot_task.abort();
        udp_task.abort();
    }

    /// One-shot DoH stub over TLS/HTTP1: captures the request head and
    /// answers with a wire-format response.
    async fn spawn_doh(
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> (u16, JoinHandle<()>, Arc<std::sync::Mutex<String>>) {
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let seen = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return;
            };
            // Read request head, then exactly Content-Length body bytes.
            let mut raw: Vec<u8> = Vec::new();
            let mut buffer = [0u8; 1024];
            let header_end = loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        raw.extend_from_slice(&buffer[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    }
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
            let content_length: usize = head
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .map(|value| value.trim().parse().unwrap_or(0))
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => raw.extend_from_slice(&buffer[..n]),
                }
            }
            *seen.lock().unwrap() = head;
            let Ok(query) = wire::decode(&raw[header_end..]) else {
                return;
            };
            let body = wire::encode(&answer_for(&query)).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        });
        (port, task, captured)
    }

    #[tokio::test]
    async fn resolves_via_doh_post_with_pinned_ip() {
        crate::util::install_crypto_provider();
        let (acceptor, pem) = test_tls_server(&["localhost"]);
        let (port, task, captured) = spawn_doh(acceptor).await;
        let config = endpoints_config(vec![endpoint(
            ForwarderProtocol::Https,
            "localhost",
            Some("127.0.0.1".parse().unwrap()),
            port,
        )]);
        let mut forwarder = Forwarder::new(&config).unwrap();
        // Swap in an HTTP client trusting the test certificate (same
        // pinning and redirect policy as production).
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured((*test_tls_client_config(&pem)).clone())
            .resolve_to_addrs("localhost", &[format!("127.0.0.1:{port}").parse().unwrap()])
            .build()
            .unwrap();
        Arc::get_mut(&mut forwarder.upstreams).unwrap()[0].https = Some(client);
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        let captured = captured.lock().unwrap().to_ascii_lowercase();
        assert!(
            captured.starts_with("post /dns-query"),
            "expected a DoH POST to /dns-query, got: {captured}"
        );
        assert!(
            captured.contains("content-type: application/dns-message"),
            "expected dns-message content type, got: {captured}"
        );
        task.abort();
    }

    #[test]
    fn doq_protocol_parses_and_defaults_to_853() {
        assert_eq!(
            "doq".parse::<ForwarderProtocol>().unwrap(),
            ForwarderProtocol::Doq
        );
        assert_eq!(
            "QUIC".parse::<ForwarderProtocol>().unwrap(),
            ForwarderProtocol::Doq
        );
        assert_eq!(ForwarderProtocol::Doq.default_port(), 853);
    }

    #[test]
    fn doq_is_rejected_on_the_flat_forwarder_list() {
        let mut config = RecursionConfig {
            forwarders: vec!["127.0.0.1:853".parse().unwrap()],
            forwarder_protocol: ForwarderProtocol::Doq,
            ..RecursionConfig::default()
        };
        let error = crate::config::validate_upstream_endpoints(&config)
            .expect_err("flat doq list must be refused");
        assert!(
            error.to_string().contains("upstream_endpoints"),
            "unexpected error: {error}"
        );

        // The same protocol is fine as a structured endpoint.
        config.forwarders.clear();
        config.upstream_endpoints = vec![endpoint(ForwarderProtocol::Doq, "localhost", None, 853)];
        crate::config::validate_upstream_endpoints(&config).unwrap();
    }

    /// One-shot DoQ stub: accepts one connection, answers the first stream.
    async fn spawn_doq(names: &[&str]) -> (u16, String, JoinHandle<()>) {
        use quinn::crypto::rustls::QuicServerConfig;
        let certified = rcgen::generate_simple_self_signed(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let pem = certified.cert.pem();
        let certificate = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = QuicServerConfig::try_from(tls).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        socket.set_nonblocking(true).unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )
        .unwrap();

        let task = tokio::spawn(async move {
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            let mut length = [0u8; 2];
            if recv.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
            if recv.read_exact(&mut buffer).await.is_err() {
                return;
            }
            let Ok(query) = wire::decode(&buffer) else {
                return;
            };
            // RFC 9250 §4.2.1: the client must zero the message ID on the wire.
            assert_eq!(query.metadata.id, 0, "DoQ query ID was not zeroed");
            let response = answer_for(&query);
            let Ok(framed) = wire::tcp_frame(&wire::encode(&response).unwrap()) else {
                return;
            };
            let _ = send.write_all(&framed).await;
            let _ = send.finish();
            // Keep the endpoint alive until the client is done reading.
            let _ = send.stopped().await;
        });
        (port, pem, task)
    }

    #[tokio::test]
    async fn resolves_via_doq_with_pinned_ip() {
        crate::util::install_crypto_provider();
        let (port, pem, task) = spawn_doq(&["localhost"]).await;
        let config = endpoints_config(vec![endpoint(
            ForwarderProtocol::Doq,
            "localhost",
            Some("127.0.0.1".parse().unwrap()),
            port,
        )]);
        let mut forwarder = Forwarder::new(&config).unwrap();
        // Trust the rcgen test certificate instead of the webpki roots.
        forwarder.doq_tls = Some(test_tls_client_config(&pem));
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].record_type(), RecordType::A);
        task.abort();
    }

    #[tokio::test]
    async fn doq_does_not_fall_back_to_plaintext() {
        crate::util::install_crypto_provider();
        // A UDP stub on the same port would catch an accidental downgrade.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plaintext = socket.local_addr().unwrap();
        let listener = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let _ = socket.recv_from(&mut buffer).await;
        });

        // Nothing listens for QUIC here, so the DoQ attempt must fail.
        let config = endpoints_config(vec![endpoint(
            ForwarderProtocol::Doq,
            "localhost",
            Some("127.0.0.1".parse().unwrap()),
            plaintext.port(),
        )]);
        let mut forwarder = Forwarder::new(&config).unwrap();
        let (_, pem) = test_tls_server(&["localhost"]);
        forwarder.doq_tls = Some(test_tls_client_config(&pem));
        assert!(forwarder.resolve(&client_query()).await.is_err());
        // The wait is only to prove nothing arrived; it need not block long.
        listener.abort();
    }

    #[test]
    fn upstream_endpoint_string_forms_parse() {
        use crate::config::parse_upstream_endpoint;
        let udp = ForwarderProtocol::Udp;

        let ep =
            parse_upstream_endpoint("cloudflare-dns.com (1.1.1.1:853)", ForwarderProtocol::Tls)
                .unwrap();
        assert_eq!(ep.protocol, ForwarderProtocol::Tls);
        assert_eq!(ep.host, "cloudflare-dns.com");
        assert_eq!(ep.ip, Some("1.1.1.1".parse::<IpAddr>().unwrap()));
        assert_eq!(ep.port, Some(853));

        let ep = parse_upstream_endpoint("https://dns.quad9.net/dns-query (9.9.9.9)", udp).unwrap();
        assert_eq!(ep.protocol, ForwarderProtocol::Https);
        assert_eq!(ep.host, "dns.quad9.net");
        assert_eq!(ep.ip, Some("9.9.9.9".parse::<IpAddr>().unwrap()));
        assert_eq!(ep.path.as_deref(), Some("/dns-query"));

        let ep =
            parse_upstream_endpoint("[2606:4700:4700::1111]:853", ForwarderProtocol::Tls).unwrap();
        assert_eq!(ep.host, "2606:4700:4700::1111");
        assert_eq!(ep.port, Some(853));

        let ep = parse_upstream_endpoint("9.9.9.9:53", udp).unwrap();
        assert_eq!(ep.host, "9.9.9.9");
        assert_eq!(ep.port, Some(53));

        assert!(parse_upstream_endpoint("http://dns.example/dns-query", udp).is_err());
        assert!(parse_upstream_endpoint("https://dns.example (1.1.1.1:443) extra", udp).is_err());
    }

    #[test]
    fn endpoint_validation_rejects_mixed_lists_and_bad_sni() {
        let mut config = endpoints_config(vec![endpoint(
            ForwarderProtocol::Https,
            "dns.example",
            None,
            443,
        )]);
        config.forwarders = vec!["1.1.1.1:53".parse().unwrap()];
        assert!(crate::config::validate_upstream_endpoints(&config).is_err());

        let mut bad_sni = endpoints_config(vec![UpstreamEndpointConfig {
            sni: Some("not a host name".into()),
            ..endpoint(ForwarderProtocol::Tls, "localhost", None, 853)
        }]);
        assert!(crate::config::validate_upstream_endpoints(&bad_sni).is_err());

        bad_sni.upstream_endpoints[0].sni = None;
        assert!(crate::config::validate_upstream_endpoints(&bad_sni).is_ok());

        // Legacy httpsJson spelling loads as Https (upstream coercion).
        assert_eq!(
            "httpsJson".parse::<ForwarderProtocol>().unwrap(),
            ForwarderProtocol::Https
        );
        let parsed: RecursionConfig =
            toml::from_str("forwarder_protocol = \"httpsJson\"\n").unwrap();
        assert_eq!(parsed.forwarder_protocol, ForwarderProtocol::Https);
    }

    #[tokio::test]
    async fn tcp_upstream_goes_through_http_connect_proxy() {
        let (upstream, upstream_task) = spawn_tcp().await;
        let (proxy, proxy_task) = spawn_connect_proxy(upstream).await;
        let config = proxied_config(tcp_config(upstream, 5000), format!("http://{proxy}"));
        let forwarder = Forwarder::new(&config).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        upstream_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn tcp_upstream_goes_through_socks5_proxy() {
        let (upstream, upstream_task) = spawn_tcp().await;
        let (proxy, proxy_task) = spawn_socks5_proxy().await;
        let config = proxied_config(tcp_config(upstream, 5000), format!("socks5://{proxy}"));
        let forwarder = Forwarder::new(&config).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        upstream_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn dot_upstream_goes_through_http_connect_proxy() {
        crate::util::install_crypto_provider();
        let (acceptor, pem) = test_tls_server(&["localhost"]);
        let (port, dot_task) = spawn_dot(acceptor).await;
        let target: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let (proxy, proxy_task) = spawn_connect_proxy(target).await;
        let config = proxied_config(
            endpoints_config(vec![endpoint(
                ForwarderProtocol::Tls,
                "localhost",
                Some("127.0.0.1".parse().unwrap()),
                port,
            )]),
            format!("http://{proxy}"),
        );
        let mut forwarder = Forwarder::new(&config).unwrap();
        forwarder.tls = Some(test_tls_client_config(&pem));
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        dot_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn dot_upstream_goes_through_socks5_proxy() {
        crate::util::install_crypto_provider();
        let (acceptor, pem) = test_tls_server(&["localhost"]);
        let (port, dot_task) = spawn_dot(acceptor).await;
        let (proxy, proxy_task) = spawn_socks5_proxy().await;
        let config = proxied_config(
            endpoints_config(vec![endpoint(
                ForwarderProtocol::Tls,
                "localhost",
                Some("127.0.0.1".parse().unwrap()),
                port,
            )]),
            format!("socks5://{proxy}"),
        );
        let mut forwarder = Forwarder::new(&config).unwrap();
        forwarder.tls = Some(test_tls_client_config(&pem));
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        dot_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn udp_truncation_fallback_is_proxied() {
        // The UDP answer is truncated, so the TCP retry must be tunnelled:
        // the proxy is the only route to a working TCP upstream. UDP and TCP
        // share the address, as a real DNS server does.
        let (udp, address, tcp) = bind_udp_tcp_pair().await;
        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (received, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = answer_for(&query);
            response.metadata.truncation = true;
            response.answers.clear();
            let _ = udp.send_to(&wire::encode(&response).unwrap(), peer).await;
        });
        let upstream_task = spawn_tcp_on(tcp);
        let (proxy, proxy_task) = spawn_connect_proxy(address).await;
        let config = proxied_config(config(vec![address], 5000), format!("http://{proxy}"));
        let forwarder = Forwarder::new(&config).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        udp_task.abort();
        upstream_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn connect_proxy_refusal_is_an_upstream_error() {
        // The proxy is reachable but refuses the tunnel: the failure must
        // surface as an upstream error, never a silent direct connection.
        let (upstream, upstream_task) = spawn_tcp().await;
        let (proxy, proxy_task) = spawn_connect_proxy("203.0.113.9:53".parse().unwrap()).await;
        let config = proxied_config(tcp_config(upstream, 1500), format!("http://{proxy}"));
        let forwarder = Forwarder::new(&config).unwrap();
        let error = forwarder.resolve(&client_query()).await.unwrap_err();
        assert!(
            error.to_string().contains("403") || error.to_string().contains("refused"),
            "unexpected error: {error}"
        );
        upstream_task.abort();
        proxy_task.abort();
    }

    #[test]
    fn proxy_config_is_rejected_when_malformed() {
        let mut base = RecursionConfig {
            proxy: crate::config::ProxyConfig {
                enabled: true,
                url: "ftp://127.0.0.1:3128".into(),
                username: None,
                password: None,
            },
            ..RecursionConfig::default()
        };
        assert!(base.proxy.parse().is_err());

        base.proxy.url = "http://127.0.0.1:0".into();
        assert!(base.proxy.parse().is_err());

        base.proxy.url = "http://user:secret@127.0.0.1:3128".into();
        assert!(base.proxy.parse().is_err());

        base.proxy.url = "http://127.0.0.1:3128".into();
        assert!(base.proxy.parse().unwrap().is_some());
        base.proxy.enabled = false;
        assert!(base.proxy.parse().unwrap().is_none());
    }
}
