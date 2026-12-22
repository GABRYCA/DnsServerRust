//! Shared server state used by the DNS transports and the HTTP API.

use std::{
    net::IpAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use hickory_proto::rr::Name;
use tdns_proto::{dns::Message, message::RequestView};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
    acl::{NetworkAcl, is_private_address},
    auth::AuthService,
    blocklist::{BlockList, BlocklistStats},
    cache::DnsCache,
    config::{Config, RecursionMode},
    error::{Error, Result},
    forwarder::Forwarder,
    recursor::Recursor,
    stats::Stats,
    zone::ZoneStore,
};

/// Everything a query handler needs. Cheap to clone behind an `Arc`.
#[derive(Debug)]
pub struct ServerControl {
    config: Arc<Config>,
    zones: Arc<ZoneStore>,
    cache: Arc<DnsCache>,
    blocklist: Arc<BlockList>,
    forwarder: Arc<Forwarder>,
    recursor: Option<Arc<Recursor>>,
    stats: Arc<Stats>,
    auth: Arc<AuthService>,
    recursion_acl: Option<NetworkAcl>,
    axfr_acl: NetworkAcl,
    query_limit: Arc<Semaphore>,
    started_at: SystemTime,
    shutdown: CancellationToken,
}

impl ServerControl {
    pub fn new(config: Config, auth: Arc<AuthService>) -> Result<Arc<Self>> {
        let forwarder = Forwarder::new(&config.recursion)?;
        let recursor = match Recursor::new(&config.recursion) {
            Ok(recursor) => Some(Arc::new(recursor)),
            Err(error) if !config.recursion.forwarders.is_empty() => {
                warn!(%error, "root hints unavailable; running in forwarder-only mode");
                None
            }
            Err(error) => return Err(error),
        };
        let zones = ZoneStore::new(
            config.zones.dir.clone(),
            config.zones.default_ttl,
            fqdn(&config.server.domain)?,
        );
        let load = zones.load_dir()?;
        for (path, error) in &load.failed {
            warn!(path = %path.display(), %error, "failed to load zone");
        }
        info!(
            loaded = load.loaded,
            failed = load.failed.len(),
            "zones loaded"
        );

        let recursion_acl = if config.recursion.mode == RecursionMode::UseSpecifiedNetworkAcl {
            Some(NetworkAcl::parse(&config.recursion.network_acl)?)
        } else {
            None
        };
        let axfr_acl = NetworkAcl::parse(&config.zones.allow_axfr_from)?;

        let blocklist = BlockList::new(config.blocklist.clone())?;
        let cache = DnsCache::new(config.cache.clone());

        let query_limit = Arc::new(Semaphore::new(config.server.max_concurrent_queries.max(1)));
        Ok(Arc::new(Self {
            config: Arc::new(config),
            zones: Arc::new(zones),
            cache: Arc::new(cache),
            blocklist: Arc::new(blocklist),
            forwarder: Arc::new(forwarder),
            recursor,
            stats: Arc::new(Stats::new()),
            auth,
            recursion_acl,
            axfr_acl,
            query_limit,
            started_at: SystemTime::now(),
            shutdown: CancellationToken::new(),
        }))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn zones(&self) -> &ZoneStore {
        &self.zones
    }

    pub fn cache(&self) -> &DnsCache {
        &self.cache
    }

    pub fn blocklist(&self) -> &BlockList {
        &self.blocklist
    }

    pub fn forwarder(&self) -> &Forwarder {
        &self.forwarder
    }

    pub fn recursor(&self) -> Option<&Arc<Recursor>> {
        self.recursor.as_ref()
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Global bound on in-flight queries, shared by UDP, TCP and DoH.
    pub fn query_limit(&self) -> Arc<Semaphore> {
        Arc::clone(&self.query_limit)
    }

    pub fn auth(&self) -> &AuthService {
        &self.auth
    }

    pub fn started_at(&self) -> SystemTime {
        self.started_at
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().unwrap_or_default().as_secs()
    }

    pub fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.is_cancelled()
    }

    /// Whether recursive resolution is permitted for `peer`.
    pub fn recursion_allowed(&self, peer: IpAddr) -> bool {
        match self.config.recursion.mode {
            RecursionMode::Allow => true,
            RecursionMode::Deny => false,
            RecursionMode::AllowOnlyForPrivateNetworks => is_private_address(peer),
            RecursionMode::UseSpecifiedNetworkAcl => self
                .recursion_acl
                .as_ref()
                .map(|acl| acl.is_allowed(peer))
                .unwrap_or(false),
        }
    }

    pub async fn reload_blocklist(&self) -> Result<BlocklistStats> {
        self.blocklist.reload().await
    }

    /// Whether `peer` may request a zone transfer.
    pub fn axfr_allowed(&self, peer: IpAddr) -> bool {
        self.axfr_acl.is_allowed(peer)
    }

    /// Full query pipeline, shared by the DNS transports and DoH.
    ///
    /// The whole resolution is bounded by `server.query_timeout_ms` so a slow
    /// or malicious upstream cannot pin a concurrency permit indefinitely.
    pub async fn resolve(&self, request: &RequestView<'_>, peer: IpAddr) -> Message {
        let budget = std::time::Duration::from_millis(self.config.server.query_timeout_ms.max(1));
        match tokio::time::timeout(budget, crate::pipeline::resolve(self, request, peer)).await {
            Ok(message) => message,
            Err(_) => {
                warn!(
                    qname = %request.question().name(),
                    timeout_ms = self.config.server.query_timeout_ms,
                    "query timed out"
                );
                self.stats.record(
                    crate::stats::QuerySource::Error,
                    tdns_proto::dns::ResponseCode::ServFail,
                    request.question().query_type(),
                );
                tdns_proto::message::ResponseBuilder::from_request(
                    request,
                    self.recursion_allowed(peer),
                )
                .with_max_payload(self.config.server.max_udp_payload)
                .rcode(tdns_proto::dns::ResponseCode::ServFail)
                .message()
            }
        }
    }

    pub fn unix_started_at(&self) -> u64 {
        self.started_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

fn fqdn(value: &str) -> Result<Name> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::Config("server.domain must not be empty".into()));
    }
    let absolute = if value.ends_with('.') {
        value.to_owned()
    } else {
        format!("{value}.")
    };
    Name::from_ascii(&absolute)
        .map_err(|error| Error::Config(format!("invalid server.domain {value:?}: {error}")))
}
