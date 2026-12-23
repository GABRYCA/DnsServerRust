//! Shared server state used by the DNS transports and the HTTP API.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::rr::Name;
use tdns_proto::{
    dns::Message,
    message::{RequestView, Transport},
};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
    acl::{NetworkAcl, is_private_address},
    auth::AuthService,
    blocklist::{BlockList, BlocklistStats},
    cache::{CacheKey, DnsCache},
    config::{Config, RecursionMode},
    error::{Error, Result},
    forwarder::Forwarder,
    ratelimit::RateLimiter,
    recursor::Recursor,
    stats::Stats,
    zone::ZoneStore,
};

/// Why a background cache refresh was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshReason {
    /// The entry is close to expiry but still fresh (answered immediately).
    Prefetch,
    /// The entry is expired and being served stale while refreshing.
    Stale,
}

/// Singleflight bookkeeping for background cache refreshes.
///
/// At most one refresh runs per cache key; concurrent queries wait on the
/// key's notifier instead of starting another upstream query.
#[derive(Debug, Default)]
pub struct RefreshTracker {
    state: Mutex<RefreshState>,
}

#[derive(Debug, Default)]
struct RefreshState {
    in_flight: HashSet<CacheKey>,
    notifiers: HashMap<CacheKey, Arc<Notify>>,
}

/// Bound on retained notifiers; unused ones are pruned when the map grows.
const MAX_NOTIFIERS: usize = 4096;

impl RefreshTracker {
    /// Claim the refresh slot for `key`. Returns `None` when a refresh is
    /// already running (the caller should [`wait`](Self::wait) instead).
    pub fn start(self: &Arc<Self>, key: CacheKey) -> Option<RefreshGuard> {
        let notifier = {
            let mut state = self.lock();
            if !state.in_flight.insert(key.clone()) {
                return None;
            }
            if state.notifiers.len() > MAX_NOTIFIERS {
                let RefreshState {
                    in_flight,
                    notifiers,
                } = &mut *state;
                notifiers.retain(|key, _| in_flight.contains(key));
            }
            Arc::clone(state.notifiers.entry(key.clone()).or_default())
        };
        Some(RefreshGuard {
            tracker: Arc::clone(self),
            key,
            notifier,
        })
    }

    /// Wait until the refresh for `key` finishes, at most `budget`.
    /// Returns `true` when nothing is pending anymore.
    pub async fn wait(&self, key: &CacheKey, budget: Duration) -> bool {
        let notifier = {
            let state = self.lock();
            state.notifiers.get(key).cloned()
        };
        let Some(notifier) = notifier else {
            return true;
        };
        let notified = notifier.notified();
        tokio::pin!(notified);
        // Register before re-checking: a refresh finishing in between would
        // otherwise leave us waiting for the whole budget.
        notified.as_mut().enable();
        if !self.is_in_flight(key) {
            return true;
        }
        tokio::time::timeout(budget, notified).await.is_ok()
    }

    pub fn is_in_flight(&self, key: &CacheKey) -> bool {
        self.lock().in_flight.contains(key)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RefreshState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Keeps a refresh slot claimed until dropped, then wakes its waiters.
#[derive(Debug)]
pub struct RefreshGuard {
    tracker: Arc<RefreshTracker>,
    key: CacheKey,
    notifier: Arc<Notify>,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        {
            let mut state = self.tracker.lock();
            state.in_flight.remove(&self.key);
        }
        self.notifier.notify_waiters();
    }
}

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
    qpm: RateLimiter,
    refresh: Arc<RefreshTracker>,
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
        let qpm = RateLimiter::new(&config.server)?;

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
            qpm,
            refresh: Arc::new(RefreshTracker::default()),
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

    /// Per-client query-per-minute limiter.
    pub fn qpm(&self) -> &RateLimiter {
        &self.qpm
    }

    /// Singleflight state for background cache refreshes.
    pub(crate) fn refresh(&self) -> &Arc<RefreshTracker> {
        &self.refresh
    }

    // Arc handles for work spawned off the request path (background cache
    // refreshes), where borrowing `self` is not possible.

    pub(crate) fn cache_handle(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    pub(crate) fn forwarder_handle(&self) -> Arc<Forwarder> {
        Arc::clone(&self.forwarder)
    }

    pub(crate) fn recursor_handle(&self) -> Option<Arc<Recursor>> {
        self.recursor.clone()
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
        // API callers have no DNS transport; treat them as stream clients.
        self.resolve_transport(request, peer, Transport::Tcp).await
    }

    /// Like [`resolve`](Self::resolve), for a query received over `transport`.
    pub async fn resolve_transport(
        &self,
        request: &RequestView<'_>,
        peer: IpAddr,
        transport: Transport,
    ) -> Message {
        let budget = std::time::Duration::from_millis(self.config.server.query_timeout_ms.max(1));
        match tokio::time::timeout(
            budget,
            crate::pipeline::resolve(self, request, peer, transport),
        )
        .await
        {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tdns_proto::dns::{DNSClass, RecordType};

    fn key() -> CacheKey {
        CacheKey {
            name: Name::from_ascii("example.com.").unwrap(),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    #[tokio::test]
    async fn refresh_is_singleflight_and_wakes_waiters() {
        let tracker = Arc::new(RefreshTracker::default());
        let key = key();
        let guard = tracker.start(key.clone()).expect("first claim wins");
        assert!(
            tracker.start(key.clone()).is_none(),
            "second claim must be rejected while in flight"
        );
        assert!(tracker.is_in_flight(&key));

        let waiter = tokio::spawn({
            let tracker = Arc::clone(&tracker);
            let key = key.clone();
            async move { tracker.wait(&key, Duration::from_secs(5)).await }
        });
        tokio::task::yield_now().await;
        drop(guard);
        assert!(waiter.await.unwrap(), "waiter must be woken by the guard");
        assert!(!tracker.is_in_flight(&key));
    }

    #[tokio::test]
    async fn waiting_without_a_refresh_returns_immediately() {
        let tracker = Arc::new(RefreshTracker::default());
        assert!(tracker.wait(&key(), Duration::from_millis(10)).await);
    }
}
