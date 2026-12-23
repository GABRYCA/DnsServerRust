//! Shared server state used by the DNS transports and the HTTP API.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    dnssec::{
        DigestType,
        rdata::{DNSSECRData, DS},
    },
    rr::{Name, RData, RecordType},
};
use tdns_proto::{
    dns::{Message, Query, ResponseCode},
    message::{RequestView, ResponseBuilder, Transport},
    name::NameExt,
};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    acl::{NetworkAcl, is_private_address},
    apps::AppRegistry,
    auth::AuthService,
    blocklist::{BlockList, BlocklistStats},
    cache::{CacheKey, DnsCache},
    config::{Config, RecursionMode},
    error::{Error, Result},
    forwarder::Forwarder,
    ratelimit::RateLimiter,
    recursor::Recursor,
    stats::Stats,
    tsig::TsigKey,
    xfr::{self, IxfrOutcome},
    zone::{Zone, ZoneKind, ZoneStore},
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
    update_acl: NetworkAcl,
    query_limit: Arc<Semaphore>,
    started_at: SystemTime,
    shutdown: CancellationToken,
    /// The running DHCPv4 server, when one was started. Set once at startup so
    /// the HTTP API can inspect leases and release them.
    dhcp_server: RwLock<Option<Arc<crate::dhcp::DhcpServer>>>,
    /// Wake handles of the per-zone refreshers, keyed by zone origin.
    zone_wakes: Mutex<HashMap<Name, Arc<Notify>>>,
    /// Wakes the refresher scan loop so a newly created zone gets its
    /// refresher task without waiting for the 60 s rescan.
    zone_rescan: Arc<Notify>,
    /// Wake handle of the cluster configuration sync loop (secondary role).
    cluster_wake: Arc<Notify>,
    /// NOTIFY messages produced by zones after changes. The matching sender
    /// lives in the zone store; this is the receiving half, taken by
    /// [`ServerControl::run_zone_refreshers`].
    notify_rx: Mutex<Option<mpsc::Receiver<(Name, u32)>>>,
    /// TSIG keys from `zones.tsig_keys`.
    tsig_keys: Vec<Arc<TsigKey>>,
    /// Enabled DNS apps, sorted by preference. Empty disables every hook.
    apps: Arc<AppRegistry>,
}

impl ServerControl {
    pub fn new(config: Config, auth: Arc<AuthService>) -> Result<Arc<Self>> {
        let forwarder = Forwarder::new(&config.recursion)?;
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

        // The recursor is built after the zones are loaded so locally signed
        // primary zones can contribute their KSK as validation trust anchors.
        let mut recursor = match Recursor::new(&config.recursion) {
            Ok(recursor) => Some(recursor),
            Err(error) if !config.recursion.forwarders.is_empty() => {
                warn!(%error, "root hints unavailable; running in forwarder-only mode");
                None
            }
            Err(error) => return Err(error),
        };
        if let Some(recursor) = recursor.as_mut() {
            for (origin, records) in local_dnssec_anchors(&zones) {
                recursor.add_trust_anchor(&origin, records);
            }
        }
        let recursor = recursor.map(Arc::new);

        let recursion_acl = if config.recursion.mode == RecursionMode::UseSpecifiedNetworkAcl {
            Some(NetworkAcl::parse(&config.recursion.network_acl)?)
        } else {
            None
        };
        let axfr_acl = NetworkAcl::parse(&config.zones.allow_axfr_from)?;
        let update_acl = NetworkAcl::parse(&config.zones.allow_update_from)?;

        let blocklist = BlockList::new(config.blocklist.clone())?;
        let cache = DnsCache::new(config.cache.clone());
        let qpm = RateLimiter::new(&config.server)?;

        // TSIG keys are validated by `Config::validate`; an invalid entry is
        // still rejected here so a hand-built `Config` cannot slip through.
        let mut tsig_keys = Vec::new();
        for key in &config.zones.tsig_keys {
            tsig_keys.push(Arc::new(TsigKey::from_config(
                &key.name,
                &key.secret_base64,
            )?));
        }
        let (notify_tx, notify_rx) = mpsc::channel(64);
        zones.set_notify_sender(notify_tx.clone());

        // A bad app (unknown name, invalid config) is logged and skipped by
        // `from_config`; it must never stop the server from booting.
        let (apps, _warnings) = AppRegistry::from_config(&config.apps);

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
            update_acl,
            query_limit,
            started_at: SystemTime::now(),
            shutdown: CancellationToken::new(),
            dhcp_server: RwLock::new(None),
            zone_wakes: Mutex::new(HashMap::new()),
            zone_rescan: Arc::new(Notify::new()),
            cluster_wake: Arc::new(Notify::new()),
            notify_rx: Mutex::new(Some(notify_rx)),
            tsig_keys,
            apps: Arc::new(apps),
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

    /// DNSSEC trust anchors used by the recursive resolver (including the
    /// local anchors of signed primary zones), if a recursor is running.
    pub fn trust_anchors(&self) -> Option<&crate::dnssec_validate::TrustAnchorMap> {
        self.recursor
            .as_ref()
            .map(|recursor| recursor.trust_anchors())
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

    /// Register the running DHCP server so the HTTP API can reach it.
    pub fn set_dhcp_server(&self, server: Arc<crate::dhcp::DhcpServer>) {
        *self
            .dhcp_server
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(server);
    }

    /// The running DHCP server, when one has been registered.
    pub fn dhcp_server(&self) -> Option<Arc<crate::dhcp::DhcpServer>> {
        self.dhcp_server
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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

    /// Whether `peer` may send dynamic updates for `origin`.
    ///
    /// Allowed when the peer matches the global `zones.allow_update_from` ACL
    /// or the zone's own `update_acl` metadata. An empty ACL denies.
    pub fn update_allowed(&self, peer: IpAddr, origin: &Name) -> bool {
        if self.update_acl.is_allowed(peer) {
            return true;
        }
        let Some(zone) = self.zones.find_zone(origin) else {
            return false;
        };
        if zone.meta().update_acl.is_empty() {
            return false;
        }
        match NetworkAcl::parse(&zone.meta().update_acl) {
            Ok(acl) => acl.is_allowed(peer),
            Err(error) => {
                warn!(
                    zone = %origin,
                    %error,
                    "invalid update ACL in zone metadata; denying updates"
                );
                false
            }
        }
    }

    /// Configured TSIG keys.
    pub fn tsig_keys(&self) -> &[Arc<TsigKey>] {
        &self.tsig_keys
    }

    /// Enabled DNS apps, in execution order.
    pub fn apps(&self) -> &AppRegistry {
        &self.apps
    }

    /// Find a TSIG key by DNS name.
    pub fn tsig_key(&self, name: &Name) -> Option<Arc<TsigKey>> {
        self.tsig_keys
            .iter()
            .find(|key| key.name().canonical() == name.canonical())
            .cloned()
    }

    /// Find a TSIG key by its configured (string) name.
    pub fn tsig_key_by_str(&self, name: &str) -> Option<Arc<TsigKey>> {
        self.tsig_keys
            .iter()
            .find(|key| key.matches_name(name))
            .cloned()
    }

    /// Shared wake handle of a zone refresher, created on demand.
    pub fn zone_wake(&self, origin: &Name) -> Arc<Notify> {
        let mut wakes = self
            .zone_wakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(wakes.entry(origin.canonical()).or_default())
    }

    /// Ask a zone's refresher to check now (NOTIFY received, API action).
    pub fn trigger_zone_refresh(&self, origin: &Name) {
        // `notify_one` stores a permit when no waiter is registered, so a
        // wake sent while the refresher is busy is not lost.
        self.zone_wake(origin).notify_one();
        // The zone may be new (catalog member): make the scan loop pick it up.
        self.zone_rescan.notify_one();
    }

    /// Wake handle of the cluster configuration sync loop.
    pub fn cluster_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.cluster_wake)
    }

    /// Ask the cluster sync loop (secondary role) to poll the primary now.
    /// A no-op when cluster sync is not running; the permit is kept until it is.
    pub fn trigger_cluster_sync(&self) {
        self.cluster_wake.notify_one();
    }

    /// Start the per-zone refreshers (secondary/stub) and the NOTIFY sender.
    /// Runs until shutdown; spawn it once at startup.
    pub async fn run_zone_refreshers(self: &Arc<Self>) {
        if let Some(mut receiver) = self
            .notify_rx
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
        {
            let control = Arc::clone(self);
            tokio::spawn(async move { consume_notifies(control, &mut receiver).await });
        }

        let shutdown = self.shutdown.clone();
        // Origins with a running refresher. A refresher removes itself on
        // exit so a deleted-and-recreated zone gets a new one.
        let spawned: Arc<Mutex<HashSet<Name>>> = Arc::new(Mutex::new(HashSet::new()));
        loop {
            // Catalog maintenance (RFC 9432) rides on the same 60 s cadence:
            // the provider diffs membership, the consumer repairs drift.
            if let Err(error) = crate::catalog::reconcile_all(self).await {
                warn!(%error, "catalog reconciliation failed");
            }
            for info in self.zones.list() {
                if !matches!(
                    info.kind,
                    ZoneKind::Secondary { .. } | ZoneKind::Stub { .. }
                ) {
                    continue;
                }
                let origin = info.name.canonical();
                {
                    let mut guard = spawned.lock().unwrap_or_else(PoisonError::into_inner);
                    if !guard.insert(origin.clone()) {
                        continue;
                    }
                }
                let control = Arc::clone(self);
                let spawned = Arc::clone(&spawned);
                tokio::spawn(async move {
                    run_zone_refresher(control, origin.clone()).await;
                    spawned
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&origin);
                });
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                // A zone was just created or refreshed: rescan immediately.
                _ = self.zone_rescan.notified() => {}
                // Periodic rescan: picks up zones created or reloaded later.
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        }
    }

    /// Full query pipeline, shared by the DNS transports and DoH.
    ///
    /// The whole resolution is bounded by `server.query_timeout_ms` so a slow
    /// or malicious upstream cannot pin a concurrency permit indefinitely.
    ///
    /// A request-controller app may drop a query; the JSON API has no way to
    /// express that, so this helper answers REFUSED instead (the DNS
    /// transports use [`resolve_transport`](Self::resolve_transport) and send
    /// nothing).
    pub async fn resolve(&self, request: &RequestView<'_>, peer: IpAddr) -> Message {
        // API callers have no DNS transport; treat them as stream clients.
        match self.resolve_transport(request, peer, Transport::Tcp).await {
            Some(message) => message,
            None => ResponseBuilder::from_request(request, self.recursion_allowed(peer))
                .with_max_payload(self.config.server.max_udp_payload)
                .rcode(ResponseCode::Refused)
                .message(),
        }
    }

    /// Like [`resolve`](Self::resolve), for a query received over `transport`.
    ///
    /// Returns `None` when an app dropped the query: the transport must send
    /// nothing back.
    pub async fn resolve_transport(
        &self,
        request: &RequestView<'_>,
        peer: IpAddr,
        transport: Transport,
    ) -> Option<Message> {
        let budget = std::time::Duration::from_millis(self.config.server.query_timeout_ms.max(1));
        match tokio::time::timeout(
            budget,
            crate::pipeline::resolve(self, request, peer, transport),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => {
                warn!(
                    qname = %request.question().name(),
                    timeout_ms = self.config.server.query_timeout_ms,
                    "query timed out"
                );
                self.stats.record(
                    crate::stats::QuerySource::Error,
                    ResponseCode::ServFail,
                    request.question().query_type(),
                );
                Some(
                    ResponseBuilder::from_request(request, self.recursion_allowed(peer))
                        .with_max_payload(self.config.server.max_udp_payload)
                        .rcode(ResponseCode::ServFail)
                        .message(),
                )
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

/// One zone's refresh loop: sleep until the next SOA timer, a wake, or
/// shutdown, then check the zone and recompute the timer.
async fn run_zone_refresher(control: Arc<ServerControl>, origin: Name) {
    let wake = control.zone_wake(&origin);
    let mut next = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = control.shutdown().cancelled() => return,
            _ = tokio::time::sleep_until(next) => {}
            _ = wake.notified() => {}
        }
        // The store may have replaced the zone (auto-reload): always look it
        // up again instead of pinning an old instance.
        let Some(zone) = control.zones().find_zone(&origin) else {
            return;
        };
        let delay = match zone.kind() {
            ZoneKind::Secondary { .. } => check_secondary(&control, &zone).await,
            ZoneKind::Stub { .. } => check_stub(&control, &zone).await,
            _ => return,
        };
        next = tokio::time::Instant::now() + delay;
    }
}

/// Refresh one secondary zone: SOA probe, then IXFR (falling back to AXFR).
/// Returns the delay until the next check.
async fn check_secondary(control: &ServerControl, zone: &Zone) -> Duration {
    let origin = zone.name().clone();
    let (primaries, tsig_key_name) = match zone.kind() {
        ZoneKind::Secondary {
            primaries,
            tsig_key,
        } => (primaries.clone(), tsig_key.clone()),
        _ => return Duration::from_secs(300),
    };
    let tsig_key = tsig_key_name
        .as_deref()
        .and_then(|name| control.tsig_key_by_str(name));
    let local_soa = zone.local_soa();
    // Without any SOA yet, the v1 fallback timers are retry 60 / expire 7 days
    // (the retry is floored at 300 seconds below).
    let (retry, expire) = local_soa
        .as_ref()
        .and_then(xfr::soa_info)
        .map(|soa| (soa.retry, soa.expire))
        .unwrap_or((60, 604_800));

    for server in primaries.iter().take(3) {
        let Some(remote) =
            xfr::soa_info_at(*server, &origin, crate::config::ForwarderProtocol::Tcp).await
        else {
            continue;
        };
        let local_serial = zone.local_serial();
        if zone.secondary_active() && !xfr::serial_is_newer(remote.serial, local_serial) {
            zone.mark_secondary_success(local_serial);
            persist_secondary_freshness(control, &origin, local_serial);
            return Duration::from_secs(u64::from(remote.refresh.max(300)));
        }

        let applied: std::result::Result<u32, String> = if zone.secondary_active()
            && let Some(client_soa) = local_soa.clone()
        {
            match xfr::fetch_ixfr(*server, &origin, client_soa, tsig_key.as_deref()).await {
                Ok(IxfrOutcome::UpToDate) => Ok(local_serial),
                Ok(IxfrOutcome::Delta(steps)) => xfr::apply_delta(zone.records(), &steps)
                    .map_err(|error| error.to_string())
                    .and_then(|records| {
                        zone.replace_transferred(records)
                            .map_err(|error| error.to_string())
                    }),
                Ok(IxfrOutcome::Full(records)) => zone
                    .replace_transferred(records)
                    .map_err(|error| error.to_string()),
                Err(error) => {
                    debug!(zone = %origin, %error, "IXFR failed; falling back to AXFR");
                    match xfr::fetch_axfr(*server, &origin, tsig_key.as_deref()).await {
                        Ok(records) => zone
                            .replace_transferred(records)
                            .map_err(|error| error.to_string()),
                        Err(error) => Err(error.to_string()),
                    }
                }
            }
        } else {
            match xfr::fetch_axfr(*server, &origin, tsig_key.as_deref()).await {
                Ok(records) => zone
                    .replace_transferred(records)
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            }
        };

        match applied {
            Ok(serial) => {
                zone.mark_secondary_success(serial);
                persist_secondary_freshness(control, &origin, serial);
                info!(zone = %origin, serial, server = %server, "secondary zone transferred");
                // A freshly transferred catalog provisions its members right
                // away instead of waiting for the next 60 s rescan.
                if zone.meta().is_catalog
                    && let Err(error) = crate::catalog::reconcile_consumer(control, &origin).await
                {
                    warn!(zone = %origin, %error, "catalog reconciliation failed");
                }
                return Duration::from_secs(u64::from(remote.refresh.max(300)));
            }
            Err(error) => {
                // Try the next primary before giving up.
                warn!(zone = %origin, server = %server, %error, "secondary zone transfer failed");
                continue;
            }
        }
    }

    zone.expire_if_needed(expire);
    warn!(zone = %origin, "no primary answered the secondary zone refresh");
    Duration::from_secs(u64::from(retry.max(300)))
}

/// Persist a successful secondary refresh so the SOA expire timer survives a
/// restart. Best effort: a read-only zone directory must not break refreshes.
fn persist_secondary_freshness(control: &ServerControl, origin: &Name, serial: u32) {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Err(error) = control.zones().persist_meta_runtime(origin, unix, serial) {
        warn!(zone = %origin, %error, "cannot persist secondary freshness");
    }
}

/// Refresh one stub zone's nameserver list from its primaries' NS records.
async fn check_stub(_control: &ServerControl, zone: &Zone) -> Duration {
    let origin = zone.name().clone();
    let primaries = match zone.kind() {
        ZoneKind::Stub { primaries } => primaries.clone(),
        _ => return Duration::from_secs(300),
    };
    for server in primaries.iter().take(3) {
        let Some(soa) =
            xfr::soa_info_at(*server, &origin, crate::config::ForwarderProtocol::Udp).await
        else {
            continue;
        };
        let mut servers: Vec<SocketAddr> = Vec::new();
        if let Some(response) = xfr::query_records(*server, &origin, RecordType::NS).await {
            let ns_names: Vec<Name> = response
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::NS(ns) => Some(ns.0.clone()),
                    _ => None,
                })
                .collect();
            for record in &response.additionals {
                if !ns_names
                    .iter()
                    .any(|name| name.canonical() == record.name.canonical())
                {
                    continue;
                }
                if let Some(address) = record_address(record) {
                    servers.push(SocketAddr::new(address, server.port()));
                }
            }
            for target in &ns_names {
                let has_glue = response.additionals.iter().any(|record| {
                    record.name.canonical() == target.canonical()
                        && matches!(record.record_type(), RecordType::A | RecordType::AAAA)
                });
                if has_glue {
                    continue;
                }
                // A records only (v1); IPv6-only nameservers keep the
                // previously known addresses.
                if let Some(response) = xfr::query_records(*server, target, RecordType::A).await {
                    for record in response
                        .answers
                        .iter()
                        .filter(|record| record.name.canonical() == target.canonical())
                    {
                        if let Some(address) = record_address(record) {
                            servers.push(SocketAddr::new(address, server.port()));
                        }
                    }
                }
            }
        }
        servers.sort_unstable();
        servers.dedup();
        if servers.is_empty() {
            servers = primaries.clone();
        }
        zone.set_stub_servers(servers);
        return Duration::from_secs(u64::from(soa.refresh.max(300)));
    }
    Duration::from_secs(300)
}

fn record_address(record: &hickory_proto::rr::Record) -> Option<IpAddr> {
    match &record.data {
        RData::A(address) => Some(address.0.into()),
        RData::AAAA(address) => Some(address.0.into()),
        _ => None,
    }
}

/// Debounce zone changes into one NOTIFY round per zone.
async fn consume_notifies(control: Arc<ServerControl>, receiver: &mut mpsc::Receiver<(Name, u32)>) {
    let pending: Arc<Mutex<HashSet<Name>>> = Arc::new(Mutex::new(HashSet::new()));
    loop {
        let message = tokio::select! {
            _ = control.shutdown().cancelled() => return,
            message = receiver.recv() => message,
        };
        let Some((origin, serial)) = message else {
            return;
        };
        let origin = origin.canonical();
        {
            let mut pending_guard = pending.lock().unwrap_or_else(PoisonError::into_inner);
            if !pending_guard.insert(origin.clone()) {
                continue;
            }
        }
        let control = Arc::clone(&control);
        let pending = Arc::clone(&pending);
        tokio::spawn(async move {
            // Bursts of changes (an API import, a DHCP batch) collapse into
            // one NOTIFY, sent with the serial current at that time.
            tokio::time::sleep(Duration::from_secs(5)).await;
            send_notifies_for(&control, &origin, serial).await;
            pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&origin);
        });
    }
}

/// Send NOTIFY for `origin` to the addresses of its NS records (port 53).
async fn send_notifies_for(control: &ServerControl, origin: &Name, queued_serial: u32) {
    let Some(zone) = control.zones().find_zone(origin) else {
        return;
    };
    if !zone.meta().notify {
        return;
    }
    let Some(soa) = zone.local_soa() else {
        return;
    };
    let serial = zone.local_serial();
    if serial != queued_serial {
        debug!(zone = %origin, queued_serial, serial, "NOTIFY carries the current serial");
    }

    let records = zone.records();
    let ns_names: Vec<Name> = records
        .iter()
        .filter_map(|record| match &record.data {
            RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        })
        .collect();
    let mut targets: Vec<SocketAddr> = Vec::new();
    for record in records.iter().filter(|record| {
        matches!(record.record_type(), RecordType::A | RecordType::AAAA)
            && ns_names
                .iter()
                .any(|name| name.canonical() == record.name.canonical())
    }) {
        if let Some(address) = record_address(record) {
            targets.push(SocketAddr::new(address, 53));
        }
    }
    // Resolve nameserver names that have no in-zone glue.
    if let Some(recursor) = control.recursor() {
        for target in &ns_names {
            let has_address = records.iter().any(|record| {
                record.name.canonical() == target.canonical()
                    && matches!(record.record_type(), RecordType::A | RecordType::AAAA)
            });
            if has_address {
                continue;
            }
            let mut query = Message::query();
            query.add_query(Query::query(target.clone(), RecordType::A));
            if let Ok(Ok(response)) =
                tokio::time::timeout(Duration::from_secs(2), recursor.resolve(&query)).await
            {
                for record in response
                    .answers
                    .iter()
                    .filter(|record| record.name.canonical() == target.canonical())
                {
                    if let Some(address) = record_address(record) {
                        targets.push(SocketAddr::new(address, 53));
                    }
                }
            }
        }
    }
    // Explicit cluster peers (any port) in addition to NS-derived targets.
    targets.extend(zone.meta().notify_targets.iter().copied());
    if let Some(catalog) = zone
        .meta()
        .catalog_zone
        .as_deref()
        .and_then(|catalog| Name::from_ascii(catalog).ok())
        && let Some(catalog_zone) = control.zones().find_zone(&catalog)
    {
        targets.extend(catalog_zone.meta().notify_targets.iter().copied());
    }
    targets.sort_unstable();
    targets.dedup();
    if targets.is_empty() {
        debug!(zone = %origin, "NOTIFY skipped: no nameserver address known");
        return;
    }
    xfr::send_notify(origin, soa, &targets).await;
}

/// DS trust anchors (SHA-256) for locally signed primary zones, derived from
/// their KSK DNSKEY records. Read-only use of the zone store's public API.
fn local_dnssec_anchors(zones: &ZoneStore) -> Vec<(Name, Vec<DS>)> {
    let mut anchors = Vec::new();
    for info in zones.list() {
        if !matches!(info.kind, ZoneKind::Primary) {
            continue;
        }
        let origin = info.name.canonical();
        match zones.dnssec_status(&origin) {
            Ok(status) if status.status != "unsigned" => {}
            _ => continue,
        }
        let Some(answer) = zones.query(&origin, RecordType::DNSKEY, true) else {
            continue;
        };
        let mut records = Vec::new();
        for record in &answer.answers {
            if let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = &record.data
                && key.is_key_signing_key()
                && let Ok(ds) = DS::from_key(key.public_key(), &origin, DigestType::SHA256)
            {
                records.push(ds);
            }
        }
        if !records.is_empty() {
            anchors.push((origin, records));
        }
    }
    anchors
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
            ecs: None,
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

    #[tokio::test]
    async fn locally_signed_primary_zones_become_trust_anchors() {
        use hickory_proto::rr::LowerName;
        use tdns_proto::record as rr;

        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");

        let origin = Name::from_ascii("example.com.").unwrap();
        {
            // Populate the zone directory before the control starts.
            let store = ZoneStore::new(
                config.zones.dir.clone(),
                300,
                Name::from_ascii("dns-server.").unwrap(),
            );
            store.create(&origin).unwrap();
            store
                .add_record(
                    &origin,
                    rr::a(
                        Name::from_ascii("www.example.com.").unwrap(),
                        60,
                        "192.0.2.1".parse().unwrap(),
                    ),
                )
                .unwrap();
            store
                .sign_zone(&origin, crate::dnssec::DnssecAlgorithm::Ed25519)
                .unwrap();
        }

        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        let control = ServerControl::new(config, auth).unwrap();
        let anchors = control
            .trust_anchors()
            .expect("a recursor runs with the default config");
        assert!(
            anchors.contains_key(&LowerName::new(&origin)),
            "a signed primary zone must contribute a local trust anchor"
        );
    }
}
