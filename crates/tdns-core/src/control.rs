//! Shared server state used by the DNS transports and the HTTP API.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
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
    cluster::ClusterState,
    config::{
        BlocklistConfig, CacheConfig, ClusterRole, Config, RecursionConfig, RecursionMode,
        TsigKeyConfig,
    },
    error::{Error, Result},
    forwarder::Forwarder,
    ratelimit::RateLimiter,
    recursor::Recursor,
    stats::{Stats, StatsState},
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

/// Settings a running server can change without a restart.
///
/// Held behind an [`ArcSwap`] so every query reads one consistent set without
/// locking, and swapped atomically by
/// [`ServerControl::apply_runtime_settings`] (the cluster sync uses it).
///
/// What applies live:
/// - `recursion.mode` and `recursion.network_acl` (the recursion gate),
/// - `recursion.forwarders`, `forwarder_protocol`, `upstream_endpoints`,
///   `timeout_ms`, `retries`, `prefer_ipv6` and `randomize_name` (the
///   [`Forwarder`]),
/// - `recursion.ecs_*` (EDNS Client Subnet derivation in the pipeline),
/// - the AXFR and dynamic-update ACLs,
/// - the TSIG keys,
/// - the cache behaviour settings. `max_entries` and `max_bytes` stay
///   startup-only: moka cannot resize a built cache,
/// - every block-list setting. The loaded rules only change on the next
///   [`BlockList::reload`] (periodic refresh or the reload endpoint).
///
/// What needs a restart: the recursion fields that configure the [`Recursor`]
/// (`root_hints`, `dnssec_validation`, `trust_anchors`, `qname_minimisation`)
/// keep their startup values, as do listeners, workers, limits, logging,
/// DHCP, apps and the block-list refresh interval.
#[derive(Debug)]
pub struct RuntimeSettings {
    recursion: RecursionConfig,
    recursion_acl: Option<NetworkAcl>,
    allow_axfr_from: Vec<String>,
    axfr_acl: NetworkAcl,
    allow_update_from: Vec<String>,
    update_acl: NetworkAcl,
    tsig_key_configs: Vec<TsigKeyConfig>,
    tsig_keys: Vec<Arc<TsigKey>>,
    forwarder: Arc<Forwarder>,
    cache: CacheConfig,
    blocklist: BlocklistConfig,
}

impl RuntimeSettings {
    /// The recursion settings actually in force.
    pub fn recursion(&self) -> &RecursionConfig {
        &self.recursion
    }

    /// The cache settings actually in force.
    pub fn cache(&self) -> &CacheConfig {
        &self.cache
    }

    /// The block-list settings actually in force.
    pub fn blocklist(&self) -> &BlocklistConfig {
        &self.blocklist
    }

    /// The forwarder actually in use (swapped as a whole, never mutated).
    pub fn forwarder(&self) -> Arc<Forwarder> {
        Arc::clone(&self.forwarder)
    }

    /// The TSIG keys actually configured.
    pub fn tsig_keys(&self) -> &[Arc<TsigKey>] {
        &self.tsig_keys
    }

    /// The AXFR ACL entries as configured (for re-export).
    pub fn allow_axfr_from(&self) -> &[String] {
        &self.allow_axfr_from
    }

    /// The dynamic-update ACL entries as configured (for re-export).
    pub fn allow_update_from(&self) -> &[String] {
        &self.allow_update_from
    }

    /// The TSIG keys as configured, secrets included (for re-export).
    pub fn tsig_key_configs(&self) -> &[TsigKeyConfig] {
        &self.tsig_key_configs
    }

    /// Whether the live settings are equal. The ACLs, parsed keys and
    /// forwarder are derived from these fields, so comparing them suffices.
    fn same_settings(&self, other: &Self) -> bool {
        self.recursion == other.recursion
            && self.allow_axfr_from == other.allow_axfr_from
            && self.allow_update_from == other.allow_update_from
            && self.tsig_key_configs == other.tsig_key_configs
            && self.cache == other.cache
            && self.blocklist == other.blocklist
    }
}

/// Typed settings accepted by [`ServerControl::apply_runtime_settings`].
///
/// Every field is optional: `None` keeps the current value. The whole update
/// is validated before anything is applied, so a rejected update changes
/// nothing.
#[derive(Debug, Clone, Default)]
pub struct RuntimeSettingsUpdate {
    /// Recursion mode, ACL, forwarder and ECS settings (see
    /// [`RuntimeSettings`] for the fields that only apply live).
    pub recursion: Option<RecursionConfig>,
    /// AXFR/IXFR ACL entries. An empty list denies every transfer.
    pub allow_axfr_from: Option<Vec<String>>,
    /// Dynamic-update (RFC 2136) ACL entries. An empty list denies updates.
    pub allow_update_from: Option<Vec<String>>,
    /// TSIG keys, replacing the whole set.
    pub tsig_keys: Option<Vec<TsigKeyConfig>>,
    /// Cache behaviour settings (`max_entries`/`max_bytes` are ignored).
    pub cache: Option<CacheConfig>,
    /// Block-list settings.
    pub blocklist: Option<BlocklistConfig>,
}

/// Outcome of [`ServerControl::apply_full_config`].
#[derive(Debug, Clone, Default)]
pub struct ConfigUpdateOutcome {
    /// Whether the effective configuration changed.
    pub changed: bool,
    /// Fields that only take effect after a server restart.
    pub restart_required: Vec<String>,
    /// Whether the configuration was written to the configured file.
    pub persisted: bool,
}

/// Startup-only fields that differ between two configurations.
fn restart_fields(next: &Config, current: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if next.server != current.server {
        out.push("server".to_owned());
    }
    if next.api != current.api {
        out.push("api".to_owned());
    }
    if next.logging != current.logging {
        out.push("logging".to_owned());
    }
    if next.dhcp != current.dhcp {
        out.push("dhcp".to_owned());
    }
    if next.transports != current.transports {
        out.push("transports".to_owned());
    }
    if next.apps != current.apps {
        out.push("apps".to_owned());
    }
    if next.cluster != current.cluster {
        out.push("cluster".to_owned());
    }
    if next.zones.dir != current.zones.dir
        || next.zones.auto_reload != current.zones.auto_reload
        || next.zones.default_ttl != current.zones.default_ttl
    {
        out.push("zones.dir/autoReload/defaultTtl".to_owned());
    }
    if next.cache.max_entries != current.cache.max_entries
        || next.cache.max_bytes != current.cache.max_bytes
    {
        out.push("cache.maxEntries/maxBytes".to_owned());
    }
    if next.cache.persist != current.cache.persist
        || next.cache.persist_file != current.cache.persist_file
    {
        out.push("cache.persist/persistFile".to_owned());
    }
    if next.blocklist.refresh_interval_secs != current.blocklist.refresh_interval_secs {
        out.push("blocklist.refreshInterval".to_owned());
    }
    let (next_recursion, current_recursion) = (&next.recursion, &current.recursion);
    if next_recursion.root_hints != current_recursion.root_hints {
        out.push("recursion.rootHints".to_owned());
    }
    if next_recursion.dnssec_validation != current_recursion.dnssec_validation {
        out.push("recursion.dnssecValidation".to_owned());
    }
    if next_recursion.trust_anchors != current_recursion.trust_anchors {
        out.push("recursion.trustAnchors".to_owned());
    }
    if next_recursion.qname_minimisation != current_recursion.qname_minimisation {
        out.push("recursion.qnameMinimisation".to_owned());
    }
    out
}

/// Check the cache invariants that `Config::validate` also enforces, so a
/// runtime update cannot install a cache configuration the server would have
/// refused at startup.
fn validate_cache(config: &CacheConfig) -> Result<()> {
    if config.min_ttl > config.max_ttl {
        return Err(Error::Config(
            "cache.min_ttl must not exceed cache.max_ttl".into(),
        ));
    }
    if config.serve_stale_ttl_secs > 604_800 {
        return Err(Error::Config(
            "cache.serve_stale_ttl_secs must not exceed 604800 (7 days)".into(),
        ));
    }
    if !(10..=900).contains(&config.serve_stale_reset_ttl_secs) {
        return Err(Error::Config(
            "cache.serve_stale_reset_ttl_secs must be between 10 and 900".into(),
        ));
    }
    if config.serve_stale_max_wait_ms > 10_000 {
        return Err(Error::Config(
            "cache.serve_stale_max_wait_ms must not exceed 10000".into(),
        ));
    }
    Ok(())
}

/// Everything a query handler needs. Cheap to clone behind an `Arc`.
#[derive(Debug)]
pub struct ServerControl {
    config: Arc<Config>,
    /// The configured base used by [`effective_config`](Self::effective_config).
    /// Starts as the startup configuration and is replaced by settings saved
    /// through the API, so restart-only fields show their new values while
    /// the running subsystems keep their startup values until the restart.
    configured: ArcSwap<Config>,
    /// Configuration file that settings changes are written to, when the
    /// server was started with an explicit configuration file.
    config_path: Mutex<Option<PathBuf>>,
    /// Settings that can change while running (cluster sync). The startup
    /// [`Config`] keeps the values that need a restart.
    runtime: ArcSwap<RuntimeSettings>,
    zones: Arc<ZoneStore>,
    cache: Arc<DnsCache>,
    blocklist: Arc<BlockList>,
    recursor: Option<Arc<Recursor>>,
    stats: Arc<Stats>,
    auth: Arc<AuthService>,
    qpm: RateLimiter,
    refresh: Arc<RefreshTracker>,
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
    /// Wakes the primary-side push task after zone changes.
    cluster_push: Arc<Notify>,
    /// Bumped on every zone change; the push task sends once per burst.
    cluster_push_generation: AtomicU64,
    /// Cluster role and primary URL in force. Seeded at startup from the
    /// state file (which overrides the configuration) and swapped live by a
    /// promotion or a step-down.
    cluster: ArcSwap<ClusterState>,
    /// Unix time of the last successful cluster sync (0 = never).
    cluster_last_sync: AtomicU64,
    /// Last cluster sync error, cleared by the next success.
    cluster_last_error: Mutex<Option<String>>,
    /// NOTIFY messages produced by zones after changes. The matching sender
    /// lives in the zone store; this is the receiving half, taken by
    /// [`ServerControl::run_zone_refreshers`].
    notify_rx: Mutex<Option<mpsc::Receiver<(Name, u32)>>>,
    /// Enabled DNS apps, sorted by preference. Empty disables every hook.
    apps: Arc<AppRegistry>,
    /// EDNS cookie issuer/verifier (secret fixed at startup).
    cookies: Arc<crate::cookies::CookieService>,
    /// Latest release information from the background update check.
    update_info: RwLock<Option<crate::release::ReleaseInfo>>,
    /// Set when a self-update asks the process to exit for a restart after
    /// the final state snapshot was written.
    restart_requested: AtomicBool,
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
        let (apps, _warnings) = AppRegistry::from_config(&config.apps, &config.server.domain);

        let query_limit = Arc::new(Semaphore::new(config.server.max_concurrent_queries.max(1)));
        let runtime = RuntimeSettings {
            recursion: config.recursion.clone(),
            recursion_acl,
            allow_axfr_from: config.zones.allow_axfr_from.clone(),
            axfr_acl,
            allow_update_from: config.zones.allow_update_from.clone(),
            update_acl,
            tsig_key_configs: config.zones.tsig_keys.clone(),
            tsig_keys,
            forwarder: Arc::new(forwarder),
            cache: config.cache.clone(),
            blocklist: config.blocklist.clone(),
        };
        // The durable state file records a promotion or step-down and wins
        // over the configured role. It is only consulted when clustering is
        // enabled: a disabled node must not be flipped by a leftover file.
        let mut cluster_state = ClusterState::from_config(&config.cluster);
        if config.cluster.enabled {
            let path = ClusterState::path(&config.cluster);
            match ClusterState::load(&path) {
                Ok(Some(loaded)) => {
                    if loaded.role != config.cluster.role
                        || loaded.primary_url != config.cluster.primary_url
                    {
                        info!(
                            path = %path.display(),
                            role = ?loaded.role,
                            "cluster state file overrides the configured role"
                        );
                    }
                    cluster_state = loaded;
                }
                Ok(None) => {}
                Err(error) => return Err(error),
            }
        }

        // Query statistics survive restarts when a state file is configured.
        // A missing, corrupt or incompatible file starts the counters cold
        // instead of failing the boot.
        let stats_path = config.server.stats_path();
        let stats = match stats_path.as_deref() {
            Some(path) => match StatsState::load(path) {
                Ok(Some(state)) => {
                    info!(
                        path = %path.display(),
                        total_queries = state.total_queries,
                        "stats state loaded"
                    );
                    Stats::from_state(Some(&state))
                }
                Ok(None) => Stats::new(),
                Err(error) => {
                    warn!(path = %path.display(), %error, "cannot load stats state; starting cold");
                    Stats::new()
                }
            },
            None => Stats::new(),
        };

        let cookies = Arc::new(crate::cookies::CookieService::from_config(&config.server));
        Ok(Arc::new(Self {
            configured: ArcSwap::from_pointee(config.clone()),
            config_path: Mutex::new(None),
            config: Arc::new(config),
            runtime: ArcSwap::from_pointee(runtime),
            zones: Arc::new(zones),
            cache: Arc::new(cache),
            blocklist: Arc::new(blocklist),
            recursor,
            stats: Arc::new(stats),
            auth,
            qpm,
            refresh: Arc::new(RefreshTracker::default()),
            query_limit,
            started_at: SystemTime::now(),
            shutdown: CancellationToken::new(),
            dhcp_server: RwLock::new(None),
            zone_wakes: Mutex::new(HashMap::new()),
            zone_rescan: Arc::new(Notify::new()),
            cluster_wake: Arc::new(Notify::new()),
            cluster_push: Arc::new(Notify::new()),
            cluster_push_generation: AtomicU64::new(0),
            cluster: ArcSwap::from_pointee(cluster_state),
            cluster_last_sync: AtomicU64::new(0),
            cluster_last_error: Mutex::new(None),
            notify_rx: Mutex::new(Some(notify_rx)),
            apps: Arc::new(apps),
            cookies,
            update_info: RwLock::new(None),
            restart_requested: AtomicBool::new(false),
        }))
    }

    /// The startup configuration.
    ///
    /// Settings that can change at runtime (cluster sync) are not reflected
    /// here; use [`effective_config`](Self::effective_config) for the values
    /// actually in force.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The EDNS cookie issuer/verifier.
    pub fn cookies(&self) -> &crate::cookies::CookieService {
        &self.cookies
    }

    /// Latest release information from the background update check.
    pub fn update_info(&self) -> Option<crate::release::ReleaseInfo> {
        self.update_info
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Store the latest release information (called by the update checker).
    pub fn set_update_info(&self, info: crate::release::ReleaseInfo) {
        *self
            .update_info
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(info);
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

    /// The forwarder currently in use. It is swapped as a whole by
    /// [`apply_runtime_settings`](Self::apply_runtime_settings), so callers
    /// must use the returned handle instead of holding on to an old one.
    pub fn forwarder(&self) -> Arc<Forwarder> {
        self.runtime.load().forwarder()
    }

    /// A snapshot of the settings the running server actually uses.
    pub fn runtime(&self) -> Arc<RuntimeSettings> {
        self.runtime.load_full()
    }

    /// The configuration a running server actually uses: the startup
    /// [`Config`] with the live runtime overlay merged in.
    ///
    /// Fields that only take effect on restart keep their startup values
    /// (see [`RuntimeSettings`]).
    pub fn effective_config(&self) -> Config {
        let mut config = (*self.config).clone();
        let runtime = self.runtime.load();
        config.recursion = runtime.recursion.clone();
        config.cache = runtime.cache.clone();
        config.blocklist = runtime.blocklist.clone();
        config.zones.allow_axfr_from = runtime.allow_axfr_from.clone();
        config.zones.allow_update_from = runtime.allow_update_from.clone();
        config.zones.tsig_keys = runtime.tsig_key_configs.clone();
        let cluster = self.cluster.load();
        config.cluster.role = cluster.role;
        config.cluster.primary_url = cluster.primary_url.clone();
        config
    }

    /// The configured base with the live runtime overlay merged in. This is
    /// the configuration a restart would load (including startup-only changes
    /// saved through the API but not yet in force).
    pub fn configured_config(&self) -> Config {
        let configured = self.configured.load();
        let mut config = (**configured).clone();
        let runtime = self.runtime.load();
        let mut recursion = runtime.recursion.clone();
        recursion.root_hints = configured.recursion.root_hints.clone();
        recursion.dnssec_validation = configured.recursion.dnssec_validation;
        recursion.trust_anchors = configured.recursion.trust_anchors.clone();
        recursion.qname_minimisation = configured.recursion.qname_minimisation;
        config.recursion = recursion;
        let mut cache = runtime.cache.clone();
        cache.max_entries = configured.cache.max_entries;
        cache.max_bytes = configured.cache.max_bytes;
        cache.persist = configured.cache.persist;
        cache.persist_file = configured.cache.persist_file.clone();
        config.cache = cache;
        config.blocklist = runtime.blocklist.clone();
        config.zones.allow_axfr_from = runtime.allow_axfr_from.clone();
        config.zones.allow_update_from = runtime.allow_update_from.clone();
        config.zones.tsig_keys = runtime.tsig_key_configs.clone();
        let cluster = self.cluster.load();
        config.cluster.role = cluster.role;
        config.cluster.primary_url = cluster.primary_url.clone();
        config
    }

    /// Set the configuration file that settings updates are written to.
    pub fn set_config_path(&self, path: impl Into<PathBuf>) {
        *self
            .config_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(path.into());
    }

    /// The configuration file in use, when one was set.
    pub fn config_path(&self) -> Option<PathBuf> {
        self.config_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Validate and apply a full configuration.
    ///
    /// Live settings change immediately. Startup-only fields are stored as the
    /// configured base (reported in [`ConfigUpdateOutcome::restart_required`])
    /// and the document is written to the configuration file when one is set,
    /// so the change survives the next restart. Nothing is applied or written
    /// when validation fails.
    pub fn apply_full_config(&self, next: Config) -> Result<ConfigUpdateOutcome> {
        next.validate()?;
        let in_force = self.effective_config();
        let configured = self.configured_config();
        let changed = next != configured;
        let restart_required = restart_fields(&next, &in_force);
        let update = RuntimeSettingsUpdate {
            recursion: Some(next.recursion.clone()),
            allow_axfr_from: Some(next.zones.allow_axfr_from.clone()),
            allow_update_from: Some(next.zones.allow_update_from.clone()),
            tsig_keys: Some(next.zones.tsig_keys.clone()),
            cache: Some(next.cache.clone()),
            blocklist: Some(next.blocklist.clone()),
        };
        let prepared = self.prepare_runtime_settings(&update)?;
        let path = self.config_path();
        let mut persisted = false;
        if let Some(path) = &path {
            next.save(path)?;
            persisted = true;
        }
        self.cache.reconfigure(prepared.cache.clone());
        self.blocklist.reconfigure(prepared.blocklist.clone());
        self.runtime.store(Arc::new(prepared));
        self.configured.store(Arc::new(next));
        Ok(ConfigUpdateOutcome {
            changed,
            restart_required,
            persisted,
        })
    }

    /// Apply an edit to a copy of the effective configuration through
    /// [`apply_full_config`](Self::apply_full_config).
    pub fn update_config(&self, edit: impl FnOnce(&mut Config)) -> Result<ConfigUpdateOutcome> {
        let mut next = self.configured_config();
        edit(&mut next);
        self.apply_full_config(next)
    }

    /// Apply typed settings to the running server.
    ///
    /// Everything is validated first (ACL syntax, TSIG keys, forwarder
    /// parameters, cache bounds); on error nothing changes. On success the
    /// new [`RuntimeSettings`] is swapped in atomically for readers and the
    /// cache and block list are reconfigured with the same values. Returns
    /// whether anything changed.
    pub fn apply_runtime_settings(&self, update: &RuntimeSettingsUpdate) -> Result<bool> {
        let next = self.prepare_runtime_settings(update)?;
        let changed = !self.runtime.load().same_settings(&next);
        // Neither reconfigure can fail: everything was validated above.
        self.cache.reconfigure(next.cache.clone());
        self.blocklist.reconfigure(next.blocklist.clone());
        self.runtime.store(Arc::new(next));
        Ok(changed)
    }

    /// Validate `update` against the current runtime settings and build the
    /// next set without installing it.
    fn prepare_runtime_settings(&self, update: &RuntimeSettingsUpdate) -> Result<RuntimeSettings> {
        let current = self.runtime.load_full();

        let mut recursion = current.recursion.clone();
        if let Some(updated) = &update.recursion {
            // Copy only the fields a running node can honour: the
            // Recursor-owned ones (root_hints, dnssec_validation,
            // trust_anchors, qname_minimisation) keep their startup values.
            recursion.mode = updated.mode;
            recursion.network_acl = updated.network_acl.clone();
            recursion.forwarders = updated.forwarders.clone();
            recursion.forwarder_protocol = updated.forwarder_protocol;
            recursion.upstream_endpoints = updated.upstream_endpoints.clone();
            recursion.timeout_ms = updated.timeout_ms;
            recursion.retries = updated.retries;
            recursion.prefer_ipv6 = updated.prefer_ipv6;
            recursion.randomize_name = updated.randomize_name;
            recursion.ecs_enabled = updated.ecs_enabled;
            recursion.ecs_ipv4_prefix = updated.ecs_ipv4_prefix;
            recursion.ecs_ipv6_prefix = updated.ecs_ipv6_prefix;
            recursion.ecs_ipv4_override = updated.ecs_ipv4_override;
            recursion.ecs_ipv6_override = updated.ecs_ipv6_override;
        }
        if recursion.ecs_ipv4_prefix > 32 {
            return Err(Error::Config(
                "recursion.ecs_ipv4_prefix must be between 0 and 32".into(),
            ));
        }
        if recursion.ecs_ipv6_prefix > 128 {
            return Err(Error::Config(
                "recursion.ecs_ipv6_prefix must be between 0 and 128".into(),
            ));
        }
        let recursion_acl = if recursion.mode == RecursionMode::UseSpecifiedNetworkAcl {
            Some(NetworkAcl::parse(&recursion.network_acl)?)
        } else {
            None
        };

        let allow_axfr_from = update
            .allow_axfr_from
            .clone()
            .unwrap_or_else(|| current.allow_axfr_from.clone());
        let axfr_acl = NetworkAcl::parse(&allow_axfr_from)?;
        let allow_update_from = update
            .allow_update_from
            .clone()
            .unwrap_or_else(|| current.allow_update_from.clone());
        let update_acl = NetworkAcl::parse(&allow_update_from)?;

        let tsig_key_configs = update
            .tsig_keys
            .clone()
            .unwrap_or_else(|| current.tsig_key_configs.clone());
        let mut tsig_keys = Vec::with_capacity(tsig_key_configs.len());
        let mut seen = HashSet::new();
        for key in &tsig_key_configs {
            let parsed = TsigKey::from_config(&key.name, &key.secret_base64)?;
            if !seen.insert(parsed.name().canonical()) {
                return Err(Error::Config(format!(
                    "duplicate TSIG key {}",
                    parsed.name()
                )));
            }
            tsig_keys.push(Arc::new(parsed));
        }

        // Validates the upstream list (and the timeout it needs).
        let forwarder = Arc::new(Forwarder::new(&recursion)?);

        let mut cache = update
            .cache
            .clone()
            .unwrap_or_else(|| current.cache.clone());
        // moka capacity and the persistence destination are fixed at
        // construction: keep the startup values.
        cache.max_entries = current.cache.max_entries;
        cache.max_bytes = current.cache.max_bytes;
        cache.persist = current.cache.persist;
        cache.persist_file = current.cache.persist_file.clone();
        validate_cache(&cache)?;

        let blocklist = update
            .blocklist
            .clone()
            .unwrap_or_else(|| current.blocklist.clone());

        Ok(RuntimeSettings {
            recursion,
            recursion_acl,
            allow_axfr_from,
            axfr_acl,
            allow_update_from,
            update_acl,
            tsig_key_configs,
            tsig_keys,
            forwarder,
            cache,
            blocklist,
        })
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

    /// Enable or disable blocking live (upstream settings `enableBlocking`).
    /// Either choice clears a pending temporary-disable deadline.
    pub fn set_blocklist_enabled(&self, enabled: bool) -> Result<bool> {
        let mut blocklist = self.runtime.load().blocklist.clone();
        blocklist.enabled = enabled;
        self.blocklist.clear_temporary_disable();
        self.apply_runtime_settings(&RuntimeSettingsUpdate {
            blocklist: Some(blocklist),
            ..RuntimeSettingsUpdate::default()
        })
    }

    /// Temporarily disable blocking for `minutes` minutes; returns the Unix
    /// deadline.
    pub fn temporary_disable_blocking(&self, minutes: u64) -> u64 {
        self.blocklist.temporary_disable(minutes)
    }

    /// Restore the persisted cache snapshot, when `cache.persist` is on.
    ///
    /// Called once at startup ([`DnsServer::bind`](crate::server::DnsServer::bind)
    /// does this). A missing, corrupt or oversized snapshot is logged and
    /// ignored so a damaged state file never stops the server from serving.
    pub async fn restore_persisted_state(&self) {
        let Some(path) = self.config.cache.persist_path() else {
            return;
        };
        match self.cache.load_snapshot(&path).await {
            Ok(0) => {}
            Ok(entries) => info!(
                path = %path.display(),
                entries,
                "cache snapshot restored"
            ),
            Err(error) => warn!(
                path = %path.display(),
                %error,
                "cannot restore cache snapshot; starting with an empty cache"
            ),
        }
    }

    /// Persist the query statistics (`server.stats_file`) and the cache
    /// snapshot (`cache.persist`) when configured. No-op otherwise.
    pub async fn save_persisted_state(&self) -> Result<()> {
        if let Some(path) = self.config.server.stats_path() {
            self.stats.state().save(&path)?;
        }
        if let Some(path) = self.config.cache.persist_path() {
            self.cache.save_snapshot(&path).await?;
        }
        Ok(())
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
        self.forwarder()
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

    /// Ask the process to exit non-zero for a restart after the final state
    /// snapshot is written (used by the self-update endpoint).
    pub fn request_restart(&self) {
        self.restart_requested.store(true, Ordering::SeqCst);
    }

    /// Whether a self-update requested a restart after shutdown.
    pub fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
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
        let runtime = self.runtime.load();
        match runtime.recursion.mode {
            RecursionMode::Allow => true,
            RecursionMode::Deny => false,
            RecursionMode::AllowOnlyForPrivateNetworks => is_private_address(peer),
            RecursionMode::UseSpecifiedNetworkAcl => runtime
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
        self.runtime.load().axfr_acl.is_allowed(peer)
    }

    /// Whether `peer` may send dynamic updates for `origin`.
    ///
    /// Allowed when the peer matches the global `zones.allow_update_from` ACL
    /// or the zone's own `update_acl` metadata. An empty ACL denies.
    pub fn update_allowed(&self, peer: IpAddr, origin: &Name) -> bool {
        if self.runtime.load().update_acl.is_allowed(peer) {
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

    /// Configured TSIG keys (a snapshot of the live set).
    pub fn tsig_keys(&self) -> Vec<Arc<TsigKey>> {
        self.runtime.load().tsig_keys.clone()
    }

    /// Enabled DNS apps, in execution order.
    pub fn apps(&self) -> &AppRegistry {
        &self.apps
    }

    /// Find a TSIG key by DNS name.
    pub fn tsig_key(&self, name: &Name) -> Option<Arc<TsigKey>> {
        self.runtime
            .load()
            .tsig_keys
            .iter()
            .find(|key| key.name().canonical() == name.canonical())
            .cloned()
    }

    /// Find a TSIG key by its configured (string) name.
    pub fn tsig_key_by_str(&self, name: &str) -> Option<Arc<TsigKey>> {
        self.runtime
            .load()
            .tsig_keys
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

    /// Ask the cluster loops to act now (new state, notify from a peer).
    /// A no-op when no cluster task is running; the permit is kept until it is.
    pub fn trigger_cluster_sync(&self) {
        self.cluster_wake.notify_one();
    }

    /// Signal that zone data changed: the primary-side push task coalesces
    /// bursts and then notifies `cluster.secondary_urls`. Cheap and
    /// non-blocking (one atomic and one notify); a no-op when no push target
    /// is configured.
    pub fn schedule_cluster_push(&self) {
        if !self.config.cluster.enabled || self.config.cluster.secondary_urls.is_empty() {
            return;
        }
        self.cluster_push_generation.fetch_add(1, Ordering::Relaxed);
        self.cluster_push.notify_one();
    }

    /// Wake handle of the primary-side cluster push task.
    pub fn cluster_push_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.cluster_push)
    }

    /// Number of zone changes seen by [`schedule_cluster_push`].
    pub fn cluster_push_generation(&self) -> u64 {
        self.cluster_push_generation.load(Ordering::Relaxed)
    }

    /// The cluster state in force (role, primary URL, generation).
    pub fn cluster_state(&self) -> ClusterState {
        ClusterState::clone(&self.cluster.load())
    }

    /// The cluster role in force, including a runtime promotion or step-down.
    /// Use this instead of `config().cluster.role` everywhere.
    pub fn cluster_role(&self) -> ClusterRole {
        self.cluster.load().role
    }

    /// The primary API base URL in force, including a runtime change.
    /// Use this instead of `config().cluster.primary_url` everywhere.
    pub fn cluster_primary_url(&self) -> Option<String> {
        self.cluster.load().primary_url.clone()
    }

    /// Persist and publish a new cluster state.
    ///
    /// The state file is written first, so a failed write leaves the runtime
    /// role untouched. A change wakes the cluster supervisor, which starts or
    /// stops the secondary loop accordingly. Returns whether anything changed.
    pub fn set_cluster_state(&self, state: ClusterState) -> Result<bool> {
        if self.cluster.load().as_ref() == &state {
            return Ok(false);
        }
        if self.config.cluster.enabled {
            state.save(&ClusterState::path(&self.config.cluster))?;
        }
        self.cluster.store(Arc::new(state));
        self.cluster_wake.notify_one();
        Ok(true)
    }

    /// Record the result of one cluster sync attempt for the status endpoint.
    /// `None` marks a success (and clears the last error).
    pub fn record_cluster_sync(&self, error: Option<&str>) {
        match error {
            Some(error) => {
                *self
                    .cluster_last_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(error.to_owned());
            }
            None => {
                let unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                self.cluster_last_sync.store(unix, Ordering::Relaxed);
                *self
                    .cluster_last_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
        }
    }

    /// Unix time of the last successful cluster sync, if any.
    pub fn cluster_last_sync_unix(&self) -> Option<u64> {
        match self.cluster_last_sync.load(Ordering::Relaxed) {
            0 => None,
            unix => Some(unix),
        }
    }

    /// The last cluster sync error, if the latest attempt failed.
    pub fn cluster_last_error(&self) -> Option<String> {
        self.cluster_last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
                .into_message(),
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
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            budget,
            crate::pipeline::resolve(self, request, peer, transport),
        )
        .await;
        self.stats.record_latency(started.elapsed());
        match outcome {
            Ok(outcome) => outcome,
            Err(_) => {
                warn!(
                    qname = %request.question().name(),
                    timeout_ms = self.config.server.query_timeout_ms,
                    "query timed out"
                );
                self.stats.record_response(
                    crate::stats::QuerySource::Error,
                    ResponseCode::ServFail,
                    request.question().query_type(),
                    peer,
                    request.question().name(),
                    transport,
                );
                Some(
                    ResponseBuilder::from_request(request, self.recursion_allowed(peer))
                        .with_max_payload(self.config.server.max_udp_payload)
                        .rcode(ResponseCode::ServFail)
                        .into_message(),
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
            // RFC 7314: the primary's EXPIRE option bounds our authority,
            // but an up-to-date answer must never shrink the lifetime we
            // already have (upstream's CurrentExpireValue floor).
            let effective = match remote.expire_option {
                Some(edns) => edns.min(remote.expire).max(zone.current_expire_value()),
                None => remote.expire,
            };
            zone.mark_secondary_success(local_serial, effective);
            persist_secondary_freshness(control, &origin, local_serial);
            return Duration::from_secs(u64::from(remote.refresh.max(300)));
        }

        let applied: std::result::Result<(u32, Option<u32>), String> = if zone.secondary_active()
            && let Some(client_soa) = local_soa.clone()
        {
            match xfr::fetch_ixfr(*server, &origin, client_soa, tsig_key.as_deref()).await {
                Ok((IxfrOutcome::UpToDate, expire)) => Ok((local_serial, expire)),
                Ok((IxfrOutcome::Delta(steps), expire)) => xfr::apply_delta(zone.records(), &steps)
                    .map_err(|error| error.to_string())
                    .and_then(|records| {
                        zone.replace_transferred(records)
                            .map(|serial| (serial, expire))
                            .map_err(|error| error.to_string())
                    }),
                Ok((IxfrOutcome::Full(records), expire)) => zone
                    .replace_transferred(records)
                    .map(|serial| (serial, expire))
                    .map_err(|error| error.to_string()),
                Err(error) => {
                    debug!(zone = %origin, %error, "IXFR failed; falling back to AXFR");
                    match xfr::fetch_axfr(*server, &origin, tsig_key.as_deref()).await {
                        Ok((records, expire)) => zone
                            .replace_transferred(records)
                            .map(|serial| (serial, expire))
                            .map_err(|error| error.to_string()),
                        Err(error) => Err(error.to_string()),
                    }
                }
            }
        } else {
            match xfr::fetch_axfr(*server, &origin, tsig_key.as_deref()).await {
                Ok((records, expire)) => zone
                    .replace_transferred(records)
                    .map(|serial| (serial, expire))
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            }
        };

        match applied {
            Ok((serial, edns_expire)) => {
                // RFC 7314: after a transfer the primary's EXPIRE value can
                // only shorten the SOA expire timer of the zone we received.
                let soa_expire = zone
                    .local_soa()
                    .as_ref()
                    .and_then(xfr::soa_info)
                    .map(|soa| soa.expire)
                    .unwrap_or(expire);
                let effective = match edns_expire {
                    Some(edns) => edns.min(soa_expire),
                    None => soa_expire,
                };
                zone.mark_secondary_success(serial, effective);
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
        // Every zone change (before the per-zone debounce below) may need to
        // reach the cluster secondaries; the push task coalesces them.
        control.schedule_cluster_push();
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

    /// A TSIG secret: base64 of 32 bytes ("0123456789abcdef0123456789abcdef").
    const TSIG_SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    fn test_control() -> (tempfile::TempDir, Arc<ServerControl>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        let control = ServerControl::new(config, auth).unwrap();
        (dir, control)
    }

    #[test]
    fn runtime_recursion_settings_take_effect() {
        let (_dir, control) = test_control();
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!control.recursion_allowed(peer));

        let mut recursion = control.runtime().recursion().clone();
        recursion.mode = RecursionMode::Allow;
        let changed = control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                recursion: Some(recursion.clone()),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        assert!(changed);
        assert!(control.recursion_allowed(peer));
        assert_eq!(
            control.effective_config().recursion.mode,
            RecursionMode::Allow
        );

        recursion.mode = RecursionMode::UseSpecifiedNetworkAcl;
        recursion.network_acl = vec!["198.51.100.0/24".into()];
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                recursion: Some(recursion),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        assert!(
            control.recursion_allowed("198.51.100.7".parse().unwrap()),
            "a peer inside the ACL is allowed"
        );
        assert!(!control.recursion_allowed(peer), "others are denied");

        // An invalid ACL is rejected and changes nothing.
        let before = control.effective_config().recursion;
        let bad = RecursionConfig {
            mode: RecursionMode::UseSpecifiedNetworkAcl,
            network_acl: vec!["not-a-network".into()],
            ..before.clone()
        };
        assert!(
            control
                .apply_runtime_settings(&RuntimeSettingsUpdate {
                    recursion: Some(bad),
                    ..RuntimeSettingsUpdate::default()
                })
                .is_err()
        );
        assert_eq!(control.effective_config().recursion, before);
    }

    #[test]
    fn runtime_tsig_keys_are_replaced() {
        let (_dir, control) = test_control();
        let old = TsigKeyConfig {
            name: "old-key.".into(),
            secret_base64: TSIG_SECRET.into(),
        };
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                tsig_keys: Some(vec![old.clone()]),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        assert!(control.tsig_key_by_str("old-key").is_some());
        assert_eq!(control.tsig_keys().len(), 1);

        let new = TsigKeyConfig {
            name: "new-key.".into(),
            secret_base64: TSIG_SECRET.into(),
        };
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                tsig_keys: Some(vec![new]),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        assert!(control.tsig_key_by_str("old-key").is_none());
        assert!(control.tsig_key_by_str("new-key").is_some());
        assert_eq!(
            control.effective_config().zones.tsig_keys[0].name,
            "new-key."
        );

        // A duplicate name is rejected and the current set survives.
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                tsig_keys: Some(vec![old.clone(), old]),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap_err();
        assert_eq!(control.tsig_keys().len(), 1);
        assert!(control.tsig_key_by_str("new-key").is_some());
    }

    #[test]
    fn runtime_forwarder_is_swapped() {
        let (_dir, control) = test_control();
        assert!(!control.forwarder().is_configured());

        let mut recursion = control.runtime().recursion().clone();
        let upstream: SocketAddr = "192.0.2.53:5353".parse().unwrap();
        recursion.forwarders = vec![upstream];
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                recursion: Some(recursion),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();

        // The pipeline reads `control.forwarder()` on every query, so the
        // swapped instance is the one it uses.
        let forwarder = control.forwarder();
        assert!(forwarder.is_configured());
        assert_eq!(forwarder.upstreams(), [upstream]);
    }

    #[test]
    fn runtime_acls_take_effect() {
        let (_dir, control) = test_control();
        let peer: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(!control.axfr_allowed(peer));

        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                allow_axfr_from: Some(vec!["198.51.100.0/24".into()]),
                allow_update_from: Some(vec!["198.51.100.0/24".into()]),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        assert!(control.axfr_allowed(peer));
        let origin = Name::from_ascii("example.com.").unwrap();
        assert!(control.update_allowed(peer, &origin));
        assert!(!control.axfr_allowed("203.0.113.9".parse().unwrap()));
        assert_eq!(
            control.effective_config().zones.allow_axfr_from,
            ["198.51.100.0/24"]
        );
    }

    #[test]
    fn runtime_blocklist_settings_take_effect() {
        let (_dir, control) = test_control();
        assert!(!control.blocklist().enabled());

        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                blocklist: Some(BlocklistConfig {
                    enabled: true,
                    mode: crate::config::BlockingMode::Address,
                    ..BlocklistConfig::default()
                }),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();
        // The running block list and the effective configuration agree.
        assert!(control.blocklist().enabled());
        assert_eq!(
            control.effective_config().blocklist.mode,
            crate::config::BlockingMode::Address
        );
    }

    #[test]
    fn invalid_runtime_settings_change_nothing() {
        let (_dir, control) = test_control();
        let before = control.effective_config();

        // Cache bounds.
        assert!(
            control
                .apply_runtime_settings(&RuntimeSettingsUpdate {
                    cache: Some(CacheConfig {
                        min_ttl: 600,
                        max_ttl: 60,
                        ..CacheConfig::default()
                    }),
                    ..RuntimeSettingsUpdate::default()
                })
                .is_err()
        );
        // Forwarder parameters: a zero timeout with upstreams.
        assert!(
            control
                .apply_runtime_settings(&RuntimeSettingsUpdate {
                    recursion: Some(RecursionConfig {
                        forwarders: vec!["192.0.2.53:53".parse().unwrap()],
                        timeout_ms: 0,
                        ..RecursionConfig::default()
                    }),
                    ..RuntimeSettingsUpdate::default()
                })
                .is_err()
        );
        // TSIG secret too short.
        assert!(
            control
                .apply_runtime_settings(&RuntimeSettingsUpdate {
                    tsig_keys: Some(vec![TsigKeyConfig {
                        name: "short.".into(),
                        secret_base64: "AAECAwQFBgcICQ==".into(),
                    }]),
                    ..RuntimeSettingsUpdate::default()
                })
                .is_err()
        );
        // AXFR ACL syntax.
        assert!(
            control
                .apply_runtime_settings(&RuntimeSettingsUpdate {
                    allow_axfr_from: Some(vec!["not-a-network".into()]),
                    ..RuntimeSettingsUpdate::default()
                })
                .is_err()
        );

        let after = control.effective_config();
        assert_eq!(after.recursion, before.recursion);
        assert_eq!(after.cache, before.cache);
        assert_eq!(after.zones.tsig_keys, before.zones.tsig_keys);
        assert_eq!(after.zones.allow_axfr_from, before.zones.allow_axfr_from);
    }
}
