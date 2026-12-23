//! Minimal Technitium-style clustering: one primary, N secondaries.
//!
//! Two replication mechanisms exist:
//!
//! - this module: the primary serves a configuration snapshot over the
//!   authenticated HTTP API and a secondary polls it and imports the zones it
//!   contains;
//! - [`crate::catalog`] (RFC 9432): the primary maintains a catalog zone that
//!   secondaries transfer and reconcile into member zones, selected with
//!   `cluster.zone_sync = "catalog"`.
//!
//! Upstream Technitium (see `.upstream/DnsServer/DnsServerCore/Cluster/`)
//! ships the whole configuration as a zip and replicates zones through
//! catalog zones; here the snapshot travels as JSON and catalog zones and
//! their members are excluded from it.
//!
//! What is synced:
//! - zone files (BIND text) and their metadata, including role and TSIG ACLs,
//! - the DNS settings exported in the snapshot: recursion, cache, blocklist,
//!   the AXFR ACL and the TSIG keys.
//!
//! What is excluded (documented deviations from the upstream zip):
//! - the `[cluster]` section itself, the API listener and web-service
//!   settings,
//! - logs, statistics and DHCP scopes (upstream also excludes DHCP),
//! - API users, sessions and API tokens: a secondary keeps its own auth
//!   file; operators sync credentials out of band,
//! - runtime zone freshness (`last_success_unix`/`last_serial`), which
//!   belongs to the node that transferred a zone,
//! - DNSSEC signing keys: transferred DNSSEC records travel inside the zone
//!   text, but locally generated keys are not in the snapshot (and a replaced
//!   zone loses its old key directory, as with a local delete).
//!
//! Only the zones are applied to a running node in v1: the settings are part
//! of the snapshot (and of its hash) but changing them requires an operator
//! edit plus a restart, because [`Config`](crate::config::Config) is immutable
//! once the server is running.
//!
//! With `cluster.secondary_read_only` (default true) the secondary's API
//! rejects mutating calls with 409; upstream instead proxies primary-only
//! calls to the primary. Node-local auth operations stay allowed.
//!
//! Push notifications: the secondary exposes `POST /api/cluster/notify` and
//! honours it by polling immediately, but this v1 primary does not send one
//! on every mutation. Staleness is bounded by `poll_interval_secs` (900 s by
//! default); a primary (or an operator with `curl`) may call the endpoint to
//! shorten it. The pull is conditional on `If-None-Match` (the snapshot
//! `ETag`) rather than upstream's `If-Modified-Since`: both avoid
//! re-downloading an unchanged configuration.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::{
    config::{
        BlocklistConfig, CacheConfig, ClusterConfig, ClusterRole, RecursionConfig, TsigKeyConfig,
    },
    control::ServerControl,
    error::{Error, Result},
    zone::ZoneMeta,
};

/// Version of the snapshot format served by `/api/cluster/transferConfig`.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Result of applying one snapshot (or of a sync that found nothing new).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Zones created or replaced on this node.
    pub imported: usize,
    /// Cluster-managed zones deleted because the primary no longer has them.
    pub removed: usize,
    /// Nothing changed: no zone was imported or removed.
    pub unchanged: bool,
}

/// One zone in a configuration snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotZone {
    /// Canonical zone origin, e.g. `example.com.`.
    pub origin: String,
    /// BIND-format zone text, exactly as [`crate::zone::ZoneStore::export`]
    /// renders it.
    pub zone_text: String,
    /// Serialized [`ZoneMeta`], minus runtime freshness fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

/// Full configuration snapshot transferred from a primary to a secondary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub version: u32,
    /// Unix time of the export. Not part of the hash.
    pub exported_unix: u64,
    pub zones: Vec<SnapshotZone>,
    /// DNS settings as JSON (see the module documentation for what is in it).
    pub settings: Value,
}

/// Settings included in a snapshot. API/auth, cluster, DHCP, listener and
/// logging configuration are deliberately absent.
#[derive(Serialize)]
struct SnapshotSettings<'a> {
    recursion: &'a RecursionConfig,
    cache: &'a CacheConfig,
    blocklist: &'a BlocklistConfig,
    zones: SnapshotZonesSettings<'a>,
}

#[derive(Serialize)]
struct SnapshotZonesSettings<'a> {
    allow_axfr_from: &'a [String],
    tsig_keys: &'a [TsigKeyConfig],
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Export the current configuration of `control` as a snapshot.
///
/// Zone text comes from the in-memory zone data (the same rendering used for
/// `GET /api/zones/{zone}/export`), so a snapshot is deterministic for an
/// unchanged configuration.
pub fn build_snapshot(control: &ServerControl) -> Result<ClusterSnapshot> {
    let store = control.zones();
    let mut zones = Vec::new();
    for zone in store.zones_snapshot() {
        // Catalog zones and their members are replicated by the catalog
        // machinery (RFC 9432), never by the snapshot: managing them twice
        // would make the two loops fight.
        if zone.meta().is_catalog || zone.meta().catalog_zone.is_some() {
            continue;
        }
        let origin = zone.name().canonical();
        let zone_text = store.export(&origin)?;
        // Runtime freshness is node-local; carrying it over would make the
        // hash depend on when a secondary last transferred a zone.
        let mut meta = zone.meta().clone();
        meta.last_success_unix = None;
        meta.last_serial = None;
        let meta = serde_json::to_value(&meta).map_err(|error| {
            Error::zone(format!("cannot encode metadata of zone {origin}: {error}"))
        })?;
        zones.push(SnapshotZone {
            origin: origin.to_ascii(),
            zone_text,
            meta: Some(meta),
        });
    }
    zones.sort_by(|a, b| a.origin.cmp(&b.origin));

    let config = control.config();
    let settings = serde_json::to_value(SnapshotSettings {
        recursion: &config.recursion,
        cache: &config.cache,
        blocklist: &config.blocklist,
        zones: SnapshotZonesSettings {
            allow_axfr_from: &config.zones.allow_axfr_from,
            tsig_keys: &config.zones.tsig_keys,
        },
    })
    .map_err(|error| Error::Config(format!("cannot encode cluster snapshot settings: {error}")))?;

    Ok(ClusterSnapshot {
        version: SNAPSHOT_VERSION,
        exported_unix: unix_now(),
        zones,
        settings,
    })
}

/// Content hash of a snapshot: SHA-256 over canonical JSON of the version,
/// the zones (sorted by origin) and the settings. `exported_unix` is excluded
/// so an unchanged configuration keeps the same hash.
pub fn snapshot_hash(snapshot: &ClusterSnapshot) -> String {
    #[derive(Serialize)]
    struct Canonical<'a> {
        version: u32,
        zones: Vec<&'a SnapshotZone>,
        settings: Value,
    }

    let mut zones: Vec<&SnapshotZone> = snapshot.zones.iter().collect();
    zones.sort_by(|a, b| a.origin.cmp(&b.origin));
    let canonical = Canonical {
        version: snapshot.version,
        zones,
        settings: canonical_value(&snapshot.settings),
    };
    // Serializing JSON values cannot fail; an empty hash is never compared
    // against a real snapshot in that impossible case.
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

/// Recursively rebuild JSON objects with sorted keys so the hash does not
/// depend on map iteration order (or on serde_json's `preserve_order`).
fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for key in keys {
                sorted.insert(key.clone(), canonical_value(&map[key]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

/// Apply a snapshot to `control`'s zone store.
///
/// Zones in the snapshot are imported (or replaced when their text or
/// metadata changed) and marked `cluster_managed`. Zones that disappeared
/// from the snapshot are deleted only when they carry that mark, so locally
/// created zones survive.
pub fn apply_snapshot(control: &ServerControl, snapshot: &ClusterSnapshot) -> Result<SyncOutcome> {
    let store = control.zones();
    let mut wanted: HashSet<Name> = HashSet::new();
    let mut imported = 0usize;
    let mut changed = false;

    for zone in &snapshot.zones {
        let origin = parse_origin(&zone.origin)?;
        wanted.insert(origin.canonical());
        if let Some(existing) = store.find_zone(&origin)
            && (existing.meta().is_catalog || existing.meta().catalog_zone.is_some())
        {
            // Catalog-managed locally: the snapshot must not touch it.
            continue;
        }
        let desired = desired_meta(zone.meta.as_ref())?;
        if let Some(existing) = store.find_zone(&origin) {
            let text_matches = store
                .export(&origin)
                .map(|text| text == zone.zone_text)
                .unwrap_or(false);
            if text_matches && meta_matches(existing.meta(), &desired) {
                continue;
            }
            store.delete(&origin)?;
        }
        store.import_with_meta(&origin, &zone.zone_text, desired)?;
        imported += 1;
        changed = true;
    }

    let mut removed = 0usize;
    for info in store.list() {
        if wanted.contains(&info.name.canonical()) {
            continue;
        }
        let managed = store
            .find_zone(&info.name)
            .map(|zone| {
                let meta = zone.meta();
                meta.cluster_managed && !meta.is_catalog && meta.catalog_zone.is_none()
            })
            .unwrap_or(false);
        if managed && store.delete(&info.name)? {
            removed += 1;
            changed = true;
        }
    }

    Ok(SyncOutcome {
        imported,
        removed,
        unchanged: !changed,
    })
}

fn parse_origin(value: &str) -> Result<Name> {
    let value = value.trim();
    let absolute = if value.ends_with('.') {
        value.to_owned()
    } else {
        format!("{value}.")
    };
    Name::from_ascii(&absolute).map_err(|error| {
        Error::zone(format!(
            "invalid zone origin {value:?} in snapshot: {error}"
        ))
    })
}

fn desired_meta(meta: Option<&Value>) -> Result<ZoneMeta> {
    let mut meta = match meta {
        Some(value) => serde_json::from_value::<ZoneMeta>(value.clone())
            .map_err(|error| Error::zone(format!("invalid zone metadata in snapshot: {error}")))?,
        None => ZoneMeta::default(),
    };
    meta.cluster_managed = true;
    meta.last_success_unix = None;
    meta.last_serial = None;
    Ok(meta)
}

/// Compare persistent metadata, ignoring the runtime freshness fields that a
/// secondary refresher updates on its own.
fn meta_matches(existing: &ZoneMeta, desired: &ZoneMeta) -> bool {
    let mut existing = existing.clone();
    existing.last_success_unix = None;
    existing.last_serial = None;
    existing == *desired
}

/// Errors from the cluster sync client.
#[derive(Debug, thiserror::Error)]
pub enum ClusterError {
    #[error("cluster configuration error: {0}")]
    Config(String),
    #[error("cannot build the cluster HTTP client: {0}")]
    Client(#[source] reqwest::Error),
    #[error("HTTP request to {url} failed: {source}")]
    Request {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("HTTP {status} from {url}")]
    Http {
        status: reqwest::StatusCode,
        url: String,
    },
    #[error("invalid JSON from {url}: {source}")]
    Json {
        url: String,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "snapshot hash mismatch: the primary announced {expected}, the snapshot hashes to {actual}"
    )]
    HashMismatch { expected: String, actual: String },
    #[error(transparent)]
    Core(#[from] Error),
}

type ClusterResult<T> = std::result::Result<T, ClusterError>;

/// Shape of `GET /api/cluster/state` (extra fields are ignored).
#[derive(Debug, Deserialize)]
struct ClusterStatePayload {
    config_hash: String,
}

fn http_client() -> ClusterResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(ClusterError::Client)
}

fn primary_base(cfg: &ClusterConfig) -> ClusterResult<&str> {
    let url = cfg.primary_url.as_deref().ok_or_else(|| {
        ClusterError::Config("cluster.primary_url is required on a secondary".into())
    })?;
    let url = url.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err(ClusterError::Config("cluster.primary_url is empty".into()));
    }
    Ok(url)
}

fn state_url(base: &str) -> String {
    format!("{base}/api/cluster/state")
}

fn transfer_url(base: &str) -> String {
    format!("{base}/api/cluster/transferConfig")
}

fn authed(client: &reqwest::Client, url: &str, cfg: &ClusterConfig) -> reqwest::RequestBuilder {
    let request = client.get(url);
    match cfg.api_token.as_deref().map(str::trim) {
        Some(token) if !token.is_empty() => request.bearer_auth(token),
        _ => request,
    }
}

/// Pull the primary's configuration once.
///
/// `last_hash` is the hash of the snapshot already applied (kept by the
/// caller across calls); it is sent as `If-None-Match`, so an unchanged
/// primary answers `304 Not Modified` without transferring anything.
/// Returns the outcome and the current configuration hash.
pub async fn sync_once(
    control: &ServerControl,
    cfg: &ClusterConfig,
    last_hash: Option<&str>,
) -> ClusterResult<(SyncOutcome, Option<String>)> {
    let base = primary_base(cfg)?;
    let client = http_client()?;

    let url = state_url(base);
    let mut request = authed(&client, &url, cfg);
    if let Some(hash) = last_hash {
        request = request.header(reqwest::header::IF_NONE_MATCH, format!("\"{hash}\""));
    }
    let response = request
        .send()
        .await
        .map_err(|source| ClusterError::Request {
            url: url.clone(),
            source,
        })?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        return Ok((
            SyncOutcome {
                unchanged: true,
                ..SyncOutcome::default()
            },
            last_hash.map(str::to_owned),
        ));
    }
    if !status.is_success() {
        return Err(ClusterError::Http { status, url });
    }
    let body = response
        .text()
        .await
        .map_err(|source| ClusterError::Request {
            url: url.clone(),
            source,
        })?;
    let state: ClusterStatePayload =
        serde_json::from_str(&body).map_err(|source| ClusterError::Json {
            url: url.clone(),
            source,
        })?;
    if last_hash == Some(state.config_hash.as_str()) {
        return Ok((
            SyncOutcome {
                unchanged: true,
                ..SyncOutcome::default()
            },
            Some(state.config_hash),
        ));
    }

    let url = transfer_url(base);
    let response =
        authed(&client, &url, cfg)
            .send()
            .await
            .map_err(|source| ClusterError::Request {
                url: url.clone(),
                source,
            })?;
    let status = response.status();
    if !status.is_success() {
        return Err(ClusterError::Http { status, url });
    }
    let body = response
        .text()
        .await
        .map_err(|source| ClusterError::Request {
            url: url.clone(),
            source,
        })?;
    let snapshot: ClusterSnapshot =
        serde_json::from_str(&body).map_err(|source| ClusterError::Json {
            url: url.clone(),
            source,
        })?;
    // The snapshot is untrusted input: never apply one that does not match
    // the hash the primary announced for it.
    let actual = snapshot_hash(&snapshot);
    if actual != state.config_hash {
        return Err(ClusterError::HashMismatch {
            expected: state.config_hash,
            actual,
        });
    }
    let outcome = apply_snapshot(control, &snapshot)?;
    Ok((outcome, Some(state.config_hash)))
}

/// One heartbeat: `GET /api/cluster/state`, body discarded. A failure only
/// means the primary is unreachable right now.
async fn send_heartbeat(client: &reqwest::Client, cfg: &ClusterConfig) -> ClusterResult<()> {
    let base = primary_base(cfg)?;
    let url = state_url(base);
    let response =
        authed(client, &url, cfg)
            .send()
            .await
            .map_err(|source| ClusterError::Request {
                url: url.clone(),
                source,
            })?;
    let status = response.status();
    if !status.is_success() {
        return Err(ClusterError::Http { status, url });
    }
    let _ = response.bytes().await;
    Ok(())
}

impl ServerControl {
    /// Secondary-side cluster loop: poll the primary for configuration and
    /// send heartbeats until shutdown.
    ///
    /// Polling starts immediately, then repeats every `poll_interval_secs`
    /// (60 s after an error). `trigger_cluster_sync` wakes it early.
    /// Heartbeats run every `heartbeat_interval_secs`. Spawn this only when
    /// the cluster is enabled with the secondary role.
    pub async fn run_cluster_sync(self: Arc<Self>) {
        let cfg = self.config().cluster.clone();
        if !cfg.enabled || cfg.role != ClusterRole::Secondary {
            return;
        }
        if cfg.primary_url.is_none() {
            warn!(
                "cluster is enabled as secondary but cluster.primary_url is missing; not syncing"
            );
            return;
        }
        let client = match http_client() {
            Ok(client) => client,
            Err(error) => {
                warn!(%error, "cannot start cluster sync");
                return;
            }
        };

        let wake = self.cluster_wake();
        let poll_interval = Duration::from_secs(cfg.poll_interval_secs.max(10));
        let heartbeat_interval = Duration::from_secs(cfg.heartbeat_interval_secs.max(5));
        let mut last_hash: Option<String> = None;
        let mut next_poll = Instant::now();
        let mut next_heartbeat = Instant::now() + heartbeat_interval;
        info!(
            primary = cfg.primary_url.as_deref().unwrap_or_default(),
            "cluster sync started (secondary)"
        );

        loop {
            tokio::select! {
                _ = self.shutdown().cancelled() => return,
                _ = tokio::time::sleep_until(next_poll) => {
                    let retry = match sync_once(&self, &cfg, last_hash.as_deref()).await {
                        Ok((outcome, hash)) => {
                            if hash.is_some() {
                                last_hash = hash;
                            }
                            if !outcome.unchanged {
                                info!(
                                    imported = outcome.imported,
                                    removed = outcome.removed,
                                    "cluster configuration applied"
                                );
                            }
                            false
                        }
                        Err(error) => {
                            warn!(%error, "cluster configuration sync failed; retrying in 60s");
                            true
                        }
                    };
                    next_poll = Instant::now()
                        + if retry { Duration::from_secs(60) } else { poll_interval };
                }
                _ = tokio::time::sleep_until(next_heartbeat) => {
                    if let Err(error) = send_heartbeat(&client, &cfg).await {
                        warn!(%error, "cluster heartbeat failed");
                    }
                    next_heartbeat = Instant::now() + heartbeat_interval;
                }
                _ = wake.notified() => {
                    // A notify from the primary (or an operator) means
                    // "check now"; the permit survives a busy sync.
                    next_poll = Instant::now();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::AuthService,
        config::{Config, RecursionMode},
        zone::{ZoneCreateOptions, ZoneKind, ZoneStore},
    };

    fn test_control(dir: &tempfile::TempDir) -> Arc<ServerControl> {
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        // Keep the test offline and fast.
        config.recursion.mode = RecursionMode::Deny;
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        ServerControl::new(config, auth).unwrap()
    }

    fn sample_snapshot() -> ClusterSnapshot {
        ClusterSnapshot {
            version: SNAPSHOT_VERSION,
            exported_unix: 1_700_000_000,
            zones: vec![
                SnapshotZone {
                    origin: "b.example.".into(),
                    zone_text: "$ORIGIN b.example.\n".into(),
                    meta: None,
                },
                SnapshotZone {
                    origin: "a.example.".into(),
                    zone_text: "$ORIGIN a.example.\n".into(),
                    meta: None,
                },
            ],
            settings: serde_json::json!({
                "cache": { "enabled": true, "max_entries": 1000 },
                "zones": { "allow_axfr_from": [] },
            }),
        }
    }

    #[test]
    fn cluster_snapshot_hash_is_stable_and_order_independent() {
        let snapshot = sample_snapshot();
        assert_eq!(snapshot_hash(&snapshot), snapshot_hash(&snapshot.clone()));

        // Zone order does not matter.
        let mut permuted = snapshot.clone();
        permuted.zones.reverse();
        assert_eq!(snapshot_hash(&snapshot), snapshot_hash(&permuted));

        // The export timestamp does not matter.
        let mut timestamped = snapshot.clone();
        timestamped.exported_unix += 42;
        assert_eq!(snapshot_hash(&snapshot), snapshot_hash(&timestamped));

        // Content does.
        let mut changed_zone = snapshot.clone();
        changed_zone.zones[0]
            .zone_text
            .push_str("www 300 IN A 192.0.2.1\n");
        assert_ne!(snapshot_hash(&snapshot), snapshot_hash(&changed_zone));

        let mut changed_meta = snapshot.clone();
        changed_meta.zones[0].meta = Some(serde_json::json!({"kind": "primary"}));
        assert_ne!(snapshot_hash(&snapshot), snapshot_hash(&changed_meta));

        // Settings do too, including nested ones.
        let mut changed_settings = snapshot.clone();
        changed_settings.settings = serde_json::json!({
            "cache": { "enabled": false, "max_entries": 1000 },
            "zones": { "allow_axfr_from": [] },
        });
        assert_ne!(snapshot_hash(&snapshot), snapshot_hash(&changed_settings));
    }

    #[test]
    fn cluster_apply_snapshot_imports_replaces_and_removes_only_managed_zones() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);

        let managed = Name::from_ascii("managed.example.").unwrap();
        let stubbed = Name::from_ascii("stub.example.").unwrap();
        let local = Name::from_ascii("local.example.").unwrap();

        primary.zones().create(&managed).unwrap();
        let records = crate::zone::parse_records(&managed, "www 300 IN A 192.0.2.1").unwrap();
        primary.zones().add_records(&managed, &records).unwrap();
        primary
            .zones()
            .create_with_options(
                &stubbed,
                ZoneCreateOptions {
                    kind: ZoneKind::Stub {
                        primaries: vec!["192.0.2.53:53".parse().unwrap()],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        // A local zone of the secondary must never be touched by the sync.
        secondary.zones().create(&local).unwrap();

        let snapshot = build_snapshot(&primary).unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.zones.len(), 2);
        let origins: Vec<&str> = snapshot
            .zones
            .iter()
            .map(|zone| zone.origin.as_str())
            .collect();
        assert_eq!(origins, ["managed.example.", "stub.example."]);

        let outcome = apply_snapshot(&secondary, &snapshot).unwrap();
        assert_eq!(outcome.imported, 2);
        assert_eq!(outcome.removed, 0);
        assert!(!outcome.unchanged);
        let zone = secondary.zones().find_zone(&managed).unwrap();
        assert!(zone.meta().cluster_managed);
        assert!(zone.meta().kind.is_primary());
        let zone = secondary.zones().find_zone(&stubbed).unwrap();
        assert!(zone.meta().cluster_managed);
        assert!(zone.meta().kind.is_stub());

        // Re-applying an unchanged snapshot is a no-op.
        let outcome = apply_snapshot(&secondary, &build_snapshot(&primary).unwrap()).unwrap();
        assert!(outcome.unchanged);
        assert_eq!(outcome.imported, 0);
        assert_eq!(outcome.removed, 0);

        // A zone deleted on the primary disappears on the secondary, while
        // the local zone stays.
        primary.zones().delete(&stubbed).unwrap();
        let outcome = apply_snapshot(&secondary, &build_snapshot(&primary).unwrap()).unwrap();
        assert_eq!(outcome.removed, 1);
        assert!(secondary.zones().find_zone(&stubbed).is_none());
        assert!(secondary.zones().find_zone(&managed).is_some());
        assert!(secondary.zones().find_zone(&local).is_some());

        // A changed zone is replaced.
        let records = crate::zone::parse_records(&managed, "mail 300 IN A 192.0.2.9").unwrap();
        primary.zones().add_records(&managed, &records).unwrap();
        let outcome = apply_snapshot(&secondary, &build_snapshot(&primary).unwrap()).unwrap();
        assert_eq!(outcome.imported, 1);
        assert!(
            secondary
                .zones()
                .export(&managed)
                .unwrap()
                .contains("192.0.2.9")
        );

        // The metadata sidecar survives a reload.
        let reloaded = ZoneStore::new(
            secondary.zones().dir().to_path_buf(),
            300,
            Name::from_ascii("dns-server.").unwrap(),
        );
        reloaded.load_dir().unwrap();
        assert!(reloaded.find_zone(&managed).unwrap().meta().cluster_managed);
        assert!(!reloaded.find_zone(&local).unwrap().meta().cluster_managed);
    }
}
