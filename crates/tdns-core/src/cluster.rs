//! Minimal Technitium-style clustering: one primary, N secondaries.
//!
//! Two replication mechanisms exist:
//!
//! - this module: the primary serves a configuration snapshot over the
//!   authenticated HTTP API and a secondary polls it and imports the zones,
//!   settings, users it contains;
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
//!   the AXFR/UPDATE ACLs and the TSIG keys. Secondaries apply them to the
//!   running node through [`ServerControl::apply_runtime_settings`]: the
//!   fields in [`RuntimeSettings`](crate::control::RuntimeSettings) take
//!   effect immediately, the rest keeps requiring a restart,
//! - the API user table (snapshot v2): usernames, password hashes, groups,
//!   permissions and TOTP secrets, applied with
//!   [`AuthService::replace_users`](crate::auth::AuthService::replace_users).
//!   Sessions and the API token of the secondary are kept,
//! - the DNSSEC key files of each zone (snapshot v3): everything under
//!   `<zones.dir>/dnssec/<zone>/` including `meta.json`, base64-encoded. On
//!   apply a replaced zone gets the primary's key set; an unchanged zone only
//!   gets missing files, so a local key set is never clobbered by an older
//!   snapshot.
//!
//! SECURITY: a v3 snapshot carries credential material (password hashes and
//! TOTP secrets of every API user, TSIG secrets and the DNSSEC private keys).
//! It must only travel over an authenticated cluster link, and ideally over
//! TLS: the cluster token authenticates the peers but does not encrypt the
//! transfer.
//!
//! What is excluded (documented deviations from the upstream zip):
//! - the `[cluster]` section itself, the API listener and web-service
//!   settings,
//! - logs, statistics and DHCP scopes (upstream also excludes DHCP),
//! - API sessions and API tokens: a user-table sync keeps both on the
//!   secondary,
//! - runtime zone freshness (`last_success_unix`/`last_serial`), which
//!   belongs to the node that transferred a zone.
//!
//! With `cluster.secondary_read_only` (default true) the secondary's API
//! rejects mutating calls with 409; upstream instead proxies primary-only
//! calls to the primary. Node-local auth operations and `POST
//! /api/cluster/promote` stay allowed.
//!
//! Push notifications: a primary coalesces zone changes (2 s) and POSTs
//! `POST /api/cluster/notify` to every `cluster.secondary_urls` entry, so a
//! secondary polls immediately instead of waiting for `poll_interval_secs`.
//! The endpoint also accepts the shared cluster token and an optional
//! `{ "primary_url": ... }` body that re-points the secondary. The pull is
//! conditional on `If-None-Match` (the snapshot `ETag`) rather than upstream's
//! `If-Modified-Since`: both avoid re-downloading an unchanged configuration.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::{
    auth::UserRecord,
    config::{
        BlocklistConfig, CacheConfig, ClusterConfig, ClusterRole, ClusterZoneSync, RecursionConfig,
        TsigKeyConfig,
    },
    control::{RuntimeSettingsUpdate, ServerControl},
    error::{Error, Result},
    zone::{ZoneKind, ZoneMeta},
};

/// Version of the snapshot format served by `/api/cluster/transferConfig`.
///
/// Version 2 added the top-level `users` table and the UPDATE ACL in the
/// settings; a version 1 snapshot still decodes (missing fields default) and
/// is applied without touching users. Version 3 added the DNSSEC key files of
/// each zone; a version 1 or 2 snapshot has no `keys` and applies without
/// touching the local key directories.
pub const SNAPSHOT_VERSION: u32 = 3;

/// Result of applying one snapshot (or of a sync that found nothing new).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Zones created or replaced on this node.
    pub imported: usize,
    /// Cluster-managed zones deleted because the primary no longer has them.
    pub removed: usize,
    /// Live runtime settings were changed by the snapshot.
    pub settings_changed: bool,
    /// Users replaced by the snapshot (0 when nothing was applied).
    pub users_replaced: usize,
    /// Nothing changed: no zone was imported or removed. Settings and users
    /// are reported separately because a secondary always starts with a
    /// different auth file, so a first sync that only aligns users is normal.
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
    /// DNSSEC key files of the zone (snapshot v3). Skipped when empty so the
    /// hash of a v2 snapshot does not change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<SnapshotKeyFile>,
}

/// One DNSSEC key file: the file name inside the zone's key directory
/// (`<zones.dir>/dnssec/<zone>/`) and its raw content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotKeyFile {
    /// Plain file name (`meta.json`, `ksk-<tag>.pk8`, ...); never a path.
    pub name: String,
    /// Standard base64 of the file bytes (the key files are DER, not text).
    pub data: String,
}

/// Full configuration snapshot transferred from a primary to a secondary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub version: u32,
    /// Unix time of the export. Not part of the hash.
    pub exported_unix: u64,
    pub zones: Vec<SnapshotZone>,
    /// DNS settings as JSON (see the module documentation for what is in it).
    pub settings: Value,
    /// API users exactly as stored in the primary's auth file, including
    /// password hashes and TOTP secrets. Absent (empty) in v1 snapshots.
    ///
    /// SECURITY: credential material; see the module documentation.
    #[serde(default)]
    pub users: Vec<UserRecord>,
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
    allow_update_from: &'a [String],
    tsig_keys: &'a [TsigKeyConfig],
}

/// Settings decoded from a snapshot for applying. Every field is optional so
/// a partial (older or hand-built) snapshot only changes what it carries.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SnapshotSettingsIn {
    recursion: Option<RecursionConfig>,
    cache: Option<CacheConfig>,
    blocklist: Option<BlocklistConfig>,
    zones: SnapshotZonesIn,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SnapshotZonesIn {
    allow_axfr_from: Option<Vec<String>>,
    allow_update_from: Option<Vec<String>>,
    tsig_keys: Option<Vec<TsigKeyConfig>>,
}

impl SnapshotSettingsIn {
    fn into_update(self) -> RuntimeSettingsUpdate {
        RuntimeSettingsUpdate {
            recursion: self.recursion,
            allow_axfr_from: self.zones.allow_axfr_from,
            allow_update_from: self.zones.allow_update_from,
            tsig_keys: self.zones.tsig_keys,
            cache: self.cache,
            blocklist: self.blocklist,
        }
    }
}

/// Decode the settings JSON of a snapshot. A `null` settings value (never
/// produced by us) decodes as "nothing to apply".
fn decode_settings(settings: &Value) -> Result<SnapshotSettingsIn> {
    if settings.is_null() {
        return Ok(SnapshotSettingsIn::default());
    }
    serde_json::from_value(settings.clone())
        .map_err(|error| Error::Config(format!("invalid cluster snapshot settings: {error}")))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Version of the durable cluster state file.
pub const CLUSTER_STATE_VERSION: u32 = 1;

/// Default location of the durable cluster state file.
pub const DEFAULT_CLUSTER_STATE_FILE: &str = "data/cluster-state.json";

/// Durable record of this node's cluster role.
///
/// The state file is the record of a promotion or a step-down: at startup it
/// overrides `[cluster] role` and `primary_url`. Writes are atomic (temporary
/// file plus rename) with 0600 permissions and happen only when a field
/// actually changed. It carries no secret today, but it names cluster peers,
/// so it is kept private anyway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterState {
    pub version: u32,
    pub role: ClusterRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_url: Option<String>,
    /// Bumped on every change, so observers can detect a transition even
    /// when the role returns to a previous value.
    pub generation: u64,
    /// Unix time of the last change (0 when never persisted).
    pub updated_unix: u64,
}

impl ClusterState {
    /// The state described by the configuration, used when no state file
    /// exists yet.
    pub fn from_config(cfg: &ClusterConfig) -> Self {
        Self {
            version: CLUSTER_STATE_VERSION,
            role: cfg.role,
            primary_url: cfg.primary_url.clone(),
            generation: 0,
            updated_unix: 0,
        }
    }

    /// Where the state of this node is persisted.
    pub fn path(cfg: &ClusterConfig) -> PathBuf {
        cfg.state_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CLUSTER_STATE_FILE))
    }

    /// Read the state file, or `None` when it does not exist.
    ///
    /// An unreadable or malformed file is an error: silently falling back to
    /// the configured role could turn a demoted primary back into one.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::Config(format!(
                    "cannot read cluster state {}: {error}",
                    path.display()
                )));
            }
        };
        let state: Self = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Config(format!("invalid cluster state {}: {error}", path.display()))
        })?;
        if state.version > CLUSTER_STATE_VERSION {
            return Err(Error::Config(format!(
                "cluster state {} has version {}, newer than supported ({CLUSTER_STATE_VERSION})",
                path.display(),
                state.version
            )));
        }
        Ok(Some(state))
    }

    /// Persist the state atomically, unless the file already holds exactly it.
    /// Returns whether the file was written.
    pub fn save(&self, path: &Path) -> Result<bool> {
        match Self::load(path) {
            Ok(Some(existing)) if existing == *self => return Ok(false),
            Ok(_) => {}
            // Replace an unreadable file: refusing would brick the node.
            Err(error) => warn!(%error, "replacing unreadable cluster state file"),
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|error| Error::Config(format!("cannot serialize cluster state: {error}")))?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let temp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.subsec_nanos())
                .unwrap_or_default()
        ));
        {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut handle = options.open(&temp)?;
            use std::io::Write;
            handle.write_all(&json)?;
            handle.sync_all()?;
        }
        std::fs::rename(&temp, path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            Error::Config(format!(
                "cannot write cluster state {}: {error}",
                path.display()
            ))
        })?;
        Ok(true)
    }

    /// The successor state of a role and/or primary URL change.
    pub fn transition(&self, role: ClusterRole, primary_url: Option<String>) -> Self {
        Self {
            version: CLUSTER_STATE_VERSION,
            role,
            primary_url,
            generation: self.generation.wrapping_add(1),
            updated_unix: unix_now(),
        }
    }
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
            keys: read_key_files(store.dir(), &origin)?,
        });
    }
    zones.sort_by(|a, b| a.origin.cmp(&b.origin));

    // The snapshot announces what this node actually runs, so it reads the
    // live runtime overlay rather than the startup configuration.
    let runtime = control.runtime();
    let settings = serde_json::to_value(SnapshotSettings {
        recursion: runtime.recursion(),
        cache: runtime.cache(),
        blocklist: runtime.blocklist(),
        zones: SnapshotZonesSettings {
            allow_axfr_from: runtime.allow_axfr_from(),
            allow_update_from: runtime.allow_update_from(),
            tsig_keys: runtime.tsig_key_configs(),
        },
    })
    .map_err(|error| Error::Config(format!("cannot encode cluster snapshot settings: {error}")))?;

    Ok(ClusterSnapshot {
        version: SNAPSHOT_VERSION,
        exported_unix: unix_now(),
        zones,
        settings,
        // Credential material: see the module documentation.
        users: control.auth().export_users(),
    })
}

/// Content hash of a snapshot: SHA-256 over canonical JSON of the version,
/// the zones (sorted by origin), the settings and the users. `exported_unix`
/// is excluded so an unchanged configuration keeps the same hash.
///
/// The users field is skipped when empty, so the hash of a v1 snapshot is
/// byte-identical to what a v1 primary computed for it.
pub fn snapshot_hash(snapshot: &ClusterSnapshot) -> String {
    #[derive(Serialize)]
    struct Canonical<'a> {
        version: u32,
        zones: Vec<&'a SnapshotZone>,
        settings: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<Value>,
    }

    let mut zones: Vec<&SnapshotZone> = snapshot.zones.iter().collect();
    zones.sort_by(|a, b| a.origin.cmp(&b.origin));
    let canonical = Canonical {
        version: snapshot.version,
        zones,
        settings: canonical_value(&snapshot.settings),
        // User records contain maps (`permissions`, `zone_permissions`), so
        // they are canonicalized like the settings: their in-memory iteration
        // order must not leak into the hash.
        users: (!snapshot.users.is_empty()).then(|| {
            serde_json::to_value(&snapshot.users)
                .map(|value| canonical_value(&value))
                .unwrap_or(Value::Null)
        }),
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

/// Apply a snapshot to `control`: users, zones and live settings.
///
/// Ordering: the version and the settings JSON are checked first (nothing is
/// changed if either is invalid), then the user table is replaced (it is
/// validated atomically by
/// [`AuthService::replace_users`](crate::auth::AuthService::replace_users)),
/// then zones are imported (or replaced when their text or metadata changed)
/// and marked `cluster_managed`, and finally the settings are applied. Zones
/// that disappeared from the snapshot are deleted only when they carry that
/// mark, so locally created zones survive.
///
/// Users are applied only for version 2+ snapshots with a non-empty list
/// (an empty list would wipe every account of the node) and only when they
/// differ from the local table, so an unchanged snapshot causes no auth-file
/// churn. The same applies to the settings.
///
/// DNSSEC key files (snapshot v3) travel with their zone: a zone that is
/// imported or replaced gets the snapshot's key set (its old key directory
/// was removed with the zone), an unchanged zone only receives missing files.
pub fn apply_snapshot(control: &ServerControl, snapshot: &ClusterSnapshot) -> Result<SyncOutcome> {
    if snapshot.version > SNAPSHOT_VERSION {
        return Err(Error::Config(format!(
            "cluster snapshot version {} is newer than this node supports ({SNAPSHOT_VERSION})",
            snapshot.version
        )));
    }
    // Decode before changing anything: a payload from a newer/unknown
    // producer must not leave the node half-updated.
    let settings = decode_settings(&snapshot.settings)?;
    // Key files are validated the same way: a hostile file name or a corrupt
    // payload must be rejected before a zone is imported without its keys.
    for zone in &snapshot.zones {
        for key in &zone.keys {
            decode_key_file(&zone.origin, key)?;
        }
    }

    let mut users_replaced = 0usize;
    if snapshot.version >= 2 && !snapshot.users.is_empty() {
        let current = control.auth().export_users();
        if !same_users(&current, &snapshot.users) {
            users_replaced = control.auth().replace_users(snapshot.users.clone())?;
            info!(users = users_replaced, "cluster user table applied");
        }
    }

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
                // Unchanged zone: only fill in missing key files, never
                // overwrite a local key set with an older snapshot.
                if apply_key_files(store.dir(), &origin, &zone.keys, false)? > 0 {
                    changed = true;
                }
                continue;
            }
            store.delete(&origin)?;
        }
        store.import_with_meta(&origin, &zone.zone_text, desired)?;
        // The zone was just (re)created: its key directory was removed by
        // `delete` (or never existed), so the snapshot's keys are the ones
        // matching the transferred DNSSEC records.
        apply_key_files(store.dir(), &origin, &zone.keys, true)?;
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

    let settings_changed = control.apply_runtime_settings(&settings.into_update())?;
    if settings_changed {
        info!("cluster runtime settings applied");
    }

    Ok(SyncOutcome {
        imported,
        removed,
        settings_changed,
        users_replaced,
        unchanged: !changed,
    })
}

/// Whether two user tables are identical, compared through their JSON form
/// (`UserRecord` exposes no `PartialEq`). A serialization failure counts as
/// different so the caller applies (and thereby validates) the table.
fn same_users(a: &[UserRecord], b: &[UserRecord]) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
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

/// Largest DNSSEC key file accepted from a snapshot. Real key files are a few
/// hundred bytes; the cap keeps a hostile primary from filling the disk.
const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

/// Whether `name` is a plain file name that can be joined to a key directory
/// without escaping it.
fn valid_key_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

/// Read the DNSSEC key files of `origin` for a snapshot.
fn read_key_files(zone_dir: &Path, origin: &Name) -> Result<Vec<SnapshotKeyFile>> {
    let dir = crate::dnssec::key_dir(zone_dir, origin);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !valid_key_file_name(&name) {
            warn!(path = %entry.path().display(), "skipping unexpected DNSSEC key file");
            continue;
        }
        let bytes = std::fs::read(entry.path())?;
        if bytes.len() > MAX_KEY_FILE_BYTES {
            warn!(path = %entry.path().display(), "skipping oversized DNSSEC key file");
            continue;
        }
        files.push(SnapshotKeyFile {
            name,
            data: BASE64.encode(bytes),
        });
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

/// Decode and validate one key file from a snapshot: a plain name that stays
/// inside the key directory, valid base64 and a bounded size.
fn decode_key_file(origin: &str, key: &SnapshotKeyFile) -> Result<Vec<u8>> {
    if !valid_key_file_name(&key.name) {
        return Err(Error::zone(format!(
            "invalid DNSSEC key file name {:?} for zone {origin}",
            key.name
        )));
    }
    let bytes = BASE64.decode(&key.data).map_err(|error| {
        Error::zone(format!(
            "invalid DNSSEC key data for zone {origin} file {:?}: {error}",
            key.name
        ))
    })?;
    if bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(Error::zone(format!(
            "DNSSEC key file {:?} of zone {origin} is too large",
            key.name
        )));
    }
    Ok(bytes)
}

/// Write a snapshot's DNSSEC key files into the local key directory.
///
/// `replace` is set when the zone was just imported or replaced: the keys then
/// match the transferred DNSSEC records and are written over whatever was
/// there. Otherwise (unchanged zone) only missing files are written, so a
/// local key set is never clobbered by an older snapshot.
fn apply_key_files(
    zone_dir: &Path,
    origin: &Name,
    keys: &[SnapshotKeyFile],
    replace: bool,
) -> Result<usize> {
    if keys.is_empty() {
        return Ok(0);
    }
    let dir = crate::dnssec::key_dir(zone_dir, origin);
    let mut written = 0;
    for key in keys {
        let path = dir.join(&key.name);
        if !replace && path.exists() {
            continue;
        }
        let bytes = decode_key_file(&origin.to_ascii(), key)?;
        crate::dnssec::write_secret(&path, &bytes)?;
        written += 1;
    }
    Ok(written)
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

fn primary_base(url: Option<&str>) -> ClusterResult<&str> {
    let url = url.ok_or_else(|| {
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
/// The primary URL comes from the live cluster state (a step-down or an
/// `updatePrimary` changes it without a restart); `cfg` supplies the shared
/// cluster token. `last_hash` is the hash of the snapshot already applied
/// (kept by the caller across calls); it is sent as `If-None-Match`, so an
/// unchanged primary answers `304 Not Modified` without transferring
/// anything. Returns the outcome and the current configuration hash.
pub async fn sync_once(
    control: &ServerControl,
    cfg: &ClusterConfig,
    last_hash: Option<&str>,
) -> ClusterResult<(SyncOutcome, Option<String>)> {
    let primary_url = control.cluster_primary_url();
    let base = primary_base(primary_url.as_deref())?;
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
    let blocklist_before = control.blocklist().config();
    let outcome = apply_snapshot(control, &snapshot)?;
    // New block-list sources only take effect on a reload; do it here (the
    // periodic refresh may not be running if the list was enabled by the
    // snapshot). A failure keeps the previously loaded rules.
    if control.blocklist().enabled() && *control.blocklist().config() != *blocklist_before {
        match control.reload_blocklist().await {
            Ok(stats) => info!(
                rules = stats.blocked_rules,
                errors = stats.errors.len(),
                "block list reloaded after a cluster settings change"
            ),
            Err(error) => {
                warn!(%error, "cannot reload the block list after a cluster settings change");
            }
        }
    }
    Ok((outcome, Some(state.config_hash)))
}

/// One heartbeat: `GET /api/cluster/state`, body discarded. A failure only
/// means the primary is unreachable right now.
async fn send_heartbeat(client: &reqwest::Client, control: &ServerControl) -> ClusterResult<()> {
    let primary_url = control.cluster_primary_url();
    let base = primary_base(primary_url.as_deref())?;
    let url = state_url(base);
    let response = authed(client, &url, &control.config().cluster)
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

/// Errors from a cluster role transition (`promote`, `stepDown`,
/// `updatePrimary`).
#[derive(Debug, thiserror::Error)]
pub enum ClusterActionError {
    /// The node is not in a state where the transition makes sense, or the
    /// final sync before a promotion failed and `force` was not set.
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Core(#[from] Error),
}

type ActionResult<T> = std::result::Result<T, ClusterActionError>;

/// How long zone changes are coalesced before one cluster notify is pushed.
const CLUSTER_PUSH_DEBOUNCE: Duration = Duration::from_secs(2);

/// HTTP client for short control calls between cluster peers.
fn peer_client() -> ClusterResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(ClusterError::Client)
}

/// POST a JSON body to a peer's API, authenticating with the shared cluster
/// token when one is configured.
async fn post_peer(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> ClusterResult<()> {
    let url = format!("{}{path}", base.trim_end_matches('/'));
    // reqwest is built without its `json` feature: encode by hand.
    let payload = serde_json::to_vec(&body).unwrap_or_default();
    let mut request = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload);
    if let Some(token) = token.map(str::trim).filter(|token| !token.is_empty()) {
        request = request.bearer_auth(token);
    }
    let response = request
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
    Ok(())
}

impl ServerControl {
    /// Cluster supervisor, spawned once at startup whenever clustering is
    /// enabled: runs the secondary sync and heartbeat loop while this node is
    /// a secondary, idles while it is a primary, and runs the primary-side
    /// push task throughout, following runtime role changes (promotion,
    /// step-down) until shutdown.
    pub async fn run_cluster_sync(self: Arc<Self>) {
        if !self.config().cluster.enabled {
            return;
        }
        let push = {
            let control = Arc::clone(&self);
            tokio::spawn(async move { control.run_cluster_push().await })
        };
        self.run_cluster_supervisor().await;
        push.abort();
    }

    async fn run_cluster_supervisor(&self) {
        let wake = self.cluster_wake();
        loop {
            if self.is_shutting_down() {
                return;
            }
            match self.cluster_role() {
                ClusterRole::Primary => {
                    tokio::select! {
                        _ = self.shutdown().cancelled() => return,
                        // A role change or a peer request: re-evaluate.
                        _ = wake.notified() => {}
                    }
                }
                ClusterRole::Secondary => self.run_secondary_sync().await,
            }
        }
    }

    /// The secondary half of the supervisor: poll the primary for
    /// configuration and send heartbeats, until the role changes or the node
    /// shuts down.
    ///
    /// Polling starts immediately, then repeats every `poll_interval_secs`
    /// (60 s after an error). `trigger_cluster_sync` wakes it early.
    /// Heartbeats run every `heartbeat_interval_secs`.
    async fn run_secondary_sync(&self) {
        let cfg = self.config().cluster.clone();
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
        let mut last_primary = self.cluster_primary_url();
        let mut next_poll = Instant::now();
        let mut next_heartbeat = Instant::now() + heartbeat_interval;
        info!(
            primary = self.cluster_primary_url().unwrap_or_default(),
            "cluster sync started (secondary)"
        );

        loop {
            tokio::select! {
                _ = self.shutdown().cancelled() => return,
                _ = tokio::time::sleep_until(next_poll) => {
                    if self.cluster_role() != ClusterRole::Secondary {
                        return;
                    }
                    let primary = self.cluster_primary_url();
                    if primary.is_none() {
                        warn!(
                            "cluster is enabled as secondary but cluster.primary_url is missing; \
                             waiting for updatePrimary"
                        );
                        next_poll = Instant::now() + Duration::from_secs(60);
                        continue;
                    }
                    // A different primary invalidates the cached snapshot hash.
                    if primary != last_primary {
                        last_hash = None;
                        last_primary = primary;
                    }
                    let retry = match sync_once(self, &cfg, last_hash.as_deref()).await {
                        Ok((outcome, hash)) => {
                            if hash.is_some() {
                                last_hash = hash;
                            }
                            self.record_cluster_sync(None);
                            if !outcome.unchanged
                                || outcome.settings_changed
                                || outcome.users_replaced > 0
                            {
                                info!(
                                    imported = outcome.imported,
                                    removed = outcome.removed,
                                    settings_changed = outcome.settings_changed,
                                    users_replaced = outcome.users_replaced,
                                    "cluster configuration applied"
                                );
                            }
                            false
                        }
                        Err(error) => {
                            self.record_cluster_sync(Some(&error.to_string()));
                            warn!(%error, "cluster configuration sync failed; retrying in 60s");
                            true
                        }
                    };
                    next_poll = Instant::now()
                        + if retry { Duration::from_secs(60) } else { poll_interval };
                }
                _ = tokio::time::sleep_until(next_heartbeat) => {
                    if self.cluster_role() != ClusterRole::Secondary {
                        return;
                    }
                    if let Err(error) = send_heartbeat(&client, self).await {
                        warn!(%error, "cluster heartbeat failed");
                    }
                    next_heartbeat = Instant::now() + heartbeat_interval;
                }
                _ = wake.notified() => {
                    // A notify from the primary (or an operator) means
                    // "check now"; the permit survives a busy sync.
                    if self.cluster_role() != ClusterRole::Secondary {
                        return;
                    }
                    next_poll = Instant::now();
                }
            }
        }
    }

    /// Primary-side push task: coalesce zone changes and notify the
    /// configured secondaries (`cluster.secondary_urls`) so they sync
    /// immediately instead of waiting for the poll interval.
    ///
    /// Runs until shutdown. Bursts are coalesced for
    /// [`CLUSTER_PUSH_DEBOUNCE`]: any number of changes within that window
    /// results in exactly one round of notify requests. Failures are logged
    /// and never retried here (the next change or poll covers them).
    async fn run_cluster_push(self: Arc<Self>) {
        let cfg = self.config().cluster.clone();
        if !cfg.enabled || cfg.secondary_urls.is_empty() {
            return;
        }
        let client = match peer_client() {
            Ok(client) => client,
            Err(error) => {
                warn!(%error, "cannot start the cluster push");
                return;
            }
        };
        let wake = self.cluster_push_wake();
        // 0, not the current generation: changes made before this task starts
        // must still be pushed.
        let mut last_pushed = 0u64;
        loop {
            tokio::select! {
                _ = self.shutdown().cancelled() => return,
                _ = wake.notified() => {}
            }
            // Coalesce the burst: everything queued in this window is one push.
            tokio::select! {
                _ = self.shutdown().cancelled() => return,
                _ = tokio::time::sleep(CLUSTER_PUSH_DEBOUNCE) => {}
            }
            let generation = self.cluster_push_generation();
            if generation == last_pushed {
                continue;
            }
            last_pushed = generation;
            // A role change may have happened during the debounce window.
            if self.cluster_role() != ClusterRole::Primary {
                continue;
            }
            for base in &cfg.secondary_urls {
                match post_peer(
                    &client,
                    base,
                    "/api/cluster/notify",
                    cfg.api_token.as_deref(),
                    serde_json::json!({}),
                )
                .await
                {
                    Ok(()) => debug!(secondary = %base, "cluster notify pushed"),
                    Err(error) => {
                        warn!(%error, secondary = %base, "cluster notify push failed")
                    }
                }
            }
        }
    }

    /// Promote this secondary to primary (the reverse of
    /// [`step_down`](Self::step_down)).
    ///
    /// Unless `force`, a final [`sync_once`] pulls any pending configuration;
    /// its failure aborts the promotion with [`ClusterActionError::Conflict`].
    /// The new state is persisted and the supervisor woken. In catalog mode
    /// the catalog zone and its members are converted to primary zones so the
    /// provider reconciler can publish them; if that fails the previous state
    /// is restored and the error returned. Finally the former primary is told
    /// to step down (best effort: an unreachable peer never fails the
    /// promotion).
    pub async fn promote_to_primary(&self, force: bool) -> ActionResult<ClusterState> {
        let current = self.cluster_state();
        if current.role != ClusterRole::Secondary {
            return Err(ClusterActionError::Conflict(
                "this node is not a cluster secondary".into(),
            ));
        }
        if !force {
            sync_once(self, &self.config().cluster, None)
                .await
                .map_err(|error| {
                    ClusterActionError::Conflict(format!("final sync failed: {error}"))
                })?;
        }
        let next = current.transition(ClusterRole::Primary, None);
        self.set_cluster_state(next.clone())?;
        if let Err(error) = self.convert_catalog_to_primary() {
            warn!(%error, "catalog conversion failed; rolling the promotion back");
            let _ = self.set_cluster_state(current.clone());
            return Err(ClusterActionError::Core(error));
        }
        if let Some(former) = current.primary_url {
            self.announce_promotion(&former).await;
        }
        info!(
            generation = next.generation,
            "cluster node promoted to primary"
        );
        Ok(next)
    }

    /// Tell the former primary to step down and point at this node. Logged,
    /// never propagated: the promotion stands even when the peer is gone.
    async fn announce_promotion(&self, former_primary: &str) {
        let Some(self_url) = self.config().cluster.self_url.clone() else {
            warn!(
                primary = former_primary,
                "cluster.self_url is not configured; cannot ask the former primary to step down"
            );
            return;
        };
        let client = match peer_client() {
            Ok(client) => client,
            Err(error) => {
                warn!(%error, "cannot announce the promotion");
                return;
            }
        };
        let body = serde_json::json!({ "primary_url": self_url });
        match post_peer(
            &client,
            former_primary,
            "/api/cluster/stepDown",
            self.config().cluster.api_token.as_deref(),
            body,
        )
        .await
        {
            Ok(()) => info!(
                primary = former_primary,
                "former primary asked to step down"
            ),
            Err(error) => warn!(
                %error,
                primary = former_primary,
                "cannot reach the former primary to step it down"
            ),
        }
    }

    /// Catalog-mode promotion: the local catalog zone and its members become
    /// primary zones so the provider reconciler publishes them. Member zones
    /// keep their `catalog_zone` metadata: the catalog still owns them.
    fn convert_catalog_to_primary(&self) -> Result<()> {
        let cfg = &self.config().cluster;
        if cfg.zone_sync != ClusterZoneSync::Catalog {
            return Ok(());
        }
        let Some(catalog) = cfg.catalog_zone_name() else {
            return Ok(());
        };
        let catalog = catalog.canonical();
        let zones = self.zones();
        if zones.find_zone(&catalog).is_some() {
            zones.update_meta(&catalog, |meta| {
                meta.kind = ZoneKind::Primary;
                meta.is_catalog = true;
                meta.notify = true;
            })?;
        }
        let catalog_text = catalog.to_ascii();
        for info in zones.list() {
            let Some(zone) = zones.find_zone(&info.name) else {
                continue;
            };
            if zone.meta().catalog_zone.as_deref() != Some(catalog_text.as_str()) {
                continue;
            }
            zones.update_meta(&info.name, |meta| {
                meta.kind = ZoneKind::Primary;
                meta.notify = true;
            })?;
        }
        Ok(())
    }

    /// Demote this primary to secondary, pointing at `primary_url`.
    ///
    /// Every URL in `cluster.secondary_urls` is told the new primary (best
    /// effort: unreachable peers are logged, not returned).
    pub async fn step_down(&self, primary_url: String) -> ActionResult<ClusterState> {
        let current = self.cluster_state();
        if current.role != ClusterRole::Primary {
            return Err(ClusterActionError::Conflict(
                "this node is not a cluster primary".into(),
            ));
        }
        let next = current.transition(ClusterRole::Secondary, Some(primary_url.clone()));
        self.set_cluster_state(next.clone())?;
        match peer_client() {
            Ok(client) => {
                for base in &self.config().cluster.secondary_urls {
                    let body = serde_json::json!({ "primary_url": primary_url });
                    match post_peer(
                        &client,
                        base,
                        "/api/cluster/updatePrimary",
                        self.config().cluster.api_token.as_deref(),
                        body,
                    )
                    .await
                    {
                        Ok(()) => info!(secondary = %base, "secondary told about the new primary"),
                        Err(error) => warn!(
                            %error,
                            secondary = %base,
                            "cannot reach a secondary to announce the new primary"
                        ),
                    }
                }
            }
            Err(error) => warn!(%error, "cannot announce the step-down to the secondaries"),
        }
        info!(primary = %primary_url, "cluster node stepped down to secondary");
        Ok(next)
    }

    /// Point this secondary at another primary URL (a step-down announcement
    /// or an operator call) and wake the sync loop.
    pub fn update_primary(&self, primary_url: String) -> ActionResult<ClusterState> {
        let current = self.cluster_state();
        if current.role != ClusterRole::Secondary {
            return Err(ClusterActionError::Conflict(
                "updatePrimary is only meaningful on a secondary node".into(),
            ));
        }
        if current.primary_url.as_deref() == Some(primary_url.as_str()) {
            // Nothing to persist, but the caller meant "sync now".
            self.trigger_cluster_sync();
            return Ok(current);
        }
        let next = current.transition(ClusterRole::Secondary, Some(primary_url.clone()));
        self.set_cluster_state(next.clone())?;
        info!(primary = %primary_url, "cluster primary URL updated");
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::AuthService,
        config::{ClusterZoneSync, Config, RecursionMode},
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
                    keys: Vec::new(),
                },
                SnapshotZone {
                    origin: "a.example.".into(),
                    zone_text: "$ORIGIN a.example.\n".into(),
                    meta: None,
                    keys: Vec::new(),
                },
            ],
            settings: serde_json::json!({
                "cache": { "enabled": true, "max_entries": 1000 },
                "zones": { "allow_axfr_from": [] },
            }),
            users: Vec::new(),
        }
    }

    fn users_json(users: &[UserRecord]) -> serde_json::Value {
        serde_json::to_value(users).unwrap()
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
    fn cluster_snapshot_roundtrip_includes_users_and_hash_covers_them() {
        let dir = tempfile::tempdir().unwrap();
        let control = test_control(&dir);
        let mut snapshot = sample_snapshot();
        snapshot.users = control.auth().export_users();
        assert!(!snapshot.users.is_empty(), "the auth file has an admin");

        // JSON roundtrip keeps the users (and therefore the hash).
        let json = serde_json::to_string(&snapshot).unwrap();
        let decoded: ClusterSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.users.len(), snapshot.users.len());
        assert_eq!(snapshot_hash(&decoded), snapshot_hash(&snapshot));

        // Users are covered by the hash.
        let mut changed = snapshot.clone();
        changed.users[0].display_name = Some("changed".into());
        assert_ne!(snapshot_hash(&snapshot), snapshot_hash(&changed));

        // An empty user list contributes nothing, so a v1 snapshot (which
        // has no users) hashes as it did before v2.
        let mut empty = snapshot.clone();
        empty.users.clear();
        assert_eq!(snapshot_hash(&empty), snapshot_hash(&sample_snapshot()));
    }

    #[test]
    fn cluster_apply_snapshot_v2_replaces_users() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let before = users_json(&secondary.auth().export_users());

        // A distinguishable user table on the primary.
        let mut users = primary.auth().export_users();
        users[0].username = "cluster-admin".into();
        users[0].display_name = Some("Synced Admin".into());
        primary.auth().replace_users(users).unwrap();

        let snapshot = build_snapshot(&primary).unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.users.len(), 1);
        assert_eq!(snapshot.users[0].username, "cluster-admin");

        let outcome = apply_snapshot(&secondary, &snapshot).unwrap();
        assert_eq!(outcome.users_replaced, 1);
        let after = secondary.auth().export_users();
        assert_eq!(after[0].username, "cluster-admin");
        assert_eq!(after[0].display_name.as_deref(), Some("Synced Admin"));
        assert_ne!(users_json(&after), before);

        // The same table again is not rewritten.
        let outcome = apply_snapshot(&secondary, &snapshot).unwrap();
        assert_eq!(outcome.users_replaced, 0);
    }

    #[test]
    fn cluster_apply_snapshot_v1_leaves_users_untouched() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let before = users_json(&secondary.auth().export_users());

        // Simulate a v1 primary: version 1 and no users field at all.
        let mut value = serde_json::to_value(build_snapshot(&primary).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("users");
        value["version"] = serde_json::json!(1);
        let snapshot: ClusterSnapshot = serde_json::from_value(value).unwrap();
        assert!(snapshot.users.is_empty());

        let outcome = apply_snapshot(&secondary, &snapshot).unwrap();
        assert_eq!(outcome.users_replaced, 0);
        assert_eq!(users_json(&secondary.auth().export_users()), before);

        // A v2 snapshot with an empty list is refused the same way: it would
        // wipe every account.
        let mut empty = snapshot.clone();
        empty.version = SNAPSHOT_VERSION;
        let outcome = apply_snapshot(&secondary, &empty).unwrap();
        assert_eq!(outcome.users_replaced, 0);
        assert_eq!(users_json(&secondary.auth().export_users()), before);
    }

    #[test]
    fn cluster_apply_snapshot_rejects_users_without_administrator() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let before = users_json(&secondary.auth().export_users());

        let mut snapshot = build_snapshot(&primary).unwrap();
        assert!(!snapshot.users.is_empty());
        // Disable every account: no enabled administrator is left.
        for user in &mut snapshot.users {
            user.disabled = true;
        }
        let error = apply_snapshot(&secondary, &snapshot).unwrap_err();
        assert!(
            error.to_string().contains("administrator"),
            "unexpected error: {error}"
        );
        assert_eq!(users_json(&secondary.auth().export_users()), before);
    }

    #[test]
    fn cluster_apply_snapshot_rejects_a_newer_version() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);

        let mut snapshot = build_snapshot(&primary).unwrap();
        snapshot.version = SNAPSHOT_VERSION + 1;
        let error = apply_snapshot(&secondary, &snapshot).unwrap_err();
        assert!(
            error.to_string().contains("version"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn cluster_apply_snapshot_applies_runtime_settings() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        assert_eq!(secondary.runtime().recursion().mode, RecursionMode::Deny);

        let mut recursion = primary.runtime().recursion().clone();
        recursion.mode = RecursionMode::Allow;
        primary
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                recursion: Some(recursion),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();

        let outcome = apply_snapshot(&secondary, &build_snapshot(&primary).unwrap()).unwrap();
        assert!(outcome.settings_changed);
        assert_eq!(secondary.runtime().recursion().mode, RecursionMode::Allow);
        assert!(secondary.recursion_allowed("203.0.113.9".parse().unwrap()));
        assert_eq!(
            secondary.effective_config().recursion.mode,
            RecursionMode::Allow
        );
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

    #[test]
    fn cluster_state_roundtrip_and_writes_only_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cluster-state.json");
        let state = ClusterState::from_config(&ClusterConfig::default());
        assert_eq!(state.role, ClusterRole::Primary);
        assert_eq!(state.generation, 0);

        // The first save creates the file; saving the same state again does
        // not touch it.
        assert!(state.save(&path).unwrap());
        assert!(!state.save(&path).unwrap());
        assert_eq!(ClusterState::load(&path).unwrap(), Some(state.clone()));

        // A transition bumps the generation and is persisted.
        let next = state.transition(ClusterRole::Secondary, Some("http://127.0.0.1:5380".into()));
        assert_eq!(next.generation, state.generation + 1);
        assert!(next.updated_unix > 0);
        assert!(next.save(&path).unwrap());
        let loaded = ClusterState::load(&path).unwrap().unwrap();
        assert_eq!(loaded.role, ClusterRole::Secondary);
        assert_eq!(loaded.primary_url.as_deref(), Some("http://127.0.0.1:5380"));

        // A missing file is not an error; a corrupt one is.
        assert_eq!(
            ClusterState::load(&dir.path().join("missing.json")).unwrap(),
            None
        );
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(ClusterState::load(&path).is_err());
    }

    #[test]
    fn cluster_state_file_overrides_the_configured_role() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = ClusterConfig {
            enabled: true,
            role: ClusterRole::Primary,
            state_file: Some(dir.path().join("cluster-state.json")),
            ..ClusterConfig::default()
        };
        let persisted = ClusterState::from_config(&cluster)
            .transition(ClusterRole::Secondary, Some("http://127.0.0.1:5380".into()));
        persisted.save(&ClusterState::path(&cluster)).unwrap();

        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        config.cluster = cluster;
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        let control = ServerControl::new(config, auth).unwrap();

        // The file wins over the configured primary role.
        assert_eq!(control.cluster_role(), ClusterRole::Secondary);
        assert_eq!(
            control.cluster_primary_url().as_deref(),
            Some("http://127.0.0.1:5380")
        );
        assert_eq!(
            control.effective_config().cluster.role,
            ClusterRole::Secondary
        );

        // A runtime transition is published and persisted.
        let next = control
            .cluster_state()
            .transition(ClusterRole::Primary, None);
        assert!(control.set_cluster_state(next.clone()).unwrap());
        assert!(!control.set_cluster_state(next.clone()).unwrap());
        assert_eq!(control.cluster_role(), ClusterRole::Primary);
        assert_eq!(
            ClusterState::load(&ClusterState::path(&control.config().cluster)).unwrap(),
            Some(next)
        );
    }

    fn catalog_control(dir: &tempfile::TempDir, catalog: &Name) -> Arc<ServerControl> {
        let cluster = ClusterConfig {
            enabled: true,
            role: ClusterRole::Secondary,
            // Nothing listens there: the forced promotion must not need it.
            primary_url: Some("http://127.0.0.1:1".into()),
            state_file: Some(dir.path().join("cluster-state.json")),
            zone_sync: ClusterZoneSync::Catalog,
            catalog_zone: Some(catalog.to_ascii()),
            primary_dns: Some("127.0.0.1:53".parse().unwrap()),
            ..ClusterConfig::default()
        };
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        config.cluster = cluster;
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        ServerControl::new(config, auth).unwrap()
    }

    #[tokio::test]
    async fn cluster_promote_converts_catalog_and_member_zones_to_primary() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = Name::from_ascii("cluster-catalog.example.").unwrap();
        let member = Name::from_ascii("example.com.").unwrap();
        let control = catalog_control(&dir, &catalog);

        let secondary = ZoneKind::Secondary {
            primaries: vec!["127.0.0.1:53".parse().unwrap()],
            tsig_key: None,
        };
        control
            .zones()
            .create_with_options(
                &catalog,
                ZoneCreateOptions {
                    kind: secondary.clone(),
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        control
            .zones()
            .update_meta(&catalog, |meta| {
                meta.is_catalog = true;
                meta.notify = false;
            })
            .unwrap();
        control
            .zones()
            .create_with_options(
                &member,
                ZoneCreateOptions {
                    kind: secondary,
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        control
            .zones()
            .update_meta(&member, |meta| {
                meta.catalog_zone = Some(catalog.to_ascii());
                meta.cluster_managed = true;
                meta.notify = false;
            })
            .unwrap();

        // `force`: skip the final sync, no primary is reachable.
        let state = control.promote_to_primary(true).await.unwrap();
        assert_eq!(state.role, ClusterRole::Primary);
        assert_eq!(control.cluster_role(), ClusterRole::Primary);
        assert!(
            control
                .zones()
                .find_zone(&catalog)
                .unwrap()
                .kind()
                .is_primary()
        );
        let member_zone = control.zones().find_zone(&member).unwrap();
        assert!(member_zone.kind().is_primary());
        assert_eq!(
            member_zone.meta().catalog_zone.as_deref(),
            Some(catalog.to_ascii().as_str()),
            "the catalog keeps owning its members"
        );
    }

    #[tokio::test]
    async fn cluster_promote_without_force_fails_when_the_primary_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = Name::from_ascii("cluster-catalog.example.").unwrap();
        let control = catalog_control(&dir, &catalog);

        let error = control.promote_to_primary(false).await.unwrap_err();
        assert!(
            matches!(error, ClusterActionError::Conflict(_)),
            "unexpected error: {error}"
        );
        // Nothing changed.
        assert_eq!(control.cluster_role(), ClusterRole::Secondary);

        // With force it goes through.
        let state = control.promote_to_primary(true).await.unwrap();
        assert_eq!(state.role, ClusterRole::Primary);
    }

    #[test]
    fn cluster_snapshot_v3_carries_dnssec_keys() {
        use crate::dnssec::{DnssecAlgorithm, key_dir, load_keys};

        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let origin = Name::from_ascii("signed.example.").unwrap();
        primary.zones().create(&origin).unwrap();
        primary
            .zones()
            .sign_zone(&origin, DnssecAlgorithm::Ed25519)
            .unwrap();
        let source_dir = key_dir(primary.zones().dir(), &origin);
        let mut source_files: Vec<String> = std::fs::read_dir(&source_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        source_files.sort();
        assert!(source_files.iter().any(|name| name == "meta.json"));
        assert!(source_files.len() >= 3, "meta plus a KSK and a ZSK");

        let snapshot = build_snapshot(&primary).unwrap();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.origin == "signed.example.")
            .unwrap();
        let names: Vec<&str> = zone.keys.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(
            names,
            source_files.iter().map(String::as_str).collect::<Vec<_>>()
        );

        // The keys survive a JSON roundtrip and are covered by the hash.
        let json = serde_json::to_string(&snapshot).unwrap();
        let decoded: ClusterSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snapshot_hash(&decoded), snapshot_hash(&snapshot));
        let mut changed = snapshot.clone();
        changed.zones[0].keys[0].data.push('A');
        assert_ne!(snapshot_hash(&changed), snapshot_hash(&snapshot));

        // A secondary applies the snapshot: the key directory is recreated
        // and the keys load.
        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let outcome = apply_snapshot(&secondary, &decoded).unwrap();
        assert_eq!(outcome.imported, 1);
        let local_dir = key_dir(secondary.zones().dir(), &origin);
        for name in &source_files {
            assert!(local_dir.join(name).exists(), "missing key file {name}");
        }
        let keys = load_keys(&local_dir, &origin).unwrap();
        assert!(keys.is_some(), "the transferred key set must load");
    }

    #[test]
    fn cluster_v2_snapshot_still_applies_without_keys() {
        use crate::dnssec::{DnssecAlgorithm, key_dir};

        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let origin = Name::from_ascii("signed.example.").unwrap();
        primary.zones().create(&origin).unwrap();
        primary
            .zones()
            .sign_zone(&origin, DnssecAlgorithm::Ed25519)
            .unwrap();

        // Downgrade the produced snapshot to v2: no keys field.
        let mut value = serde_json::to_value(build_snapshot(&primary).unwrap()).unwrap();
        value["version"] = serde_json::json!(2);
        for zone in value["zones"].as_array_mut().unwrap() {
            zone.as_object_mut().unwrap().remove("keys");
        }
        let v2: ClusterSnapshot = serde_json::from_value(value).unwrap();
        assert!(v2.zones.iter().all(|zone| zone.keys.is_empty()));

        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let outcome = apply_snapshot(&secondary, &v2).unwrap();
        assert_eq!(outcome.imported, 1);
        assert!(
            !key_dir(secondary.zones().dir(), &origin).exists(),
            "a v2 snapshot must not create key files"
        );
    }

    #[test]
    fn cluster_snapshot_rejects_hostile_key_file_names() {
        let primary_dir = tempfile::tempdir().unwrap();
        let primary = test_control(&primary_dir);
        let origin = Name::from_ascii("example.com.").unwrap();
        primary.zones().create(&origin).unwrap();

        let mut snapshot = build_snapshot(&primary).unwrap();
        snapshot.zones[0].keys.push(SnapshotKeyFile {
            name: "../escaped.pem".into(),
            data: BASE64.encode(b"secret"),
        });

        let secondary_dir = tempfile::tempdir().unwrap();
        let secondary = test_control(&secondary_dir);
        let error = apply_snapshot(&secondary, &snapshot).unwrap_err();
        assert!(
            error.to_string().contains("key file name"),
            "unexpected error: {error}"
        );
        // Nothing was imported and nothing escaped the zones directory.
        assert!(secondary.zones().find_zone(&origin).is_none());
        assert!(!secondary.zones().dir().join("escaped.pem").exists());
        assert!(
            !secondary
                .zones()
                .dir()
                .parent()
                .unwrap()
                .join("escaped.pem")
                .exists()
        );
    }
}
