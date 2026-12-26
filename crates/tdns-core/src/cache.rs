//! Concurrent DNS response cache with per-entry TTL aging.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use base64::Engine;
use tokio::time::Instant;

use hickory_proto::rr::rdata::opt::ClientSubnet;
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use tdns_proto::{
    dns::{DNSClass, Message, Name, RData, RecordType, ResponseCode},
    message::{RequestView, age_message},
    name::NameExt,
    wire,
};

use crate::{
    config::CacheConfig,
    dnssec_validate::SecurityStatus,
    error::{Error, Result},
};

/// Schema version of the persisted cache snapshot.
const CACHE_SNAPSHOT_SCHEMA: u32 = 1;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn security_label(status: SecurityStatus) -> &'static str {
    match status {
        SecurityStatus::Secure => "secure",
        SecurityStatus::Insecure => "insecure",
        SecurityStatus::Bogus => "bogus",
    }
}

fn parse_security(value: &str) -> Option<SecurityStatus> {
    match value {
        "secure" => Some(SecurityStatus::Secure),
        "insecure" => Some(SecurityStatus::Insecure),
        "bogus" => Some(SecurityStatus::Bogus),
        _ => None,
    }
}

/// Wall-clock unix second for a monotonic instant, relative to `now`.
fn instant_to_unix(now_unix: u64, now: Instant, at: Instant) -> u64 {
    if at >= now {
        now_unix.saturating_add(at.duration_since(now).as_secs())
    } else {
        now_unix.saturating_sub(now.duration_since(at).as_secs())
    }
}

/// Monotonic instant for a persisted wall-clock unix second.
fn unix_to_instant(now_unix: u64, now: Instant, at_unix: u64) -> Instant {
    if at_unix >= now_unix {
        now + Duration::from_secs(at_unix - now_unix)
    } else {
        now.checked_sub(Duration::from_secs(now_unix - at_unix))
            .unwrap_or(now)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedEcs {
    address: String,
    source_prefix: u8,
    scope_prefix: u8,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedEntry {
    name: String,
    qtype: u16,
    qclass: u16,
    #[serde(default)]
    dnssec_ok: bool,
    #[serde(default)]
    checking_disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ecs: Option<PersistedEcs>,
    /// `secure`, `insecure` or `bogus`.
    #[serde(default = "default_security_label")]
    security: String,
    /// Base64 of the cached response in DNS wire format.
    message: String,
    inserted_unix: u64,
    expires_unix: u64,
    stale_until_unix: u64,
    original_ttl_secs: u64,
}

fn default_security_label() -> String {
    "insecure".to_owned()
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheSnapshot {
    schema: u32,
    #[serde(default)]
    saved_unix: u64,
    #[serde(default)]
    hits: u64,
    #[serde(default)]
    misses: u64,
    #[serde(default)]
    inserts: u64,
    #[serde(default)]
    entries: Vec<PersistedEntry>,
}

/// Cache key: one entry per question plus the DNSSEC-relevant request flags
/// and the EDNS Client Subnet derived for the querying peer (RFC 7871: a
/// response scoped to one subnet must not be served to another).
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: DNSClass,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub ecs: Option<ClientSubnet>,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    message: Message,
    /// DNSSEC security state of the stored response (drives the AD bit).
    security: SecurityStatus,
    inserted: Instant,
    expires: Instant,
    /// End of the serve-stale window; equal to `expires` when disabled.
    stale_until: Instant,
    /// TTL the entry was stored with, before any aging. Used to decide
    /// whether an entry is worth prefetching.
    original_ttl_secs: u64,
}

/// A cached response returned by [`DnsCache::get_stale`], possibly expired.
#[derive(Debug, Clone)]
pub struct StaleHit {
    /// The cached response with record TTLs aged by the elapsed time.
    pub message: Message,
    /// DNSSEC security state stored with the response.
    pub security: SecurityStatus,
    /// `true` when the entry is past its TTL but still inside the
    /// serve-stale window.
    pub is_stale: bool,
    /// Seconds until `expires`; negative once the entry is stale.
    pub remaining_secs: i64,
    /// TTL the entry was stored with.
    pub original_ttl_secs: u64,
}

/// Summary of one cached response for the cache browser API.
#[derive(Debug, Clone, Serialize)]
pub struct CacheEntryInfo {
    pub name: String,
    pub qtype: String,
    pub qclass: String,
    /// Seconds until the entry expires; negative once stale.
    pub ttl_secs: i64,
    pub stale: bool,
    pub dnssec_ok: bool,
    /// `secure`, `insecure` or `bogus`.
    pub security: String,
    /// The cached answer and authority records in presentation format.
    pub records: Vec<String>,
}

/// Whether `name` equals `domain` or is a subdomain below it. Both must be
/// lowercase without a trailing dot.
fn name_matches_domain(name: &str, domain: &str) -> bool {
    name == domain || name.ends_with(&format!(".{domain}"))
}

/// Cache counters exposed to the dashboard and Prometheus.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub entries: u64,
}

/// Thread-safe DNS response cache.
#[derive(Debug)]
pub struct DnsCache {
    inner: Cache<CacheKey, Arc<CacheEntry>>,
    /// Behaviour settings, hot-swappable through [`DnsCache::reconfigure`].
    /// The moka capacity is fixed at construction, so `max_entries` and
    /// `max_bytes` never change after [`DnsCache::new`].
    config: ArcSwap<CacheConfig>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
}

impl DnsCache {
    pub fn new(config: CacheConfig) -> Self {
        let inner = Cache::builder()
            .max_capacity(config.max_bytes.max(1))
            .weigher(weigh)
            .build();
        Self {
            inner,
            config: ArcSwap::from_pointee(config),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
        }
    }

    /// Replace the behaviour settings of a running cache.
    ///
    /// `max_entries` and `max_bytes` are startup-only (moka cannot resize a
    /// built cache), so they are kept from construction; every other field
    /// (enabled, TTL bounds, serve-stale, prefetch) applies to the next
    /// lookup/insert. Entries already stored keep the expiry they were
    /// inserted with. Persistence settings are also startup-only: the
    /// periodic snapshot task is wired from the startup configuration.
    pub fn reconfigure(&self, config: CacheConfig) {
        let current = self.config.load();
        let mut next = config;
        next.max_entries = current.max_entries;
        next.max_bytes = current.max_bytes;
        next.persist = current.persist;
        next.persist_file = current.persist_file.clone();
        self.config.store(Arc::new(next));
    }

    /// The behaviour settings currently in force.
    pub fn config(&self) -> Arc<CacheConfig> {
        self.config.load_full()
    }

    pub fn key_for(request: &RequestView<'_>) -> CacheKey {
        Self::key_for_with_ecs(request, None)
    }

    /// Cache key for `request` where the upstream query carried `ecs` (the
    /// derived EDNS Client Subnet, or `None` when ECS is disabled). Responses
    /// obtained for different subnets never share an entry.
    pub fn key_for_with_ecs(request: &RequestView<'_>, ecs: Option<ClientSubnet>) -> CacheKey {
        let question = request.question();
        CacheKey {
            name: question.name().canonical(),
            qtype: question.query_type(),
            qclass: question.query_class(),
            dnssec_ok: request.dnssec_ok(),
            checking_disabled: request.checking_disabled(),
            ecs,
        }
    }

    /// Only complete, non-error answers (including negative answers with an
    /// SOA) are cached.
    pub fn is_cacheable(message: &Message) -> bool {
        if message.metadata.truncation {
            return false;
        }
        match message.metadata.response_code {
            ResponseCode::NoError => {
                !message.answers.is_empty()
                    || message
                        .authorities
                        .iter()
                        .any(|record| record.record_type() == RecordType::SOA)
            }
            ResponseCode::NXDomain => true,
            _ => false,
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.load().enabled
    }

    pub async fn get(&self, key: &CacheKey) -> Option<(Message, SecurityStatus)> {
        if !self.config.load().enabled {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some(entry) = self.inner.get(key).await else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let now = Instant::now();
        if entry.expires <= now {
            // Expired entries stay resident while inside the serve-stale
            // window so `get_stale` can still use them.
            if entry.stale_until <= now {
                self.inner.invalidate(key).await;
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut message = entry.message.clone();
        let elapsed = now.duration_since(entry.inserted).as_secs();
        if elapsed > 0 {
            age_message(&mut message, u32::try_from(elapsed).unwrap_or(u32::MAX));
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some((message, entry.security))
    }

    /// Look an entry up without enforcing its TTL, as long as it is still
    /// inside the serve-stale window. Counters are not touched: this is a
    /// side channel used for serve-stale and prefetch decisions.
    pub async fn get_stale(&self, key: &CacheKey) -> Option<StaleHit> {
        if !self.config.load().enabled {
            return None;
        }
        let entry = self.inner.get(key).await?;
        let now = Instant::now();
        if entry.stale_until <= now {
            self.inner.invalidate(key).await;
            return None;
        }
        let mut message = entry.message.clone();
        let elapsed = now.duration_since(entry.inserted).as_secs();
        if elapsed > 0 {
            age_message(&mut message, u32::try_from(elapsed).unwrap_or(u32::MAX));
        }
        Some(StaleHit {
            message,
            security: entry.security,
            is_stale: entry.expires <= now,
            remaining_secs: remaining_secs(entry.expires, now),
            original_ttl_secs: entry.original_ttl_secs,
        })
    }

    /// Remaining lifetime of `key` without cloning the response:
    /// `(remaining_secs, original_ttl_secs, is_stale)`.
    pub(crate) async fn lifetime(&self, key: &CacheKey) -> Option<(i64, u64, bool)> {
        if !self.config.load().enabled {
            return None;
        }
        let entry = self.inner.get(key).await?;
        let now = Instant::now();
        if entry.stale_until <= now {
            return None;
        }
        Some((
            remaining_secs(entry.expires, now),
            entry.original_ttl_secs,
            entry.expires <= now,
        ))
    }

    /// Give an expired entry a fresh TTL, rewriting record TTLs with it.
    ///
    /// Used when a background refresh fails, so the stale answer does not
    /// keep being served with zeroed TTLs. Returns `false` when the entry is
    /// gone, already fresh again or past the serve-stale window.
    pub async fn reset_ttl(&self, key: &CacheKey, secs: u64) -> bool {
        let config = self.config.load_full();
        if !config.enabled || secs == 0 {
            return false;
        }
        let Some(entry) = self.inner.get(key).await else {
            return false;
        };
        let now = Instant::now();
        if entry.expires > now || entry.stale_until <= now {
            return false;
        }
        let ttl = u32::try_from(secs).unwrap_or(u32::MAX);
        let mut message = entry.message.clone();
        for record in message
            .answers
            .iter_mut()
            .chain(message.authorities.iter_mut())
            .chain(message.additionals.iter_mut())
        {
            record.ttl = ttl;
        }
        let expires = now + Duration::from_secs(secs);
        let stale_until = if config.serve_stale {
            expires + Duration::from_secs(config.serve_stale_ttl_secs)
        } else {
            expires
        };
        let updated = CacheEntry {
            message,
            security: entry.security,
            inserted: now,
            expires,
            stale_until,
            original_ttl_secs: secs,
        };
        self.inner.insert(key.clone(), Arc::new(updated)).await;
        true
    }

    pub async fn insert(&self, key: CacheKey, message: &Message, security: SecurityStatus) {
        let config = self.config.load_full();
        if !config.enabled || !Self::is_cacheable(message) {
            return;
        }
        let Some(ttl) = Self::effective_ttl(message, &config) else {
            return;
        };
        if ttl == 0 {
            return;
        }

        let mut stored = message.clone();
        stored.metadata.id = 0;
        stored.metadata.truncation = false;
        stored.edns = None;
        for record in stored
            .answers
            .iter_mut()
            .chain(stored.authorities.iter_mut())
            .chain(stored.additionals.iter_mut())
        {
            record.ttl = record.ttl.clamp(config.min_ttl, config.max_ttl);
        }
        if stored.answers.is_empty() {
            for record in &mut stored.authorities {
                if record.record_type() == RecordType::SOA {
                    record.ttl = record.ttl.min(ttl);
                }
            }
        }

        let now = Instant::now();
        let expires = now + Duration::from_secs(u64::from(ttl));
        let stale_until = if config.serve_stale {
            expires + Duration::from_secs(config.serve_stale_ttl_secs)
        } else {
            expires
        };
        let entry = CacheEntry {
            message: stored,
            security,
            inserted: now,
            expires,
            stale_until,
            original_ttl_secs: u64::from(ttl),
        };
        if self.inner.entry_count() >= config.max_entries {
            return;
        }
        self.inner.insert(key, Arc::new(entry)).await;
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn flush(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
    }

    /// List the cached responses, optionally limited to `domain` and its
    /// subdomains (empty/absent = every entry). Entries inside the serve-stale
    /// window are listed with `stale = true`.
    pub async fn entries(&self, domain: Option<&str>) -> Vec<CacheEntryInfo> {
        self.inner.run_pending_tasks().await;
        let filter = domain
            .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        let now = Instant::now();
        let mut out = Vec::new();
        for (key, entry) in self.inner.iter() {
            let name = key
                .name
                .to_string()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(filter) = &filter
                && !name_matches_domain(&name, filter)
            {
                continue;
            }
            if entry.stale_until <= now {
                continue;
            }
            out.push(CacheEntryInfo {
                name,
                qtype: key.qtype.to_string(),
                qclass: key.qclass.to_string(),
                ttl_secs: remaining_secs(entry.expires, now),
                stale: entry.expires <= now,
                dnssec_ok: key.dnssec_ok,
                security: security_label(entry.security).to_owned(),
                records: entry
                    .message
                    .answers
                    .iter()
                    .chain(entry.message.authorities.iter())
                    .map(ToString::to_string)
                    .collect(),
            });
        }
        out.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.qtype.cmp(&right.qtype))
        });
        out
    }

    /// Delete cached responses for `domain` and every subdomain below it
    /// (an empty domain flushes the whole cache). Returns the deleted count.
    pub async fn delete_subtree(&self, domain: &str) -> usize {
        self.inner.run_pending_tasks().await;
        let filter = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if filter.is_empty() {
            let before = self.inner.entry_count();
            self.flush().await;
            return usize::try_from(before).unwrap_or(0);
        }
        let mut keys: Vec<CacheKey> = Vec::new();
        for (key, _) in self.inner.iter() {
            let name = key
                .name
                .to_string()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if name_matches_domain(&name, &filter) {
                keys.push(key.as_ref().clone());
            }
        }
        for key in &keys {
            self.inner.invalidate(key).await;
        }
        self.inner.run_pending_tasks().await;
        keys.len()
    }

    /// Write the counters and unexpired entries to `path` as a JSON snapshot.
    ///
    /// Deadlines are stored as wall-clock unix seconds so they survive a
    /// restart. Entries inside the serve-stale window are kept so stale
    /// answers remain available after a restart. Returns the entries written.
    pub async fn save_snapshot(&self, path: &Path) -> Result<usize> {
        self.inner.run_pending_tasks().await;
        let now = Instant::now();
        let now_unix = unix_now();
        let mut entries = Vec::new();
        for (key, entry) in self.inner.iter() {
            if entry.stale_until <= now {
                continue;
            }
            let Ok(encoded) = wire::encode(&entry.message) else {
                continue;
            };
            let inserted_unix =
                now_unix.saturating_sub(now.saturating_duration_since(entry.inserted).as_secs());
            entries.push(PersistedEntry {
                name: key.name.to_string(),
                qtype: u16::from(key.qtype),
                qclass: u16::from(key.qclass),
                dnssec_ok: key.dnssec_ok,
                checking_disabled: key.checking_disabled,
                ecs: key.ecs.map(|ecs| PersistedEcs {
                    address: ecs.addr().to_string(),
                    source_prefix: ecs.source_prefix(),
                    scope_prefix: ecs.scope_prefix(),
                }),
                security: security_label(entry.security).to_owned(),
                message: base64::engine::general_purpose::STANDARD.encode(encoded),
                inserted_unix,
                expires_unix: instant_to_unix(now_unix, now, entry.expires),
                stale_until_unix: instant_to_unix(now_unix, now, entry.stale_until),
                original_ttl_secs: entry.original_ttl_secs,
            });
        }
        let count = entries.len();
        let snapshot = CacheSnapshot {
            schema: CACHE_SNAPSHOT_SCHEMA,
            saved_unix: now_unix,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            entries,
        };
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|error| Error::Cache(format!("cannot serialize cache snapshot: {error}")))?;
        crate::util::write_atomic(path, &bytes).map_err(|error| {
            Error::Cache(format!(
                "cannot write cache snapshot {}: {error}",
                path.display()
            ))
        })?;
        Ok(count)
    }

    /// Restore entries and counters from a snapshot written by
    /// [`save_snapshot`](Self::save_snapshot).
    ///
    /// A missing file restores nothing. Entries already past their
    /// serve-stale deadline, malformed entries, entries that are no longer
    /// cacheable and entries beyond the configured `max_entries` are
    /// skipped. Deadlines are clamped to the current `max_ttl` and
    /// serve-stale window, so a lowered limit applies after a restart too.
    pub async fn load_snapshot(&self, path: &Path) -> Result<usize> {
        let config = self.config.load_full();
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => {
                return Err(Error::Cache(format!(
                    "cannot inspect cache snapshot {}: {error}",
                    path.display()
                )));
            }
        };
        // A tampered or oversized snapshot must not be allowed to allocate
        // unbounded memory at startup.
        let max_file = config.max_bytes.saturating_mul(4).max(4 * 1024 * 1024);
        if metadata.len() > max_file {
            return Err(Error::Cache(format!(
                "cache snapshot {} is too large ({} bytes)",
                path.display(),
                metadata.len()
            )));
        }
        let bytes = std::fs::read(path).map_err(|error| {
            Error::Cache(format!(
                "cannot read cache snapshot {}: {error}",
                path.display()
            ))
        })?;
        let snapshot: CacheSnapshot = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Cache(format!(
                "invalid cache snapshot {}: {error}",
                path.display()
            ))
        })?;
        if snapshot.schema != CACHE_SNAPSHOT_SCHEMA {
            return Err(Error::Cache(format!(
                "unsupported cache snapshot schema {} in {}",
                snapshot.schema,
                path.display()
            )));
        }
        self.hits.fetch_add(snapshot.hits, Ordering::Relaxed);
        self.misses.fetch_add(snapshot.misses, Ordering::Relaxed);
        self.inserts.fetch_add(snapshot.inserts, Ordering::Relaxed);
        if !config.enabled {
            return Ok(0);
        }
        let now = Instant::now();
        let now_unix = unix_now();
        let max_entries = usize::try_from(config.max_entries).unwrap_or(usize::MAX);
        let max_ttl = u64::from(config.max_ttl);
        let max_stale = if config.serve_stale {
            config.serve_stale_ttl_secs
        } else {
            0
        };
        let mut restored = 0usize;
        for item in snapshot.entries {
            if restored >= max_entries {
                break;
            }
            if item.stale_until_unix <= now_unix {
                continue;
            }
            let Some(security) = parse_security(&item.security) else {
                continue;
            };
            let Ok(name) = Name::from_ascii(&item.name) else {
                continue;
            };
            let Ok(wire_bytes) =
                base64::engine::general_purpose::STANDARD.decode(item.message.as_bytes())
            else {
                continue;
            };
            let Ok(message) = wire::decode(&wire_bytes) else {
                continue;
            };
            if !Self::is_cacheable(&message) {
                continue;
            }
            let ecs = match item.ecs {
                Some(ecs) => {
                    let Ok(address) = ecs.address.parse() else {
                        continue;
                    };
                    Some(ClientSubnet::new(
                        address,
                        ecs.source_prefix,
                        ecs.scope_prefix,
                    ))
                }
                None => None,
            };
            let expires_unix = item.expires_unix.min(now_unix.saturating_add(max_ttl));
            let stale_cap = expires_unix.max(now_unix).saturating_add(max_stale);
            let stale_until_unix = item.stale_until_unix.min(stale_cap);
            if stale_until_unix <= now_unix {
                continue;
            }
            let inserted_unix = item.inserted_unix.min(now_unix);
            let key = CacheKey {
                name: name.canonical(),
                qtype: RecordType::from(item.qtype),
                qclass: DNSClass::from(item.qclass),
                dnssec_ok: item.dnssec_ok,
                checking_disabled: item.checking_disabled,
                ecs,
            };
            let entry = CacheEntry {
                message,
                security,
                inserted: unix_to_instant(now_unix, now, inserted_unix),
                expires: unix_to_instant(now_unix, now, expires_unix),
                stale_until: unix_to_instant(now_unix, now, stale_until_unix),
                original_ttl_secs: item.original_ttl_secs,
            };
            self.inner.insert(key, Arc::new(entry)).await;
            restored += 1;
        }
        Ok(restored)
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            entries: self.inner.entry_count(),
        }
    }

    fn effective_ttl(message: &Message, config: &CacheConfig) -> Option<u32> {
        let qtype = message
            .queries
            .first()
            .map(|question| question.query_type());
        let has_final_answer = message.answers.iter().any(|record| {
            record.record_type() != RecordType::CNAME
                || matches!(qtype, Some(RecordType::CNAME | RecordType::ANY))
        });
        let positive = message.metadata.response_code == ResponseCode::NoError && has_final_answer;
        let raw = if positive {
            message
                .answers
                .iter()
                .chain(message.authorities.iter())
                .map(|record| record.ttl)
                .min()?
        } else {
            let soa_ttl = message
                .authorities
                .iter()
                .find_map(|record| match record.data {
                    RData::SOA(ref soa) => Some(record.ttl.min(soa.minimum)),
                    _ => None,
                })
                .unwrap_or(0);
            soa_ttl.min(config.negative_ttl)
        };
        Some(raw.clamp(config.min_ttl, config.max_ttl))
    }
}

/// Seconds until `expires`, negative once it is in the past.
fn remaining_secs(expires: Instant, now: Instant) -> i64 {
    if expires >= now {
        i64::try_from(expires.duration_since(now).as_secs()).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(now.duration_since(expires).as_secs()).unwrap_or(i64::MAX)
    }
}

fn weigh(key: &CacheKey, entry: &Arc<CacheEntry>) -> u32 {
    let message = &entry.message;
    let mut size = 128usize + key.name.len();
    for question in &message.queries {
        size += 16 + question.name().len();
    }
    for record in message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
    {
        size += 32 + record.name.len() + rdata_weight(&record.data);
    }
    u32::try_from(size).unwrap_or(u32::MAX)
}

/// Conservative estimate of the encoded RDATA size. Unknown types fall back
/// to a fixed allowance rather than pretending to be tiny.
fn rdata_weight(data: &RData) -> usize {
    if data.record_type().is_dnssec() {
        return 128;
    }
    match data {
        RData::A(_) => 4,
        RData::AAAA(_) => 16,
        RData::NS(ns) => ns.0.len(),
        RData::CNAME(cname) => cname.0.len(),
        RData::PTR(ptr) => ptr.0.len(),
        RData::MX(mx) => 2 + mx.exchange.len(),
        RData::SRV(srv) => 6 + srv.target.len(),
        RData::SOA(soa) => soa.mname.len() + soa.rname.len() + 20,
        RData::TXT(txt) => txt.txt_data.iter().map(|data| data.len() + 1).sum(),
        _ => 64,
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Query;
    use tdns_proto::{
        dns::{Name, Record, RecordType},
        record,
    };

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn config() -> CacheConfig {
        CacheConfig {
            enabled: true,
            max_entries: 100,
            max_bytes: 1024 * 1024,
            min_ttl: 0,
            max_ttl: 3600,
            negative_ttl: 300,
            serve_stale_ttl_secs: 3600,
            ..CacheConfig::default()
        }
    }

    fn request(name_value: &str, qtype: RecordType, dnssec_ok: bool) -> RequestView<'static> {
        let message: &'static Message = Box::leak(Box::new({
            let mut message = Message::query();
            message.add_query(Query::query(name(name_value), qtype));
            if dnssec_ok {
                let mut edns = tdns_proto::dns::Edns::new();
                edns.set_dnssec_ok(true);
                message.set_edns(edns);
            }
            message
        }));
        RequestView::new(message).unwrap()
    }

    fn positive(name_value: &str, ttl: u32) -> Message {
        let mut message = Message::response(0, tdns_proto::dns::OpCode::Query);
        message.add_query(Query::query(name(name_value), RecordType::A));
        message.add_answer(record::a(
            name(name_value),
            ttl,
            "192.0.2.1".parse().unwrap(),
        ));
        message
    }

    fn negative(name_value: &str, soa_ttl: u32, minimum: u32) -> Message {
        let mut message = Message::response(0, tdns_proto::dns::OpCode::Query);
        message.metadata.response_code = ResponseCode::NXDomain;
        message.add_query(Query::query(name(name_value), RecordType::A));
        message.add_authority(record::soa(
            name("example.com."),
            soa_ttl,
            name("ns1.example.com."),
            name("hostmaster.example.com."),
            1,
            3600,
            600,
            604800,
            minimum,
        ));
        message
    }

    #[tokio::test]
    async fn caches_positive_answers() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        let (cached, _) = cache.get(&key).await.expect("cached");
        assert_eq!(cached.answers.len(), 1);
        assert_eq!(cached.answers[0].ttl, 60);
        assert_eq!(cache.stats().hits, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn ages_and_expires_entries() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;

        tokio::time::advance(Duration::from_secs(10)).await;
        let (cached, _) = cache.get(&key).await.unwrap();
        assert_eq!(cached.answers[0].ttl, 50);

        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn caches_negative_answers_from_soa() {
        let cache = DnsCache::new(config());
        let request = request("missing.example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(
                key.clone(),
                &negative("missing.example.com.", 300, 60),
                SecurityStatus::Insecure,
            )
            .await;
        let (cached, _) = cache.get(&key).await.unwrap();
        assert_eq!(cached.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(cached.authorities[0].ttl, 60);
    }

    #[tokio::test]
    async fn does_not_cache_truncated_or_servfail() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);

        let mut truncated = positive("example.com.", 60);
        truncated.metadata.truncation = true;
        cache
            .insert(key.clone(), &truncated, SecurityStatus::Insecure)
            .await;
        assert!(cache.get(&key).await.is_none());

        let mut failure = positive("example.com.", 60);
        failure.metadata.response_code = ResponseCode::ServFail;
        cache
            .insert(key.clone(), &failure, SecurityStatus::Insecure)
            .await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn separates_dnssec_and_cd_keys() {
        let cache = DnsCache::new(config());
        let plain = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        let dnssec = DnsCache::key_for(&request("example.com.", RecordType::A, true));
        assert_ne!(plain, dnssec);
        cache
            .insert(
                plain.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        assert!(cache.get(&plain).await.is_some());
        assert!(cache.get(&dnssec).await.is_none());
    }

    #[tokio::test]
    async fn separates_ecs_subnets() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let plain = DnsCache::key_for(&request);
        let subnet_a = DnsCache::key_for_with_ecs(
            &request,
            Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0)),
        );
        let subnet_b = DnsCache::key_for_with_ecs(
            &request,
            Some(ClientSubnet::new("203.0.113.0".parse().unwrap(), 24, 0)),
        );
        assert_ne!(plain, subnet_a);
        assert_ne!(subnet_a, subnet_b);

        cache
            .insert(
                subnet_a.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        assert!(cache.get(&subnet_a).await.is_some());
        assert!(
            cache.get(&subnet_b).await.is_none(),
            "a response for another subnet must not be served"
        );
        assert!(cache.get(&plain).await.is_none());
    }

    #[tokio::test]
    async fn clamps_ttl_to_maximum() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 999_999),
                SecurityStatus::Insecure,
            )
            .await;
        assert_eq!(cache.get(&key).await.unwrap().0.answers[0].ttl, 3600);
    }

    #[tokio::test]
    async fn flush_removes_entries() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        assert!(cache.get(&key).await.is_some());
        cache.flush().await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn nxdomain_with_cname_uses_negative_ttl() {
        let cache = DnsCache::new(config());
        let request = request("alias.example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        let mut message = negative("alias.example.com.", 300, 30);
        message.add_answer(record::cname(
            name("alias.example.com."),
            600,
            name("www.example.com."),
        ));
        cache
            .insert(key.clone(), &message, SecurityStatus::Insecure)
            .await;
        assert!(cache.get(&key).await.is_some());
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn keeps_serving_stale_after_expiry() {
        let cache = DnsCache::new(config());
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;

        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(cache.get(&key).await.is_none(), "fresh lookup must miss");
        let hit = cache.get_stale(&key).await.expect("stale entry retained");
        assert!(hit.is_stale);
        assert!(hit.remaining_secs < 0);
        assert_eq!(hit.original_ttl_secs, 60);
        assert_eq!(hit.message.answers[0].ttl, 0, "aged before serving");

        // Past the serve-stale window the entry is finally dropped.
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(cache.get_stale(&key).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_serve_stale_expires_entries() {
        let cache = DnsCache::new(CacheConfig {
            serve_stale: false,
            ..config()
        });
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(cache.get_stale(&key).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn reset_ttl_makes_a_stale_entry_fresh() {
        let cache = DnsCache::new(config());
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(cache.reset_ttl(&key, 30).await);
        let (cached, _) = cache.get(&key).await.expect("fresh again");
        assert_eq!(cached.answers[0].ttl, 30);
        // An entry that is already fresh is not reset a second time.
        assert!(!cache.reset_ttl(&key, 30).await);
    }

    #[tokio::test(start_paused = true)]
    async fn get_stale_reports_fresh_entries() {
        let cache = DnsCache::new(config());
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Insecure,
            )
            .await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let hit = cache.get_stale(&key).await.unwrap();
        assert!(!hit.is_stale);
        assert!(hit.remaining_secs > 0);
        assert_eq!(hit.original_ttl_secs, 60);
        assert_eq!(hit.message.answers[0].ttl, 50);
    }

    #[test]
    fn weigher_grows_with_message_size() {
        let small_key = CacheKey {
            name: name("example.com."),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
            checking_disabled: false,
            ecs: None,
        };
        let now = Instant::now();
        let small = Arc::new(CacheEntry {
            message: positive("example.com.", 60),
            security: SecurityStatus::Insecure,
            inserted: now,
            expires: now + Duration::from_secs(60),
            stale_until: now + Duration::from_secs(3660),
            original_ttl_secs: 60,
        });
        let mut large_message = positive("example.com.", 60);
        for index in 0..20 {
            large_message.add_answer(record::a(
                name(&format!("host{index}.example.com.")),
                60,
                "192.0.2.1".parse().unwrap(),
            ));
        }
        let large = Arc::new(CacheEntry {
            message: large_message,
            security: SecurityStatus::Insecure,
            inserted: now,
            expires: now + Duration::from_secs(60),
            stale_until: now + Duration::from_secs(3660),
            original_ttl_secs: 60,
        });
        assert!(weigh(&small_key, &large) > weigh(&small_key, &small));
    }

    #[test]
    fn non_answers_without_soa_are_not_cacheable() {
        let mut message = Message::response(0, tdns_proto::dns::OpCode::Query);
        message.add_query(Query::query(name("example.com."), RecordType::A));
        assert!(!DnsCache::is_cacheable(&message));
        let _: Option<Record> = None;
    }

    #[tokio::test(start_paused = true)]
    async fn security_state_survives_aging_and_stale_hits() {
        let cache = DnsCache::new(config());
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, true));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 60),
                SecurityStatus::Secure,
            )
            .await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let (_, security) = cache.get(&key).await.expect("fresh hit");
        assert_eq!(security, SecurityStatus::Secure);
        tokio::time::advance(Duration::from_secs(60)).await;
        let hit = cache.get_stale(&key).await.expect("stale hit");
        assert!(hit.is_stale);
        assert_eq!(hit.security, SecurityStatus::Secure);
    }

    #[tokio::test(start_paused = true)]
    async fn reconfigure_updates_behaviour_but_keeps_capacity() {
        let cache = DnsCache::new(config());
        cache.reconfigure(CacheConfig {
            max_ttl: 120,
            max_entries: 5,
            serve_stale: false,
            ..config()
        });

        // The TTL clamp follows the new settings...
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 9999),
                SecurityStatus::Insecure,
            )
            .await;
        assert_eq!(cache.get(&key).await.unwrap().0.answers[0].ttl, 120);

        // ...while the capacity fields keep their startup values (moka cannot
        // resize a built cache).
        assert_eq!(cache.config().max_entries, 100);
        assert_eq!(cache.config().max_bytes, 1024 * 1024);

        // New inserts are not retained for serve-stale any more.
        tokio::time::advance(Duration::from_secs(121)).await;
        assert!(cache.get_stale(&key).await.is_none());
    }

    #[tokio::test]
    async fn snapshot_round_trip_restores_entries_and_counters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/cache.json");
        let cache = DnsCache::new(config());
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, true));
        cache
            .insert(
                key.clone(),
                &positive("example.com.", 300),
                SecurityStatus::Secure,
            )
            .await;
        assert!(cache.get(&key).await.is_some());
        assert!(
            cache
                .get(&DnsCache::key_for(&request(
                    "missing.example.",
                    RecordType::A,
                    false
                )))
                .await
                .is_none()
        );
        let written = cache.save_snapshot(&path).await.unwrap();
        assert_eq!(written, 1);

        let restored = DnsCache::new(config());
        let loaded = restored.load_snapshot(&path).await.unwrap();
        assert_eq!(loaded, 1);
        let (message, security) = restored.get(&key).await.expect("restored hit");
        assert_eq!(security, SecurityStatus::Secure);
        assert_eq!(message.answers.len(), 1);
        let stats = restored.stats();
        assert_eq!(stats.inserts, 1, "insert counter carried over");
        assert_eq!(stats.hits, 2, "one persisted hit plus this lookup");
        assert_eq!(stats.misses, 1, "miss counter carried over");
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_skips_entries_past_their_serve_stale_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.json");
        let cache = DnsCache::new(CacheConfig {
            serve_stale: false,
            ..config()
        });
        let key = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        cache
            .insert(key, &positive("example.com.", 60), SecurityStatus::Insecure)
            .await;
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(cache.save_snapshot(&path).await.unwrap(), 0);

        let restored = DnsCache::new(config());
        assert_eq!(restored.load_snapshot(&path).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn snapshot_load_skips_bad_entries_and_reports_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.json");
        let cache = DnsCache::new(config());
        assert_eq!(cache.load_snapshot(&path).await.unwrap(), 0);

        std::fs::write(&path, b"not json").unwrap();
        assert!(cache.load_snapshot(&path).await.is_err());

        let now = unix_now();
        let snapshot = CacheSnapshot {
            schema: CACHE_SNAPSHOT_SCHEMA,
            saved_unix: now,
            hits: 0,
            misses: 0,
            inserts: 0,
            entries: vec![
                PersistedEntry {
                    name: "example.com.".into(),
                    qtype: 1,
                    qclass: 1,
                    dnssec_ok: false,
                    checking_disabled: false,
                    ecs: None,
                    security: "secure".into(),
                    message: "!!!not base64!!!".into(),
                    inserted_unix: now,
                    expires_unix: now + 60,
                    stale_until_unix: now + 60,
                    original_ttl_secs: 60,
                },
                PersistedEntry {
                    name: "example.com.".into(),
                    qtype: 1,
                    qclass: 1,
                    dnssec_ok: false,
                    checking_disabled: false,
                    ecs: None,
                    security: "unknown-state".into(),
                    message: String::new(),
                    inserted_unix: now,
                    expires_unix: now + 60,
                    stale_until_unix: now + 60,
                    original_ttl_secs: 60,
                },
            ],
        };
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        assert_eq!(cache.load_snapshot(&path).await.unwrap(), 0);

        let wrong_schema = CacheSnapshot {
            schema: CACHE_SNAPSHOT_SCHEMA + 1,
            saved_unix: snapshot.saved_unix,
            hits: snapshot.hits,
            misses: snapshot.misses,
            inserts: snapshot.inserts,
            entries: snapshot.entries,
        };
        std::fs::write(&path, serde_json::to_vec(&wrong_schema).unwrap()).unwrap();
        assert!(cache.load_snapshot(&path).await.is_err());
    }
}
