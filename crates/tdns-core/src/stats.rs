//! Lock-free query statistics and Prometheus exposition.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tdns_proto::dns::{RecordType, ResponseCode};

use crate::error::{Error, Result};

/// Schema version written to the persisted stats file.
pub const STATS_STATE_SCHEMA: u32 = 1;

/// Largest stats state file accepted at startup.
const MAX_STATS_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// Where a query was answered from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuerySource {
    Authoritative,
    Cache,
    Forwarder,
    Recursor,
    Blocked,
    Refused,
    Error,
    Other,
}

impl QuerySource {
    pub const ALL: [Self; 8] = [
        Self::Authoritative,
        Self::Cache,
        Self::Forwarder,
        Self::Recursor,
        Self::Blocked,
        Self::Refused,
        Self::Error,
        Self::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authoritative => "authoritative",
            Self::Cache => "cache",
            Self::Forwarder => "forwarder",
            Self::Recursor => "recursor",
            Self::Blocked => "blocked",
            Self::Refused => "refused",
            Self::Error => "error",
            Self::Other => "other",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|candidate| *candidate == self)
            .unwrap_or(Self::ALL.len() - 1)
    }
}

/// A lock-free ring of per-second query counters.
///
/// Each slot packs `(unix_second << 32) | count` in one atomic, so recording a
/// query is a single CAS loop without locks.
#[derive(Debug)]
struct QpsRing {
    buckets: Vec<AtomicU64>,
}

impl QpsRing {
    const LEN: usize = 300;

    fn new() -> Self {
        Self {
            buckets: (0..Self::LEN).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    fn record(&self, now: u64) {
        let bucket = &self.buckets[(now as usize) % Self::LEN];
        let mut current = bucket.load(Ordering::Relaxed);
        loop {
            let (second, count) = unpack(current);
            let next = if second == now {
                pack(now, count.saturating_add(1))
            } else {
                pack(now, 1)
            };
            match bucket.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    fn sum(&self, now: u64, window_secs: u64) -> u64 {
        let start = now.saturating_sub(window_secs.saturating_sub(1));
        self.buckets
            .iter()
            .map(|bucket| unpack(bucket.load(Ordering::Relaxed)))
            .filter(|(second, _)| *second >= start && *second <= now)
            .map(|(_, count)| count)
            .sum()
    }
}

fn pack(second: u64, count: u64) -> u64 {
    (second << 32) | (count & 0xFFFF_FFFF)
}

fn unpack(value: u64) -> (u64, u64) {
    (value >> 32, value & 0xFFFF_FFFF)
}

fn qtype_bucket(record_type: RecordType) -> usize {
    match record_type {
        RecordType::A => 0,
        RecordType::AAAA => 1,
        RecordType::CNAME => 2,
        RecordType::MX => 3,
        RecordType::TXT => 4,
        RecordType::NS => 5,
        RecordType::SOA => 6,
        RecordType::PTR => 7,
        RecordType::SRV => 8,
        RecordType::HTTPS => 9,
        RecordType::SVCB => 10,
        RecordType::DS => 11,
        RecordType::DNSKEY => 12,
        RecordType::RRSIG => 13,
        RecordType::NSEC => 14,
        RecordType::NSEC3 => 15,
        RecordType::AXFR | RecordType::IXFR => 16,
        RecordType::ANY => 17,
        _ => 18,
    }
}

const QTYPE_LABELS: [&str; 19] = [
    "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "HTTPS", "SVCB", "DS", "DNSKEY",
    "RRSIG", "NSEC", "NSEC3", "AXFR", "ANY", "OTHER",
];

/// Runtime query statistics.
#[derive(Debug)]
pub struct Stats {
    started_at: Instant,
    started_unix: u64,
    total: AtomicU64,
    rcodes: Vec<AtomicU64>,
    sources: Vec<AtomicU64>,
    qtypes: Vec<AtomicU64>,
    blocked: AtomicU64,
    stale_served: AtomicU64,
    qpm_limited: AtomicU64,
    ring: QpsRing,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            started_unix: unix_now(),
            total: AtomicU64::new(0),
            rcodes: (0..4096).map(|_| AtomicU64::new(0)).collect(),
            sources: (0..QuerySource::ALL.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
            qtypes: (0..QTYPE_LABELS.len()).map(|_| AtomicU64::new(0)).collect(),
            blocked: AtomicU64::new(0),
            stale_served: AtomicU64::new(0),
            qpm_limited: AtomicU64::new(0),
            ring: QpsRing::new(),
        }
    }

    /// Count one answer served from an expired cache entry (RFC 8767).
    pub fn record_stale_served(&self) {
        self.stale_served.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one query rejected by the QPM limiter.
    pub fn record_qpm_limited(&self) {
        self.qpm_limited.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one answered query. This is the only hot-path method.
    pub fn record(&self, source: QuerySource, rcode: ResponseCode, qtype: RecordType) {
        let now = unix_now();
        self.total.fetch_add(1, Ordering::Relaxed);
        self.ring.record(now);
        let rcode_index = usize::from(u16::from(rcode) & 0x0FFF);
        self.rcodes[rcode_index].fetch_add(1, Ordering::Relaxed);
        self.sources[source.index()].fetch_add(1, Ordering::Relaxed);
        self.qtypes[qtype_bucket(qtype)].fetch_add(1, Ordering::Relaxed);
        if source == QuerySource::Blocked {
            self.blocked.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn uptime(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Capture the counters for persistence.
    pub fn state(&self) -> StatsState {
        let mut by_rcode = BTreeMap::new();
        for (index, counter) in self.rcodes.iter().enumerate() {
            let count = counter.load(Ordering::Relaxed);
            if count > 0 {
                by_rcode.insert(index as u16, count);
            }
        }
        let mut by_source = BTreeMap::new();
        for source in QuerySource::ALL {
            let count = self.sources[source.index()].load(Ordering::Relaxed);
            if count > 0 {
                by_source.insert(source.as_str().to_owned(), count);
            }
        }
        let mut by_qtype = BTreeMap::new();
        for (index, label) in QTYPE_LABELS.iter().enumerate() {
            let count = self.qtypes[index].load(Ordering::Relaxed);
            if count > 0 {
                by_qtype.insert((*label).to_owned(), count);
            }
        }
        let qps = self
            .ring
            .buckets
            .iter()
            .map(|bucket| unpack(bucket.load(Ordering::Relaxed)))
            .filter(|(second, count)| *second > 0 && *count > 0)
            .collect();
        StatsState {
            schema: STATS_STATE_SCHEMA,
            started_unix: self.started_unix,
            saved_unix: unix_now(),
            total_queries: self.total.load(Ordering::Relaxed),
            blocked_queries: self.blocked.load(Ordering::Relaxed),
            stale_served: self.stale_served.load(Ordering::Relaxed),
            qpm_limited: self.qpm_limited.load(Ordering::Relaxed),
            by_rcode,
            by_source,
            by_qtype,
            qps,
        }
    }

    /// Build the runtime counters from a persisted state. A state with an
    /// incompatible schema is ignored, starting cold.
    pub fn from_state(state: Option<&StatsState>) -> Self {
        let mut stats = Self::new();
        if let Some(state) = state
            && state.schema == STATS_STATE_SCHEMA
        {
            stats.restore(state);
        }
        stats
    }

    /// Restore counters and the uptime origin from `state`.
    fn restore(&mut self, state: &StatsState) {
        let now = unix_now();
        let started_unix = if state.started_unix == 0 {
            now
        } else {
            state.started_unix.min(now)
        };
        self.started_unix = started_unix;
        let uptime = now.saturating_sub(started_unix);
        self.started_at = Instant::now()
            .checked_sub(Duration::from_secs(uptime))
            .unwrap_or_else(Instant::now);
        self.total.fetch_add(state.total_queries, Ordering::Relaxed);
        self.blocked
            .fetch_add(state.blocked_queries, Ordering::Relaxed);
        self.stale_served
            .fetch_add(state.stale_served, Ordering::Relaxed);
        self.qpm_limited
            .fetch_add(state.qpm_limited, Ordering::Relaxed);
        for (index, count) in &state.by_rcode {
            let index = usize::from(*index);
            if let Some(counter) = self.rcodes.get(index) {
                counter.fetch_add(*count, Ordering::Relaxed);
            }
        }
        for (label, count) in &state.by_source {
            if let Some(index) = QuerySource::ALL
                .iter()
                .position(|source| source.as_str() == label)
            {
                self.sources[index].fetch_add(*count, Ordering::Relaxed);
            }
        }
        for (label, count) in &state.by_qtype {
            if let Some(index) = QTYPE_LABELS
                .iter()
                .position(|candidate| *candidate == label)
            {
                self.qtypes[index].fetch_add(*count, Ordering::Relaxed);
            }
        }
        for &(second, count) in &state.qps {
            if count == 0 || second > now || now.saturating_sub(second) >= QpsRing::LEN as u64 {
                continue;
            }
            let bucket = &self.ring.buckets[(second as usize) % QpsRing::LEN];
            bucket.store(
                pack(second, count.min(u64::from(u32::MAX))),
                Ordering::Relaxed,
            );
        }
    }

    pub fn snapshot(&self, cache: crate::cache::CacheStats) -> StatsSnapshot {
        let now = unix_now();
        let mut by_rcode = Vec::new();
        for (index, counter) in self.rcodes.iter().enumerate() {
            let count = counter.load(Ordering::Relaxed);
            if count > 0 {
                let rcode: ResponseCode = (index as u16).into();
                by_rcode.push((rcode_label(rcode), count));
            }
        }
        by_rcode.sort_by_key(|entry| std::cmp::Reverse(entry.1));

        let mut by_qtype = Vec::new();
        for (index, counter) in self.qtypes.iter().enumerate() {
            let count = counter.load(Ordering::Relaxed);
            if count > 0 {
                by_qtype.push((QTYPE_LABELS[index].to_owned(), count));
            }
        }
        by_qtype.sort_by_key(|entry| std::cmp::Reverse(entry.1));

        StatsSnapshot {
            started_at_unix: self.started_unix,
            uptime_secs: self.started_at.elapsed().as_secs(),
            total_queries: self.total.load(Ordering::Relaxed),
            blocked_queries: self.blocked.load(Ordering::Relaxed),
            stale_served: self.stale_served.load(Ordering::Relaxed),
            qpm_limited: self.qpm_limited.load(Ordering::Relaxed),
            qps_1m: self.ring.sum(now, 60) as f64 / 60.0,
            qps_5m: self.ring.sum(now, 300) as f64 / 300.0,
            by_source: QuerySource::ALL
                .iter()
                .map(|source| {
                    (
                        source.as_str().to_owned(),
                        self.sources[source.index()].load(Ordering::Relaxed),
                    )
                })
                .collect(),
            by_rcode,
            by_qtype,
            cache,
        }
    }

    /// Prometheus text exposition format.
    pub fn prometheus(&self, cache: crate::cache::CacheStats) -> String {
        use std::fmt::Write;

        let snapshot = self.snapshot(cache);
        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "# HELP tdns_uptime_seconds Server uptime.");
        let _ = writeln!(out, "# TYPE tdns_uptime_seconds gauge");
        let _ = writeln!(out, "tdns_uptime_seconds {}", snapshot.uptime_secs);
        let _ = writeln!(out, "# HELP tdns_queries_total DNS queries answered.");
        let _ = writeln!(out, "# TYPE tdns_queries_total counter");
        let _ = writeln!(out, "tdns_queries_total {}", snapshot.total_queries);
        let _ = writeln!(
            out,
            "# HELP tdns_queries_by_source_total Queries by answering subsystem."
        );
        let _ = writeln!(out, "# TYPE tdns_queries_by_source_total counter");
        for (source, count) in &snapshot.by_source {
            let _ = writeln!(
                out,
                "tdns_queries_by_source_total{{source=\"{source}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP tdns_queries_by_rcode_total Queries by DNS response code."
        );
        let _ = writeln!(out, "# TYPE tdns_queries_by_rcode_total counter");
        for (rcode, count) in &snapshot.by_rcode {
            let _ = writeln!(
                out,
                "tdns_queries_by_rcode_total{{rcode=\"{}\"}} {count}",
                rcode.replace('"', "")
            );
        }
        let _ = writeln!(out, "# HELP tdns_blocked_queries_total Blocked queries.");
        let _ = writeln!(out, "# TYPE tdns_blocked_queries_total counter");
        let _ = writeln!(
            out,
            "tdns_blocked_queries_total {}",
            snapshot.blocked_queries
        );
        let _ = writeln!(out, "# HELP tdns_cache_hits_total Cache hits.");
        let _ = writeln!(out, "# TYPE tdns_cache_hits_total counter");
        let _ = writeln!(out, "tdns_cache_hits_total {}", snapshot.cache.hits);
        let _ = writeln!(out, "# HELP tdns_cache_misses_total Cache misses.");
        let _ = writeln!(out, "# TYPE tdns_cache_misses_total counter");
        let _ = writeln!(out, "tdns_cache_misses_total {}", snapshot.cache.misses);
        let _ = writeln!(out, "# HELP tdns_cache_entries Cached responses.");
        let _ = writeln!(out, "# TYPE tdns_cache_entries gauge");
        let _ = writeln!(out, "tdns_cache_entries {}", snapshot.cache.entries);
        let _ = writeln!(
            out,
            "# HELP tdns_cache_stale_served_total Expired cache entries served (RFC 8767)."
        );
        let _ = writeln!(out, "# TYPE tdns_cache_stale_served_total counter");
        let _ = writeln!(
            out,
            "tdns_cache_stale_served_total {}",
            snapshot.stale_served
        );
        let _ = writeln!(
            out,
            "# HELP tdns_qpm_limited_total Queries rejected by the QPM limiter."
        );
        let _ = writeln!(out, "# TYPE tdns_qpm_limited_total counter");
        let _ = writeln!(out, "tdns_qpm_limited_total {}", snapshot.qpm_limited);
        out
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Stable uppercase mnemonic for a response code, suitable for metrics.
fn rcode_label(rcode: ResponseCode) -> String {
    match rcode {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::BADVERS => "BADVERS".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

/// Serializable snapshot of the lifetime counters, used to carry statistics
/// across restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StatsState {
    pub schema: u32,
    /// Unix time the counters started accumulating.
    pub started_unix: u64,
    /// Unix time the snapshot was taken.
    pub saved_unix: u64,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub stale_served: u64,
    pub qpm_limited: u64,
    /// Raw response-code index mapped to its count.
    pub by_rcode: BTreeMap<u16, u64>,
    /// Answering subsystem mapped to its count.
    pub by_source: BTreeMap<String, u64>,
    /// Record-type label (`A`, `AAAA`, ...) mapped to its count.
    pub by_qtype: BTreeMap<String, u64>,
    /// Recent per-second counts `(unix_second, count)` for the QPS windows.
    pub qps: Vec<(u64, u64)>,
}

impl StatsState {
    /// Read a persisted state file. `Ok(None)` when the file does not exist;
    /// an unreadable, oversized, corrupt or incompatible file is an error so
    /// the caller can warn and start cold.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::Internal(format!(
                    "cannot inspect stats file {}: {error}",
                    path.display()
                )));
            }
        };
        if metadata.len() > MAX_STATS_STATE_BYTES {
            return Err(Error::Internal(format!(
                "stats file {} is too large ({} bytes)",
                path.display(),
                metadata.len()
            )));
        }
        let bytes = std::fs::read(path).map_err(|error| {
            Error::Internal(format!(
                "cannot read stats file {}: {error}",
                path.display()
            ))
        })?;
        let state: Self = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Internal(format!("invalid stats file {}: {error}", path.display()))
        })?;
        if state.schema != STATS_STATE_SCHEMA {
            return Err(Error::Internal(format!(
                "unsupported stats file schema {} in {}",
                state.schema,
                path.display()
            )));
        }
        Ok(Some(state))
    }

    /// Atomically write the state to `path`.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| Error::Internal(format!("cannot serialize stats state: {error}")))?;
        crate::util::write_atomic(path, &bytes).map_err(|error| {
            Error::Internal(format!(
                "cannot write stats file {}: {error}",
                path.display()
            ))
        })
    }
}

/// Serializable dashboard snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub started_at_unix: u64,
    pub uptime_secs: u64,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub stale_served: u64,
    pub qpm_limited: u64,
    pub qps_1m: f64,
    pub qps_5m: f64,
    pub by_source: Vec<(String, u64)>,
    pub by_rcode: Vec<(String, u64)>,
    pub by_qtype: Vec<(String, u64)>,
    pub cache: crate::cache::CacheStats,
}

/// Shared statistics handle.
pub type StatsHandle = Arc<Stats>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_queries() {
        let stats = Stats::new();
        stats.record(QuerySource::Cache, ResponseCode::NoError, RecordType::A);
        stats.record(QuerySource::Cache, ResponseCode::NoError, RecordType::AAAA);
        stats.record(QuerySource::Blocked, ResponseCode::NXDomain, RecordType::A);
        let snapshot = stats.snapshot(crate::cache::CacheStats::default());
        assert_eq!(snapshot.total_queries, 3);
        assert_eq!(snapshot.blocked_queries, 1);
        assert!(
            snapshot
                .by_rcode
                .iter()
                .any(|(code, count)| code == "NXDOMAIN" && *count == 1)
        );
        assert!(
            snapshot
                .by_qtype
                .iter()
                .any(|(code, count)| code == "A" && *count == 2)
        );
    }

    #[test]
    fn qps_ring_rolls_over() {
        let ring = QpsRing::new();
        for _ in 0..10 {
            ring.record(1000);
        }
        assert_eq!(ring.sum(1000, 60), 10);
        for _ in 0..5 {
            ring.record(1061);
        }
        assert_eq!(ring.sum(1061, 60), 5);
        assert_eq!(ring.sum(1061, 120), 15);
    }

    #[test]
    fn state_round_trip_restores_counters() {
        let stats = Stats::new();
        stats.record(QuerySource::Cache, ResponseCode::NoError, RecordType::A);
        stats.record(
            QuerySource::Forwarder,
            ResponseCode::NoError,
            RecordType::AAAA,
        );
        stats.record(QuerySource::Blocked, ResponseCode::NXDomain, RecordType::A);
        stats.record_stale_served();
        stats.record_qpm_limited();
        let state = stats.state();
        let encoded = serde_json::to_string(&state).unwrap();
        let decoded: StatsState = serde_json::from_str(&encoded).unwrap();

        let restored = Stats::from_state(Some(&decoded));
        let snapshot = restored.snapshot(crate::cache::CacheStats::default());
        assert_eq!(snapshot.total_queries, 3);
        assert_eq!(snapshot.blocked_queries, 1);
        assert_eq!(snapshot.stale_served, 1);
        assert_eq!(snapshot.qpm_limited, 1);
        assert_eq!(snapshot.started_at_unix, state.started_unix);
        assert!(
            snapshot
                .by_rcode
                .iter()
                .any(|(code, count)| code == "NXDOMAIN" && *count == 1)
        );
        assert!(
            snapshot
                .by_qtype
                .iter()
                .any(|(label, count)| label == "A" && *count == 2)
        );
        assert!(
            snapshot
                .by_source
                .iter()
                .any(|(source, count)| source == "cache" && *count == 1)
        );
        assert!(snapshot.qps_1m > 0.0, "ring counters restored");
    }

    #[test]
    fn state_file_round_trip_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/stats.json");
        assert!(StatsState::load(&path).unwrap().is_none());

        let stats = Stats::new();
        stats.record(
            QuerySource::Authoritative,
            ResponseCode::NoError,
            RecordType::A,
        );
        stats.state().save(&path).unwrap();
        let loaded = StatsState::load(&path).unwrap().expect("saved state");
        assert_eq!(loaded.total_queries, 1);

        std::fs::write(&path, b"not json").unwrap();
        assert!(StatsState::load(&path).is_err());

        let mut incompatible = stats.state();
        incompatible.schema = 999;
        incompatible.save(&path).unwrap();
        assert!(StatsState::load(&path).is_err());
    }

    #[test]
    fn state_restore_ignores_bad_schema_and_unknown_buckets() {
        let mut state = StatsState {
            schema: STATS_STATE_SCHEMA,
            total_queries: 5,
            ..StatsState::default()
        };
        state.by_rcode.insert(9000, 4);
        state.by_source.insert("unknown".into(), 2);
        state.by_qtype.insert("NOPE".into(), 2);
        state.qps.push((unix_now().saturating_sub(10_000), 5));
        let restored = Stats::from_state(Some(&state));
        let snapshot = restored.snapshot(Default::default());
        assert_eq!(snapshot.total_queries, 5);
        assert!(snapshot.by_rcode.iter().all(|(_, count)| *count != 4));

        let incompatible = StatsState {
            schema: STATS_STATE_SCHEMA + 1,
            ..state
        };
        let cold = Stats::from_state(Some(&incompatible));
        assert_eq!(cold.snapshot(Default::default()).total_queries, 0);
    }

    #[test]
    fn prometheus_output_is_well_formed() {
        let stats = Stats::new();
        stats.record(QuerySource::Forwarder, ResponseCode::NoError, RecordType::A);
        stats.record_stale_served();
        stats.record_qpm_limited();
        let text = stats.prometheus(crate::cache::CacheStats::default());
        assert!(text.contains("tdns_queries_total 1"));
        assert!(text.contains("tdns_queries_by_source_total{source=\"forwarder\"} 1"));
        assert!(text.contains("tdns_queries_by_rcode_total{rcode=\"NOERROR\"} 1"));
        assert!(text.contains("tdns_cache_stale_served_total 1"));
        assert!(text.contains("tdns_qpm_limited_total 1"));
        assert!(text.lines().all(|line| !line.ends_with(' ')));
    }
}
