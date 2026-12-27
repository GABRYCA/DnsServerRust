//! Lock-free lifetime query statistics, interval history for the dashboard and
//! Prometheus exposition.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tdns_proto::{
    dns::{Name, RecordType, ResponseCode},
    message::Transport,
};

use crate::error::{Error, Result};

/// Schema version written to the persisted stats file.
pub const STATS_STATE_SCHEMA: u32 = 1;

/// Largest stats state file accepted at startup.
const MAX_STATS_STATE_BYTES: u64 = 64 * 1024 * 1024;

/// Upstream's `StatsManager.STATS_TOP_LIMIT`: the maximum number of entries
/// kept per top list (domains, blocked domains, clients) and returned by the
/// top-stats endpoint.
pub const STATS_TOP_LIMIT: usize = 1000;

/// How many minute, hour, day and month buckets are retained in memory.
///
/// They cover the fixed dashboard ranges plus custom ranges: minute buckets
/// cover a four-hour custom window, hour buckets an eight-day window, day
/// buckets a full year and month buckets the last twelve months.
const MINUTE_RETENTION: u64 = 240;
const HOUR_RETENTION: u64 = 192;
const DAY_RETENTION: u64 = 370;
const MONTH_RETENTION: i64 = 12;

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

    /// Upstream dashboard response-type label.
    pub fn response_type_label(self) -> &'static str {
        match self {
            Self::Authoritative => "Authoritative",
            Self::Cache => "Cached",
            Self::Forwarder | Self::Recursor => "Recursive",
            Self::Blocked => "Blocked",
            Self::Refused => "Refused",
            Self::Error => "Error",
            Self::Other => "Other",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|candidate| *candidate == self)
            .unwrap_or(Self::ALL.len() - 1)
    }
}

/// The stable protocol names used by the dashboard's protocol chart.
pub fn transport_label(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "Udp",
        Transport::Tcp => "Tcp",
        Transport::Doh => "Https",
        Transport::Dot => "Tls",
        Transport::Doq => "Quic",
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

/// Per-client hits inside one interval. `rate_limited` is set when the client
/// hit the QPM limiter in that interval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientCounter {
    pub hits: u64,
    pub rate_limited: bool,
}

/// Everything tracked for one dashboard interval (or merged for a period).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatCounter {
    pub total_queries: u64,
    pub total_no_error: u64,
    pub total_server_failure: u64,
    pub total_nx_domain: u64,
    pub total_refused: u64,
    pub total_authoritative: u64,
    pub total_recursive: u64,
    pub total_cached: u64,
    pub total_blocked: u64,
    pub total_dropped: u64,
    pub total_clients: u64,
    pub query_domains: BTreeMap<String, u64>,
    pub blocked_domains: BTreeMap<String, u64>,
    pub query_types: BTreeMap<String, u64>,
    pub protocol_types: BTreeMap<String, u64>,
    pub clients: BTreeMap<String, ClientCounter>,
}

impl StatCounter {
    fn insert_top(map: &mut BTreeMap<String, u64>, key: &str) {
        if let Some(count) = map.get_mut(key) {
            *count = count.saturating_add(1);
        } else if map.len() < STATS_TOP_LIMIT {
            map.insert(key.to_owned(), 1);
        }
    }

    fn insert_client(clients: &mut BTreeMap<String, ClientCounter>, key: &str, rate_limited: bool) {
        if let Some(entry) = clients.get_mut(key) {
            entry.hits = entry.hits.saturating_add(1);
            entry.rate_limited |= rate_limited;
        } else if clients.len() < STATS_TOP_LIMIT {
            clients.insert(
                key.to_owned(),
                ClientCounter {
                    hits: 1,
                    rate_limited,
                },
            );
        }
    }

    /// Apply one recorded query. Mirrors upstream `StatsManager.StatCounter.Update`.
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        source: QuerySource,
        rcode: ResponseCode,
        qtype: RecordType,
        client: Option<&str>,
        domain: Option<&str>,
        protocol: Option<&str>,
        dropped: bool,
        rate_limited: bool,
    ) {
        self.total_queries = self.total_queries.saturating_add(1);
        if let Some(protocol) = protocol {
            Self::insert_top(&mut self.protocol_types, protocol);
        }
        if dropped {
            self.total_dropped = self.total_dropped.saturating_add(1);
            if rate_limited && let Some(client) = client {
                Self::insert_client(&mut self.clients, client, true);
                self.total_clients = self.clients.len() as u64;
            }
            return;
        }

        match rcode {
            ResponseCode::NoError => {
                self.total_no_error = self.total_no_error.saturating_add(1);
                if source != QuerySource::Blocked
                    && let Some(domain) = domain
                {
                    Self::insert_top(&mut self.query_domains, domain);
                }
            }
            ResponseCode::ServFail => {
                self.total_server_failure = self.total_server_failure.saturating_add(1);
            }
            ResponseCode::NXDomain => {
                self.total_nx_domain = self.total_nx_domain.saturating_add(1);
            }
            ResponseCode::Refused => {
                self.total_refused = self.total_refused.saturating_add(1);
            }
            _ => {}
        }

        match source {
            QuerySource::Authoritative => {
                self.total_authoritative = self.total_authoritative.saturating_add(1);
            }
            QuerySource::Forwarder | QuerySource::Recursor => {
                self.total_recursive = self.total_recursive.saturating_add(1);
            }
            QuerySource::Cache => {
                self.total_cached = self.total_cached.saturating_add(1);
            }
            QuerySource::Blocked => {
                self.total_blocked = self.total_blocked.saturating_add(1);
                if let Some(domain) = domain {
                    Self::insert_top(&mut self.blocked_domains, domain);
                }
            }
            QuerySource::Refused | QuerySource::Error | QuerySource::Other => {}
        }

        Self::insert_top(&mut self.query_types, &qtype_mnemonic(qtype));
        if let Some(client) = client {
            Self::insert_client(&mut self.clients, client, false);
            self.total_clients = self.clients.len() as u64;
        }
    }

    fn merge(&mut self, other: &Self) {
        self.total_queries = self.total_queries.saturating_add(other.total_queries);
        self.total_no_error = self.total_no_error.saturating_add(other.total_no_error);
        self.total_server_failure = self
            .total_server_failure
            .saturating_add(other.total_server_failure);
        self.total_nx_domain = self.total_nx_domain.saturating_add(other.total_nx_domain);
        self.total_refused = self.total_refused.saturating_add(other.total_refused);
        self.total_authoritative = self
            .total_authoritative
            .saturating_add(other.total_authoritative);
        self.total_recursive = self.total_recursive.saturating_add(other.total_recursive);
        self.total_cached = self.total_cached.saturating_add(other.total_cached);
        self.total_blocked = self.total_blocked.saturating_add(other.total_blocked);
        self.total_dropped = self.total_dropped.saturating_add(other.total_dropped);
        for (name, count) in &other.query_domains {
            let entry = self.query_domains.entry(name.clone()).or_default();
            *entry = entry.saturating_add(*count);
        }
        for (name, count) in &other.blocked_domains {
            let entry = self.blocked_domains.entry(name.clone()).or_default();
            *entry = entry.saturating_add(*count);
        }
        for (name, count) in &other.query_types {
            let entry = self.query_types.entry(name.clone()).or_default();
            *entry = entry.saturating_add(*count);
        }
        for (name, count) in &other.protocol_types {
            let entry = self.protocol_types.entry(name.clone()).or_default();
            *entry = entry.saturating_add(*count);
        }
        for (client, counter) in &other.clients {
            let entry = self.clients.entry(client.clone()).or_default();
            entry.hits = entry.hits.saturating_add(counter.hits);
            entry.rate_limited |= counter.rate_limited;
        }
        self.total_clients = self.clients.len() as u64;
    }

    fn series_counts(&self) -> SeriesCounts {
        SeriesCounts {
            total_queries: self.total_queries,
            total_no_error: self.total_no_error,
            total_server_failure: self.total_server_failure,
            total_nx_domain: self.total_nx_domain,
            total_refused: self.total_refused,
            total_authoritative: self.total_authoritative,
            total_recursive: self.total_recursive,
            total_cached: self.total_cached,
            total_blocked: self.total_blocked,
            total_dropped: self.total_dropped,
            total_clients: self.total_clients,
        }
    }

    fn top_clients(&self, limit: usize) -> Vec<TopClient> {
        let mut list: Vec<TopClient> = self
            .clients
            .iter()
            .map(|(name, counter)| TopClient {
                name: name.clone(),
                hits: counter.hits,
                rate_limited: counter.rate_limited,
            })
            .collect();
        list.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.name.cmp(&b.name)));
        list.truncate(limit);
        list
    }

    fn top_domains(&self, map: &BTreeMap<String, u64>, limit: usize) -> Vec<TopStat> {
        let mut list: Vec<TopStat> = map
            .iter()
            .map(|(name, hits)| TopStat {
                name: name.clone(),
                hits: *hits,
            })
            .collect();
        list.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.name.cmp(&b.name)));
        list.truncate(limit);
        list
    }
}

fn qtype_mnemonic(record_type: RecordType) -> String {
    let label = QTYPE_LABELS[qtype_bucket(record_type)];
    label.to_owned()
}

/// Query counts carried by one point of the main dashboard chart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeriesCounts {
    pub total_queries: u64,
    pub total_no_error: u64,
    pub total_server_failure: u64,
    pub total_nx_domain: u64,
    pub total_refused: u64,
    pub total_authoritative: u64,
    pub total_recursive: u64,
    pub total_cached: u64,
    pub total_blocked: u64,
    pub total_dropped: u64,
    pub total_clients: u64,
}

/// One point of the main time-series chart. `label_unix` is the interval end
/// (minute/hour) or interval start (day/month), matching upstream labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeriesPoint {
    pub label_unix: u64,
    pub counts: SeriesCounts,
}

/// One top-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopStat {
    pub name: String,
    pub hits: u64,
}

/// One top-client entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopClient {
    pub name: String,
    pub hits: u64,
    pub rate_limited: bool,
}

/// Time range accepted by the dashboard stats endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardRange {
    LastHour,
    LastDay,
    LastWeek,
    LastMonth,
    LastYear,
    Custom { start_unix: u64, end_unix: u64 },
}

/// Bucket granularity used by a dashboard range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardGranularity {
    Minute,
    Hour,
    Day,
    Month,
}

/// Snapshot used to build the dashboard JSON response.
#[derive(Debug, Clone)]
pub struct DashboardData {
    pub stats: StatCounter,
    pub granularity: DashboardGranularity,
    pub points: Vec<SeriesPoint>,
    pub top_clients: Vec<TopClient>,
    pub top_domains: Vec<TopStat>,
    pub top_blocked_domains: Vec<TopStat>,
}

/// One recent query kept in the in-memory query log ring for the dashboard's
/// "Show Query Logs" action.
#[derive(Debug, Clone, Serialize)]
pub struct RecentQuery {
    pub timestamp_unix: u64,
    pub client: String,
    pub domain: String,
    pub query_type: String,
    pub rcode: String,
    pub protocol: String,
    pub response_type: String,
    pub dropped: bool,
}

/// Maximum number of recent queries retained in memory.
const RECENT_QUERY_LIMIT: usize = 1000;

/// Kind of list returned by the top-stats endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopStatsKind {
    TopClients,
    TopDomains,
    TopBlockedDomains,
}

/// Interval buckets for the dashboard time ranges.
#[derive(Debug, Default)]
struct StatsHistory {
    minutes: BTreeMap<u64, StatCounter>,
    hours: BTreeMap<u64, StatCounter>,
    days: BTreeMap<u64, StatCounter>,
    months: BTreeMap<i64, StatCounter>,
    last_pruned_minute: u64,
}

impl StatsHistory {
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        now: u64,
        source: QuerySource,
        rcode: ResponseCode,
        qtype: RecordType,
        client: Option<&str>,
        domain: Option<&str>,
        protocol: Option<&str>,
        dropped: bool,
        rate_limited: bool,
    ) {
        let minute = now / 60;
        let hour = now / 3600;
        let day = now / 86_400;
        let month = month_key(now);
        self.minutes.entry(minute).or_default().apply(
            source,
            rcode,
            qtype,
            client,
            domain,
            protocol,
            dropped,
            rate_limited,
        );
        self.hours.entry(hour).or_default().apply(
            source,
            rcode,
            qtype,
            client,
            domain,
            protocol,
            dropped,
            rate_limited,
        );
        self.days.entry(day).or_default().apply(
            source,
            rcode,
            qtype,
            client,
            domain,
            protocol,
            dropped,
            rate_limited,
        );
        self.months.entry(month).or_default().apply(
            source,
            rcode,
            qtype,
            client,
            domain,
            protocol,
            dropped,
            rate_limited,
        );
        if minute != self.last_pruned_minute {
            self.prune(now);
            self.last_pruned_minute = minute;
        }
    }

    fn prune(&mut self, now: u64) {
        let minute = now / 60;
        let hour = now / 3600;
        let day = now / 86_400;
        let month = month_key(now);
        let keep_minute = minute.saturating_sub(MINUTE_RETENTION - 1);
        self.minutes.retain(|key, _| *key >= keep_minute);
        let keep_hour = hour.saturating_sub(HOUR_RETENTION - 1);
        self.hours.retain(|key, _| *key >= keep_hour);
        let keep_day = day.saturating_sub(DAY_RETENTION - 1);
        self.days.retain(|key, _| *key >= keep_day);
        let keep_month = month - (MONTH_RETENTION - 1);
        self.months.retain(|key, _| *key >= keep_month);
    }
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Month index (`year * 12 + month - 1`) for a Unix timestamp.
fn month_key(unix_secs: u64) -> i64 {
    let days = (unix_secs / 86_400) as i64;
    let (year, month, _) = civil_from_days(days);
    year * 12 + i64::from(month) - 1
}

fn month_start_unix(key: i64) -> u64 {
    if key < 0 {
        return 0;
    }
    let year = key.div_euclid(12);
    let month = (key.rem_euclid(12) + 1) as u32;
    let days = days_from_civil(year, month, 1);
    if days < 0 {
        0
    } else {
        (days as u64).saturating_mul(86_400)
    }
}

fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
    }
}

/// Normalize a query name for top-domain accounting: lowercase, no trailing
/// dot, and the root name stored as the empty string.
pub fn normalize_domain_name(name: &Name) -> String {
    let text = name.to_string().to_ascii_lowercase();
    let text = text.trim_end_matches('.');
    if text.is_empty() {
        String::new()
    } else {
        text.to_owned()
    }
}

/// Normalize an IPv4-mapped IPv6 address to its IPv4 form.
pub fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        ip => ip,
    }
}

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
    dropped: AtomicU64,
    stale_served: AtomicU64,
    qpm_limited: AtomicU64,
    latency_total_us: AtomicU64,
    latency_samples: AtomicU64,
    ring: QpsRing,
    history: Mutex<StatsHistory>,
    unique_clients: Mutex<BTreeSet<String>>,
    recent_queries: Mutex<VecDeque<RecentQuery>>,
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
            dropped: AtomicU64::new(0),
            stale_served: AtomicU64::new(0),
            qpm_limited: AtomicU64::new(0),
            latency_total_us: AtomicU64::new(0),
            latency_samples: AtomicU64::new(0),
            ring: QpsRing::new(),
            history: Mutex::new(StatsHistory::default()),
            unique_clients: Mutex::new(BTreeSet::new()),
            recent_queries: Mutex::new(VecDeque::new()),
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

    /// Add one end-to-end query latency sample (request received to response
    /// built). The mean is served by [`Stats::avg_latency_us`].
    pub fn record_latency(&self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.latency_total_us.fetch_add(micros, Ordering::Relaxed);
        self.latency_samples.fetch_add(1, Ordering::Relaxed);
    }

    /// Mean end-to-end query latency in microseconds since start, or `0` when
    /// no sample has been recorded yet.
    pub fn avg_latency_us(&self) -> u64 {
        let samples = self.latency_samples.load(Ordering::Relaxed);
        self.latency_total_us
            .load(Ordering::Relaxed)
            .checked_div(samples)
            .unwrap_or(0)
    }

    /// Number of latency samples recorded (one per completed query).
    pub fn latency_samples(&self) -> u64 {
        self.latency_samples.load(Ordering::Relaxed)
    }

    /// Mean queries per second over the last minute.
    pub fn qps_1m(&self) -> f64 {
        self.ring.sum(unix_now(), 60) as f64 / 60.0
    }

    /// Record one answered query without client, domain or transport details.
    /// This is the lifetime-only form kept for callers that have no request
    /// context (and for tests).
    pub fn record(&self, source: QuerySource, rcode: ResponseCode, qtype: RecordType) {
        self.record_detail(
            unix_now(),
            source,
            rcode,
            qtype,
            None,
            None,
            None,
            false,
            false,
        );
    }

    /// Record one answered query with the details needed by the dashboard
    /// charts and top lists.
    pub fn record_response(
        &self,
        source: QuerySource,
        rcode: ResponseCode,
        qtype: RecordType,
        client: IpAddr,
        qname: &Name,
        transport: Transport,
    ) {
        let client = client_key(client);
        let domain = normalize_domain_name(qname);
        let protocol = transport_label(transport);
        self.record_detail(
            unix_now(),
            source,
            rcode,
            qtype,
            Some(&client),
            Some(&domain),
            Some(protocol),
            false,
            false,
        );
    }

    /// Record one query dropped by the QPM limiter (no DNS response sent).
    pub fn record_dropped(&self, client: IpAddr, transport: Transport) {
        let client = client_key(client);
        let protocol = transport_label(transport);
        self.record_detail(
            unix_now(),
            QuerySource::Other,
            ResponseCode::NoError,
            RecordType::A,
            Some(&client),
            None,
            Some(protocol),
            true,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_detail(
        &self,
        now: u64,
        source: QuerySource,
        rcode: ResponseCode,
        qtype: RecordType,
        client: Option<&str>,
        domain: Option<&str>,
        protocol: Option<&str>,
        is_dropped: bool,
        rate_limited: bool,
    ) {
        self.total.fetch_add(1, Ordering::Relaxed);
        self.ring.record(now);
        if is_dropped {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            let rcode_index = usize::from(u16::from(rcode) & 0x0FFF);
            self.rcodes[rcode_index].fetch_add(1, Ordering::Relaxed);
            self.sources[source.index()].fetch_add(1, Ordering::Relaxed);
            self.qtypes[qtype_bucket(qtype)].fetch_add(1, Ordering::Relaxed);
            if source == QuerySource::Blocked {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(client) = client {
            let mut unique = self
                .unique_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if unique.len() < 100_000 {
                unique.insert(client.to_owned());
            }
        }
        let mut history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        history.record(
            now,
            source,
            rcode,
            qtype,
            client,
            domain,
            protocol,
            is_dropped,
            rate_limited,
        );
        drop(history);
        let mut recent = self
            .recent_queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if recent.len() >= RECENT_QUERY_LIMIT {
            recent.pop_front();
        }
        recent.push_back(RecentQuery {
            timestamp_unix: now,
            client: client.unwrap_or_default().to_owned(),
            domain: domain.unwrap_or_default().to_owned(),
            query_type: qtype_mnemonic(qtype),
            rcode: rcode_label(rcode),
            protocol: protocol.unwrap_or_default().to_owned(),
            response_type: if is_dropped {
                "Dropped".to_owned()
            } else {
                source.response_type_label().to_owned()
            },
            dropped: is_dropped,
        });
    }

    /// Most recent queries, newest first (at most 1000 are kept in memory).
    pub fn recent_queries(&self) -> Vec<RecentQuery> {
        let recent = self
            .recent_queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        recent.iter().rev().cloned().collect()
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
        let history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        StatsState {
            schema: STATS_STATE_SCHEMA,
            started_unix: self.started_unix,
            saved_unix: unix_now(),
            total_queries: self.total.load(Ordering::Relaxed),
            blocked_queries: self.blocked.load(Ordering::Relaxed),
            dropped_queries: self.dropped.load(Ordering::Relaxed),
            stale_served: self.stale_served.load(Ordering::Relaxed),
            qpm_limited: self.qpm_limited.load(Ordering::Relaxed),
            by_rcode,
            by_source,
            by_qtype,
            qps,
            minute_stats: history.minutes.clone(),
            hour_stats: history.hours.clone(),
            day_stats: history.days.clone(),
            month_stats: history.months.clone(),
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
        self.dropped
            .fetch_add(state.dropped_queries, Ordering::Relaxed);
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
        let mut history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        history.minutes = state.minute_stats.clone();
        history.hours = state.hour_stats.clone();
        history.days = state.day_stats.clone();
        history.months = state.month_stats.clone();
        history.prune(now);
        let mut unique = self
            .unique_clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for counter in history.minutes.values() {
            for client in counter.clients.keys() {
                if unique.len() < 100_000 {
                    unique.insert(client.clone());
                }
            }
        }
    }

    /// Build the dashboard data for `range` at the current time.
    pub fn dashboard(&self, range: DashboardRange) -> DashboardData {
        self.dashboard_at(range, unix_now())
    }

    /// Build the dashboard data for `range` at an explicit Unix time. Kept
    /// public so tests and integrations can pin the clock.
    pub fn dashboard_at(&self, range: DashboardRange, now: u64) -> DashboardData {
        let history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        let (granularity, buckets) = resolve_buckets(&history, range, now);
        let mut total = StatCounter::default();
        let mut points = Vec::with_capacity(buckets.len());
        for (label_unix, counter) in buckets {
            if let Some(counter) = counter {
                total.merge(counter);
                points.push(SeriesPoint {
                    label_unix,
                    counts: counter.series_counts(),
                });
            } else {
                points.push(SeriesPoint {
                    label_unix,
                    counts: SeriesCounts::default(),
                });
            }
        }
        DashboardData {
            top_clients: total.top_clients(10),
            top_domains: total.top_domains(&total.query_domains, 10),
            top_blocked_domains: total.top_domains(&total.blocked_domains, 10),
            stats: total,
            granularity,
            points,
        }
    }

    /// Build the top list for `kind` over `range`, capped at `limit` entries.
    pub fn top_stats(
        &self,
        range: DashboardRange,
        kind: TopStatsKind,
        limit: usize,
    ) -> Vec<TopStat> {
        self.top_stats_at(range, kind, limit, unix_now())
    }

    /// Top list at an explicit time (for tests).
    pub fn top_stats_at(
        &self,
        range: DashboardRange,
        kind: TopStatsKind,
        limit: usize,
        now: u64,
    ) -> Vec<TopStat> {
        let limit = limit.clamp(1, STATS_TOP_LIMIT);
        let history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, buckets) = resolve_buckets(&history, range, now);
        let mut total = StatCounter::default();
        for (_, counter) in buckets {
            if let Some(counter) = counter {
                total.merge(counter);
            }
        }
        match kind {
            TopStatsKind::TopClients => total
                .top_clients(limit)
                .into_iter()
                .map(|client| TopStat {
                    name: client.name,
                    hits: client.hits,
                })
                .collect(),
            TopStatsKind::TopDomains => total.top_domains(&total.query_domains, limit),
            TopStatsKind::TopBlockedDomains => total.top_domains(&total.blocked_domains, limit),
        }
    }

    /// Build the top client list (with rate-limit flags) over `range`.
    pub fn top_clients(&self, range: DashboardRange, limit: usize) -> Vec<TopClient> {
        self.top_clients_at(range, limit, unix_now())
    }

    /// Top clients at an explicit time (for tests).
    pub fn top_clients_at(&self, range: DashboardRange, limit: usize, now: u64) -> Vec<TopClient> {
        let limit = limit.clamp(1, STATS_TOP_LIMIT);
        let history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, buckets) = resolve_buckets(&history, range, now);
        let mut total = StatCounter::default();
        for (_, counter) in buckets {
            if let Some(counter) = counter {
                total.merge(counter);
            }
        }
        total.top_clients(limit)
    }

    /// Sorted query response breakdown: Authoritative, Recursive, Cached,
    /// Blocked, Dropped (upstream's fixed doughnut order).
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

        let total_clients = self
            .unique_clients
            .lock()
            .map(|unique| unique.len() as u64)
            .unwrap_or(0);

        StatsSnapshot {
            started_at_unix: self.started_unix,
            uptime_secs: self.started_at.elapsed().as_secs(),
            total_queries: self.total.load(Ordering::Relaxed),
            blocked_queries: self.blocked.load(Ordering::Relaxed),
            dropped_queries: self.dropped.load(Ordering::Relaxed),
            total_clients,
            stale_served: self.stale_served.load(Ordering::Relaxed),
            qpm_limited: self.qpm_limited.load(Ordering::Relaxed),
            qps_1m: self.ring.sum(now, 60) as f64 / 60.0,
            qps_5m: self.ring.sum(now, 300) as f64 / 300.0,
            avg_latency_us: self.avg_latency_us(),
            latency_samples: self.latency_samples.load(Ordering::Relaxed),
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

/// Resolve a range into `(granularity, [(label_unix, counter)])`.
fn resolve_buckets(
    history: &StatsHistory,
    range: DashboardRange,
    now: u64,
) -> (DashboardGranularity, Vec<(u64, Option<&StatCounter>)>) {
    let mut out = Vec::new();
    match range {
        DashboardRange::LastHour => {
            let now_minute = now / 60;
            let first = now_minute.saturating_sub(59);
            for index in 0..60 {
                let key = first + index;
                out.push((
                    key.saturating_add(1).saturating_mul(60),
                    history.minutes.get(&key),
                ));
            }
            (DashboardGranularity::Minute, out)
        }
        DashboardRange::LastDay => {
            let now_hour = now / 3600;
            let first = now_hour.saturating_sub(23);
            for index in 0..24 {
                let key = first + index;
                out.push((
                    key.saturating_add(1).saturating_mul(3600),
                    history.hours.get(&key),
                ));
            }
            (DashboardGranularity::Hour, out)
        }
        DashboardRange::LastWeek => {
            let today = now / 86_400;
            let first = today.saturating_sub(6);
            for index in 0..7 {
                let key = first + index;
                out.push((key.saturating_mul(86_400), history.days.get(&key)));
            }
            (DashboardGranularity::Day, out)
        }
        DashboardRange::LastMonth => {
            let today = now / 86_400;
            let first = today.saturating_sub(30);
            for index in 0..31 {
                let key = first + index;
                out.push((key.saturating_mul(86_400), history.days.get(&key)));
            }
            (DashboardGranularity::Day, out)
        }
        DashboardRange::LastYear => {
            let current = month_key(now);
            let first = current - 11;
            for index in 0..12 {
                let key = first + index;
                out.push((month_start_unix(key), history.months.get(&key)));
            }
            (DashboardGranularity::Month, out)
        }
        DashboardRange::Custom {
            start_unix,
            end_unix,
        } => {
            let start = start_unix.min(end_unix);
            let end = end_unix.max(start_unix);
            let span = end.saturating_sub(start);
            let days = span / 86_400;
            if days + 1 > 7 {
                let first = start / 86_400;
                let count = (days + 1).min(10_000);
                for index in 0..count {
                    let key = first + index;
                    out.push((key.saturating_mul(86_400), history.days.get(&key)));
                }
                (DashboardGranularity::Day, out)
            } else {
                let hours = span / 3600;
                if hours + 1 > 3 {
                    let first = start / 3600;
                    let count = hours + 1;
                    for index in 0..count {
                        let key = first + index;
                        out.push((
                            key.saturating_add(1).saturating_mul(3600),
                            history.hours.get(&key),
                        ));
                    }
                    (DashboardGranularity::Hour, out)
                } else {
                    let minutes = span / 60;
                    let first = start / 60;
                    let count = minutes + 1;
                    for index in 0..count {
                        let key = first + index;
                        out.push((
                            key.saturating_add(1).saturating_mul(60),
                            history.minutes.get(&key),
                        ));
                    }
                    (DashboardGranularity::Minute, out)
                }
            }
        }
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
    pub dropped_queries: u64,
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
    /// Interval history for the dashboard charts and top lists.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub minute_stats: BTreeMap<u64, StatCounter>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub hour_stats: BTreeMap<u64, StatCounter>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub day_stats: BTreeMap<u64, StatCounter>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub month_stats: BTreeMap<i64, StatCounter>,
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
    pub dropped_queries: u64,
    pub total_clients: u64,
    pub stale_served: u64,
    pub qpm_limited: u64,
    pub qps_1m: f64,
    pub qps_5m: f64,
    /// Mean end-to-end query latency in microseconds (`0` with no samples).
    pub avg_latency_us: u64,
    /// Number of latency samples behind `avg_latency_us`.
    pub latency_samples: u64,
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

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_at(
        stats: &Stats,
        now: u64,
        source: QuerySource,
        rcode: ResponseCode,
        qtype: RecordType,
        client: &str,
        domain: &str,
        transport: Transport,
    ) {
        let domain = name(domain);
        let domain = normalize_domain_name(&domain);
        let client = client_key(ip(client));
        let protocol = transport_label(transport);
        stats.record_detail(
            now,
            source,
            rcode,
            qtype,
            Some(&client),
            Some(&domain),
            Some(protocol),
            false,
            false,
        );
    }

    #[test]
    fn averages_query_latency() {
        let stats = Stats::new();
        assert_eq!(stats.avg_latency_us(), 0);
        stats.record_latency(Duration::from_micros(500));
        stats.record_latency(Duration::from_micros(1500));
        assert_eq!(stats.latency_samples(), 2);
        assert_eq!(stats.avg_latency_us(), 1000);
        let snapshot = stats.snapshot(crate::cache::CacheStats::default());
        assert_eq!(snapshot.avg_latency_us, 1000);
        assert_eq!(snapshot.latency_samples, 2);
    }

    #[test]
    fn counts_queries() {
        let stats = Stats::new();
        stats.record(QuerySource::Cache, ResponseCode::NoError, RecordType::A);
        stats.record(QuerySource::Cache, ResponseCode::NoError, RecordType::AAAA);
        stats.record(QuerySource::Blocked, ResponseCode::NXDomain, RecordType::A);
        let snapshot = stats.snapshot(crate::cache::CacheStats::default());
        assert_eq!(snapshot.total_queries, 3);
        assert_eq!(snapshot.blocked_queries, 1);
        assert_eq!(snapshot.total_clients, 0);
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

    #[test]
    fn record_response_tracks_dashboard_details() {
        let stats = Stats::new();
        stats.record_response(
            QuerySource::Cache,
            ResponseCode::NoError,
            RecordType::A,
            ip("192.0.2.10"),
            &name("Example.COM."),
            Transport::Udp,
        );
        stats.record_response(
            QuerySource::Blocked,
            ResponseCode::NXDomain,
            RecordType::AAAA,
            ip("192.0.2.10"),
            &name("ads.example.com."),
            Transport::Tcp,
        );
        stats.record_response(
            QuerySource::Authoritative,
            ResponseCode::NoError,
            RecordType::A,
            ip("::ffff:192.0.2.10"),
            &name("local.example."),
            Transport::Doh,
        );
        stats.record_dropped(ip("192.0.2.20"), Transport::Udp);

        let data = stats.dashboard(DashboardRange::LastHour);
        assert_eq!(data.stats.total_queries, 4);
        assert_eq!(data.stats.total_no_error, 2);
        assert_eq!(data.stats.total_nx_domain, 1);
        assert_eq!(data.stats.total_cached, 1);
        assert_eq!(data.stats.total_blocked, 1);
        assert_eq!(data.stats.total_authoritative, 1);
        assert_eq!(data.stats.total_dropped, 1);
        assert_eq!(data.stats.total_clients, 2);
        assert_eq!(data.stats.query_domains.get("example.com"), Some(&1));
        assert_eq!(data.stats.query_domains.get("local.example"), Some(&1));
        assert_eq!(data.stats.blocked_domains.get("ads.example.com"), Some(&1));
        assert_eq!(data.top_clients[0].name, "192.0.2.10");
        assert_eq!(data.top_clients[0].hits, 3);
        assert_eq!(data.top_domains.len(), 2);
        assert_eq!(data.top_blocked_domains[0].name, "ads.example.com");
        assert_eq!(data.stats.protocol_types.get("Https"), Some(&1));
        assert_eq!(
            stats.top_stats(DashboardRange::LastHour, TopStatsKind::TopClients, 10)[0].name,
            "192.0.2.10"
        );
    }

    #[test]
    fn dashboard_ranges_bucket_at_the_right_granularity() {
        let stats = Stats::new();
        // Fixed reference time: 2026-12-26T12:34:56Z.
        let now = 1_798_288_496u64;
        record_at(
            &stats,
            now - 30,
            QuerySource::Cache,
            ResponseCode::NoError,
            RecordType::A,
            "192.0.2.1",
            "one.example",
            Transport::Udp,
        );
        record_at(
            &stats,
            now - 2 * 3600,
            QuerySource::Recursor,
            ResponseCode::NoError,
            RecordType::AAAA,
            "192.0.2.2",
            "two.example",
            Transport::Tcp,
        );
        record_at(
            &stats,
            now - 3 * 86_400,
            QuerySource::Authoritative,
            ResponseCode::NoError,
            RecordType::A,
            "192.0.2.3",
            "three.example",
            Transport::Udp,
        );

        let hour = stats.dashboard_at(DashboardRange::LastHour, now);
        assert_eq!(hour.granularity, DashboardGranularity::Minute);
        assert_eq!(hour.points.len(), 60);
        assert_eq!(hour.stats.total_queries, 1);
        assert_eq!(
            hour.stats.total_queries,
            hour.points
                .iter()
                .map(|p| p.counts.total_queries)
                .sum::<u64>()
        );

        let day = stats.dashboard_at(DashboardRange::LastDay, now);
        assert_eq!(day.granularity, DashboardGranularity::Hour);
        assert_eq!(day.points.len(), 24);
        assert_eq!(day.stats.total_queries, 2);

        let week = stats.dashboard_at(DashboardRange::LastWeek, now);
        assert_eq!(week.granularity, DashboardGranularity::Day);
        assert_eq!(week.points.len(), 7);
        assert_eq!(week.stats.total_queries, 3);

        let month = stats.dashboard_at(DashboardRange::LastMonth, now);
        assert_eq!(month.points.len(), 31);
        assert_eq!(month.stats.total_queries, 3);

        let year = stats.dashboard_at(DashboardRange::LastYear, now);
        assert_eq!(year.granularity, DashboardGranularity::Month);
        assert_eq!(year.points.len(), 12);
        assert_eq!(year.stats.total_queries, 3);

        let custom = stats.dashboard_at(
            DashboardRange::Custom {
                start_unix: now - 3600,
                end_unix: now,
            },
            now,
        );
        assert_eq!(custom.granularity, DashboardGranularity::Minute);
        assert_eq!(custom.stats.total_queries, 1);
    }

    #[test]
    fn history_prunes_old_buckets() {
        let stats = Stats::new();
        let now = 1_798_288_496u64;
        for offset in 0..5 {
            record_at(
                &stats,
                now + offset * 86_400,
                QuerySource::Cache,
                ResponseCode::NoError,
                RecordType::A,
                "192.0.2.1",
                "one.example",
                Transport::Udp,
            );
        }
        // Recording five years later prunes all old intervals.
        let far = now + 5 * 365 * 86_400;
        record_at(
            &stats,
            far,
            QuerySource::Cache,
            ResponseCode::NoError,
            RecordType::A,
            "192.0.2.1",
            "one.example",
            Transport::Udp,
        );
        let data = stats.dashboard_at(DashboardRange::LastYear, far);
        assert_eq!(data.stats.total_queries, 1);
        assert_eq!(data.points.len(), 12);
    }
}
