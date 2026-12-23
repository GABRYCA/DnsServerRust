//! Per-client query-per-minute (QPM) rate limiting.
//!
//! Limits are configured as `(network, udp_per_min, tcp_per_min)` tuples.
//! Every matching tuple is evaluated and the most specific one that is over
//! its budget decides the fate of the query. An unspecified network address
//! (`0.0.0.0/32`, `::/56`, …) is treated as a family-wide template: it
//! matches every client of that family and buckets them by the configured
//! prefix length, which is what the Technitium defaults rely on.
//!
//! Counts live in a ring of one-minute buckets per `(network, class)` tuple,
//! so the window is a plain moving average without any periodic sweep.

use std::{
    collections::HashMap,
    net::IpAddr,
    str::FromStr,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::{
    config::{QpmLimitConfig, ServerConfig},
    error::{Error, Result},
};

/// Upper bound on tracked `(network, class)` tuples; stale ones are pruned
/// (and the maps cleared if that is not enough) so spoofed source addresses
/// cannot grow memory without bound.
const MAX_TRACKED_KEYS: usize = 65_536;

/// Default tuples used when `server.qpm_limits` is empty (upstream defaults).
const DEFAULT_LIMITS: [(&str, u64, u64); 5] = [
    ("0.0.0.0/32", 600, 600),
    ("0.0.0.0/24", 6000, 6000),
    ("::/128", 600, 600),
    ("::/64", 1200, 1200),
    ("::/56", 6000, 6000),
];

/// Transport class of an incoming query. DoH shares the TCP budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QueryClass {
    Udp,
    Tcp,
    Doh,
}

impl QueryClass {
    /// Class used for the counter buckets.
    fn bucket(self) -> Self {
        match self {
            Self::Doh => Self::Tcp,
            other => other,
        }
    }
}

/// What the server should do with a query that exceeded its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QpmDecision {
    /// Under the limit (or bypassed): process normally.
    Allow,
    /// UDP only: answer with an empty truncated response so the client
    /// retries over TCP.
    SlipTc,
    /// UDP only: silently drop the datagram.
    Drop,
    /// TCP: refuse to serve the query (v1 sends no response).
    RefuseTcp,
    /// DoH: answer with HTTP 429.
    TooManyRequests,
}

#[derive(Debug, Clone)]
struct LimitRule {
    network: IpNet,
    /// `true` when `network` is the unspecified address: the rule applies to
    /// the whole family instead of the literal prefix.
    wildcard: bool,
    udp_per_min: u64,
    tcp_per_min: u64,
}

impl LimitRule {
    fn matches(&self, peer: IpAddr) -> bool {
        if self.network.contains(&peer) {
            return true;
        }
        self.wildcard && self.network.addr().is_ipv4() == peer.is_ipv4()
    }

    fn limit(&self, class: QueryClass) -> u64 {
        match class {
            QueryClass::Udp => self.udp_per_min,
            QueryClass::Tcp | QueryClass::Doh => self.tcp_per_min,
        }
    }
}

/// One-minute buckets for a single tuple.
#[derive(Debug, Clone)]
struct MinuteRing {
    /// `(minute, count)` indexed by `minute % slots.len()`.
    slots: Vec<(u64, u64)>,
}

impl MinuteRing {
    fn new(minutes: usize) -> Self {
        Self {
            slots: vec![(0, 0); minutes.max(1)],
        }
    }

    fn record(&mut self, minute: u64) {
        let index = (minute as usize) % self.slots.len();
        let slot = &mut self.slots[index];
        if slot.0 == minute {
            slot.1 = slot.1.saturating_add(1);
        } else {
            *slot = (minute, 1);
        }
    }

    fn window_total(&self, minute: u64) -> u64 {
        let window = self.slots.len() as u64;
        let start = minute.saturating_sub(window.saturating_sub(1));
        self.slots
            .iter()
            .filter(|(stamp, _)| *stamp >= start && *stamp <= minute)
            .map(|(_, count)| *count)
            .sum()
    }

    fn is_active(&self, minute: u64, window: u64) -> bool {
        let start = minute.saturating_sub(window.saturating_sub(1));
        self.slots
            .iter()
            .any(|(stamp, count)| *count > 0 && *stamp >= start && *stamp <= minute)
    }
}

#[derive(Debug, Default)]
struct State {
    window: HashMap<(IpNet, QueryClass), MinuteRing>,
    /// How many times each tuple already exceeded its limit; drives the UDP
    /// slip/drop alternation.
    exceeded: HashMap<(IpNet, QueryClass), u64>,
}

impl State {
    fn prune(&mut self, minute: u64, window: u64) {
        self.window.retain(|_, ring| ring.is_active(minute, window));
        let window_map = &self.window;
        self.exceeded.retain(|key, _| window_map.contains_key(key));
        if self.window.len() >= MAX_TRACKED_KEYS {
            self.window.clear();
            self.exceeded.clear();
        }
    }
}

/// Query-per-minute limiter shared by the UDP, TCP and DoH transports.
#[derive(Debug)]
pub struct RateLimiter {
    enabled: bool,
    rules: Vec<LimitRule>,
    bypass: Vec<IpNet>,
    sample_minutes: u64,
    state: Mutex<State>,
    limited: AtomicU64,
}

impl RateLimiter {
    /// Build the limiter from configuration. Fails on an invalid CIDR.
    pub fn new(config: &ServerConfig) -> Result<Self> {
        let rules = if config.qpm_limits.is_empty() {
            DEFAULT_LIMITS
                .iter()
                .map(|(network, udp, tcp)| {
                    rule_from(&QpmLimitConfig {
                        network: (*network).into(),
                        udp_per_min: *udp,
                        tcp_per_min: *tcp,
                    })
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            config
                .qpm_limits
                .iter()
                .map(rule_from)
                .collect::<Result<Vec<_>>>()?
        };
        let bypass = config
            .qpm_bypass
            .iter()
            .map(|entry| parse_cidr(entry))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            enabled: config.qpm_enabled,
            rules,
            bypass,
            sample_minutes: u64::from(config.qpm_sample_minutes.max(1)),
            state: Mutex::new(State::default()),
            limited: AtomicU64::new(0),
        })
    }

    /// Decide the fate of one query using the wall clock.
    pub fn check(&self, peer: IpAddr, class: QueryClass) -> QpmDecision {
        if !self.enabled {
            // The clock read is not free and the limiter is disabled most of
            // the time in benchmarks and small deployments.
            return QpmDecision::Allow;
        }
        self.check_at(peer, class, unix_now())
    }

    /// Decide the fate of one query at `now_secs` (injectable for tests).
    pub fn check_at(&self, peer: IpAddr, class: QueryClass, now_secs: u64) -> QpmDecision {
        if !self.enabled {
            return QpmDecision::Allow;
        }
        if self.bypass.iter().any(|network| network.contains(&peer)) {
            return QpmDecision::Allow;
        }

        let minute = now_secs / 60;
        let bucket_class = class.bucket();
        // One lock acquisition for the whole query: most peers match two or
        // three rules and every `record` used to take the mutex again.
        let mut state = self.lock();
        // Most specific tuple that is over budget, if any.
        let mut exceeded: Option<(IpNet, u8)> = None;
        for rule in &self.rules {
            let limit = rule.limit(bucket_class);
            if limit == 0 || !rule.matches(peer) {
                continue;
            }
            let Some(group) = group_for(peer, rule.network.prefix_len()) else {
                continue;
            };
            let total = record(
                &mut state,
                (group, bucket_class),
                minute,
                self.sample_minutes,
            );
            if total / self.sample_minutes >= limit {
                let prefix = rule.network.prefix_len();
                if exceeded
                    .map(|(_, current)| prefix > current)
                    .unwrap_or(true)
                {
                    exceeded = Some((group, prefix));
                }
            }
        }

        let Some((group, _)) = exceeded else {
            return QpmDecision::Allow;
        };
        self.limited.fetch_add(1, Ordering::Relaxed);
        match class {
            QueryClass::Udp => {
                let attempt = state.exceeded.entry((group, QueryClass::Udp)).or_insert(0);
                let current = *attempt;
                *attempt = attempt.wrapping_add(1);
                // Half of the excess UDP traffic gets a truncated answer so
                // clients fall back to TCP; the rest is dropped.
                if current.is_multiple_of(2) {
                    QpmDecision::SlipTc
                } else {
                    QpmDecision::Drop
                }
            }
            QueryClass::Tcp => QpmDecision::RefuseTcp,
            QueryClass::Doh => QpmDecision::TooManyRequests,
        }
    }

    /// How many queries were limited so far.
    pub fn limited(&self) -> u64 {
        self.limited.load(Ordering::Relaxed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Record one query for `key` and return its window total. Assumes the
/// caller already holds the state lock.
fn record(state: &mut State, key: (IpNet, QueryClass), minute: u64, sample_minutes: u64) -> u64 {
    if !state.window.contains_key(&key) && state.window.len() >= MAX_TRACKED_KEYS {
        state.prune(minute, sample_minutes);
    }
    let ring = state
        .window
        .entry(key)
        .or_insert_with(|| MinuteRing::new(sample_minutes as usize));
    ring.record(minute);
    ring.window_total(minute)
}

fn rule_from(config: &QpmLimitConfig) -> Result<LimitRule> {
    let network = parse_cidr(&config.network)?;
    Ok(LimitRule {
        network,
        wildcard: network.addr().is_unspecified(),
        udp_per_min: config.udp_per_min,
        tcp_per_min: config.tcp_per_min,
    })
}

/// Parse `a.b.c.d/nn`, or a bare address as a host prefix.
fn parse_cidr(value: &str) -> Result<IpNet> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::Config("empty network entry".into()));
    }
    if value.contains('/') {
        IpNet::from_str(value)
            .map_err(|err| Error::Config(format!("invalid network {value:?}: {err}")))
    } else {
        IpAddr::from_str(value)
            .map(IpNet::from)
            .map_err(|err| Error::Config(format!("invalid address {value:?}: {err}")))
    }
}

/// Network of `peer` at `prefix_len`, used as the counter bucket.
fn group_for(peer: IpAddr, prefix_len: u8) -> Option<IpNet> {
    IpNet::new(peer, prefix_len)
        .ok()
        .map(|network| network.trunc())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(network: &str, udp: u64, tcp: u64) -> QpmLimitConfig {
        QpmLimitConfig {
            network: network.into(),
            udp_per_min: udp,
            tcp_per_min: tcp,
        }
    }

    fn config(limits: Vec<QpmLimitConfig>, sample_minutes: u32) -> ServerConfig {
        ServerConfig {
            qpm_limits: limits,
            qpm_sample_minutes: sample_minutes,
            ..ServerConfig::default()
        }
    }

    fn peer(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn default_v4_rules_match_every_client() {
        let limiter = RateLimiter::new(&ServerConfig::default()).unwrap();
        let mut decision = QpmDecision::Allow;
        // 600/min over a 5 minute window: the 3000th query crosses the /32
        // default while the /24 default (6000) is still fine.
        for _ in 0..3000 {
            decision = limiter.check_at(peer("192.168.1.5"), QueryClass::Udp, 1000);
        }
        assert_eq!(decision, QpmDecision::SlipTc);
        assert!(limiter.limited() > 0);
    }

    #[test]
    fn default_v6_rules_match_every_client() {
        let limiter = RateLimiter::new(&ServerConfig::default()).unwrap();
        let mut decision = QpmDecision::Allow;
        for _ in 0..3000 {
            decision = limiter.check_at(peer("2001:db8::1"), QueryClass::Udp, 1000);
        }
        assert_eq!(decision, QpmDecision::SlipTc);
    }

    #[test]
    fn bypass_wins_over_limits() {
        let config = ServerConfig {
            qpm_limits: vec![rule("0.0.0.0/0", 1, 1)],
            qpm_bypass: vec!["192.168.0.0/16".into()],
            qpm_sample_minutes: 1,
            ..ServerConfig::default()
        };
        let limiter = RateLimiter::new(&config).unwrap();
        for _ in 0..100 {
            assert_eq!(
                limiter.check_at(peer("192.168.1.1"), QueryClass::Udp, 0),
                QpmDecision::Allow
            );
        }
        // A client outside the bypass list is limited immediately.
        assert_eq!(
            limiter.check_at(peer("10.0.0.1"), QueryClass::Udp, 0),
            QpmDecision::SlipTc
        );
    }

    #[test]
    fn averages_over_the_sample_window() {
        let limiter = RateLimiter::new(&config(vec![rule("10.0.0.0/8", 2, 0)], 2)).unwrap();
        let client = peer("10.1.2.3");
        // limit 2/min over 2 minutes: the average reaches 2 at 4 queries.
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::Allow
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::Allow
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::Allow
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::SlipTc
        );
        // Two minutes later the old bucket left the window.
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 120),
            QpmDecision::Allow
        );
    }

    #[test]
    fn udp_slips_then_drops() {
        let limiter = RateLimiter::new(&config(vec![rule("0.0.0.0/0", 1, 0)], 1)).unwrap();
        let client = peer("203.0.113.9");
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::SlipTc
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::Drop
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Udp, 0),
            QpmDecision::SlipTc
        );
    }

    #[test]
    fn tcp_refuses_and_doh_returns_429() {
        let limiter = RateLimiter::new(&config(vec![rule("0.0.0.0/0", 0, 1)], 1)).unwrap();
        let client = peer("203.0.113.9");
        assert_eq!(
            limiter.check_at(client, QueryClass::Tcp, 0),
            QpmDecision::RefuseTcp
        );
        assert_eq!(
            limiter.check_at(client, QueryClass::Doh, 0),
            QpmDecision::TooManyRequests
        );
    }

    #[test]
    fn zero_limit_is_unlimited() {
        let limiter = RateLimiter::new(&config(vec![rule("0.0.0.0/0", 0, 0)], 1)).unwrap();
        for _ in 0..1000 {
            assert_eq!(
                limiter.check_at(peer("198.51.100.7"), QueryClass::Udp, 0),
                QpmDecision::Allow
            );
        }
    }

    #[test]
    fn disabled_limiter_allows_everything() {
        let limiter = RateLimiter::new(&ServerConfig {
            qpm_enabled: false,
            qpm_limits: vec![rule("0.0.0.0/0", 1, 1)],
            qpm_sample_minutes: 1,
            ..ServerConfig::default()
        })
        .unwrap();
        for _ in 0..10 {
            assert_eq!(
                limiter.check_at(peer("198.51.100.7"), QueryClass::Udp, 0),
                QpmDecision::Allow
            );
        }
    }

    #[test]
    fn rejects_invalid_networks() {
        assert!(RateLimiter::new(&config(vec![rule("not-a-network", 1, 1)], 5)).is_err());
        assert!(
            RateLimiter::new(&ServerConfig {
                qpm_bypass: vec!["10.0.0.0/99".into()],
                ..ServerConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn buckets_by_prefix_group() {
        // Two clients of the same /24 share the /24 bucket.
        let limiter = RateLimiter::new(&config(vec![rule("0.0.0.0/24", 2, 0)], 1)).unwrap();
        assert_eq!(
            limiter.check_at(peer("192.0.2.1"), QueryClass::Udp, 0),
            QpmDecision::Allow
        );
        // Second client in 192.0.2.0/24: average is 2 >= 1.
        assert_eq!(
            limiter.check_at(peer("192.0.2.2"), QueryClass::Udp, 0),
            QpmDecision::SlipTc
        );
    }
}
