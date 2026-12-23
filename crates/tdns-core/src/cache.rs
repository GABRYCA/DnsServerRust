//! Concurrent DNS response cache with per-entry TTL aging.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use moka::future::Cache;
use serde::{Deserialize, Serialize};
use tdns_proto::{
    dns::{DNSClass, Message, Name, RData, RecordType, ResponseCode},
    message::{RequestView, age_message},
    name::NameExt,
};

use crate::config::CacheConfig;

/// Cache key: one entry per question plus the DNSSEC-relevant request flags.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: DNSClass,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    message: Message,
    inserted: Instant,
    expires: Instant,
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
    config: CacheConfig,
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
            config,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
        }
    }

    pub fn key_for(request: &RequestView<'_>) -> CacheKey {
        let question = request.question();
        CacheKey {
            name: question.name().canonical(),
            qtype: question.query_type(),
            qclass: question.query_class(),
            dnssec_ok: request.dnssec_ok(),
            checking_disabled: request.checking_disabled(),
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
        self.config.enabled
    }

    pub async fn get(&self, key: &CacheKey) -> Option<Message> {
        if !self.config.enabled {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Some(entry) = self.inner.get(key).await else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let now = Instant::now();
        if entry.expires <= now {
            self.inner.invalidate(key).await;
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut message = entry.message.clone();
        let elapsed = now.duration_since(entry.inserted).as_secs();
        if elapsed > 0 {
            age_message(&mut message, u32::try_from(elapsed).unwrap_or(u32::MAX));
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(message)
    }

    pub async fn insert(&self, key: CacheKey, message: &Message) {
        if !self.config.enabled || !Self::is_cacheable(message) {
            return;
        }
        let Some(ttl) = self.effective_ttl(message) else {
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
            record.ttl = record.ttl.clamp(self.config.min_ttl, self.config.max_ttl);
        }
        if stored.answers.is_empty() {
            for record in &mut stored.authorities {
                if record.record_type() == RecordType::SOA {
                    record.ttl = record.ttl.min(ttl);
                }
            }
        }

        let now = Instant::now();
        let entry = CacheEntry {
            message: stored,
            inserted: now,
            expires: now + Duration::from_secs(u64::from(ttl)),
        };
        if self.inner.entry_count() >= self.config.max_entries {
            return;
        }
        self.inner.insert(key, Arc::new(entry)).await;
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn flush(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            entries: self.inner.entry_count(),
        }
    }

    fn effective_ttl(&self, message: &Message) -> Option<u32> {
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
            soa_ttl.min(self.config.negative_ttl)
        };
        Some(raw.clamp(self.config.min_ttl, self.config.max_ttl))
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
            .insert(key.clone(), &positive("example.com.", 60))
            .await;
        let cached = cache.get(&key).await.expect("cached");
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
            .insert(key.clone(), &positive("example.com.", 60))
            .await;

        tokio::time::advance(Duration::from_secs(10)).await;
        let cached = cache.get(&key).await.unwrap();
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
            .insert(key.clone(), &negative("missing.example.com.", 300, 60))
            .await;
        let cached = cache.get(&key).await.unwrap();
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
        cache.insert(key.clone(), &truncated).await;
        assert!(cache.get(&key).await.is_none());

        let mut failure = positive("example.com.", 60);
        failure.metadata.response_code = ResponseCode::ServFail;
        cache.insert(key.clone(), &failure).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn separates_dnssec_and_cd_keys() {
        let cache = DnsCache::new(config());
        let plain = DnsCache::key_for(&request("example.com.", RecordType::A, false));
        let dnssec = DnsCache::key_for(&request("example.com.", RecordType::A, true));
        assert_ne!(plain, dnssec);
        cache
            .insert(plain.clone(), &positive("example.com.", 60))
            .await;
        assert!(cache.get(&plain).await.is_some());
        assert!(cache.get(&dnssec).await.is_none());
    }

    #[tokio::test]
    async fn clamps_ttl_to_maximum() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(key.clone(), &positive("example.com.", 999_999))
            .await;
        assert_eq!(cache.get(&key).await.unwrap().answers[0].ttl, 3600);
    }

    #[tokio::test]
    async fn flush_removes_entries() {
        let cache = DnsCache::new(config());
        let request = request("example.com.", RecordType::A, false);
        let key = DnsCache::key_for(&request);
        cache
            .insert(key.clone(), &positive("example.com.", 60))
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
        cache.insert(key.clone(), &message).await;
        assert!(cache.get(&key).await.is_some());
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[test]
    fn weigher_grows_with_message_size() {
        let small_key = CacheKey {
            name: name("example.com."),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
            checking_disabled: false,
        };
        let now = Instant::now();
        let small = Arc::new(CacheEntry {
            message: positive("example.com.", 60),
            inserted: now,
            expires: now + Duration::from_secs(60),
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
            inserted: now,
            expires: now + Duration::from_secs(60),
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
}
