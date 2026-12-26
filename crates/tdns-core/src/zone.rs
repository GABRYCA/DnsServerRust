//! Authoritative zone storage, BIND-format parsing and RFC 1034/4592 lookup.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    op::ResponseCode,
    rr::{DNSClass, Name, RData, Record, RecordType},
    serialize::txt::Parser,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;
use tokio::sync::mpsc::Sender;

use crate::{
    apps::record::{APP_RECORD_TYPE, AppRecordData, extract_app_records, is_app_type},
    dnssec::{DnssecAlgorithm, DnssecStatus, RolloverStatus, SigningOverlay},
    error::{Error, Result},
    update::UpdateError,
};

pub use crate::apps::record::record_text;

/// Zone role. Everything but the runtime state lives in the zone's metadata
/// sidecar, so the role survives restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ZoneKind {
    /// Authoritative zone edited locally.
    #[default]
    Primary,
    /// Authoritative copy maintained by AXFR/IXFR from its primaries.
    Secondary {
        primaries: Vec<SocketAddr>,
        /// Name of the configured TSIG key used for outgoing transfers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tsig_key: Option<String>,
    },
    /// Only serves as a resolution hint: queries below it are resolved
    /// iteratively starting at `primaries`.
    Stub { primaries: Vec<SocketAddr> },
    /// Queries below it are forwarded to `targets` instead of the global
    /// forwarders/recursor.
    Forwarder { targets: Vec<FwdTarget> },
}

impl ZoneKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary { .. } => "secondary",
            Self::Stub { .. } => "stub",
            Self::Forwarder { .. } => "forwarder",
        }
    }

    pub fn is_primary(&self) -> bool {
        matches!(self, Self::Primary)
    }

    pub fn is_secondary(&self) -> bool {
        matches!(self, Self::Secondary { .. })
    }

    pub fn is_stub(&self) -> bool {
        matches!(self, Self::Stub { .. })
    }

    pub fn is_forwarder(&self) -> bool {
        matches!(self, Self::Forwarder { .. })
    }

    /// The primary server addresses of a secondary or stub zone.
    pub fn primaries(&self) -> &[SocketAddr] {
        match self {
            Self::Secondary { primaries, .. } | Self::Stub { primaries } => primaries,
            _ => &[],
        }
    }
}

/// Transport used to reach one forwarder target of a forwarder zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FwdProtocol {
    #[default]
    Udp,
    Tcp,
    Tls,
    /// DNS-over-HTTPS. The legacy `httpsJson` spelling is accepted and
    /// coerced to plain HTTPS, mirroring upstream.
    #[serde(alias = "httpsJson")]
    Https,
    /// DNS-over-QUIC (RFC 9250).
    Doq,
}

/// One upstream of a forwarder zone. `socket` is always the dial address;
/// for encrypted transports a hostname identity can be pinned on top via
/// `host` (the socket IP then becomes the pinned dial IP, while SNI/cert
/// verification use `host`/`sni`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FwdTarget {
    pub socket: SocketAddr,
    #[serde(default)]
    pub protocol: FwdProtocol,
    /// TLS/HTTPS identity hostname. `None` = use the socket IP literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// HTTPS request path. `None` selects `/dns-query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// TLS server name (SNI) override. `None` uses `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

/// Persistent per-zone settings, stored as `<zonefile-stem>.meta.json` beside
/// the zone file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ZoneMeta {
    pub kind: ZoneKind,
    /// TSIG key names accepted (and required) for zone transfers of this zone.
    pub xfr_tsig_keys: Vec<String>,
    /// Excluded from loading.
    pub disabled: bool,
    /// Send NOTIFY to the zone's nameservers after changes.
    pub notify: bool,
    /// Unix time of the last successful secondary refresh, so the SOA expire
    /// timer survives a restart.
    pub last_success_unix: Option<u64>,
    /// Serial applied by that refresh.
    pub last_serial: Option<u32>,
    /// TSIG key names authorized to send dynamic updates to this zone.
    /// Empty means no key is authorized.
    pub update_tsig_keys: Vec<String>,
    /// Network ACL (same syntax as `zones.allow_axfr_from`) of peers allowed
    /// to send dynamic updates to this zone. Empty means no peer is allowed.
    pub update_acl: Vec<String>,
    /// Zone was imported by cluster configuration sync. Such zones are
    /// removed when they disappear from the primary's snapshot; locally
    /// created zones are never touched by the sync.
    #[serde(default)]
    pub cluster_managed: bool,
    /// This zone is an RFC 9432 catalog zone (provider or consumer).
    #[serde(default)]
    pub is_catalog: bool,
    /// Canonical ASCII name of the catalog zone this zone is a member of,
    /// set only for catalog-provisioned members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_zone: Option<String>,
    /// Explicit NOTIFY peers for this zone (cluster nodes), on any port.
    /// They are added to the NS-derived targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify_targets: Vec<SocketAddr>,
}

impl Default for ZoneMeta {
    fn default() -> Self {
        Self {
            kind: ZoneKind::Primary,
            xfr_tsig_keys: Vec::new(),
            disabled: false,
            notify: true,
            last_success_unix: None,
            last_serial: None,
            update_tsig_keys: Vec::new(),
            update_acl: Vec::new(),
            cluster_managed: false,
            is_catalog: false,
            catalog_zone: None,
            notify_targets: Vec::new(),
        }
    }
}

/// Options accepted when creating a zone through the API.
#[derive(Debug, Clone, Default)]
pub struct ZoneCreateOptions {
    pub kind: ZoneKind,
    pub xfr_tsig_keys: Vec<String>,
}

/// Runtime state of a secondary zone (in-memory only; a restart reloads the
/// last transferred zone file).
#[derive(Debug, Clone, Default)]
pub struct SecondaryRuntime {
    /// Whether queries are answered authoritatively. Cleared when the SOA
    /// expire timer runs out without a successful refresh.
    pub active: bool,
    pub last_success: Option<Instant>,
    pub last_serial: u32,
    /// Absolute authority deadline derived from the primary's EDNS EXPIRE
    /// value (RFC 7314). When set it is the authoritative remaining lifetime;
    /// `last_success` plus the SOA expire timer is only the fallback.
    pub expire_deadline: Option<Instant>,
}

impl SecondaryRuntime {
    /// Whether the zone's authority has run out: the EDNS EXPIRE deadline
    /// when one is known, otherwise the SOA expire timer since the last
    /// successful refresh.
    fn expired(&self, soa_expire: u32) -> bool {
        match self.expire_deadline {
            Some(deadline) => Instant::now() >= deadline,
            None => match self.last_success {
                Some(last) => last.elapsed() > Duration::from_secs(u64::from(soa_expire)),
                None => true,
            },
        }
    }
}

/// One serial-to-serial difference kept for IXFR answers.
#[derive(Debug, Clone)]
pub struct DiffSeq {
    pub from: u32,
    pub to: u32,
    /// SOA of the old and new versions, used to frame the IXFR answer
    /// (RFC 1995: `old SOA, deletes, new SOA, adds`).
    pub old_soa: Record,
    pub new_soa: Record,
    pub deletes: Vec<Record>,
    pub adds: Vec<Record>,
    pub created: Instant,
    /// Wall-clock creation time, persisted in the IXFR journal across
    /// restarts (`created` is monotonic and cannot be stored).
    pub created_unix: u64,
}

/// Public description of a loaded zone.
#[derive(Debug, Clone)]
pub struct ZoneInfo {
    pub name: Name,
    pub kind: ZoneKind,
    pub record_count: usize,
    pub serial: u32,
    pub file: PathBuf,
    /// `"unsigned"` or `"signed-nsec-<algorithm>"`.
    pub dnssec_status: String,
}

/// Outcome of loading a zone directory.
#[derive(Debug, Default)]
pub struct ZoneLoadReport {
    pub loaded: usize,
    pub failed: Vec<(PathBuf, String)>,
}

/// `*.<name>`.
fn wildcard_name(name: &Name) -> std::result::Result<Name, hickory_proto::ProtoError> {
    Name::from_ascii(format!("*.{}", name.to_ascii()))
}

/// Default TTL for zone text records without an explicit TTL, matching the
/// API record parser's `$TTL 300`.
const DEFAULT_TEXT_TTL: u32 = 300;

/// The ancestor of `qname` with exactly one more label than `encloser`.
fn next_closer_name(qname: &Name, encloser: &Name) -> Name {
    let skip =
        usize::from(qname.num_labels()).saturating_sub(usize::from(encloser.num_labels()) + 1);
    let labels: Vec<_> = qname.iter().skip(skip).collect();
    Name::from_labels(labels).unwrap_or_else(|_| qname.clone())
}

/// APP record surfaced by a zone lookup: the record that a DNS app handler
/// must process instead of answering the question normally.
#[derive(Debug, Clone)]
pub struct AppRecordHit {
    /// Zone the APP record belongs to.
    pub zone: Name,
    /// Owner of the APP record (the exact name, an ancestor or a wildcard).
    pub owner: Name,
    pub ttl: u32,
    pub record: AppRecordData,
}

impl AppRecordHit {
    /// Whether the APP record was found at a wildcard owner.
    pub fn is_wildcard(&self) -> bool {
        self.owner.to_ascii().starts_with("*.")
    }
}

/// Result of an authoritative lookup.
#[derive(Debug, Clone, Default)]
pub struct ZoneAnswer {
    pub rcode: ResponseCode,
    pub authoritative: bool,
    /// Set when the zone exists but cannot answer (a secondary zone that
    /// expired or has not transferred yet). The pipeline replies REFUSED
    /// instead of falling through to recursion.
    pub inactive: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    /// APP record to dispatch to a DNS app instead of answering. Never part
    /// of `answers`: APP records are processed, not returned to clients.
    pub app: Option<AppRecordHit>,
}

/// In-memory contents of one zone. Visible to `crate::dnssec`, which signs a
/// snapshot without ever modifying it.
#[derive(Debug, Clone, Default)]
pub(crate) struct ZoneData {
    pub(crate) records: HashMap<Name, HashMap<RecordType, Vec<Record>>>,
    /// Every existing name: record owners plus empty non-terminals.
    pub(crate) existing: HashSet<Name>,
    /// NSEC3 chain index when this (secondary) zone holds transferred NSEC3
    /// records; primary zones keep the chain in their signing overlay.
    pub(crate) nsec3: Option<Arc<crate::dnssec::Nsec3Index>>,
    /// At least one NS RRset below the apex: the delegation walk can be
    /// skipped entirely otherwise (the common case).
    pub(crate) has_delegations: bool,
    /// At least one APP record: the closest-APP walk is skipped otherwise.
    pub(crate) has_app_records: bool,
    pub(crate) soa: Option<Record>,
    pub(crate) serial: u32,
}

impl ZoneData {
    pub(crate) fn insert(&mut self, record: Record) {
        let owner = record.name.canonical();
        let record_type = record.record_type();
        if record_type == RecordType::SOA
            && let RData::SOA(soa) = &record.data
        {
            self.serial = soa.serial;
        }
        if record_type == RecordType::SOA {
            self.soa = Some(record.clone());
        }
        let set = self
            .records
            .entry(owner)
            .or_default()
            .entry(record_type)
            .or_default();
        set.retain(|existing| existing.data != record.data);
        set.push(record);
    }

    pub(crate) fn rebuild_existing(&mut self, origin: &Name) {
        let mut existing = HashSet::new();
        for owner in self.records.keys() {
            let mut name = owner.clone();
            loop {
                existing.insert(name.canonical());
                if &name == origin {
                    break;
                }
                match name.parent_name() {
                    Some(parent) => name = parent,
                    None => break,
                }
            }
        }
        existing.insert(origin.clone());
        self.existing = existing;
        self.has_delegations = self
            .records
            .iter()
            .any(|(owner, types)| owner != origin && types.contains_key(&RecordType::NS));
        self.has_app_records = self
            .records
            .values()
            .any(|types| types.contains_key(&APP_RECORD_TYPE));
        self.nsec3 =
            crate::dnssec::Nsec3Index::from_zone_records(origin, &self.records).map(Arc::new);
    }

    /// Whether `name` is a real zone name (as opposed to a synthetic NSEC3
    /// hashed owner, whose only records are NSEC3/RRSIG).
    pub(crate) fn is_real_name(&self, name: &Name) -> bool {
        match self.records.get(&name.canonical()) {
            None => self.existing.contains(&name.canonical()),
            Some(types) => !types
                .keys()
                .all(|t| matches!(t, RecordType::NSEC3 | RecordType::RRSIG)),
        }
    }

    fn rrset(&self, name: &Name, record_type: RecordType) -> Option<&[Record]> {
        self.records
            .get(&name.canonical())
            .and_then(|types| types.get(&record_type))
            .map(Vec::as_slice)
    }

    /// The NSEC whose (owner, next) interval covers `name`, wrapping around,
    /// among the NSEC records stored in this zone (a secondary of a signed
    /// zone, which has no signing overlay).
    fn covering_nsec(&self, name: &Name) -> Option<Record> {
        let name = name.canonical();
        let mut owners: Vec<&Name> = self
            .records
            .iter()
            .filter(|(_, types)| types.contains_key(&RecordType::NSEC))
            .map(|(owner, _)| owner)
            .collect();
        if owners.is_empty() {
            return None;
        }
        owners.sort();
        let owner = owners
            .iter()
            .rev()
            .find(|owner| ***owner <= name)
            .copied()
            .unwrap_or_else(|| owners.last().copied().unwrap());
        self.rrset(owner, RecordType::NSEC)
            .and_then(|set| set.first())
            .cloned()
    }

    fn flatten(&self) -> Vec<Record> {
        let mut records: Vec<Record> = self
            .records
            .values()
            .flat_map(|types| types.values().flatten().cloned())
            .collect();
        sort_records(&mut records);
        records
    }

    pub(crate) fn soa(&self) -> Option<&Record> {
        self.soa.as_ref()
    }

    fn bump_serial(&mut self, origin: &Name) -> Result<u32> {
        let origin = origin.canonical();
        let types = self
            .records
            .get_mut(&origin)
            .ok_or_else(|| Error::zone("zone apex has no records"))?;
        let soas = types
            .get_mut(&RecordType::SOA)
            .ok_or_else(|| Error::zone("zone has no SOA record"))?;
        let record = soas
            .first_mut()
            .ok_or_else(|| Error::zone("zone has an empty SOA set"))?;
        let mut soa = match &record.data {
            RData::SOA(soa) => soa.clone(),
            _ => return Err(Error::zone("apex SOA record has the wrong type")),
        };
        soa.serial = if soa.serial == u32::MAX {
            1
        } else {
            soa.serial + 1
        };
        let serial = soa.serial;
        *record = Record::from_rdata(record.name.clone(), record.ttl, RData::SOA(soa));
        self.soa = Some(record.clone());
        self.serial = serial;
        Ok(serial)
    }

    pub(crate) fn validate(&self, origin: &Name) -> Result<()> {
        let origin = origin.canonical();
        let soas = self
            .rrset(&origin, RecordType::SOA)
            .ok_or_else(|| Error::zone(format!("zone {origin} has no apex SOA record")))?;
        if soas.len() != 1 {
            return Err(Error::zone(format!(
                "zone {origin} must have exactly one apex SOA record, found {}",
                soas.len()
            )));
        }
        if self.rrset(&origin, RecordType::NS).is_none() {
            return Err(Error::zone(format!("zone {origin} has no apex NS record")));
        }
        for (owner, types) in &self.records {
            if !owner.is_subdomain_of(&origin) {
                return Err(Error::zone(format!(
                    "record owner {owner} is outside zone {origin}"
                )));
            }
            for records in types.values() {
                for record in records {
                    if record.dns_class != DNSClass::IN {
                        return Err(Error::zone(format!(
                            "record {owner} uses unsupported class {:?}",
                            record.dns_class
                        )));
                    }
                    if record.record_type() == RecordType::SOA && owner != &origin {
                        return Err(Error::zone(format!(
                            "SOA record found at non-apex owner {owner}"
                        )));
                    }
                }
            }
            if let Some(cnames) = types.get(&RecordType::CNAME) {
                if cnames.len() > 1 && cnames.iter().skip(1).any(|r| r.data != cnames[0].data) {
                    return Err(Error::zone(format!(
                        "owner {owner} has multiple CNAME targets"
                    )));
                }
                for record_type in types.keys() {
                    if !matches!(
                        record_type,
                        RecordType::CNAME
                            | RecordType::RRSIG
                            | RecordType::NSEC
                            | RecordType::NSEC3
                    ) {
                        return Err(Error::zone(format!(
                            "owner {owner} has a CNAME and a {record_type} record"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// A single authoritative zone with copy-on-write snapshots.
///
/// Everything mutable is shared through `Arc`, so a metadata update
/// ([`ZoneStore::update_meta`]) can build a replacement `Zone` with a new
/// [`ZoneMeta`] while in-flight queries and writers keep operating on the
/// same data, signing overlay, history and secondary state.
#[derive(Debug)]
pub struct Zone {
    origin: Name,
    meta: ZoneMeta,
    file: PathBuf,
    data: Arc<ArcSwap<ZoneData>>,
    /// DNSSEC records (DNSKEY, RRSIG, NSEC) generated from `data` and the keys
    /// on disk. Kept separate so the unsigned zone file stays the source of
    /// truth; `None` when the zone is unsigned.
    signing: Arc<ArcSwap<Option<Arc<SigningOverlay>>>>,
    write_lock: Arc<Mutex<()>>,
    /// Secondary-zone state. This is a `std` mutex (not `tokio`'s) because
    /// `Zone::query` is synchronous: the lock is only ever held for a few
    /// field reads and never across an await point.
    secondary_state: Arc<Mutex<SecondaryRuntime>>,
    /// Nameservers currently used by a stub zone, refreshed from its NS set.
    stub_servers: Arc<RwLock<Vec<SocketAddr>>>,
    /// Serial-to-serial differences for IXFR answers (in-memory only).
    history: Arc<Mutex<Vec<DiffSeq>>>,
    /// NOTIFY sink of the owning [`ZoneStore`], if one is installed.
    notify_tx: Arc<RwLock<Option<NotifySender>>>,
}

/// Number of IXFR differences kept per zone.
const MAX_HISTORY: usize = 64;

/// NOTIFY sink: zone origin plus the new serial.
pub type NotifySender = Sender<(Name, u32)>;

impl Zone {
    fn from_records(
        origin: Name,
        meta: ZoneMeta,
        file: PathBuf,
        records: impl IntoIterator<Item = Record>,
    ) -> Result<Self> {
        let origin = origin.canonical();
        let mut data = ZoneData::default();
        for record in records {
            data.insert(record);
        }
        data.rebuild_existing(&origin);
        // A secondary/stub/forwarder zone starts empty and is filled by a
        // transfer; only zones with data must be structurally valid.
        if meta.kind.is_primary() || data.soa.is_some() {
            data.validate(&origin)?;
        }
        data.serial = data
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(0);

        let stub_servers = meta.kind.primaries().to_vec();
        // A transferred secondary serves its on-disk copy until a refresh says
        // otherwise; without data it stays inactive until the first transfer.
        // When the metadata sidecar remembers the last successful refresh, the
        // SOA expire timer keeps running across restarts instead of resetting.
        let has_data = data.soa.is_some();
        let now_unix = unix_now_secs();
        let expire = data
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some(u32::try_from(soa.expire).unwrap_or(0)),
                _ => None,
            })
            .unwrap_or(0);
        let (active, last_success) = match meta.last_success_unix {
            Some(unix) if has_data => {
                let elapsed = now_unix.saturating_sub(unix);
                let last = Instant::now()
                    .checked_sub(Duration::from_secs(elapsed))
                    .unwrap_or_else(Instant::now);
                (expire == 0 || elapsed < u64::from(expire), Some(last))
            }
            _ => (has_data, has_data.then(Instant::now)),
        };
        let secondary_state = SecondaryRuntime {
            active,
            last_success,
            last_serial: meta.last_serial.unwrap_or(data.serial),
            expire_deadline: None,
        };
        let zone = Self {
            origin,
            meta,
            file,
            data: Arc::new(ArcSwap::from_pointee(data)),
            signing: Arc::new(ArcSwap::from_pointee(None)),
            write_lock: Arc::new(Mutex::new(())),
            secondary_state: Arc::new(Mutex::new(secondary_state)),
            stub_servers: Arc::new(RwLock::new(stub_servers)),
            history: Arc::new(Mutex::new(Vec::new())),
            notify_tx: Arc::new(RwLock::new(None)),
        };
        // Primary zones replay their IXFR journal so a restart does not force
        // every IXFR client back to AXFR.
        zone.load_history_journal();
        Ok(zone)
    }

    /// A replacement handle with `meta`, sharing every mutable part of this
    /// zone (data, signing overlay, write lock, secondary state, history and
    /// NOTIFY sink).
    fn with_meta(&self, meta: ZoneMeta) -> Self {
        Self {
            origin: self.origin.clone(),
            meta,
            file: self.file.clone(),
            data: Arc::clone(&self.data),
            signing: Arc::clone(&self.signing),
            write_lock: Arc::clone(&self.write_lock),
            secondary_state: Arc::clone(&self.secondary_state),
            stub_servers: Arc::clone(&self.stub_servers),
            history: Arc::clone(&self.history),
            notify_tx: Arc::clone(&self.notify_tx),
        }
    }

    fn from_text(
        expected_origin: Option<&Name>,
        text: &str,
        path: Option<PathBuf>,
        file: PathBuf,
        meta: ZoneMeta,
    ) -> Result<Self> {
        reject_includes(text)?;
        let origin = expected_origin.map(Name::canonical);
        // APP records use a Technitium-private type hickory cannot parse, so
        // they are decoded here and removed from the text before parsing.
        let (text, app_records) = extract_app_records(
            text,
            origin.as_ref().unwrap_or(&Name::root()),
            DEFAULT_TEXT_TTL,
        )?;
        let (parsed_origin, record_map) = Parser::new(&text, path, origin.clone())
            .parse()
            .map_err(|error| Error::zone(format!("cannot parse zone file: {error}")))?;
        if let Some(expected) = &origin
            && parsed_origin.canonical() != *expected
        {
            return Err(Error::zone(format!(
                "zone file origin {parsed_origin} does not match requested origin {expected}"
            )));
        }
        // Primary zone files never contain DNSSEC records (the signing overlay
        // regenerates them), so RRSIGs are stripped there. A secondary's zone
        // file is the transferred copy of a possibly signed zone: its DNSSEC
        // records are the only copy and must survive a reload. The text parser
        // cannot read DNSKEY/NSEC/RRSIG back, so they are stored in marker
        // comments (see DNSSEC_RECORD_MARKER).
        let keep_dnssec = meta.kind.is_secondary();
        let mut records = Vec::new();
        records.extend(app_records);
        for set in record_map.into_values() {
            if keep_dnssec {
                for record in set.records_with_rrsigs() {
                    records.push(record.clone());
                }
            } else {
                for record in set.records_without_rrsigs() {
                    records.push(record.clone());
                }
            }
        }
        if keep_dnssec {
            records.extend(extract_dnssec_markers(&text));
        }
        Self::from_records(parsed_origin, meta, file, records)
    }

    pub fn name(&self) -> &Name {
        &self.origin
    }

    /// Persistent settings of this zone.
    pub fn meta(&self) -> &ZoneMeta {
        &self.meta
    }

    /// Current kind (a snapshot of the metadata).
    pub fn kind(&self) -> &ZoneKind {
        &self.meta.kind
    }

    /// Whether `key_name` is listed as a TSIG key allowed to send dynamic
    /// updates to this zone.
    pub fn allows_update_tsig_key(&self, key_name: &Name) -> bool {
        let key_name = key_name.canonical();
        self.meta.update_tsig_keys.iter().any(|configured| {
            crate::tsig::parse_key_name(configured)
                .map(|name| name.canonical() == key_name)
                .unwrap_or(false)
        })
    }

    /// Path of the zone file.
    pub fn file(&self) -> &Path {
        &self.file
    }

    pub fn info(&self) -> ZoneInfo {
        let data = self.data.load();
        ZoneInfo {
            name: self.origin.clone(),
            kind: self.meta.kind.clone(),
            record_count: data
                .records
                .values()
                .flat_map(|types| types.values())
                .map(Vec::len)
                .sum(),
            serial: data.serial,
            file: self.file.clone(),
            dnssec_status: match self.signing().as_deref() {
                Some(overlay) if overlay.nsec3().is_some() => {
                    format!("signed-nsec3-{}", overlay.algorithm())
                }
                Some(overlay) => format!("signed-nsec-{}", overlay.algorithm()),
                None if data.nsec3.is_some() => "signed-nsec3-secondary".to_owned(),
                None => "unsigned".to_owned(),
            },
        }
    }

    /// Snapshot of the signing overlay, if the zone is signed.
    fn signing(&self) -> Option<Arc<SigningOverlay>> {
        let current = self.signing.load_full();
        match &*current {
            Some(overlay) => Some(Arc::clone(overlay)),
            None => None,
        }
    }

    /// Whether a signing overlay is currently installed (the zone is signed).
    pub fn is_signed(&self) -> bool {
        self.signing.load().is_some()
    }

    pub fn records(&self) -> Vec<Record> {
        self.data.load().flatten()
    }

    /// Lookup within this zone.
    ///
    /// Returns `None` for stub/forwarder zones (the pipeline resolves them
    /// through their servers), an `inactive` answer for an expired or not yet
    /// transferred secondary zone, and the authoritative answer otherwise.
    pub fn query(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> Option<ZoneAnswer> {
        match &self.meta.kind {
            ZoneKind::Stub { .. } | ZoneKind::Forwarder { .. } => return None,
            ZoneKind::Secondary { .. } => {
                if !self.secondary_active() {
                    return Some(ZoneAnswer {
                        rcode: ResponseCode::Refused,
                        inactive: true,
                        ..ZoneAnswer::default()
                    });
                }
            }
            ZoneKind::Primary => {}
        }
        Some(self.query_authoritative(qname, qtype, dnssec_ok))
    }

    /// RFC 1034/4592 lookup within this zone's data, with APP processing.
    ///
    /// APP records are never part of an answer: a query for the APP type (or
    /// any query that finds no RRset of its type at an existing name) surfaces
    /// the closest APP record in [`ZoneAnswer::app`] for the pipeline to
    /// dispatch to a DNS app.
    fn query_authoritative(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> ZoneAnswer {
        let qname = qname.canonical();
        if is_app_type(qtype) {
            let data = self.data.load();
            return self.app_query(&data, &qname);
        }
        let mut answer = self.query_authoritative_base(&qname, qtype, dnssec_ok);
        if answer.authoritative && answer.answers.is_empty() && answer.app.is_none() {
            let data = self.data.load();
            if data.has_app_records {
                answer.app = self.find_app(&data, &qname);
            }
        }
        answer
    }

    /// APP lookup for a question of the APP type: the closest APP record or a
    /// NODATA/NXDOMAIN negative answer.
    fn app_query(&self, data: &ZoneData, qname: &Name) -> ZoneAnswer {
        if let Some(hit) = self.find_app(data, qname) {
            return ZoneAnswer {
                rcode: ResponseCode::NoError,
                authoritative: true,
                app: Some(hit),
                ..ZoneAnswer::default()
            };
        }
        let rcode = if data.existing.contains(qname) {
            ResponseCode::NoError
        } else {
            ResponseCode::NXDomain
        };
        self.negative(data, qname, rcode, false)
    }

    /// The APP record at `name`, decoded, if any.
    fn app_at(&self, data: &ZoneData, name: &Name) -> Option<AppRecordHit> {
        let name = name.canonical();
        let record = data.rrset(&name, APP_RECORD_TYPE)?.first()?;
        let parsed = AppRecordData::from_record(record)?;
        Some(AppRecordHit {
            zone: self.origin.clone(),
            owner: name,
            ttl: record.ttl,
            record: parsed,
        })
    }

    /// Closest APP record for `qname`: the name itself, its nearest ancestor
    /// down to the apex, or a wildcard below the closest encloser (upstream's
    /// `AuthZoneManager` closest/apex semantics).
    fn find_app(&self, data: &ZoneData, qname: &Name) -> Option<AppRecordHit> {
        let qname = qname.canonical();
        let mut node = qname.clone();
        loop {
            if let Some(hit) = self.app_at(data, &node) {
                return Some(hit);
            }
            if node == self.origin {
                break;
            }
            match node.parent_name() {
                Some(parent) => node = parent,
                None => break,
            }
        }
        let mut encloser = qname.parent_name().unwrap_or_else(|| self.origin.clone());
        while !data.existing.contains(&encloser) && encloser != self.origin {
            match encloser.parent_name() {
                Some(parent) => encloser = parent,
                None => break,
            }
        }
        wildcard_name(&encloser)
            .ok()
            .and_then(|wildcard| self.app_at(data, &wildcard))
    }

    /// APP lookup used by forwarder zones before falling through to FWD.
    pub fn app_lookup(&self, qname: &Name) -> Option<AppRecordHit> {
        let data = self.data.load();
        self.find_app(&data, qname)
    }

    /// RFC 1034/4592 lookup within this zone's data.
    ///
    /// `qname` must already be canonical: the public entry points canonicalize
    /// once and the nested helpers rely on it.
    fn query_authoritative_base(
        &self,
        qname: &Name,
        qtype: RecordType,
        dnssec_ok: bool,
    ) -> ZoneAnswer {
        let data = self.data.load();

        if qname == &self.origin {
            return self.query_apex(&data, qtype, dnssec_ok);
        }

        // Delegation: the closest NS below the apex wins. Most zones have no
        // delegation at all, in which case the whole ancestor walk (a hash
        // lookup and a `Name` allocation per label) is skipped.
        if data.has_delegations {
            let mut node = qname.clone();
            while node != self.origin {
                if let Some(ns) = data.rrset(&node, RecordType::NS) {
                    if qtype == RecordType::DS && node == *qname {
                        return self.query_ds(&data, qname, dnssec_ok);
                    }
                    return self.referral(&data, &node, ns, dnssec_ok);
                }
                match node.parent_name() {
                    Some(parent) => node = parent,
                    None => break,
                }
            }
        }

        if data.existing.contains(qname) {
            if let Some(answer) = self.answer_at(&data, qname, qname, qtype, dnssec_ok, false) {
                return answer;
            }
            return self.negative(&data, qname, ResponseCode::NoError, dnssec_ok);
        }

        // Wildcard: source of synthesis is *.<closest encloser>.
        let mut encloser = qname.parent_name().unwrap_or_else(|| self.origin.clone());
        while !data.existing.contains(&encloser) && encloser != self.origin {
            match encloser.parent_name() {
                Some(parent) => encloser = parent,
                None => break,
            }
        }
        if let Ok(wildcard) = Name::from_ascii(format!("*.{}", encloser.to_ascii()))
            && data.existing.contains(&wildcard.canonical())
        {
            if let Some(mut answer) =
                self.answer_at(&data, &wildcard, qname, qtype, dnssec_ok, true)
            {
                self.push_next_closer_proof(&data, qname, dnssec_ok, &mut answer.authorities);
                return answer;
            }
            // The wildcard node exists but has no record of this type: this is
            // NODATA, not NXDOMAIN (RFC 4592).
            return self.negative(&data, qname, ResponseCode::NoError, dnssec_ok);
        }

        self.negative(&data, qname, ResponseCode::NXDomain, dnssec_ok)
    }

    fn query_apex(&self, data: &ZoneData, qtype: RecordType, dnssec_ok: bool) -> ZoneAnswer {
        if let Some(answer) =
            self.answer_at(data, &self.origin, &self.origin, qtype, dnssec_ok, false)
        {
            return answer;
        }
        self.negative(data, &self.origin, ResponseCode::NoError, dnssec_ok)
    }

    fn query_ds(&self, data: &ZoneData, qname: &Name, dnssec_ok: bool) -> ZoneAnswer {
        let mut answer = ZoneAnswer {
            rcode: ResponseCode::NoError,
            authoritative: true,
            ..ZoneAnswer::default()
        };
        let signing = self.signing();
        if let Some(ds) = data.rrset(qname, RecordType::DS) {
            answer.answers.extend(ds.iter().cloned());
            if dnssec_ok {
                self.push_rrsigs(
                    data,
                    signing.as_deref(),
                    qname,
                    qname,
                    Some(RecordType::DS),
                    &mut answer.answers,
                );
            }
        } else {
            self.push_soa(data, dnssec_ok, &mut answer.authorities);
            if dnssec_ok {
                self.push_nsec(
                    data,
                    signing.as_deref(),
                    qname,
                    true,
                    &mut answer.authorities,
                );
            }
        }
        answer
    }

    fn referral(
        &self,
        data: &ZoneData,
        delegation: &Name,
        ns: &[Record],
        dnssec_ok: bool,
    ) -> ZoneAnswer {
        let mut answer = ZoneAnswer {
            rcode: ResponseCode::NoError,
            authoritative: false,
            ..ZoneAnswer::default()
        };
        answer.authorities.extend(ns.iter().cloned());
        if dnssec_ok {
            let signing = self.signing();
            // The delegation NS RRset belongs to the child and is not signed
            // by the parent; only the DS (or its authenticated denial) is
            // authoritative here.
            if let Some(ds) = data.rrset(delegation, RecordType::DS) {
                answer.authorities.extend(ds.iter().cloned());
                self.push_rrsigs(
                    data,
                    signing.as_deref(),
                    delegation,
                    delegation,
                    Some(RecordType::DS),
                    &mut answer.authorities,
                );
            } else {
                self.push_nsec(
                    data,
                    signing.as_deref(),
                    delegation,
                    true,
                    &mut answer.authorities,
                );
            }
        }
        for target in ns.iter().filter_map(ns_target) {
            self.push_glue(data, &target, &mut answer.additionals);
        }
        answer
    }

    /// Answer a name that exists (exact or synthesized wildcard).
    #[allow(clippy::too_many_arguments)]
    fn answer_at(
        &self,
        data: &ZoneData,
        lookup: &Name,
        response_name: &Name,
        qtype: RecordType,
        dnssec_ok: bool,
        wildcard: bool,
    ) -> Option<ZoneAnswer> {
        // `lookup` is canonical: every caller walks down from a canonical
        // query name (or the zone origin).
        let signing = self.signing();
        let owner = |record: &Record| {
            if wildcard {
                Record::from_rdata(response_name.clone(), record.ttl, record.data.clone())
            } else {
                record.clone()
            }
        };

        let mut answer = ZoneAnswer {
            rcode: ResponseCode::NoError,
            authoritative: true,
            ..ZoneAnswer::default()
        };

        if let Some(rrsets) = data.records.get(lookup) {
            if qtype != RecordType::CNAME
                && qtype != RecordType::ANY
                && let Some(cnames) = rrsets.get(&RecordType::CNAME)
            {
                return Some(self.chase_cname(
                    data,
                    lookup,
                    response_name,
                    cnames,
                    qtype,
                    dnssec_ok,
                    wildcard,
                ));
            }

            if qtype == RecordType::ANY {
                for records in rrsets.values() {
                    for record in records {
                        // APP records are processed by the app pipeline,
                        // never returned as ordinary data (upstream skips
                        // them in ANY answers too).
                        if is_app_type(record.record_type()) {
                            continue;
                        }
                        if dnssec_ok || !record.record_type().is_dnssec() {
                            answer.answers.push(owner(record));
                        }
                    }
                }
                if dnssec_ok {
                    if let Some(signing) = &signing {
                        answer.answers.extend(
                            signing
                                .records_at(lookup)
                                .filter(|record| record.record_type() != RecordType::RRSIG)
                                .map(owner),
                        );
                    }
                    self.push_rrsigs(
                        data,
                        signing.as_deref(),
                        lookup,
                        response_name,
                        None,
                        &mut answer.answers,
                    );
                }
                return Some(answer);
            }

            if let Some(records) = rrsets.get(&qtype) {
                answer.answers.extend(records.iter().map(owner));
                if dnssec_ok {
                    self.push_rrsigs(
                        data,
                        signing.as_deref(),
                        lookup,
                        response_name,
                        Some(qtype),
                        &mut answer.answers,
                    );
                }
                // Additional-section processing for NS/MX/SRV answers.
                if matches!(qtype, RecordType::NS | RecordType::MX | RecordType::SRV) {
                    for target in records.iter().filter_map(|record| match &record.data {
                        RData::NS(ns) => Some(ns.0.clone()),
                        RData::MX(mx) => Some(mx.exchange.clone()),
                        RData::SRV(srv) => Some(srv.target.clone()),
                        _ => None,
                    }) {
                        self.push_glue(data, &target, &mut answer.additionals);
                    }
                }
                return Some(answer);
            }
        }

        // DNSSEC RRsets (DNSKEY, NSEC, RRSIG) are only kept in the signing
        // overlay, never in ZoneData.
        let signing = signing.as_deref()?;
        if !qtype.is_dnssec() {
            return None;
        }
        let mut found = false;
        for record in signing.records_at(lookup) {
            if record.record_type() == qtype {
                found = true;
                answer.answers.push(owner(record));
            }
        }
        if !found {
            return None;
        }
        if dnssec_ok && qtype != RecordType::RRSIG {
            self.push_rrsigs(
                data,
                Some(signing),
                lookup,
                response_name,
                Some(qtype),
                &mut answer.answers,
            );
        }
        Some(answer)
    }

    #[allow(clippy::too_many_arguments)]
    fn chase_cname(
        &self,
        data: &ZoneData,
        start: &Name,
        start_owner: &Name,
        cnames: &[Record],
        qtype: RecordType,
        dnssec_ok: bool,
        wildcard: bool,
    ) -> ZoneAnswer {
        let mut answer = ZoneAnswer {
            rcode: ResponseCode::NoError,
            authoritative: true,
            ..ZoneAnswer::default()
        };
        let signing = self.signing();
        let mut current = start.canonical();
        let mut owner = start_owner.clone();
        let mut first = true;
        let mut visited = HashSet::new();

        for _ in 0..8 {
            if !visited.insert(current.clone()) {
                break;
            }
            let records = if first {
                cnames.to_vec()
            } else {
                data.rrset(&current, RecordType::CNAME)
                    .unwrap_or_default()
                    .to_vec()
            };
            first = false;
            if records.is_empty() {
                break;
            }
            for record in &records {
                answer.answers.push(Record::from_rdata(
                    owner.clone(),
                    record.ttl,
                    record.data.clone(),
                ));
            }
            if dnssec_ok {
                self.push_rrsigs(
                    data,
                    signing.as_deref(),
                    &current,
                    &owner,
                    Some(RecordType::CNAME),
                    &mut answer.answers,
                );
                let _ = wildcard;
            }
            let Some(target) = records.first().and_then(cname_target) else {
                break;
            };
            if !target.is_subdomain_of(&self.origin) {
                return answer;
            }
            let target = target.canonical();
            if let Some(rrsets) = data.records.get(&target) {
                if let Some(records) = rrsets.get(&qtype) {
                    answer.answers.extend(records.iter().cloned());
                    if dnssec_ok {
                        self.push_rrsigs(
                            data,
                            signing.as_deref(),
                            &target,
                            &target,
                            Some(qtype),
                            &mut answer.answers,
                        );
                    }
                    return answer;
                }
                if qtype == RecordType::ANY {
                    for records in rrsets.values() {
                        answer.answers.extend(records.iter().cloned());
                    }
                    return answer;
                }
            }
            current = target;
            owner = current.clone();
        }

        if current.is_subdomain_of(&self.origin) && !data.existing.contains(&current) {
            answer.rcode = ResponseCode::NXDomain;
        }
        self.push_soa(data, dnssec_ok, &mut answer.authorities);
        answer
    }

    fn negative(
        &self,
        data: &ZoneData,
        qname: &Name,
        rcode: ResponseCode,
        dnssec_ok: bool,
    ) -> ZoneAnswer {
        let mut answer = ZoneAnswer {
            rcode,
            authoritative: true,
            ..ZoneAnswer::default()
        };
        self.push_soa(data, dnssec_ok, &mut answer.authorities);
        if dnssec_ok {
            let signing = self.signing();
            let signing_ref = signing.as_deref();
            if let Some(index) = self.nsec3_index(data, signing_ref) {
                self.push_nsec3_negative_proofs(
                    data,
                    signing_ref,
                    &index,
                    qname,
                    rcode,
                    &mut answer.authorities,
                );
            } else if rcode == ResponseCode::NXDomain {
                // RFC 4035 §3.1.3.3: covering NSEC for the next closer name
                // and for the wildcard below the closest encloser.
                let ce = self.closest_encloser(data, qname);
                let next_closer = next_closer_name(qname, &ce);
                self.push_nsec(
                    data,
                    signing_ref,
                    &next_closer,
                    false,
                    &mut answer.authorities,
                );
                if let Ok(wildcard) = wildcard_name(&ce) {
                    self.push_nsec(data, signing_ref, &wildcard, false, &mut answer.authorities);
                }
            } else if data.is_real_name(qname) {
                // NODATA at an existing name: its own NSEC.
                self.push_nsec(data, signing_ref, qname, true, &mut answer.authorities);
            } else {
                // Wildcard NODATA: covering proof for the next closer plus
                // the wildcard's own NSEC.
                let ce = self.closest_encloser(data, qname);
                let next_closer = next_closer_name(qname, &ce);
                self.push_nsec(
                    data,
                    signing_ref,
                    &next_closer,
                    false,
                    &mut answer.authorities,
                );
                if let Ok(wildcard) = wildcard_name(&ce) {
                    self.push_nsec(data, signing_ref, &wildcard, true, &mut answer.authorities);
                }
            }
        }
        answer
    }

    /// The active NSEC3 index: the signing overlay's for a primary zone, or
    /// the transferred chain of a secondary.
    fn nsec3_index(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
    ) -> Option<Arc<crate::dnssec::Nsec3Index>> {
        signing
            .and_then(|signing| signing.nsec3().cloned())
            .or_else(|| data.nsec3.clone())
    }

    /// The closest existing ancestor of `qname` (the origin at minimum),
    /// ignoring synthetic NSEC3 hashed owners.
    fn closest_encloser(&self, data: &ZoneData, qname: &Name) -> Name {
        let mut node = qname.parent_name().unwrap_or_else(|| self.origin.clone());
        loop {
            if node == self.origin || data.is_real_name(&node) {
                return node;
            }
            match node.parent_name() {
                Some(parent) => node = parent,
                None => return self.origin.clone(),
            }
        }
    }

    /// Append one NSEC3 record (deduplicated by owner) and its RRSIG.
    fn push_nsec3_record(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
        record: &Record,
        out: &mut Vec<Record>,
    ) {
        if out
            .iter()
            .any(|existing| existing.name == record.name && existing.data == record.data)
        {
            return;
        }
        let owner = record.name.clone();
        out.push(record.clone());
        self.push_rrsigs(data, signing, &owner, &owner, Some(RecordType::NSEC3), out);
    }

    /// RFC 5155 denial proofs: closest-encloser match, next-closer cover and
    /// wildcard cover/match as the case requires.
    fn push_nsec3_negative_proofs(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
        index: &crate::dnssec::Nsec3Index,
        qname: &Name,
        rcode: ResponseCode,
        out: &mut Vec<Record>,
    ) {
        if rcode != ResponseCode::NXDomain && data.is_real_name(qname) {
            if let Some(record) = index.matching_name(qname).cloned() {
                self.push_nsec3_record(data, signing, &record, out);
            }
            return;
        }
        let ce = self.closest_encloser(data, qname);
        if let Some(record) = index.matching_name(&ce).cloned() {
            self.push_nsec3_record(data, signing, &record, out);
        }
        let next_closer = next_closer_name(qname, &ce);
        if let Some(record) = index.covering_name(&next_closer).cloned() {
            self.push_nsec3_record(data, signing, &record, out);
        }
        if let Ok(wildcard) = wildcard_name(&ce)
            && let Some(record) = index
                .covering_name(&wildcard)
                .cloned()
                .or_else(|| index.matching_name(&wildcard).cloned())
        {
            self.push_nsec3_record(data, signing, &record, out);
        }
    }

    /// Push the next-closer denial proof required in wildcard answers
    /// (RFC 4035 §3.1.3.3 / RFC 5155 §8.8).
    fn push_next_closer_proof(
        &self,
        data: &ZoneData,
        qname: &Name,
        dnssec_ok: bool,
        out: &mut Vec<Record>,
    ) {
        if !dnssec_ok {
            return;
        }
        let signing = self.signing();
        let signing_ref = signing.as_deref();
        let ce = self.closest_encloser(data, qname);
        let next_closer = next_closer_name(qname, &ce);
        if let Some(index) = self.nsec3_index(data, signing_ref)
            && let Some(record) = index.covering_name(&next_closer).cloned()
        {
            self.push_nsec3_record(data, signing_ref, &record, out);
        } else {
            self.push_nsec(data, signing_ref, &next_closer, false, out);
        }
    }

    fn push_soa(&self, data: &ZoneData, dnssec_ok: bool, out: &mut Vec<Record>) {
        if let Some(soa) = data.soa() {
            out.push(soa.clone());
            if dnssec_ok {
                self.push_rrsigs(
                    data,
                    self.signing().as_deref(),
                    &self.origin,
                    &self.origin,
                    Some(RecordType::SOA),
                    out,
                );
            }
        }
    }

    /// Push the NSEC (and its RRSIG) proving `name`: the exact NSEC when
    /// `exact`, otherwise the NSEC covering it. NSEC3 zones dispatch to the
    /// matching/covering NSEC3 instead (exact match first, then the covering
    /// record, which is the Opt-Out proof for an omitted delegation).
    fn push_nsec(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
        name: &Name,
        exact: bool,
        out: &mut Vec<Record>,
    ) {
        if let Some(index) = self.nsec3_index(data, signing) {
            let record = if exact {
                index.matching_name(name).cloned()
            } else {
                index.covering_name(name).cloned()
            }
            .or_else(|| index.matching_name(name).cloned())
            .or_else(|| index.covering_name(name).cloned());
            if let Some(record) = record {
                self.push_nsec3_record(data, signing, &record, out);
            }
            return;
        }
        let nsec: Option<Record> = match signing {
            Some(signing) => {
                if exact {
                    signing.nsec_at(name).cloned()
                } else {
                    signing.covering_nsec(name).cloned()
                }
            }
            // No overlay: a secondary of a signed zone keeps the NSEC chain in
            // its zone data, where it is served like any other record.
            None if exact => data
                .rrset(name, RecordType::NSEC)
                .and_then(|set| set.first())
                .cloned(),
            None => data.covering_nsec(name),
        };
        let Some(nsec) = nsec else {
            return;
        };
        if out
            .iter()
            .any(|existing| existing.name == nsec.name && existing.data == nsec.data)
        {
            return;
        }
        let owner = nsec.name.clone();
        out.push(nsec);
        self.push_rrsigs(data, signing, &owner, &owner, Some(RecordType::NSEC), out);
    }

    /// Push RRSIGs for `lookup` from zone data and the signing overlay,
    /// optionally only those covering `covered`.
    fn push_rrsigs(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
        lookup: &Name,
        owner: &Name,
        covered: Option<RecordType>,
        out: &mut Vec<Record>,
    ) {
        let wanted = |record: &Record| {
            record.record_type() == RecordType::RRSIG
                && covered.is_none_or(|covered| rrsig_covers(record, covered))
        };
        if let Some(sigs) = data.rrset(lookup, RecordType::RRSIG) {
            out.extend(
                sigs.iter().filter(|record| wanted(record)).map(|record| {
                    Record::from_rdata(owner.clone(), record.ttl, record.data.clone())
                }),
            );
        }
        if let Some(signing) = signing {
            out.extend(
                signing
                    .records_at(lookup)
                    .filter(|record| wanted(record))
                    .map(|record| {
                        Record::from_rdata(owner.clone(), record.ttl, record.data.clone())
                    }),
            );
        }
    }

    fn push_glue(&self, data: &ZoneData, target: &Name, out: &mut Vec<Record>) {
        for record_type in [RecordType::A, RecordType::AAAA] {
            if let Some(records) = data.rrset(target, record_type) {
                out.extend(records.iter().cloned());
            }
        }
    }

    fn axfr_records(&self) -> Result<Vec<Record>> {
        let data = self.data.load();
        let soa = data
            .soa()
            .cloned()
            .ok_or_else(|| Error::zone("zone has no SOA record"))?;
        let mut records: Vec<Record> = data
            .flatten()
            .into_iter()
            .filter(|record| record.record_type() != RecordType::SOA)
            .collect();
        // DNSKEY/RRSIG/NSEC live in the signing overlay, never in ZoneData, so
        // a signed zone would otherwise transfer unsigned. The overlay also
        // keeps copies of the RRsets it signed (its MAC input), which the zone
        // data already has: merge only the DNSSEC types. Overlay owners are
        // exactly the names in `existing` (DNSKEY at the apex, one RRSIG per
        // signed RRset, the NSEC chain). Secondaries of signed zones have these
        // records in ZoneData already (they arrived by transfer), and their
        // overlay is empty.
        if let Some(signing) = self.signing() {
            // Every overlay owner: NSEC3 hashed owners are synthetic names
            // absent from `data.existing`, so iterate the overlay itself.
            records.extend(signing.transfer_records());
            dedupe_records(&mut records);
            sort_records(&mut records);
        }
        let mut transfer = Vec::with_capacity(records.len() + 2);
        transfer.push(soa.clone());
        transfer.append(&mut records);
        transfer.push(soa);
        Ok(transfer)
    }

    fn mutate<F>(&self, change: F) -> Result<()>
    where
        F: FnOnce(&mut ZoneData) -> Result<bool>,
    {
        self.mutate_inner(change, true)
    }

    /// Like [`mutate`](Self::mutate), but `bump_serial` controls whether the
    /// SOA serial is incremented after the change. Import can set the serial
    /// from the imported SOA instead.
    fn mutate_inner<F>(&self, change: F, bump_serial: bool) -> Result<()>
    where
        F: FnOnce(&mut ZoneData) -> Result<bool>,
    {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| Error::zone("zone write lock poisoned"))?;
        let current = self.data.load_full();
        let mut next = (*current).clone();
        if !change(&mut next)? {
            return Ok(());
        }
        next.rebuild_existing(&self.origin);
        // Forwarder/stub zones may hold non-authoritative data (APP records
        // for the app pipeline) without an apex SOA; only zones with an SOA
        // (or primary zones, which always have one) are structurally
        // validated and serial-bumped.
        if self.meta.kind.is_primary() || next.soa.is_some() {
            next.validate(&self.origin)?;
        }
        let from_serial = current.serial;
        let to_serial = if bump_serial && next.soa.is_some() {
            next.bump_serial(&self.origin)?
        } else {
            next.serial
        };
        self.save(&next)?;
        // Only recorded once the new data is safely on disk.
        if self.meta.kind.is_primary() && next.soa.is_some() {
            self.push_history(&current, &next, from_serial, to_serial);
        }
        self.resign(&next);
        self.data.store(Arc::new(next));
        if to_serial != from_serial {
            self.send_notify(to_serial);
        }
        Ok(())
    }

    /// Record the RRset-level difference between two committed snapshots so
    /// IXFR can replay it later. The SOA is excluded: IXFR frames each step
    /// with its own SOA records.
    fn push_history(&self, old: &ZoneData, new: &ZoneData, from: u32, to: u32) {
        if from == to {
            return;
        }
        let mut deletes = Vec::new();
        let mut adds = Vec::new();
        for (name, types) in &old.records {
            for (record_type, records) in types {
                if *record_type == RecordType::SOA {
                    continue;
                }
                match new.records.get(name).and_then(|set| set.get(record_type)) {
                    Some(new_set) if new_set == records => {}
                    Some(new_set) => {
                        deletes.extend(records.iter().cloned());
                        adds.extend(new_set.iter().cloned());
                    }
                    None => deletes.extend(records.iter().cloned()),
                }
            }
        }
        for (name, types) in &new.records {
            for (record_type, records) in types {
                if *record_type == RecordType::SOA {
                    continue;
                }
                if old
                    .records
                    .get(name)
                    .and_then(|set| set.get(record_type))
                    .is_none()
                {
                    adds.extend(records.iter().cloned());
                }
            }
        }
        if deletes.is_empty() && adds.is_empty() {
            return;
        }
        let (Some(old_soa), Some(new_soa)) = (old.soa(), new.soa()) else {
            return;
        };

        let max_age = self.history_max_age();
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let before = history.len();
        history.push(DiffSeq {
            from,
            to,
            old_soa: old_soa.clone(),
            new_soa: new_soa.clone(),
            deletes,
            adds,
            created: Instant::now(),
            created_unix: unix_now_secs(),
        });
        history.retain(|sequence| sequence.created.elapsed() < max_age);
        while history.len() > MAX_HISTORY {
            history.remove(0);
        }
        // Only the newest sequence can be appended when nothing was pruned;
        // otherwise the file is rewritten compacted.
        let append_newest = history.len() == before + 1;
        self.persist_history(&mut history, append_newest);
    }

    /// How long IXFR differences are kept: long enough for a secondary that
    /// retries within the SOA retry timer to still find a delta chain.
    fn history_max_age(&self) -> Duration {
        let (refresh, retry) = self
            .data
            .load()
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some((
                    u32::try_from(soa.refresh).unwrap_or(3600),
                    u32::try_from(soa.retry).unwrap_or(600),
                )),
                _ => None,
            })
            .unwrap_or((3600, 600));
        Duration::from_secs(u64::from(refresh) + u64::from(retry) + 300)
    }

    /// Path of this zone's IXFR journal, if it has one.
    fn journal_path(&self) -> Option<PathBuf> {
        journal_path(&self.file)
    }

    /// Load this zone's IXFR journal into `history`.
    ///
    /// The journal is an optimization, never a source of truth: unreadable
    /// files, malformed or truncated lines, aged entries and sequences over
    /// the cap are all dropped, and only the suffix of the chain that ends at
    /// the zone's current serial is kept. A stale journal left behind by a
    /// replaced zone therefore discards itself instead of being replayed.
    /// The file is rewritten compacted whenever anything was dropped.
    fn load_history_journal(&self) {
        if !self.meta.kind.is_primary() {
            return;
        }
        let Some(path) = self.journal_path() else {
            return;
        };
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!(zone = %self.origin, %error, "cannot read IXFR journal");
                return;
            }
        };
        let max_age = self.history_max_age().as_secs();
        let now_unix = unix_now_secs();
        let mut dirty = false;
        let mut sequences = Vec::new();
        let mut last_stamp = None;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<JournalSeq>(line) {
                Ok(entry) => {
                    last_stamp = entry.stamp();
                    match entry.into_diff(&self.origin) {
                        Some(sequence) => sequences.push(sequence),
                        // A malformed entry: discard it.
                        None => dirty = true,
                    }
                }
                // Garbage or a truncated last line: discard it.
                Err(_) => dirty = true,
            }
        }
        // The journal is only valid for the exact zone file it was written
        // against. The serial chain cannot see a manual edit that kept the
        // SOA serial, but the file length/last-write time can. Missing
        // metadata (an older line) counts as a mismatch too. Touching or
        // replacing the zone file merely costs an AXFR fallback.
        let lineage_ok = matches!(
            (last_stamp, zone_file_stamp(&self.file)),
            (Some(journal), Some(file)) if journal == file
        );
        if !lineage_ok {
            sequences.clear();
            dirty = true;
        }
        let before = sequences.len();
        sequences.retain(|sequence| now_unix.saturating_sub(sequence.created_unix) < max_age);
        if sequences.len() != before {
            dirty = true;
        }
        if sequences.len() > MAX_HISTORY {
            sequences.drain(..sequences.len() - MAX_HISTORY);
            dirty = true;
        }
        let before = sequences.len();
        let mut kept = chain_ending_at(sequences, self.local_serial());
        if kept.len() != before {
            dirty = true;
        }
        if trim_to_size_cap(&mut kept) {
            dirty = true;
        }
        if dirty {
            self.write_history_journal(&kept);
        }
        if let Ok(mut history) = self.history.lock() {
            *history = kept;
        }
    }

    /// Append one sequence to the journal file, stamped with the current
    /// zone file identity (called right after the zone file was saved).
    fn append_history_journal(&self, sequence: &DiffSeq) {
        let Some(path) = self.journal_path() else {
            return;
        };
        let stamp = zone_file_stamp(&self.file);
        let Ok(line) = serde_json::to_string(&JournalSeq::from_diff(sequence, stamp)) else {
            return;
        };
        if let Some(parent) = path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            tracing::warn!(zone = %self.origin, %error, "cannot create IXFR journal directory");
            return;
        }
        match fs::OpenOptions::new().create(true).append(true).open(&path) {
            Ok(mut file) => {
                if let Err(error) = writeln!(file, "{line}") {
                    tracing::warn!(zone = %self.origin, %error, "cannot append to IXFR journal");
                }
            }
            Err(error) => {
                tracing::warn!(zone = %self.origin, %error, "cannot open IXFR journal");
            }
        }
    }

    /// Persist `history` after a change: append the newest sequence when
    /// `append_newest` is set and nothing needs pruning, otherwise rewrite the
    /// whole file compacted. Enforces [`MAX_JOURNAL_BYTES`] by dropping the
    /// oldest sequences first.
    fn persist_history(&self, history: &mut Vec<DiffSeq>, append_newest: bool) {
        if trim_to_size_cap(history) {
            self.write_history_journal(history);
        } else if append_newest {
            if let Some(sequence) = history.last() {
                self.append_history_journal(sequence);
            }
        } else {
            self.write_history_journal(history);
        }
    }

    /// Rewrite the journal file with exactly `history`. An empty history
    /// removes the file. The last line is stamped with the current zone file
    /// identity.
    fn write_history_journal(&self, history: &[DiffSeq]) {
        let Some(path) = self.journal_path() else {
            return;
        };
        if history.is_empty() {
            self.remove_journal_file();
            return;
        }
        let stamp = zone_file_stamp(&self.file);
        let mut text = journal_lines(history, stamp).join("\n");
        text.push('\n');
        if let Some(parent) = path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            tracing::warn!(zone = %self.origin, %error, "cannot create IXFR journal directory");
            return;
        }
        let temp = path.with_extension("journal.tmp");
        if let Err(error) = fs::write(&temp, text).and_then(|()| fs::rename(&temp, &path)) {
            let _ = fs::remove_file(&temp);
            tracing::warn!(zone = %self.origin, %error, "cannot write IXFR journal");
        }
    }

    /// Drop all IXFR history and remove its journal file.
    ///
    /// Deltas only describe one exact zone lineage. Whenever zone data is
    /// replaced outside a history-tracked commit (a transfer, an import, a
    /// zone delete), replaying them would answer IXFR clients with records
    /// the zone no longer has. IXFR is an optimization: clearing it only
    /// costs a fallback to AXFR.
    fn clear_history(&self) {
        if let Ok(mut history) = self.history.lock() {
            history.clear();
        }
        self.remove_journal_file();
    }

    fn remove_journal_file(&self) {
        let Some(path) = self.journal_path() else {
            return;
        };
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(zone = %self.origin, %error, "cannot remove IXFR journal");
            }
        }
    }

    /// Full IXFR answer record list for a client at `from_serial`, or `None`
    /// when the history does not contain a complete chain to the current
    /// serial (the caller then falls back to AXFR).
    pub fn ixfr_records(&self, from_serial: u32) -> Option<Vec<Record>> {
        let data = self.data.load();
        let current = data.soa()?.clone();
        let current_serial = data.serial;
        if from_serial == current_serial {
            return Some(vec![current]);
        }
        let history = self.history.lock().ok()?;
        let mut steps: Vec<&DiffSeq> = Vec::new();
        let mut cursor = from_serial;
        'chain: while cursor != current_serial {
            // Newest first: a serial pair may repeat after a manual set_serial.
            for sequence in history.iter().rev() {
                if sequence.from == cursor {
                    cursor = sequence.to;
                    steps.push(sequence);
                    continue 'chain;
                }
            }
            return None;
        }
        steps.reverse();
        // RFC 1995 framing: the server SOA, then per step
        // `old SOA, deletes, new SOA, adds`, then the server SOA again.
        let mut records = Vec::new();
        records.push(current.clone());
        for sequence in steps {
            records.push(sequence.old_soa.clone());
            records.extend(sequence.deletes.iter().cloned());
            records.push(sequence.new_soa.clone());
            records.extend(sequence.adds.iter().cloned());
        }
        records.push(current);
        Some(records)
    }

    /// Replace the zone contents with transferred records. The transferred
    /// SOA serial is authoritative: it is never bumped, and secondary zones
    /// are never signed. No IXFR history is recorded for transferred data
    /// (a secondary re-serves downstream transfers as AXFR, v1).
    pub fn replace_transferred(&self, records: Vec<Record>) -> Result<u32> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| Error::zone("zone write lock poisoned"))?;
        let mut data = ZoneData::default();
        for record in records {
            data.insert(record);
        }
        data.rebuild_existing(&self.origin);
        data.validate(&self.origin)?;
        let serial = data
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            })
            .ok_or_else(|| Error::zone("transferred zone has no SOA record"))?;
        data.serial = serial;
        self.save(&data)?;
        // The transfer replaces the whole zone: old deltas describe records
        // that no longer exist, so they must never be replayed (see
        // clear_history).
        self.clear_history();
        self.data.store(Arc::new(data));
        self.send_notify(serial);
        Ok(serial)
    }

    /// Mark the last secondary refresh as successful and record how long the
    /// zone stays authoritative: `expire` seconds from now (RFC 7314's
    /// EXPIRE arithmetic is applied by the caller).
    pub fn mark_secondary_success(&self, serial: u32, expire: u32) {
        if let Ok(mut state) = self.secondary_state.lock() {
            state.active = true;
            state.last_success = Some(Instant::now());
            state.last_serial = serial;
            // Saturating: an absurd EXPIRE value must never panic, and on
            // overflow the conservative choice is "no extension".
            state.expire_deadline = Some(
                Instant::now()
                    .checked_add(Duration::from_secs(u64::from(expire)))
                    .unwrap_or_else(Instant::now),
            );
        }
    }

    /// Write the last successful refresh into the metadata sidecar, so a
    /// restart resumes the SOA expire timer instead of resetting it.
    fn persist_runtime_meta(&self, last_success_unix: u64, serial: u32) -> Result<()> {
        let mut meta = read_zone_meta(&self.file)?.unwrap_or_else(|| self.meta.clone());
        meta.last_success_unix = Some(last_success_unix);
        meta.last_serial = Some(serial);
        write_zone_meta(&self.file, &meta)
    }

    /// Whether a secondary zone currently answers authoritatively: marked
    /// active and not past its EXPIRE deadline.
    pub fn secondary_active(&self) -> bool {
        let soa_expire = self.soa_expire().unwrap_or(0);
        self.secondary_state
            .lock()
            .map(|state| state.active && !state.expired(soa_expire))
            .unwrap_or(false)
    }

    /// Remaining seconds of authority of a secondary zone, for the RFC 7314
    /// EXPIRE option: the deadline when one is known, otherwise the SOA
    /// expire timer minus the time since the last successful refresh.
    pub fn current_expire_value(&self) -> u32 {
        let Ok(state) = self.secondary_state.lock() else {
            return 0;
        };
        let remaining = match state.expire_deadline {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()),
            None => {
                let soa_expire = self.soa_expire().unwrap_or(0);
                state
                    .last_success
                    .map(|last| {
                        Duration::from_secs(u64::from(soa_expire)).saturating_sub(last.elapsed())
                    })
                    .unwrap_or_default()
            }
        };
        u32::try_from(remaining.as_secs()).unwrap_or(u32::MAX)
    }

    /// Absolute deadline of a secondary zone's authority when one is known
    /// (from the primary's RFC 7314 EXPIRE option). `None` means the SOA
    /// expire timer is the fallback.
    pub fn secondary_expire_deadline(&self) -> Option<Instant> {
        self.secondary_state
            .lock()
            .ok()
            .and_then(|state| state.expire_deadline)
    }

    /// The EXPIRE value this zone advertises in an answer (RFC 7314): its
    /// current remaining authority for a secondary, the SOA expire timer for
    /// anything else that has a local SOA.
    pub fn expire_value(&self) -> Option<u32> {
        match &self.meta.kind {
            ZoneKind::Secondary { .. } => Some(self.current_expire_value()),
            ZoneKind::Primary | ZoneKind::Forwarder { .. } => self.soa_expire(),
            ZoneKind::Stub { .. } => None,
        }
    }

    /// SOA expire timer of the current zone data, if it has a SOA.
    fn soa_expire(&self) -> Option<u32> {
        self.data
            .load()
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some(u32::try_from(soa.expire).unwrap_or(0)),
                _ => None,
            })
    }

    /// Deactivate a secondary zone when its authority has run out.
    pub fn expire_if_needed(&self, expire: u32) {
        let Ok(mut state) = self.secondary_state.lock() else {
            return;
        };
        if state.expired(expire) {
            state.active = false;
        }
    }

    /// Nameservers currently used by a stub zone.
    pub fn stub_servers(&self) -> Vec<SocketAddr> {
        self.stub_servers
            .read()
            .map(|servers| servers.clone())
            .unwrap_or_default()
    }

    pub fn set_stub_servers(&self, servers: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.stub_servers.write() {
            *guard = servers;
        }
    }

    /// Install (or clear) the NOTIFY sink used after successful changes.
    pub fn set_notify_sender(&self, sender: Option<Sender<(Name, u32)>>) {
        if let Ok(mut guard) = self.notify_tx.write() {
            *guard = sender;
        }
    }

    fn send_notify(&self, serial: u32) {
        if !self.meta.notify
            || !matches!(
                self.meta.kind,
                ZoneKind::Primary | ZoneKind::Secondary { .. }
            )
        {
            return;
        }
        let sender = self.notify_tx.read().ok().and_then(|guard| guard.clone());
        if let Some(sender) = sender {
            // Dropped when the consumer is not running (e.g. in tests).
            let _ = sender.try_send((self.origin.clone(), serial));
        }
    }

    /// Apex SOA record of the current data, if any.
    pub fn local_soa(&self) -> Option<Record> {
        self.data.load().soa().cloned()
    }

    /// Current SOA serial (`0` when the zone has no data yet).
    pub fn local_serial(&self) -> u32 {
        self.data.load().serial
    }

    /// Regenerate the signing overlay from freshly committed zone data.
    /// A failure leaves the zone unsigned instead of serving stale signatures.
    fn resign(&self, data: &ZoneData) {
        let current = self.signing.load_full();
        let Some(overlay) = current.as_ref() else {
            return;
        };
        match crate::dnssec::sign_zone_with(
            &self.origin,
            data,
            overlay.keys(),
            overlay.nsec3_params().as_ref(),
            unix_serial(),
        ) {
            Ok(overlay) => self.signing.store(Arc::new(Some(Arc::new(overlay)))),
            Err(error) => {
                tracing::error!(
                    zone = %self.origin,
                    %error,
                    "re-signing failed; zone is now served unsigned"
                );
                self.signing.store(Arc::new(None));
            }
        }
    }

    fn save(&self, data: &ZoneData) -> Result<()> {
        if let Some(parent) = self.file.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = render_zone_text(&self.origin, data);
        let temp = self
            .file
            .with_extension(format!("tmp-{}", std::process::id()));
        {
            let mut handle = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            handle.write_all(text.as_bytes())?;
            handle.sync_all()?;
        }
        fs::rename(&temp, &self.file).map_err(|error| {
            let _ = fs::remove_file(&temp);
            Error::zone(format!(
                "cannot write zone file {}: {error}",
                self.file.display()
            ))
        })
    }
}

/// All authoritative zones served by this instance.
#[derive(Debug)]
pub struct ZoneStore {
    dir: PathBuf,
    default_ttl: u32,
    default_ns: Name,
    zones: RwLock<HashMap<Name, Arc<Zone>>>,
    /// Serializes administrative mutations with directory reloads.
    admin_lock: Mutex<()>,
    /// NOTIFY sink handed to every zone (consumed by the server control).
    notify_tx: RwLock<Option<Sender<(Name, u32)>>>,
}

impl ZoneStore {
    pub fn new(dir: PathBuf, default_ttl: u32, default_ns: Name) -> Self {
        Self {
            dir,
            default_ttl,
            default_ns: default_ns.canonical(),
            zones: RwLock::new(HashMap::new()),
            admin_lock: Mutex::new(()),
            notify_tx: RwLock::new(None),
        }
    }

    /// Install the NOTIFY sink for every current and future zone.
    pub fn set_notify_sender(&self, sender: Sender<(Name, u32)>) {
        if let Ok(mut guard) = self.notify_tx.write() {
            *guard = Some(sender.clone());
        }
        if let Ok(zones) = self.zones.read() {
            for zone in zones.values() {
                zone.set_notify_sender(Some(sender.clone()));
            }
        }
    }

    fn attach_notify(&self, zone: &Zone) {
        let sender = self.notify_tx.read().ok().and_then(|guard| guard.clone());
        zone.set_notify_sender(sender);
    }

    /// Snapshot of all zones (for refreshers and tests).
    pub fn zones_snapshot(&self) -> Vec<Arc<Zone>> {
        let Ok(zones) = self.zones.read() else {
            return Vec::new();
        };
        let mut snapshot: Vec<Arc<Zone>> = zones.values().cloned().collect();
        snapshot.sort_by(|a, b| a.origin.cmp(&b.origin));
        snapshot
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load every `*.zone` file in the zone directory. Invalid zones are
    /// reported but do not prevent other zones from loading.
    pub fn load_dir(&self) -> Result<ZoneLoadReport> {
        self.reload_dir()
    }

    /// Re-read the zone directory and atomically replace the in-memory zones.
    /// Used for `zones.auto_reload`; deleted files remove their zones.
    pub fn reload_dir(&self) -> Result<ZoneLoadReport> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        fs::create_dir_all(&self.dir)?;
        let mut report = ZoneLoadReport::default();
        let mut parsed: HashMap<Name, Arc<Zone>> = HashMap::new();

        let mut entries: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("zone"))
            .collect();
        entries.sort();

        for path in entries {
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) => {
                    report.failed.push((path, error.to_string()));
                    continue;
                }
            };
            let meta = match read_zone_meta(&path) {
                Ok(Some(meta)) => meta,
                Ok(None) => ZoneMeta::default(),
                Err(error) => {
                    report
                        .failed
                        .push((path, format!("invalid zone metadata: {error}")));
                    continue;
                }
            };
            if meta.disabled {
                continue;
            }
            match Zone::from_text(None, &text, Some(path.clone()), path.clone(), meta) {
                Ok(zone) => {
                    let name = zone.origin.clone();
                    match parsed.entry(name) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            self.attach_notify(&zone);
                            entry.insert(Arc::new(zone));
                            report.loaded += 1;
                        }
                        std::collections::hash_map::Entry::Occupied(entry) => {
                            report
                                .failed
                                .push((path, format!("duplicate zone {}", entry.key())));
                        }
                    }
                }
                Err(error) => report.failed.push((path, error.to_string())),
            }
        }

        // Zones whose keys are on disk are signed again, synchronously.
        // Signing failures never fail the reload: the zone is served unsigned.
        for zone in parsed.values() {
            self.resign_loaded(zone);
        }
        *self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))? = parsed;
        Ok(report)
    }

    /// Re-sign a freshly loaded zone from its on-disk keys, if any.
    fn resign_loaded(&self, zone: &Zone) {
        // Secondary/stub/forwarder zones are never signed by this server.
        if !zone.meta.kind.is_primary() {
            return;
        }
        let key_dir = crate::dnssec::key_dir(&self.dir, &zone.origin);
        if !key_dir.exists() {
            return;
        }
        let keys = match crate::dnssec::load_keys(&key_dir, &zone.origin) {
            Ok(Some(keys)) => keys,
            Ok(None) => return,
            Err(error) => {
                tracing::error!(
                    zone = %zone.origin,
                    %error,
                    "cannot load DNSSEC keys; serving zone unsigned"
                );
                return;
            }
        };
        let nsec3_params = crate::dnssec::load_nsec3_params(&key_dir).unwrap_or_default();
        match crate::dnssec::sign_zone_with(
            &zone.origin,
            &zone.data.load_full(),
            &keys,
            nsec3_params.as_ref(),
            unix_serial(),
        ) {
            Ok(overlay) => zone.signing.store(Arc::new(Some(Arc::new(overlay)))),
            Err(error) => tracing::error!(
                zone = %zone.origin,
                %error,
                "cannot sign loaded zone; serving it unsigned"
            ),
        }
    }

    pub fn list(&self) -> Vec<ZoneInfo> {
        let Ok(zones) = self.zones.read() else {
            return Vec::new();
        };
        let mut infos: Vec<ZoneInfo> = zones.values().map(|zone| zone.info()).collect();
        infos.sort_by(|a, b| a.name.cmp(&b.name));
        infos
    }

    /// Every zone on disk, including disabled zones that are not loaded.
    ///
    /// Disabled zones are read from their zone file and metadata sidecar so
    /// management pages can still list, enable or delete them.
    pub fn list_all(&self) -> Vec<ZoneInfo> {
        let mut infos = self.list();
        let mut seen: HashSet<Name> = infos.iter().map(|info| info.name.canonical()).collect();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return infos;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("zone"))
            .collect();
        paths.sort();
        for path in paths {
            let Ok(Some(meta)) = read_zone_meta(&path) else {
                continue;
            };
            if !meta.disabled {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let info = match Zone::from_text(
                None,
                &text,
                Some(path.clone()),
                path.clone(),
                meta.clone(),
            ) {
                Ok(zone) => zone.info(),
                Err(_) => {
                    let Some(origin) = zone_file_origin(&text) else {
                        continue;
                    };
                    ZoneInfo {
                        name: origin,
                        kind: meta.kind,
                        record_count: 0,
                        serial: 0,
                        file: path,
                        dnssec_status: "disabled".into(),
                    }
                }
            };
            if seen.insert(info.name.canonical()) {
                infos.push(info);
            }
        }
        infos.sort_by(|a, b| a.name.cmp(&b.name));
        infos
    }

    pub fn find_zone(&self, name: &Name) -> Option<Arc<Zone>> {
        let name = name.canonical();
        self.zones.read().ok()?.get(&name).cloned()
    }

    /// Longest-suffix zone lookup. Returns `None` when no zone covers `name`
    /// or when the covering zone is a stub/forwarder zone (the pipeline
    /// resolves those through their servers).
    pub fn query(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> Option<ZoneAnswer> {
        let zone = self.longest_match(qname)?;
        zone.query(qname, qtype, dnssec_ok)
    }

    /// Longest-suffix zone lookup that also returns stub and forwarder zones,
    /// with their kind. The pipeline uses it after the authoritative check.
    pub fn find_kind_zone(&self, name: &Name) -> Option<(Arc<Zone>, ZoneKind)> {
        let zone = self.longest_match(name)?;
        Some((Arc::clone(&zone), zone.meta.kind.clone()))
    }

    /// Most specific zone whose origin covers `name`.
    ///
    /// Small zone sets are scanned (one cheap suffix comparison per zone);
    /// large ones walk the ancestors of `name` and hash them, which is
    /// O(labels) instead of O(zones) - a 1000-zone store used to compare
    /// every zone on every query.
    fn longest_match(&self, name: &Name) -> Option<Arc<Zone>> {
        let zones = self.zones.read().ok()?;
        if zones.len() <= 8 {
            return zones
                .values()
                .filter(|zone| name.is_subdomain_of(&zone.origin))
                .max_by_key(|zone| zone.origin.num_labels())
                .map(Arc::clone);
        }
        let mut candidate = name.canonical();
        loop {
            if let Some(zone) = zones.get(&candidate) {
                return Some(Arc::clone(zone));
            }
            if candidate.is_root() {
                return None;
            }
            candidate = candidate.base_name();
        }
    }

    /// Create a primary zone with default settings.
    pub fn create(&self, name: &Name) -> Result<ZoneInfo> {
        self.create_with_options(name, ZoneCreateOptions::default())
    }

    /// Create a zone of any kind. The metadata sidecar is written next to the
    /// zone file so the role survives restarts.
    pub fn create_with_options(&self, name: &Name, options: ZoneCreateOptions) -> Result<ZoneInfo> {
        let name = name.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        if self.find_zone(&name).is_some() {
            return Err(Error::zone(format!("zone {name} already exists")));
        }
        let meta = ZoneMeta {
            kind: options.kind,
            xfr_tsig_keys: options.xfr_tsig_keys,
            ..ZoneMeta::default()
        };
        if let ZoneKind::Secondary { primaries, .. } | ZoneKind::Stub { primaries } = &meta.kind
            && primaries.is_empty()
        {
            return Err(Error::zone(format!(
                "zone {name}: at least one primary server is required"
            )));
        }
        if let ZoneKind::Forwarder { targets } = &meta.kind
            && targets.is_empty()
        {
            return Err(Error::zone(format!(
                "zone {name}: at least one forwarder target is required"
            )));
        }

        let file = self.zone_path(&name);
        let zone = if meta.kind.is_primary() {
            let serial = unix_serial();
            let text = format!(
                "$ORIGIN {name}\n$TTL {ttl}\n@ IN SOA {ns} hostmaster.{name} {serial} 3600 600 604800 300\n@ IN NS {ns}\n",
                ttl = self.default_ttl,
                ns = self.default_ns,
            );
            Zone::from_text(Some(&name), &text, Some(file.clone()), file.clone(), meta)?
        } else {
            // Secondary/stub/forwarder zones start empty; the secondary is
            // filled by its first transfer.
            Zone::from_records(name.clone(), meta, file.clone(), std::iter::empty())?
        };

        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        if zones.contains_key(&name) {
            return Err(Error::zone(format!("zone {name} already exists")));
        }
        zone.save(&zone.data.load_full())?;
        // A fresh zone always starts with an empty history: any journal on
        // disk belongs to a previous zone with the same origin.
        zone.clear_history();
        write_zone_meta(&file, zone.meta())?;
        self.attach_notify(&zone);
        let info = zone.info();
        zones.insert(name, Arc::new(zone));
        Ok(info)
    }

    /// Atomically change one zone's persistent metadata: the sidecar is
    /// written first, then the zone handle in the map is replaced by one
    /// sharing the same runtime state. Returns whether anything changed.
    pub fn update_meta(&self, name: &Name, change: impl FnOnce(&mut ZoneMeta)) -> Result<bool> {
        let name = name.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        let Some(zone) = zones.get(&name).cloned() else {
            return Err(Error::zone(format!("zone {name} not found")));
        };
        let mut meta = zone.meta().clone();
        change(&mut meta);
        if meta == *zone.meta() {
            return Ok(false);
        }
        write_zone_meta(zone.file(), &meta)?;
        zones.insert(name, Arc::new(zone.with_meta(meta)));
        Ok(true)
    }

    /// Metadata for a zone, including disabled zones that are not loaded.
    pub fn zone_meta(&self, name: &Name) -> Option<ZoneMeta> {
        let name = name.canonical();
        if let Ok(zones) = self.zones.read()
            && let Some(zone) = zones.get(&name)
        {
            return Some(zone.meta().clone());
        }
        let file = self.zone_path(&name);
        read_zone_meta(&file).ok().flatten()
    }

    /// Enable or disable a zone.
    ///
    /// The flag lives in the zone's metadata sidecar, so it survives restarts
    /// (`reload_dir` skips disabled zones). Disabling takes the zone out of
    /// service immediately; enabling re-reads it from disk and puts it back.
    pub fn set_disabled(&self, name: &Name, disabled: bool) -> Result<ZoneInfo> {
        let name = name.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let existing = self
            .zones
            .read()
            .map_err(|_| Error::zone("zone map lock poisoned"))?
            .get(&name)
            .cloned();
        let file = match &existing {
            Some(zone) => zone.file().to_path_buf(),
            None => self.zone_path(&name),
        };
        if existing.is_none() && !file.exists() {
            return Err(Error::zone(format!("zone {name} not found")));
        }
        let mut meta = match &existing {
            Some(zone) => zone.meta().clone(),
            None => read_zone_meta(&file)?.unwrap_or_default(),
        };
        meta.disabled = disabled;
        write_zone_meta(&file, &meta)?;

        if disabled {
            self.zones
                .write()
                .map_err(|_| Error::zone("zone map lock poisoned"))?
                .remove(&name);
            // The handle is gone; report the persisted state.
            return Ok(ZoneInfo {
                name,
                kind: meta.kind,
                record_count: 0,
                serial: 0,
                file,
                dnssec_status: "disabled".into(),
            });
        }

        let text = fs::read_to_string(&file)?;
        let zone = Zone::from_text(None, &text, Some(file.clone()), file.clone(), meta)?;
        let info = zone.info();
        self.resign_loaded(&zone);
        self.attach_notify(&zone);
        self.zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?
            .insert(name, Arc::new(zone));
        Ok(info)
    }

    /// Copy `source` into a new zone `target`: same kind and TSIG policy, all
    /// records with owner names and in-zone targets re-rooted at `target`.
    ///
    /// DNSSEC material is deliberately not copied (signatures are origin
    /// specific); a clone of a signed zone is unsigned until it is signed.
    pub fn clone_zone(&self, source: &Name, target: &Name) -> Result<ZoneInfo> {
        let source_name = source.canonical();
        let target_name = target.canonical();
        if source_name == target_name {
            return Err(Error::zone(
                "a zone cannot be cloned onto its own name".to_string(),
            ));
        }
        if self.find_zone(&target_name).is_some() {
            return Err(Error::zone(format!("zone {target_name} already exists")));
        }
        let zone = self
            .find_zone(&source_name)
            .ok_or_else(|| Error::zone(format!("zone {source_name} not found")))?;
        let options = ZoneCreateOptions {
            kind: zone.kind().clone(),
            xfr_tsig_keys: zone.meta().xfr_tsig_keys.clone(),
        };
        let records: Vec<Record> = zone
            .records()
            .into_iter()
            .filter_map(|record| retarget_record(&record, &source_name, &target_name))
            .collect();
        // Secondary/stub/forwarder clones keep their kind but start empty (the
        // copy of a transferred zone is only a starting point); primary clones
        // receive the record set.
        let info = self.create_with_options(&target_name, options)?;
        if info.kind.is_primary() && !records.is_empty() {
            // APP and DNSSEC records are zone/keys specific; skip them, and
            // drop the source SOA: the new zone already has its own apex SOA.
            let records: Vec<Record> = records
                .into_iter()
                .filter(|record| {
                    !is_app_type(record.record_type())
                        && !matches!(
                            record.record_type(),
                            RecordType::SOA
                                | RecordType::RRSIG
                                | RecordType::NSEC
                                | RecordType::NSEC3
                        )
                })
                .collect();
            self.add_records(&target_name, &records)?;
        }
        self.find_zone(&target_name)
            .map(|zone| zone.info())
            .ok_or_else(|| Error::zone(format!("zone {target_name} disappeared after cloning")))
    }

    /// Change a zone's kind.
    ///
    /// Converting *to* primary keeps whatever records the zone already holds
    /// (that is how a transferred secondary is promoted). Converting *away*
    /// from primary discards the authoritative record set, so it only happens
    /// when `force` is set and the zone carries no records beyond its apex
    /// SOA/NS pair.
    pub fn convert(&self, name: &Name, kind: ZoneKind, force: bool) -> Result<ZoneInfo> {
        let name = name.canonical();
        if let ZoneKind::Secondary { primaries, .. } | ZoneKind::Stub { primaries } = &kind
            && primaries.is_empty()
        {
            return Err(Error::zone(format!(
                "zone {name}: at least one primary server is required"
            )));
        }
        if let ZoneKind::Forwarder { targets } = &kind
            && targets.is_empty()
        {
            return Err(Error::zone(format!(
                "zone {name}: at least one forwarder target is required"
            )));
        }
        let zone = self
            .find_zone(&name)
            .ok_or_else(|| Error::zone(format!("zone {name} not found")))?;
        if *zone.kind() == kind {
            return Ok(zone.info());
        }
        if !kind.is_primary() && !force {
            let extra = zone
                .records()
                .iter()
                .filter(|record| {
                    !(record.name.canonical() == name
                        && matches!(
                            record.record_type(),
                            RecordType::SOA | RecordType::NS | RecordType::RRSIG
                        ))
                })
                .count();
            if extra > 0 {
                return Err(Error::zone(format!(
                    "converting zone {name} to {} discards {extra} record(s); repeat with force to confirm",
                    kind.as_str()
                )));
            }
        }
        // A converted primary keeps its records; the others start empty and
        // are filled by their sources.
        let to_primary = kind.is_primary();
        let records: Vec<Record> = if to_primary {
            zone.records()
        } else {
            Vec::new()
        };
        let has_soa = records.iter().any(|record| {
            record.record_type() == RecordType::SOA && record.name.canonical() == name
        });
        let mut meta = zone.meta().clone();
        meta.kind = kind;
        let file = zone.file().to_path_buf();
        write_zone_meta(&file, &meta)?;
        let new_zone = if to_primary && !has_soa {
            // A zone that was never transferred (an empty secondary or a
            // stub) has no apex SOA to carry over. Promote it with the same
            // fresh SOA/NS template zone creation uses, so the result is a
            // valid, immediately editable primary zone.
            let serial = unix_serial();
            let text = format!(
                "$ORIGIN {name}\n$TTL {ttl}\n@ IN SOA {ns} hostmaster.{name} {serial} 3600 600 604800 300\n@ IN NS {ns}\n",
                ttl = self.default_ttl,
                ns = self.default_ns,
            );
            Zone::from_text(Some(&name), &text, Some(file.clone()), file.clone(), meta)?
        } else {
            Zone::from_records(name.clone(), meta, file.clone(), records)?
        };
        // Persist whatever the zone now holds so a restart sees the same state.
        if new_zone.kind().is_primary() {
            new_zone.save(&new_zone.data.load_full())?;
            self.resign_loaded(&new_zone);
        }
        self.attach_notify(&new_zone);
        let info = new_zone.info();
        self.zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?
            .insert(name, Arc::new(new_zone));
        Ok(info)
    }

    pub fn delete(&self, name: &Name) -> Result<bool> {
        let name = name.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let removed = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?
            .remove(&name);
        match removed {
            Some(zone) => {
                if zone.file.parent() == Some(self.dir.as_path()) && zone.file.exists() {
                    fs::remove_file(&zone.file)?;
                }
                // The IXFR journal must not outlive its zone: a later zone
                // with the same origin would otherwise load a foreign chain.
                zone.clear_history();
                let meta_file = zone_meta_path(&zone.file);
                if meta_file.parent() == Some(self.dir.as_path()) && meta_file.exists() {
                    fs::remove_file(&meta_file)?;
                }
                // Drop the keys too: otherwise recreating a zone with the same
                // origin would silently be signed with the old keys.
                remove_dir_if_exists(&crate::dnssec::key_dir(&self.dir, &zone.origin))?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn records(&self, zone: &Name) -> Result<Vec<Record>> {
        self.find_zone(zone)
            .map(|zone| zone.records())
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))
    }

    pub fn add_record(&self, zone: &Name, record: Record) -> Result<()> {
        self.add_records(zone, std::slice::from_ref(&record))
            .map(|_| ())
    }

    /// Add several records in one atomic zone mutation.
    pub fn add_records(&self, zone: &Name, records: &[Record]) -> Result<usize> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?;
        let origin = zone.origin.clone();
        for record in records {
            if !record.name.is_subdomain_of(&origin) {
                return Err(Error::zone(format!(
                    "record owner {} is outside zone {origin}",
                    record.name
                )));
            }
        }
        if zone.is_signed()
            && records
                .iter()
                .any(|record| is_app_type(record.record_type()))
        {
            return Err(Error::zone(format!(
                "cannot add an APP record to DNSSEC signed zone {origin}"
            )));
        }
        if records.is_empty() {
            return Ok(0);
        }
        zone.mutate(|data| {
            for record in records {
                data.insert(record.clone());
            }
            Ok(true)
        })?;
        Ok(records.len())
    }

    /// Import records into an existing zone (the compatibility API's
    /// `/api/zones/import`).
    ///
    /// `overwrite` replaces the imported RRsets; `overwrite_zone` clears every
    /// record first (the apex SOA and NS are kept when the import supplies
    /// none); `overwrite_soa_serial` keeps the imported SOA serial instead of
    /// bumping the current one.
    pub fn import_records(
        &self,
        zone: &Name,
        records: &[Record],
        overwrite: bool,
        overwrite_zone: bool,
        overwrite_soa_serial: bool,
    ) -> Result<usize> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?;
        let origin = zone.origin.clone();
        for record in records {
            if !record.name.is_subdomain_of(&origin) {
                return Err(Error::zone(format!(
                    "record owner {} is outside zone {origin}",
                    record.name
                )));
            }
        }
        if zone.is_signed()
            && records
                .iter()
                .any(|record| is_app_type(record.record_type()))
        {
            return Err(Error::zone(format!(
                "cannot import an APP record into DNSSEC signed zone {origin}"
            )));
        }
        if records.is_empty() && !overwrite_zone {
            return Ok(0);
        }
        let imported_soa = records
            .iter()
            .find(|record| {
                record.record_type() == RecordType::SOA && record.name.canonical() == origin
            })
            .cloned();
        let imported_serial = imported_soa.as_ref().and_then(|record| match &record.data {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        });
        zone.mutate_inner(
            |data| {
                let current_serial = data.serial;
                if overwrite_zone {
                    let keep_soa = if imported_soa.is_some() {
                        None
                    } else {
                        data.rrset(&origin, RecordType::SOA)
                            .and_then(|set| set.first().cloned())
                    };
                    let keep_ns = if records.iter().any(|record| {
                        record.record_type() == RecordType::NS && record.name.canonical() == origin
                    }) {
                        Vec::new()
                    } else {
                        data.rrset(&origin, RecordType::NS)
                            .map(<[Record]>::to_vec)
                            .unwrap_or_default()
                    };
                    data.records.clear();
                    data.soa = None;
                    if let Some(soa) = keep_soa {
                        data.insert(soa);
                    }
                    for ns in keep_ns {
                        data.insert(ns);
                    }
                }
                for record in records {
                    let owner = record.name.canonical();
                    let record_type = record.record_type();
                    let is_apex_soa = record_type == RecordType::SOA && owner == origin;
                    if (is_apex_soa || overwrite)
                        && let Some(types) = data.records.get_mut(&owner)
                    {
                        types.remove(&record_type);
                    }
                    if is_apex_soa && !overwrite_soa_serial {
                        // Keep the current serial; mutate() bumps it below.
                        if let RData::SOA(soa) = &record.data {
                            let mut soa = soa.clone();
                            soa.serial = current_serial;
                            data.insert(Record::from_rdata(
                                record.name.clone(),
                                record.ttl,
                                RData::SOA(soa),
                            ));
                            continue;
                        }
                    }
                    data.insert(record.clone());
                }
                Ok(true)
            },
            !overwrite_soa_serial || imported_serial.is_none(),
        )?;
        Ok(records.len())
    }

    pub fn remove_record(&self, zone: &Name, record: &Record) -> Result<bool> {
        Ok(self.remove_records(zone, std::slice::from_ref(record))? > 0)
    }

    /// Remove several records in one atomic zone mutation.
    pub fn remove_records(&self, zone: &Name, records: &[Record]) -> Result<usize> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?;
        if records.is_empty() {
            return Ok(0);
        }
        let mut removed = 0usize;
        zone.mutate(|data| {
            removed = 0;
            for record in records {
                let owner = record.name.canonical();
                let mut owner_is_empty = false;
                if let Some(types) = data.records.get_mut(&owner)
                    && let Some(records) = types.get_mut(&record.record_type())
                {
                    let before = records.len();
                    records.retain(|existing| existing.data != record.data);
                    removed += before - records.len();
                    if records.is_empty() {
                        types.remove(&record.record_type());
                    }
                    owner_is_empty = types.is_empty();
                }
                if owner_is_empty {
                    data.records.remove(&owner);
                }
            }
            Ok(removed > 0)
        })?;
        Ok(removed)
    }

    /// Apply an RFC 2136 dynamic update to a primary zone.
    ///
    /// The edit runs through [`Zone::mutate`], so it is validated, saved to
    /// disk, serial-bumped, swapped in, re-signed and NOTIFYed exactly like an
    /// API record edit. Prerequisites are evaluated against the current
    /// snapshot before any change is made.
    pub fn apply_update(
        &self,
        origin: &Name,
        prereqs: &[Record],
        updates: &[Record],
    ) -> std::result::Result<(), UpdateError> {
        let origin = origin.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| UpdateError::new(ResponseCode::ServFail, "zone admin lock poisoned"))?;
        let zone = self.find_zone(&origin).ok_or_else(|| {
            UpdateError::new(ResponseCode::NotAuth, format!("zone {origin} not found"))
        })?;
        if !zone.kind().is_primary() {
            return Err(UpdateError::new(
                ResponseCode::Refused,
                format!("zone {origin} is not a primary zone"),
            ));
        }

        // `mutate` reports a plain error; remember the RFC 2136 rcode that
        // `process_update` produced so it is not lost.
        let mut rcode = None;
        let result = zone.mutate(|data| {
            match crate::update::process_update(data, &origin, prereqs, updates) {
                Ok(next) => {
                    *data = next;
                    Ok(true)
                }
                Err(rejected) => {
                    rcode = Some(rejected);
                    Err(Error::zone(format!(
                        "dynamic update rejected: {rejected:?}"
                    )))
                }
            }
        });
        result.map_err(|error| {
            UpdateError::new(rcode.unwrap_or(ResponseCode::ServFail), error.to_string())
        })
    }

    pub fn import(&self, origin: &Name, text: &str) -> Result<ZoneInfo> {
        let origin = origin.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        if self.find_zone(&origin).is_some() {
            return Err(Error::zone(format!("zone {origin} already exists")));
        }
        let file = self.zone_path(&origin);
        let zone = Zone::from_text(
            Some(&origin),
            text,
            Some(file.clone()),
            file,
            ZoneMeta::default(),
        )?;

        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        if zones.contains_key(&origin) {
            return Err(Error::zone(format!("zone {origin} already exists")));
        }
        zone.save(&zone.data.load_full())?;
        // An import overwrites the zone file: a journal from an older zone
        // with the same origin must not be replayed.
        zone.clear_history();
        self.attach_notify(&zone);
        let info = zone.info();
        zones.insert(origin, Arc::new(zone));
        Ok(info)
    }

    pub fn export(&self, zone: &Name) -> Result<String> {
        let zone = self
            .find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?;
        Ok(render_zone_text(&zone.origin, &zone.data.load()))
    }

    /// Import a zone from BIND text with explicit metadata. Used by cluster
    /// configuration sync, which must preserve the primary's zone kind and
    /// mark the zone as cluster managed. The metadata sidecar is written next
    /// to the zone file so the flag survives a restart.
    pub(crate) fn import_with_meta(
        &self,
        origin: &Name,
        text: &str,
        meta: ZoneMeta,
    ) -> Result<ZoneInfo> {
        let origin = origin.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        if self.find_zone(&origin).is_some() {
            return Err(Error::zone(format!("zone {origin} already exists")));
        }
        let file = self.zone_path(&origin);
        let zone = Zone::from_text(Some(&origin), text, Some(file.clone()), file, meta)?;

        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        if zones.contains_key(&origin) {
            return Err(Error::zone(format!("zone {origin} already exists")));
        }
        zone.save(&zone.data.load_full())?;
        // Same as import: the zone file is replaced, so is the history.
        zone.clear_history();
        write_zone_meta(zone.file(), zone.meta())?;
        self.attach_notify(&zone);
        let info = zone.info();
        zones.insert(origin, Arc::new(zone));
        Ok(info)
    }

    pub fn axfr(&self, zone: &Name) -> Result<Vec<Record>> {
        self.find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?
            .axfr_records()
    }

    /// Persist the last successful secondary refresh (Unix time and serial)
    /// in the zone's metadata sidecar. Called only on refresh success, never
    /// per query.
    pub fn persist_meta_runtime(
        &self,
        origin: &Name,
        last_success_unix: u64,
        serial: u32,
    ) -> Result<()> {
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        zone.persist_runtime_meta(last_success_unix, serial)
    }

    pub fn set_serial(&self, zone: &Name, serial: u32) -> Result<()> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?;
        zone.mutate(|data| {
            let origin = zone.origin.canonical();
            let types = data
                .records
                .get_mut(&origin)
                .ok_or_else(|| Error::zone("zone apex has no records"))?;
            let soas = types
                .get_mut(&RecordType::SOA)
                .ok_or_else(|| Error::zone("zone has no SOA record"))?;
            let record = soas
                .first_mut()
                .ok_or_else(|| Error::zone("zone has an empty SOA set"))?;
            let mut soa = match &record.data {
                RData::SOA(soa) => soa.clone(),
                _ => return Err(Error::zone("apex SOA record has the wrong type")),
            };
            soa.serial = serial;
            *record = Record::from_rdata(record.name.clone(), record.ttl, RData::SOA(soa));
            data.soa = Some(record.clone());
            data.serial = serial;
            Ok(true)
        })
    }

    /// Sign `origin` with `algorithm`, generating and persisting keys on first
    /// use. Signing again with the same algorithm reuses the existing keys
    /// and keeps the zone's persisted proof mode (NSEC or NSEC3).
    pub fn sign_zone(&self, origin: &Name, algorithm: DnssecAlgorithm) -> Result<DnssecStatus> {
        let key_dir = crate::dnssec::key_dir(&self.dir, &origin.canonical());
        let params = crate::dnssec::load_nsec3_params(&key_dir)?;
        self.sign_zone_with_proof(origin, algorithm, params)
    }

    /// Sign `origin` with `algorithm` and the given proof mode (`Some` =
    /// NSEC3 with these parameters, `None` = NSEC), persisting the mode after
    /// a successful signing. Converts between NSEC and NSEC3 when the zone is
    /// already signed.
    pub fn sign_zone_with_proof(
        &self,
        origin: &Name,
        algorithm: DnssecAlgorithm,
        nsec3: Option<crate::dnssec::Nsec3Params>,
    ) -> Result<DnssecStatus> {
        if let Some(params) = &nsec3 {
            params.validate()?;
        }
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        // Secondary/stub/forwarder zones are never signed by this server.
        if !zone.meta.kind.is_primary() {
            return Err(Error::zone(format!(
                "zone {origin} is a {} zone; only primary zones can be signed",
                zone.meta.kind.as_str()
            )));
        }
        let key_dir = crate::dnssec::key_dir(&self.dir, &zone.origin);
        let keys = match crate::dnssec::load_keys(&key_dir, &zone.origin)? {
            Some(keys) => {
                if keys.algorithm() != algorithm {
                    return Err(Error::zone(format!(
                        "zone {} is already signed with {}; make it unsigned first",
                        zone.origin,
                        keys.algorithm()
                    )));
                }
                keys
            }
            None => crate::dnssec::create_keys(&key_dir, &zone.origin, algorithm)?,
        };
        let data = zone.data.load_full();
        let overlay = crate::dnssec::sign_zone_with(
            &zone.origin,
            &data,
            &keys,
            nsec3.as_ref(),
            unix_serial(),
        )?;
        crate::dnssec::set_nsec3_params(&key_dir, nsec3.as_ref())?;
        let status = overlay.status();
        zone.signing.store(Arc::new(Some(Arc::new(overlay))));
        Ok(status)
    }

    /// Remove the signing overlay and destroy the zone's keys on disk.
    ///
    /// The keys are deleted, not archived: signatures can no longer be renewed
    /// and validators treat the zone as bogus until it is signed again with new
    /// keys (and the parent DS is updated).
    pub fn unsigned_zone(&self, origin: &Name) -> Result<()> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        zone.signing.store(Arc::new(None));
        remove_dir_if_exists(&crate::dnssec::key_dir(&self.dir, &zone.origin))
    }

    /// Current DNSSEC state of `origin`.
    pub fn dnssec_status(&self, origin: &Name) -> Result<DnssecStatus> {
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        Ok(match zone.signing().as_deref() {
            Some(overlay) => overlay.status(),
            None => DnssecStatus::unsigned(),
        })
    }

    /// DS digests of the KSK DNSKEY records of a signed zone (compat
    /// `/api/zones/dnssec/viewDS`).
    pub fn dnssec_ds_records(&self, origin: &Name) -> Result<Vec<crate::dnssec::DnssecDsRecord>> {
        use hickory_proto::dnssec::PublicKey as _;
        let origin = origin.canonical();
        let Some(answer) = self.query(&origin, RecordType::DNSKEY, true) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for record in &answer.answers {
            if let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = &record.data
                && key.is_key_signing_key()
            {
                let proto_error = |error: hickory_proto::ProtoError| {
                    Error::zone(format!("DNSSEC error: {error}"))
                };
                let key_tag = key.calculate_key_tag().map_err(proto_error)?;
                let algorithm = key.public_key().algorithm();
                let algorithm_number: u8 = algorithm.into();
                let public_key = {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .encode(key.public_key().public_bytes())
                };
                let mut digests = Vec::new();
                for (name, number, digest_type) in [
                    ("SHA256", 2u8, hickory_proto::dnssec::DigestType::SHA256),
                    ("SHA384", 4u8, hickory_proto::dnssec::DigestType::SHA384),
                ] {
                    let digest = key.to_digest(&origin, digest_type).map_err(proto_error)?;
                    digests.push(crate::dnssec::DnssecDigest {
                        digest_type: name.to_owned(),
                        digest_type_number: number,
                        digest: hex::encode_upper(digest.as_ref()),
                    });
                }
                out.push(crate::dnssec::DnssecDsRecord {
                    key_tag,
                    algorithm: algorithm.to_string(),
                    algorithm_number,
                    public_key,
                    digests,
                });
            }
        }
        Ok(out)
    }

    /// Current ZSK rollover state of `origin`, if one is in progress.
    pub fn dnssec_rollover(&self, origin: &Name) -> Result<Option<RolloverStatus>> {
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        if !zone.meta.kind.is_primary() {
            return Err(Error::zone(format!(
                "zone {origin} is a {} zone; only primary zones can roll keys",
                zone.meta.kind.as_str()
            )));
        }
        crate::dnssec::load_rollover(&crate::dnssec::key_dir(&self.dir, &zone.origin))
    }

    /// Publish a fresh ZSK for a pre-publish rollover and re-sign the zone so
    /// both keys appear in the DNSKEY RRset.
    pub fn start_dnssec_rollover(&self, origin: &Name) -> Result<RolloverStatus> {
        self.rollover_step(origin, crate::dnssec::start_zsk_rollover)
    }

    /// Switch signing to the pre-published ZSK (both keys stay published).
    pub fn switch_dnssec_rollover(&self, origin: &Name) -> Result<RolloverStatus> {
        self.rollover_step(origin, crate::dnssec::switch_zsk_rollover)
    }

    /// Retire the old ZSK and promote the rolled-in key.
    pub fn retire_dnssec_rollover(&self, origin: &Name) -> Result<RolloverStatus> {
        self.rollover_step(origin, crate::dnssec::retire_zsk_rollover)
    }

    /// Abort a rollover that has not switched yet, discarding the new key.
    pub fn abort_dnssec_rollover(&self, origin: &Name) -> Result<RolloverStatus> {
        self.rollover_step(origin, crate::dnssec::abort_zsk_rollover)
    }

    /// Run one rollover transition and re-sign the zone from the refreshed
    /// keys, so the served overlay always matches the persisted state.
    fn rollover_step(
        &self,
        origin: &Name,
        step: fn(&Path, &Name) -> Result<RolloverStatus>,
    ) -> Result<RolloverStatus> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
        if !zone.meta.kind.is_primary() {
            return Err(Error::zone(format!(
                "zone {origin} is a {} zone; only primary zones can roll keys",
                zone.meta.kind.as_str()
            )));
        }
        if zone.signing().is_none() {
            return Err(Error::zone(format!(
                "zone {origin} is not signed; sign it before rolling keys"
            )));
        }
        let key_dir = crate::dnssec::key_dir(&self.dir, &zone.origin);
        let status = step(&key_dir, &zone.origin)?;
        let keys = crate::dnssec::load_keys(&key_dir, &zone.origin)?
            .ok_or_else(|| Error::zone(format!("zone {origin} has no DNSSEC keys")))?;
        let params = crate::dnssec::load_nsec3_params(&key_dir)?;
        let data = zone.data.load_full();
        let overlay = crate::dnssec::sign_zone_with(
            &zone.origin,
            &data,
            &keys,
            params.as_ref(),
            unix_serial(),
        )?;
        zone.signing.store(Arc::new(Some(Arc::new(overlay))));
        Ok(status)
    }

    fn zone_path(&self, origin: &Name) -> PathBuf {
        self.dir.join(zone_file_name(origin))
    }
}

/// Metadata sidecar of a zone file: `<zonefile-stem>.meta.json`.
fn zone_meta_path(zone_file: &Path) -> PathBuf {
    zone_file.with_extension("meta.json")
}

fn read_zone_meta(zone_file: &Path) -> Result<Option<ZoneMeta>> {
    let path = zone_meta_path(zone_file);
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| Error::zone(format!("cannot parse {}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_zone_meta(zone_file: &Path, meta: &ZoneMeta) -> Result<()> {
    let path = zone_meta_path(zone_file);
    let text = serde_json::to_string_pretty(meta)
        .map_err(|error| Error::zone(format!("cannot encode zone metadata: {error}")))?;
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&temp, text)?;
    fs::rename(&temp, &path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        Error::zone(format!("cannot write {}: {error}", path.display()))
    })
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Origin recorded in a zone file, used when a disabled zone cannot be parsed.
fn zone_file_origin(text: &str) -> Option<Name> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("$ORIGIN")?;
        let token = rest.split_whitespace().next()?;
        Name::from_ascii(token).ok()
    })
}

fn zone_file_name(origin: &Name) -> String {
    let ascii = origin.to_ascii().to_ascii_lowercase();
    let digest = hex::encode(Sha256::digest(ascii.as_bytes()));
    let mut readable: String = ascii
        .trim_end_matches('.')
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if readable.is_empty() {
        readable.push_str("root");
    }
    format!("z-{readable}-{}.zone", &digest[..16])
}

/// Hard size cap of one zone's IXFR journal. Oldest sequences are dropped
/// (and the file rewritten) once it is exceeded.
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

/// One line of a zone's IXFR journal: a history sequence with every record
/// stored as its BIND presentation text.
///
/// The last line also records the zone file's length and last-write time, so
/// a journal written against different zone file contents is never replayed
/// (a manual edit can keep the SOA serial intact).
#[derive(Debug, Serialize, Deserialize)]
struct JournalSeq {
    from: u32,
    to: u32,
    created_unix: u64,
    old_soa: String,
    new_soa: String,
    #[serde(default)]
    deletes: Vec<String>,
    #[serde(default)]
    adds: Vec<String>,
    /// Zone file length when the line was written (last line only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone_len: Option<u64>,
    /// Zone file last-write time in Unix nanoseconds (last line only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone_mtime_ns: Option<u64>,
}

/// Identity of the zone file contents a journal was written against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZoneFileStamp {
    len: u64,
    mtime_ns: u64,
}

/// Length and last-write time of `path`, if the file exists.
fn zone_file_stamp(path: &Path) -> Option<ZoneFileStamp> {
    let metadata = fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?;
    let mtime = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(ZoneFileStamp {
        len: metadata.len(),
        mtime_ns: u64::try_from(mtime.as_nanos()).unwrap_or(u64::MAX),
    })
}

impl JournalSeq {
    fn from_diff(sequence: &DiffSeq, stamp: Option<ZoneFileStamp>) -> Self {
        Self {
            from: sequence.from,
            to: sequence.to,
            created_unix: sequence.created_unix,
            old_soa: record_text(&sequence.old_soa),
            new_soa: record_text(&sequence.new_soa),
            deletes: sequence.deletes.iter().map(record_text).collect(),
            adds: sequence.adds.iter().map(record_text).collect(),
            zone_len: stamp.map(|stamp| stamp.len),
            zone_mtime_ns: stamp.map(|stamp| stamp.mtime_ns),
        }
    }

    /// Zone file stamp recorded on this line, if it has one (older lines and
    /// all non-last lines do not).
    fn stamp(&self) -> Option<ZoneFileStamp> {
        Some(ZoneFileStamp {
            len: self.zone_len?,
            mtime_ns: self.zone_mtime_ns?,
        })
    }

    /// Parse the line back into a [`DiffSeq`]. `None` for a malformed entry
    /// (bad JSON is handled by the caller; this covers unparseable records).
    fn into_diff(self, origin: &Name) -> Option<DiffSeq> {
        Some(DiffSeq {
            from: self.from,
            to: self.to,
            old_soa: parse_journal_record(origin, &self.old_soa)?,
            new_soa: parse_journal_record(origin, &self.new_soa)?,
            deletes: parse_journal_records(origin, &self.deletes)?,
            adds: parse_journal_records(origin, &self.adds)?,
            created: instant_from_unix(self.created_unix),
            created_unix: self.created_unix,
        })
    }
}

/// Journal file of a zone: `<zones.dir>/ixfr/<zone-file-stem>.journal`.
///
/// The `ixfr/` subdirectory matters: [`ZoneStore::reload_dir`] only reads
/// top-level `*.zone` files, so a journal can never be loaded as a zone.
/// `None` for zone files without a directory (bare filenames in unit tests).
fn journal_path(zone_file: &Path) -> Option<PathBuf> {
    let parent = zone_file.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    let stem = zone_file.file_stem()?.to_str()?;
    Some(parent.join("ixfr").join(format!("{stem}.journal")))
}

fn parse_journal_record(origin: &Name, text: &str) -> Option<Record> {
    parse_records(origin, text).ok()?.into_iter().next()
}

fn parse_journal_records(origin: &Name, texts: &[String]) -> Option<Vec<Record>> {
    let mut records = Vec::with_capacity(texts.len());
    for text in texts {
        records.push(parse_journal_record(origin, text)?);
    }
    Some(records)
}

/// Monotonic instant corresponding to a persisted wall-clock time.
fn instant_from_unix(unix: u64) -> Instant {
    let age = unix_now_secs().saturating_sub(unix);
    Instant::now()
        .checked_sub(Duration::from_secs(age))
        .unwrap_or_else(Instant::now)
}

/// Keep only the suffix of `sequences` whose chain ends at `current`: the
/// newest entry must reach the zone's serial and each kept entry must start
/// where the one after it ends. Anything else is a stale journal.
fn chain_ending_at(mut sequences: Vec<DiffSeq>, current: u32) -> Vec<DiffSeq> {
    let Some(last) = sequences.last() else {
        return Vec::new();
    };
    if last.to != current {
        return Vec::new();
    }
    let mut start = sequences.len() - 1;
    while start > 0 && sequences[start - 1].to == sequences[start].from {
        start -= 1;
    }
    sequences.drain(..start);
    sequences
}

/// One JSON line per sequence; sequences whose records cannot be rendered are
/// skipped (they would not parse back). Only the last line records `stamp`,
/// the zone file state the journal is valid for.
fn journal_lines(history: &[DiffSeq], stamp: Option<ZoneFileStamp>) -> Vec<String> {
    let last = history.len().saturating_sub(1);
    history
        .iter()
        .enumerate()
        .filter_map(|(index, sequence)| {
            let stamp = if index == last { stamp } else { None };
            serde_json::to_string(&JournalSeq::from_diff(sequence, stamp)).ok()
        })
        .collect()
}

/// Drop the oldest sequences until the serialized journal fits in
/// [`MAX_JOURNAL_BYTES`]. Returns whether anything was dropped.
fn trim_to_size_cap(history: &mut Vec<DiffSeq>) -> bool {
    let lines = journal_lines(history, None);
    let mut total: u64 = lines.iter().map(|line| line.len() as u64 + 1).sum();
    let mut drop = 0usize;
    while total > MAX_JOURNAL_BYTES && drop < history.len() {
        total = total.saturating_sub(lines[drop].len() as u64 + 1);
        drop += 1;
    }
    if drop > 0 {
        history.drain(..drop);
    }
    drop > 0
}

/// Marker prefix for DNSSEC records embedded in a zone file.
///
/// hickory's text parser refuses DNSKEY/NSEC/RRSIG ("should be dynamically
/// generated"), so a secondary of a signed zone cannot round-trip them as
/// ordinary lines. Each marker is a base64 wire-encoded DNS message with one
/// answer record; the leading `;` keeps it a comment for every other tool.
const DNSSEC_RECORD_MARKER: &str = ";@tdns-dnssec ";

/// DNSSEC types the BIND-text parser cannot read back.
fn is_unparseable_dnssec(record_type: RecordType) -> bool {
    matches!(
        record_type,
        RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
    )
}

fn encode_dnssec_record(record: &Record) -> Option<String> {
    use base64::Engine;
    let mut message = tdns_proto::dns::Message::query();
    message.add_answer(record.clone());
    let wire = tdns_proto::wire::encode(&message).ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode(wire))
}

fn decode_dnssec_record(payload: &str) -> Option<Record> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .ok()?;
    let message = tdns_proto::wire::decode(&bytes).ok()?;
    message.answers.into_iter().next()
}

/// DNSSEC records carried by marker lines in zone text.
fn extract_dnssec_markers(text: &str) -> Vec<Record> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix(DNSSEC_RECORD_MARKER))
        .filter_map(decode_dnssec_record)
        .collect()
}

/// Re-root `name` from `source` onto `target` when it lies inside the source
/// origin: `www.src.example.` becomes `www.tgt.example.`. Out-of-zone names
/// are returned unchanged (an external NS or MX target must keep pointing
/// where it pointed).
fn retarget_name(name: &Name, source: &Name, target: &Name) -> Name {
    if !name.is_subdomain_of(source) {
        return name.clone();
    }
    let source_labels = source.iter().count();
    let name_labels = name.iter().count();
    if name_labels < source_labels {
        return name.clone();
    }
    let mut labels: Vec<Vec<u8>> = name
        .iter()
        .take(name_labels - source_labels)
        .map(<[u8]>::to_vec)
        .collect();
    labels.extend(target.iter().map(<[u8]>::to_vec));
    Name::from_labels(labels).unwrap_or_else(|_| name.clone())
}

/// Copy one record into a cloned zone: the owner name and every in-zone name
/// in its data are re-rooted from `source` to `target`.
fn retarget_record(record: &Record, source: &Name, target: &Name) -> Option<Record> {
    let owner = retarget_name(&record.name, source, target);
    let ttl = record.ttl;
    Some(match &record.data {
        RData::SOA(soa) => tdns_proto::record::soa(
            owner,
            ttl,
            retarget_name(&soa.mname, source, target),
            retarget_name(&soa.rname, source, target),
            soa.serial,
            u32::try_from(soa.refresh).unwrap_or(0),
            u32::try_from(soa.retry).unwrap_or(0),
            u32::try_from(soa.expire).unwrap_or(0),
            soa.minimum,
        ),
        RData::NS(ns) => tdns_proto::record::ns(owner, ttl, retarget_name(&ns.0, source, target)),
        RData::CNAME(cname) => {
            tdns_proto::record::cname(owner, ttl, retarget_name(&cname.0, source, target))
        }
        RData::PTR(ptr) => {
            tdns_proto::record::ptr(owner, ttl, retarget_name(&ptr.0, source, target))
        }
        RData::MX(mx) => tdns_proto::record::mx(
            owner,
            ttl,
            mx.preference,
            retarget_name(&mx.exchange, source, target),
        ),
        RData::SRV(srv) => tdns_proto::record::srv(
            owner,
            ttl,
            srv.priority,
            srv.weight,
            srv.port,
            retarget_name(&srv.target, source, target),
        ),
        _ => Record::from_rdata(owner, ttl, record.data.clone()),
    })
}

fn render_zone_text(origin: &Name, data: &ZoneData) -> String {
    let mut out = String::new();
    out.push_str("; Managed by TechnitiumDNSRust. Edits are overwritten.\n");
    out.push_str(&format!("$ORIGIN {origin}\n"));
    let default_ttl = data.soa().map(|record| record.ttl).unwrap_or(300).max(1);
    out.push_str(&format!("$TTL {default_ttl}\n"));
    for record in data.flatten() {
        // DNSSEC records of a transferred zone go into marker comments that
        // only this server reads back (see DNSSEC_RECORD_MARKER).
        if is_unparseable_dnssec(record.record_type()) {
            if let Some(payload) = encode_dnssec_record(&record) {
                out.push_str(DNSSEC_RECORD_MARKER);
                out.push_str(&payload);
                out.push('\n');
            }
            continue;
        }
        out.push_str(&record_text(&record));
        out.push('\n');
    }
    out
}

fn dedupe_records(records: &mut Vec<Record>) {
    let mut seen: HashSet<(Name, RecordType, String, u32)> = HashSet::new();
    records.retain(|record| {
        seen.insert((
            record.name.canonical(),
            record.record_type(),
            record.data.to_string(),
            record.ttl,
        ))
    });
}

fn sort_records(records: &mut [Record]) {
    records.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| u16::from(a.record_type()).cmp(&u16::from(b.record_type())))
            .then_with(|| a.data.to_string().cmp(&b.data.to_string()))
    });
}

fn rrsig_covers(record: &Record, covered: RecordType) -> bool {
    matches!(
        &record.data,
        RData::DNSSEC(DNSSECRData::RRSIG(sig)) if sig.input().type_covered == covered
    )
}

fn ns_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::NS(ns) => Some(ns.0.clone()),
        _ => None,
    }
}

fn cname_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::CNAME(cname) => Some(cname.0.clone()),
        _ => None,
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_serial() -> u32 {
    unix_now_secs() as u32
}

/// `$INCLUDE` lets a zone file read arbitrary paths from disk. Zone text can
/// arrive through the HTTP API, so it is never allowed.
fn reject_includes(text: &str) -> Result<()> {
    for (index, line) in text.lines().enumerate() {
        if line
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("$INCLUDE")
        {
            return Err(Error::zone(format!(
                "$INCLUDE is not allowed (line {})",
                index + 1
            )));
        }
    }
    Ok(())
}

/// Parse one or more BIND-format record lines relative to `origin`.
///
/// This is used by the HTTP API to accept records in the same syntax as zone
/// files, which supports every record type hickory can parse.
pub fn parse_records(origin: &Name, text: &str) -> Result<Vec<Record>> {
    reject_includes(text)?;
    let origin = origin.canonical();
    let zone_text = format!("$ORIGIN {origin}\n$TTL {DEFAULT_TEXT_TTL}\n{text}\n");
    let (zone_text, app_records) = extract_app_records(&zone_text, &origin, DEFAULT_TEXT_TTL)?;
    let (_, record_map) = Parser::new(&zone_text, None, Some(origin))
        .parse()
        .map_err(|error| Error::zone(format!("cannot parse records: {error}")))?;
    let mut records = app_records;
    for set in record_map.into_values() {
        for record in set.records_without_rrsigs() {
            records.push(record.clone());
        }
    }
    if records.is_empty() {
        return Err(Error::zone("no records found in input"));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdns_proto::record as rr;

    const SAMPLE: &str = r#"
$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010101 3600 600 604800 300
@ IN NS ns1.example.com.
@ IN NS ns2.example.com.
ns1 IN A 192.0.2.1
ns2 IN A 192.0.2.2
www IN A 192.0.2.10
www IN AAAA 2001:db8::10
alias IN CNAME www
mail IN MX 10 mail.example.com.
mail IN A 192.0.2.20
text IN TXT "hello world"
*.wild IN A 192.0.2.30
sub IN NS ns1.sub.example.com.
ns1.sub IN A 192.0.2.40
"#;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn sample_zone() -> Zone {
        Zone::from_text(
            Some(&name("example.com.")),
            SAMPLE,
            None,
            PathBuf::from("example.com.zone"),
            ZoneMeta::default(),
        )
        .unwrap()
    }

    fn lookup(zone: &Zone, qname: &str, qtype: RecordType) -> ZoneAnswer {
        zone.query(&name(qname), qtype, false)
            .expect("authoritative zone answers")
    }

    fn types(records: &[Record]) -> Vec<RecordType> {
        records.iter().map(|record| record.record_type()).collect()
    }

    #[test]
    fn enable_disable_toggles_zone_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.10".parse().unwrap()),
            )
            .unwrap();

        // Disabling removes it from service immediately.
        store.set_disabled(&origin, true).unwrap();
        assert!(store.find_zone(&origin).is_none());
        let all = store.list_all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, origin);
        assert_eq!(all[0].record_count, 3);
        assert!(
            store
                .query(&name("www.example.com."), RecordType::A, false)
                .is_none()
        );

        // The flag is persisted, so a restart keeps it down.
        let meta: ZoneMeta = serde_json::from_str(
            &fs::read_to_string(store.zone_path(&origin).with_extension("meta.json")).unwrap(),
        )
        .unwrap();
        assert!(meta.disabled);

        // Enabling reloads it from disk with its records intact.
        let info = store.set_disabled(&origin, false).unwrap();
        assert_eq!(info.record_count, 3); // SOA, NS, www A
        let answer = store
            .query(&name("www.example.com."), RecordType::A, false)
            .unwrap();
        assert_eq!(answer.answers.len(), 1);

        // Unknown zones are refused.
        assert!(store.set_disabled(&name("missing.example."), true).is_err());
    }

    #[test]
    fn clone_re_roots_owner_names_and_in_zone_targets() {
        let dir = tempfile::tempdir().unwrap();
        let source = name("example.com.");
        let target = name("copy.example.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&source).unwrap();
        store
            .add_record(
                &source,
                rr::a(name("www.example.com."), 60, "192.0.2.10".parse().unwrap()),
            )
            .unwrap();
        store
            .add_record(
                &source,
                rr::cname(name("alias.example.com."), 60, name("www.example.com.")),
            )
            .unwrap();
        // An out-of-zone MX target must keep pointing at its own domain.
        store
            .add_record(
                &source,
                rr::mx(name("example.com."), 60, 10, name("mail.elsewhere.test.")),
            )
            .unwrap();

        let info = store.clone_zone(&source, &target).unwrap();
        assert_eq!(info.kind, ZoneKind::Primary);
        assert!(info.record_count >= 5);

        // Owners are re-rooted into the clone.
        let answer = store
            .query(&name("www.copy.example."), RecordType::A, false)
            .unwrap();
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].name, name("www.copy.example."));
        // The source zone did not change.
        assert_eq!(
            store
                .query(&name("www.example.com."), RecordType::A, false)
                .unwrap()
                .answers
                .len(),
            1
        );

        // In-zone CNAME targets move with the zone...
        let cname = store
            .query(&name("alias.copy.example."), RecordType::A, false)
            .unwrap();
        assert!(
            cname
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::CNAME)
        );
        // ...while out-of-zone MX exchanges stay put.
        let mx = store
            .query(&name("copy.example."), RecordType::MX, false)
            .unwrap();
        let exchange = mx
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::MX(mx) => Some(mx.exchange.clone()),
                _ => None,
            })
            .expect("MX record");
        assert_eq!(exchange, name("mail.elsewhere.test."));

        // Cloning onto an existing zone or onto itself is refused.
        assert!(store.clone_zone(&source, &target).is_err());
        assert!(store.clone_zone(&source, &source).is_err());
        assert!(
            store
                .clone_zone(&name("nope.example."), &name("x.example."))
                .is_err()
        );
    }

    #[test]
    fn convert_keeps_records_towards_primary_and_guards_away_from_it() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.10".parse().unwrap()),
            )
            .unwrap();

        // Converting away from primary would drop the A record: refused
        // unless forced.
        let secondary = ZoneKind::Secondary {
            primaries: vec!["192.0.2.1:53".parse().unwrap()],
            tsig_key: None,
        };
        let error = store
            .convert(&origin, secondary.clone(), false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("force"), "unexpected error: {error}");
        // Nothing changed: the zone is still primary with its record.
        assert!(store.find_zone(&origin).unwrap().kind().is_primary());
        assert_eq!(
            store
                .query(&name("www.example.com."), RecordType::A, false)
                .unwrap()
                .answers
                .len(),
            1
        );

        // Forced conversion drops the data and switches the kind.
        let info = store.convert(&origin, secondary.clone(), true).unwrap();
        assert!(info.kind.is_secondary());
        // A secondary without a transfer answers nothing: either no zone
        // answer at all or an inactive answer with no records.
        let gone = store.query(&name("www.example.com."), RecordType::A, false);
        assert!(
            gone.is_none_or(|answer| answer.answers.is_empty()),
            "records survived conversion away from primary"
        );

        // Converting back to primary keeps whatever the zone holds.
        store.convert(&origin, ZoneKind::Primary, false).unwrap();
        assert!(store.find_zone(&origin).unwrap().kind().is_primary());

        // Kinds that need servers reject empty lists.
        assert!(
            store
                .convert(&origin, ZoneKind::Stub { primaries: vec![] }, true)
                .is_err()
        );
        assert!(
            store
                .convert(&origin, ZoneKind::Forwarder { targets: vec![] }, true)
                .is_err()
        );
        // Unknown zones are refused.
        assert!(
            store
                .convert(&name("missing.example."), ZoneKind::Primary, true)
                .is_err()
        );
    }

    #[test]
    fn parses_zone_and_answers_exact_records() {
        let zone = sample_zone();
        let answer = lookup(&zone, "www.example.com.", RecordType::A);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert!(answer.authoritative);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].record_type(), RecordType::A);

        let aaaa = lookup(&zone, "www.example.com.", RecordType::AAAA);
        assert_eq!(aaaa.answers[0].record_type(), RecordType::AAAA);
    }

    #[test]
    fn apex_soa_and_ns() {
        let zone = sample_zone();
        let soa = lookup(&zone, "example.com.", RecordType::SOA);
        assert_eq!(soa.answers.len(), 1);
        assert!(soa.authoritative);
        let ns = lookup(&zone, "example.com.", RecordType::NS);
        assert_eq!(ns.answers.len(), 2);
        // Apex NS answers include in-zone glue.
        assert!(
            ns.additionals
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
    }

    #[test]
    fn chases_cname_inside_zone() {
        let zone = sample_zone();
        let answer = lookup(&zone, "alias.example.com.", RecordType::A);
        let kinds = types(&answer.answers);
        assert!(kinds.contains(&RecordType::CNAME));
        assert!(kinds.contains(&RecordType::A));
    }

    #[test]
    fn wildcard_synthesizes_owner_name() {
        let zone = sample_zone();
        let qname = name("a.wild.example.com.");
        let answer = zone.query(&qname, RecordType::A, false).unwrap();
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].name, qname);
    }

    #[test]
    fn wildcard_nodata_is_not_nxdomain() {
        let zone = sample_zone();
        let answer = lookup(&zone, "foo.wild.example.com.", RecordType::AAAA);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert!(answer.answers.is_empty());
        assert!(
            answer
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[test]
    fn empty_non_terminal_is_nodata_not_wildcard() {
        let zone = sample_zone();
        let answer = lookup(&zone, "wild.example.com.", RecordType::A);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert!(answer.answers.is_empty());
        assert!(
            answer
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[test]
    fn nxdomain_and_nodata_include_soa() {
        let zone = sample_zone();
        let missing = lookup(&zone, "nope.example.com.", RecordType::A);
        assert_eq!(missing.rcode, ResponseCode::NXDomain);
        assert!(
            missing
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );

        let nodata = lookup(&zone, "www.example.com.", RecordType::MX);
        assert_eq!(nodata.rcode, ResponseCode::NoError);
        assert!(nodata.answers.is_empty());
        assert!(
            nodata
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[test]
    fn delegation_returns_referral_with_glue() {
        let zone = sample_zone();
        let answer = lookup(&zone, "x.sub.example.com.", RecordType::A);
        assert!(!answer.authoritative);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert!(answer.answers.is_empty());
        assert!(
            answer
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::NS)
        );
        assert!(
            answer
                .additionals
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
    }

    #[test]
    fn ds_at_delegation_is_authoritative() {
        let zone = sample_zone();
        let answer = lookup(&zone, "sub.example.com.", RecordType::DS);
        assert!(answer.authoritative);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert!(
            answer
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[test]
    fn any_returns_all_owner_records() {
        let zone = sample_zone();
        let answer = lookup(&zone, "www.example.com.", RecordType::ANY);
        assert_eq!(answer.answers.len(), 2);
    }

    #[test]
    fn axfr_is_bracketed_by_soa() {
        let zone = sample_zone();
        let transfer = zone.axfr_records().unwrap();
        assert_eq!(transfer.first().unwrap().record_type(), RecordType::SOA);
        assert_eq!(transfer.last().unwrap().record_type(), RecordType::SOA);
        assert_eq!(transfer.len(), zone.records().len() + 1);
    }

    #[test]
    fn store_persists_and_reloads_zones() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let file = store.find_zone(&origin).unwrap().file.clone();
        assert!(file.starts_with(dir.path()));
        drop(store);

        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let report = store.load_dir().unwrap();
        assert_eq!(report.loaded, 1);
        assert!(report.failed.is_empty());
        assert!(
            store
                .query(&name("www.example.com."), RecordType::A, false)
                .is_some()
        );
        let journal = journal_path(&file).unwrap();
        assert!(journal.exists());
        assert!(store.delete(&origin).unwrap());
        assert!(!file.exists());
        assert!(!journal.exists());
    }

    #[test]
    fn mutations_bump_serial() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let before = store.find_zone(&origin).unwrap().info().serial;
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let after = store.find_zone(&origin).unwrap().info().serial;
        assert_eq!(after, before.wrapping_add(1));
    }

    #[test]
    fn refuses_to_remove_apex_soa() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let soa = store
            .records(&origin)
            .unwrap()
            .into_iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap();
        assert!(store.remove_record(&origin, &soa).is_err());
    }

    #[test]
    fn batch_record_updates_are_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();

        let good = rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap());
        let second = rr::a(name("api.example.com."), 60, "192.0.2.2".parse().unwrap());
        let outside = rr::a(name("www.other.com."), 60, "192.0.2.3".parse().unwrap());

        assert!(
            store
                .add_records(&origin, &[good.clone(), outside])
                .is_err()
        );
        assert!(
            !store
                .records(&origin)
                .unwrap()
                .iter()
                .any(|record| record.name == good.name && record.data == good.data)
        );

        assert_eq!(
            store
                .add_records(&origin, &[good.clone(), second.clone()])
                .unwrap(),
            2
        );
        assert_eq!(store.remove_records(&origin, &[good, second]).unwrap(), 2);
    }

    #[test]
    fn duplicate_zone_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        assert!(store.create(&origin).is_err());
    }

    #[test]
    fn invalid_zone_file_is_rejected() {
        let error = Zone::from_text(
            Some(&name("example.com.")),
            "$ORIGIN example.com.\n$TTL 300\nwww IN A 192.0.2.1\n",
            None,
            PathBuf::from("bad.zone"),
            ZoneMeta::default(),
        );
        assert!(error.is_err());
    }

    #[test]
    fn export_import_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let exported = store.export(&origin).unwrap();

        let other = tempfile::tempdir().unwrap();
        let second = ZoneStore::new(other.path().to_path_buf(), 300, name("dns-server."));
        second.import(&origin, &exported).unwrap();
        assert_eq!(
            second.records(&origin).unwrap().len(),
            store.records(&origin).unwrap().len()
        );
        assert_eq!(
            second.find_zone(&origin).unwrap().info().serial,
            store.find_zone(&origin).unwrap().info().serial
        );
    }

    #[test]
    fn zone_file_names_cannot_escape_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let evil =
            Name::from_labels(vec![&b".."[..], &b".."[..], &b"etc"[..], &b"passwd"[..]]).unwrap();
        store.create(&evil).unwrap();
        let file = store.find_zone(&evil).unwrap().file.clone();
        assert_eq!(file.parent(), Some(dir.path()));
        let file_name = file.file_name().unwrap().to_string_lossy().to_string();
        assert!(!file_name.contains('/'));
        assert!(!file_name.contains('\\'));
        assert!(!file_name.contains(':'));
    }

    #[test]
    fn parse_records_accepts_bind_lines() {
        let records = parse_records(
            &name("example.com."),
            "www 60 IN A 192.0.2.1\nmail 60 IN MX 10 mail.example.com.",
        )
        .unwrap();
        assert_eq!(records.len(), 2);
        assert!(
            records
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
        assert!(
            records
                .iter()
                .any(|record| record.record_type() == RecordType::MX)
        );
    }

    #[test]
    fn parse_records_rejects_empty_input() {
        assert!(parse_records(&name("example.com."), "").is_err());
    }

    #[test]
    fn include_directives_are_rejected() {
        assert!(parse_records(&name("example.com."), "$INCLUDE C:\\Windows\\win.ini").is_err());
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let text = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1.example.com. hostmaster.example.com. 1 3600 600 604800 300\n@ IN NS ns1.example.com.\n$INCLUDE C:\\Windows\\win.ini\n";
        assert!(store.import(&name("example.com."), text).is_err());
    }

    #[test]
    fn cname_loop_terminates() {
        let text = r"
$ORIGIN loop.example.
$TTL 300
@ IN SOA ns1.loop.example. hostmaster.loop.example. 1 3600 600 604800 300
@ IN NS ns1.loop.example.
a IN CNAME b
b IN CNAME a
";
        let zone = Zone::from_text(
            Some(&name("loop.example.")),
            text,
            None,
            PathBuf::from("loop.zone"),
            ZoneMeta::default(),
        )
        .unwrap();
        let answer = lookup(&zone, "a.loop.example.", RecordType::A);
        assert!(!answer.answers.is_empty());
    }

    /// Verifies every RRSIG in `answer` against the zone's DNSKEY RRset.
    fn assert_rrsigs_verify(zone: &Zone, answer: &ZoneAnswer) {
        use hickory_proto::dnssec::{Verifier, rdata::DNSKEY};

        let keys: Vec<DNSKEY> = zone
            .query(zone.name(), RecordType::DNSKEY, true)
            .expect("signed zone answers")
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(key)) => Some(key.clone()),
                _ => None,
            })
            .collect();
        assert!(!keys.is_empty(), "no DNSKEY to verify against");

        let mut checked = 0;
        for record in answer.answers.iter().chain(&answer.authorities) {
            let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data else {
                continue;
            };
            let covered = sig.input().type_covered;
            let owner = record.name.clone();
            let rrset: Vec<Record> = answer
                .answers
                .iter()
                .chain(&answer.authorities)
                .filter(|candidate| candidate.name == owner && candidate.record_type() == covered)
                .cloned()
                .collect();
            assert!(
                !rrset.is_empty(),
                "no RRset for RRSIG({covered}) at {owner}"
            );
            let key = keys
                .iter()
                .find(|key| key.calculate_key_tag().expect("tag") == sig.input().key_tag)
                .expect("matching DNSKEY");
            key.verify_rrsig(&owner, DNSClass::IN, sig, rrset.iter())
                .unwrap_or_else(|error| panic!("RRSIG({covered}) at {owner} failed: {error}"));
            checked += 1;
        }
        assert!(checked > 0, "no RRSIG checked");
    }

    #[test]
    fn dnssec_sign_mutate_and_unsign() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();

        let status = store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();
        assert_eq!(status.status, "signed-nsec");
        assert_eq!(status.algorithm, Some(DnssecAlgorithm::Ed25519));

        let zone = store.find_zone(&origin).unwrap();
        let answer = zone.query(&origin, RecordType::DNSKEY, true).unwrap();
        assert_eq!(
            answer
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::DNSKEY)
                .count(),
            2
        );
        assert_rrsigs_verify(&zone, &answer);

        // Signed records never leak into the persisted zone file.
        let exported = store.export(&origin).unwrap();
        assert!(!exported.contains("DNSKEY"));
        assert!(!exported.contains("RRSIG"));
        assert!(!exported.contains("NSEC"));

        // Signing again with the same algorithm reuses the keys.
        let again = store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();
        assert_eq!(again.ksk_keytag, status.ksk_keytag);
        // A different algorithm is refused while the old keys exist.
        assert!(
            store
                .sign_zone(&origin, DnssecAlgorithm::EcdsaP256)
                .is_err()
        );

        // A mutation re-signs: the new RRset has a valid RRSIG and the NSEC
        // chain learns the new name.
        store
            .add_record(
                &origin,
                rr::a(name("api.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let answer = zone
            .query(&name("api.example.com."), RecordType::A, true)
            .unwrap();
        assert!(
            answer
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::RRSIG)
        );
        assert_rrsigs_verify(&zone, &answer);
        let nsec = zone
            .query(&name("api.example.com."), RecordType::NSEC, true)
            .unwrap();
        assert!(
            nsec.answers
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC)
        );

        // NXDOMAIN carries the covering NSEC.
        let missing = zone
            .query(&name("nope.example.com."), RecordType::A, true)
            .unwrap();
        assert_eq!(missing.rcode, ResponseCode::NXDomain);
        assert!(
            missing
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC)
        );
        assert_rrsigs_verify(&zone, &missing);

        store.unsigned_zone(&origin).unwrap();
        let answer = store.query(&origin, RecordType::DNSKEY, true).unwrap();
        assert!(
            !answer
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::DNSKEY)
        );
        assert!(!crate::dnssec::key_dir(dir.path(), &origin).exists());
    }

    #[test]
    fn dnssec_survives_reload() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let status = store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();
        drop(store);

        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.load_dir().unwrap();
        let reloaded = store.dnssec_status(&origin).unwrap();
        assert_eq!(reloaded.status, "signed-nsec");
        assert_eq!(reloaded.ksk_keytag, status.ksk_keytag);
        let answer = store.query(&origin, RecordType::DNSKEY, true).unwrap();
        assert!(
            answer
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::DNSKEY)
        );
    }

    #[test]
    fn axfr_of_signed_zone_carries_dnssec_records() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("api.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();
        store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();

        let records = store.axfr(&origin).unwrap();
        assert_eq!(records.first().unwrap().record_type(), RecordType::SOA);
        assert_eq!(records.last().unwrap().record_type(), RecordType::SOA);
        assert_eq!(
            records
                .iter()
                .filter(|record| record.record_type() == RecordType::SOA)
                .count(),
            2
        );
        assert!(
            records
                .iter()
                .any(|record| record.record_type() == RecordType::DNSKEY)
        );
        assert!(
            records
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC)
        );
        for covered in [
            RecordType::SOA,
            RecordType::NS,
            RecordType::DNSKEY,
            RecordType::NSEC,
            RecordType::A,
        ] {
            assert!(
                records
                    .iter()
                    .any(|record| record.record_type() == RecordType::RRSIG
                        && rrsig_covers(record, covered)),
                "missing RRSIG({covered}) in the transfer"
            );
        }
    }

    #[test]
    fn dnssec_records_are_hidden_without_do() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();

        let answer = store
            .query(&name("www.example.com."), RecordType::A, false)
            .unwrap();
        assert!(
            answer
                .answers
                .iter()
                .all(|record| !record.record_type().is_dnssec())
        );
        assert!(
            answer
                .authorities
                .iter()
                .all(|record| !record.record_type().is_dnssec())
        );

        // A DNSSEC qtype still returns its records, but no RRSIGs.
        let answer = store.query(&origin, RecordType::DNSKEY, false).unwrap();
        assert!(
            answer
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::DNSKEY)
        );
        assert!(
            answer
                .answers
                .iter()
                .all(|record| record.record_type() != RecordType::RRSIG)
        );

        let answer = store
            .query(&name("nope.example.com."), RecordType::A, false)
            .unwrap();
        assert_eq!(answer.rcode, ResponseCode::NXDomain);
        assert!(
            answer
                .authorities
                .iter()
                .all(|record| !record.record_type().is_dnssec())
        );
    }

    // ---- Secondary/stub/forwarder zones ----

    fn transfer_records(origin: &Name, serial: u32) -> Vec<Record> {
        vec![
            rr::soa(
                origin.clone(),
                300,
                name("ns1.example.com."),
                name("hostmaster.example.com."),
                serial,
                3600,
                600,
                604_800,
                300,
            ),
            rr::ns(origin.clone(), 300, name("ns1.example.com.")),
            rr::a(name("ns1.example.com."), 300, "192.0.2.53".parse().unwrap()),
            rr::a(name("www.example.com."), 60, "192.0.2.10".parse().unwrap()),
        ]
    }

    #[test]
    fn zone_meta_persists_kind_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let primary: SocketAddr = "192.0.2.1:53".parse().unwrap();
        store
            .create_with_options(
                &origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Secondary {
                        primaries: vec![primary],
                        tsig_key: Some("k1.".into()),
                    },
                    xfr_tsig_keys: vec!["k1.".into()],
                },
            )
            .unwrap();
        // The zone file and the metadata sidecar are both on disk.
        let file = store.find_zone(&origin).unwrap().file.clone();
        assert!(file.exists());
        assert!(file.with_extension("meta.json").exists());
        drop(store);

        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let report = store.load_dir().unwrap();
        assert_eq!(report.loaded, 1);
        let zone = store.find_zone(&origin).unwrap();
        assert_eq!(
            zone.kind(),
            &ZoneKind::Secondary {
                primaries: vec![primary],
                tsig_key: Some("k1.".into()),
            }
        );
        assert_eq!(zone.meta().xfr_tsig_keys, vec!["k1.".to_string()]);

        // Deleting the zone removes the metadata sidecar too.
        assert!(store.delete(&origin).unwrap());
        assert!(!file.with_extension("meta.json").exists());
    }

    #[test]
    fn disabled_zone_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let file = store.find_zone(&origin).unwrap().file.clone();
        let meta_path = file.with_extension("meta.json");
        let mut meta: ZoneMeta =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta.disabled = true;
        fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();
        drop(store);

        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let report = store.load_dir().unwrap();
        assert_eq!(report.loaded, 0);
        assert!(store.find_zone(&origin).is_none());
    }

    #[test]
    fn stub_and_forwarder_zones_match_but_do_not_answer() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store
            .create_with_options(
                &name("stub.example."),
                ZoneCreateOptions {
                    kind: ZoneKind::Stub {
                        primaries: vec!["192.0.2.9:53".parse().unwrap()],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        store
            .create_with_options(
                &name("forward.example."),
                ZoneCreateOptions {
                    kind: ZoneKind::Forwarder {
                        targets: vec![FwdTarget {
                            socket: "192.0.2.10:53".parse().unwrap(),
                            protocol: FwdProtocol::Tcp,
                            host: None,
                            path: None,
                            sni: None,
                        }],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();

        let qname = name("www.stub.example.");
        assert!(store.query(&qname, RecordType::A, false).is_none());
        let (_, kind) = store.find_kind_zone(&qname).unwrap();
        assert!(kind.is_stub());

        let qname = name("www.forward.example.");
        assert!(store.query(&qname, RecordType::A, false).is_none());
        let (_, kind) = store.find_kind_zone(&qname).unwrap();
        assert_eq!(
            kind,
            ZoneKind::Forwarder {
                targets: vec![FwdTarget {
                    socket: "192.0.2.10:53".parse().unwrap(),
                    protocol: FwdProtocol::Tcp,
                    host: None,
                    path: None,
                    sni: None,
                }],
            }
        );

        // The stub server list starts from the configured primaries.
        let stub = store.find_zone(&name("stub.example.")).unwrap();
        assert_eq!(
            stub.stub_servers(),
            vec!["192.0.2.9:53".parse::<SocketAddr>().unwrap()]
        );
        stub.set_stub_servers(vec!["192.0.2.11:53".parse().unwrap()]);
        assert_eq!(
            stub.stub_servers(),
            vec!["192.0.2.11:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn inactive_secondary_refuses_until_transferred() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store
            .create_with_options(
                &origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Secondary {
                        primaries: vec!["192.0.2.1:53".parse().unwrap()],
                        tsig_key: None,
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        let zone = store.find_zone(&origin).unwrap();
        assert!(!zone.secondary_active());
        let answer = zone
            .query(&name("www.example.com."), RecordType::A, false)
            .unwrap();
        assert!(answer.inactive);
        assert_eq!(answer.rcode, ResponseCode::Refused);

        let serial = zone
            .replace_transferred(transfer_records(&origin, 7))
            .unwrap();
        assert_eq!(serial, 7);
        zone.mark_secondary_success(serial, 604_800);
        assert!(zone.secondary_active());
        let answer = zone
            .query(&name("www.example.com."), RecordType::A, false)
            .unwrap();
        assert!(!answer.inactive);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(zone.local_serial(), 7);
    }

    fn past(seconds: u64) -> Instant {
        Instant::now()
            .checked_sub(Duration::from_secs(seconds))
            .expect("monotonic clock reaches back")
    }

    fn secondary_zone(store: &ZoneStore, origin: &Name) -> Arc<Zone> {
        store
            .create_with_options(
                origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Secondary {
                        primaries: vec!["192.0.2.1:53".parse().unwrap()],
                        tsig_key: None,
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        let zone = store.find_zone(origin).unwrap();
        zone.replace_transferred(transfer_records(origin, 7))
            .unwrap();
        zone
    }

    #[test]
    fn secondary_expire_deadline_governs_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let zone = secondary_zone(&store, &origin);

        // A successful refresh with an EXPIRE value stores a deadline.
        zone.mark_secondary_success(7, 600);
        assert!(zone.secondary_active());
        let remaining = zone.current_expire_value();
        assert!(remaining > 500 && remaining <= 600, "remaining {remaining}");
        assert!(zone.secondary_expire_deadline().is_some());

        // Once the deadline passes the zone is inactive immediately, before
        // the refresher gets to run expire_if_needed.
        zone.secondary_state.lock().unwrap().expire_deadline = Some(Instant::now());
        assert!(!zone.secondary_active());
        assert_eq!(zone.current_expire_value(), 0);
        assert!(
            zone.query(&name("www.example.com."), RecordType::A, false)
                .unwrap()
                .inactive
        );
        zone.expire_if_needed(604_800);
        assert!(!zone.secondary_state.lock().unwrap().active);
    }

    #[test]
    fn secondary_expire_without_a_deadline_uses_the_soa_timer() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let zone = secondary_zone(&store, &origin);

        {
            let mut state = zone.secondary_state.lock().unwrap();
            state.active = true;
            state.expire_deadline = None;
            state.last_success = Some(past(4000));
        }
        // The transferred SOA allows 604800 s: still active after 4000 s.
        assert!(zone.secondary_active());
        assert!(zone.current_expire_value() > 0);
        // The refresher's SOA expire argument is the fallback authority.
        zone.expire_if_needed(3600);
        assert!(!zone.secondary_active());
    }

    #[test]
    fn ixfr_history_replays_deltas() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let start = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let after_one = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();
        let after_two = zone.local_serial();

        let delta = zone.ixfr_records(after_one).unwrap();
        assert_eq!(
            delta.first().and_then(|record| match &record.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            }),
            Some(after_two)
        );
        assert_eq!(delta.last().unwrap().record_type(), RecordType::SOA);
        assert!(
            delta
                .iter()
                .any(|record| record.name == name("two.example.com."))
        );
        assert!(
            !delta
                .iter()
                .any(|record| record.name == name("one.example.com."))
        );

        // Up to date: a single SOA.
        assert_eq!(zone.ixfr_records(after_two).unwrap().len(), 1);
        // Unknown serial: no chain, caller falls back to AXFR.
        assert!(zone.ixfr_records(after_two.wrapping_add(99)).is_none());
        // The full chain from the beginning is also replayable.
        assert!(zone.ixfr_records(start).is_some());
    }

    // ---- IXFR journal persistence ----

    fn journal_diff(from: u32, to: u32, created_unix: u64) -> DiffSeq {
        let soa = |serial| {
            rr::soa(
                name("example.com."),
                300,
                name("ns1.example.com."),
                name("hostmaster.example.com."),
                serial,
                3600,
                600,
                604_800,
                300,
            )
        };
        DiffSeq {
            from,
            to,
            old_soa: soa(from),
            new_soa: soa(to),
            deletes: Vec::new(),
            adds: Vec::new(),
            created: Instant::now(),
            created_unix,
        }
    }

    #[test]
    fn ixfr_journal_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let after_one = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();

        // The journal lives next to the zone files, in the ixfr subdirectory,
        // so the zone loader (which only reads top-level *.zone) never sees it.
        let journal = journal_path(zone.file()).expect("journal path");
        assert!(journal.exists());
        assert_eq!(journal.parent().unwrap().file_name().unwrap(), "ixfr");
        drop(store);

        // A fresh store replays the persisted chain instead of forcing AXFR.
        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        let report = reloaded.load_dir().unwrap();
        assert_eq!(report.loaded, 1);
        let zone = reloaded.find_zone(&origin).unwrap();
        let delta = zone
            .ixfr_records(after_one)
            .expect("journal chain replayed");
        assert!(
            delta
                .iter()
                .any(|record| record.name == name("two.example.com."))
        );
    }

    #[test]
    fn journal_with_a_foreign_serial_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let start = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let serial = zone.local_serial();
        let journal = journal_path(zone.file()).unwrap();

        // A journal from a replaced zone: its last sequence ends elsewhere.
        let text = fs::read_to_string(&journal).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
        last["to"] = serde_json::json!(serial.wrapping_add(1));
        *lines.last_mut().unwrap() = last.to_string();
        fs::write(&journal, lines.join("\n") + "\n").unwrap();

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        let zone = reloaded.find_zone(&origin).unwrap();
        assert!(zone.ixfr_records(start).is_none());
        // Nothing could be salvaged, so the journal file was removed.
        assert!(!journal.exists());
    }

    #[test]
    fn corrupt_journal_lines_do_not_break_loading() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let after_one = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();
        let journal = journal_path(zone.file()).unwrap();

        // A garbage line and a truncated last line are both tolerated.
        let mut text = fs::read_to_string(&journal).unwrap();
        text.push_str("not json at all\n");
        text.push_str("{\"from\":1,\"to\":2,\"created_unix\":0,\"old_soa\":\"trunc");
        fs::write(&journal, text).unwrap();

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        let zone = reloaded.find_zone(&origin).unwrap();
        assert!(zone.ixfr_records(after_one).is_some());
        // The journal was rewritten without the malformed lines.
        let text = fs::read_to_string(&journal).unwrap();
        assert!(
            text.lines()
                .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok())
        );
    }

    #[test]
    fn aged_journal_entries_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let serial = zone.local_serial();

        // Older than the SOA-derived max age (refresh + retry + 300).
        let stale = journal_diff(serial.wrapping_sub(1), serial, 0);
        zone.write_history_journal(&[stale]);

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        let zone = reloaded.find_zone(&origin).unwrap();
        assert!(zone.ixfr_records(serial.wrapping_sub(1)).is_none());
        assert!(!journal_path(zone.file()).unwrap().exists());
    }

    #[test]
    fn journal_is_capped_at_the_history_limit() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let serial = zone.local_serial();

        let now = unix_now_secs();
        let sequences: Vec<DiffSeq> = (0..=MAX_HISTORY)
            .map(|index| {
                let from = serial.wrapping_sub((MAX_HISTORY + 1 - index) as u32);
                journal_diff(from, from.wrapping_add(1), now)
            })
            .collect();
        zone.write_history_journal(&sequences);

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        let zone = reloaded.find_zone(&origin).unwrap();
        // The oldest sequence was dropped, the rest of the chain is intact.
        assert!(
            zone.ixfr_records(serial.wrapping_sub(MAX_HISTORY as u32))
                .is_some()
        );
        assert!(
            zone.ixfr_records(serial.wrapping_sub(MAX_HISTORY as u32 + 1))
                .is_none()
        );
    }

    #[test]
    fn transfer_clears_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let before = zone.local_serial();
        let journal = journal_path(zone.file()).unwrap();
        assert!(journal.exists());

        zone.replace_transferred(transfer_records(&origin, 7))
            .unwrap();
        assert!(!journal.exists());
        assert!(zone.ixfr_records(before).is_none());
        assert_eq!(zone.local_serial(), 7);
    }

    #[test]
    fn journal_is_discarded_after_an_external_zone_edit() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let start = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let journal = journal_path(zone.file()).unwrap();
        assert!(journal.exists());

        // Manual edit that keeps the SOA serial: the serial chain still looks
        // valid, but the zone file identity changed.
        let zone_file = zone.file().to_path_buf();
        let mut text = fs::read_to_string(&zone_file).unwrap();
        text.push_str("; edited by hand\n");
        fs::write(&zone_file, text).unwrap();

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        let zone = reloaded.find_zone(&origin).unwrap();
        assert!(zone.ixfr_records(start).is_none());
        // The whole journal was discarded, file included.
        assert!(!journal.exists());
    }

    #[test]
    fn reload_dir_keeps_a_valid_journal() {
        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        store
            .add_record(
                &origin,
                rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
            )
            .unwrap();
        let after_one = zone.local_serial();
        store
            .add_record(
                &origin,
                rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
            )
            .unwrap();

        // Auto-reload rebuilds the zone from its file: the journal must be
        // loaded again, not silently dropped from memory.
        store.reload_dir().unwrap();
        let zone = store.find_zone(&origin).unwrap();
        assert!(zone.ixfr_records(after_one).is_some());
        assert!(journal_path(zone.file()).unwrap().exists());
    }

    #[test]
    fn non_primary_zones_cannot_be_signed() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store
            .create_with_options(
                &origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Stub {
                        primaries: vec!["192.0.2.1:53".parse().unwrap()],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        assert!(store.sign_zone(&origin, DnssecAlgorithm::Ed25519).is_err());
    }

    #[test]
    fn cluster_managed_meta_roundtrips_through_the_sidecar() {
        // Old sidecars without the field still parse.
        let legacy: ZoneMeta = serde_json::from_str(r#"{"kind":"primary"}"#).unwrap();
        assert!(!legacy.cluster_managed);

        let dir = tempfile::tempdir().unwrap();
        let origin = name("managed.example.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store
            .create_with_options(
                &origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Primary,
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        let file = store.find_zone(&origin).unwrap().file().to_path_buf();
        let mut meta = store.find_zone(&origin).unwrap().meta().clone();
        meta.cluster_managed = true;
        write_zone_meta(&file, &meta).unwrap();

        let reloaded = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        reloaded.load_dir().unwrap();
        assert!(reloaded.find_zone(&origin).unwrap().meta().cluster_managed);
    }

    // -- APP records -------------------------------------------------------

    use crate::apps::record::{APP_RECORD_TYPE, AppRecordData, is_app_type};

    fn app_record(owner: &str, app: &str, class: &str, data: &str) -> Record {
        AppRecordData::new(app, class, data)
            .unwrap()
            .to_record(name(owner), 60)
            .unwrap()
    }

    const APP_ZONE: &str = r#"
$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. hostmaster.example.com. 2024010101 3600 600 604800 300
@ IN NS ns1.example.com.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
app IN APP "Wild IP" "WildIp.App" aGVsbG8=
*.wild IN APP "Wild IP" "WildIp.App" d29ybGQ=
"#;

    fn app_zone() -> Zone {
        Zone::from_text(
            Some(&name("example.com.")),
            APP_ZONE,
            None,
            PathBuf::from("example.com.zone"),
            ZoneMeta::default(),
        )
        .unwrap()
    }

    #[test]
    fn app_records_are_surfaced_not_answered() {
        let zone = app_zone();

        // Another type at the APP owner: the APP record is surfaced.
        let answer = lookup(&zone, "app.example.com.", RecordType::A);
        assert!(answer.answers.is_empty());
        assert_eq!(answer.rcode, ResponseCode::NoError);
        let hit = answer.app.expect("APP record surfaced");
        assert_eq!(hit.zone, name("example.com."));
        assert_eq!(hit.owner, name("app.example.com."));
        assert_eq!(hit.record.app_name(), "Wild IP");
        assert_eq!(hit.record.class_path(), "WildIp.App");
        assert_eq!(hit.record.data(), "hello");

        // Below the APP owner: nearest ancestor.
        let answer = lookup(&zone, "sub.app.example.com.", RecordType::A);
        assert_eq!(
            answer.app.expect("ancestor APP").owner,
            name("app.example.com.")
        );

        // The APP type itself finds it.
        let answer = lookup(&zone, "app.example.com.", APP_RECORD_TYPE);
        assert!(answer.app.is_some());
        assert!(answer.answers.is_empty());

        // ANY excludes APP from the answer but still surfaces it.
        let any = lookup(&zone, "app.example.com.", RecordType::ANY);
        assert!(
            any.answers
                .iter()
                .all(|record| !is_app_type(record.record_type()))
        );
        assert!(any.app.is_some());

        // A real RRset answer does not surface an ancestor APP record.
        let answer = lookup(&zone, "www.example.com.", RecordType::A);
        assert_eq!(answer.answers.len(), 1);
        assert!(answer.app.is_none());
    }

    #[test]
    fn wildcard_app_records_are_surfaced_and_flagged() {
        let zone = app_zone();
        let answer = lookup(&zone, "x.wild.example.com.", RecordType::A);
        let hit = answer.app.expect("wildcard APP");
        assert!(hit.is_wildcard());
        assert_eq!(hit.owner, name("*.wild.example.com."));
        assert_eq!(hit.record.data(), "world");
    }

    #[test]
    fn app_without_handler_target_is_negative() {
        let zone = app_zone();
        let unknown = lookup(&zone, "nope.example.com.", RecordType::A);
        assert_eq!(unknown.rcode, ResponseCode::NXDomain);
        assert!(unknown.app.is_none());

        // A query for the APP type at a missing name is NXDOMAIN with SOA.
        let missing = lookup(&zone, "nope.example.com.", APP_RECORD_TYPE);
        assert_eq!(missing.rcode, ResponseCode::NXDomain);
        assert!(
            missing
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );
    }

    #[test]
    fn app_records_roundtrip_through_zone_text() {
        let zone = app_zone();
        let exported = render_zone_text(&zone.origin, &zone.data.load());
        assert!(
            exported.contains(r#"app.example.com. 300 IN APP "Wild IP" "WildIp.App" aGVsbG8="#),
            "{exported}"
        );
        let reparsed = Zone::from_text(
            Some(&name("example.com.")),
            &exported,
            None,
            PathBuf::from("example.com.zone"),
            ZoneMeta::default(),
        )
        .unwrap();
        let mut before = zone.records();
        let mut after = reparsed.records();
        sort_records(&mut before);
        sort_records(&mut after);
        assert_eq!(before, after);
    }

    #[test]
    fn signed_zones_reject_app_records() {
        use crate::dnssec::DnssecAlgorithm;

        let dir = tempfile::tempdir().unwrap();
        let origin = name("example.com.");
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store
            .add_record(
                &origin,
                app_record("app.example.com.", "Wild IP", "WildIp.App", "x"),
            )
            .unwrap();
        assert!(store.sign_zone(&origin, DnssecAlgorithm::Ed25519).is_err());

        // And once signed, APP records cannot be added.
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
        store.create(&origin).unwrap();
        store.sign_zone(&origin, DnssecAlgorithm::Ed25519).unwrap();
        assert!(
            store
                .add_record(
                    &origin,
                    app_record("app.example.com.", "Wild IP", "WildIp.App", "x")
                )
                .is_err()
        );
    }

    #[test]
    fn app_records_are_exported_and_imported_through_the_api_parser() {
        let origin = name("example.com.");
        let records = parse_records(
            &origin,
            "sub 120 IN APP \"Wild IP\" \"WildIp.App\" aGVsbG8=\n",
        )
        .unwrap();
        assert_eq!(records.len(), 1);
        let app = AppRecordData::from_record(&records[0]).unwrap();
        assert_eq!(app.app_name(), "Wild IP");
        assert_eq!(records[0].name, name("sub.example.com."));
        assert_eq!(records[0].ttl, 120);

        assert!(parse_records(&origin, "sub IN APP \"app\" \"Class\" not-base64!").is_err());
    }
}
