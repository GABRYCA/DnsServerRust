//! Authoritative zone storage, BIND-format parsing and RFC 1034/4592 lookup.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use arc_swap::ArcSwap;
use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    op::ResponseCode,
    rr::{DNSClass, Name, RData, Record, RecordType},
    serialize::txt::Parser,
};
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;

use crate::{
    dnssec::{DnssecAlgorithm, DnssecStatus, SigningOverlay},
    error::{Error, Result},
};

/// Zone role. Forwarder/stub/secondary zones are on the roadmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneKind {
    Primary,
}

impl ZoneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
        }
    }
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

/// Result of an authoritative lookup.
#[derive(Debug, Clone, Default)]
pub struct ZoneAnswer {
    pub rcode: ResponseCode,
    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

/// In-memory contents of one zone. Visible to `crate::dnssec`, which signs a
/// snapshot without ever modifying it.
#[derive(Debug, Clone, Default)]
pub(crate) struct ZoneData {
    pub(crate) records: HashMap<Name, HashMap<RecordType, Vec<Record>>>,
    /// Every existing name: record owners plus empty non-terminals.
    pub(crate) existing: HashSet<Name>,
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
    }

    fn rrset(&self, name: &Name, record_type: RecordType) -> Option<&[Record]> {
        self.records
            .get(&name.canonical())
            .and_then(|types| types.get(&record_type))
            .map(Vec::as_slice)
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
#[derive(Debug)]
pub struct Zone {
    origin: Name,
    kind: ZoneKind,
    file: PathBuf,
    data: ArcSwap<ZoneData>,
    /// DNSSEC records (DNSKEY, RRSIG, NSEC) generated from `data` and the keys
    /// on disk. Kept separate so the unsigned zone file stays the source of
    /// truth; `None` when the zone is unsigned.
    signing: ArcSwap<Option<Arc<SigningOverlay>>>,
    write_lock: Mutex<()>,
}

impl Zone {
    fn from_records(
        origin: Name,
        kind: ZoneKind,
        file: PathBuf,
        records: impl IntoIterator<Item = Record>,
    ) -> Result<Self> {
        let origin = origin.canonical();
        let mut data = ZoneData::default();
        for record in records {
            data.insert(record);
        }
        data.rebuild_existing(&origin);
        data.validate(&origin)?;
        data.serial = data
            .soa()
            .and_then(|record| match &record.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(0);
        Ok(Self {
            origin,
            kind,
            file,
            data: ArcSwap::from_pointee(data),
            signing: ArcSwap::from_pointee(None),
            write_lock: Mutex::new(()),
        })
    }

    fn from_text(
        expected_origin: Option<&Name>,
        text: &str,
        path: Option<PathBuf>,
        file: PathBuf,
        kind: ZoneKind,
    ) -> Result<Self> {
        reject_includes(text)?;
        let origin = expected_origin.map(Name::canonical);
        let (parsed_origin, record_map) = Parser::new(text, path, origin.clone())
            .parse()
            .map_err(|error| Error::zone(format!("cannot parse zone file: {error}")))?;
        if let Some(expected) = &origin
            && parsed_origin.canonical() != *expected
        {
            return Err(Error::zone(format!(
                "zone file origin {parsed_origin} does not match requested origin {expected}"
            )));
        }
        let mut records = Vec::new();
        for set in record_map.into_values() {
            for record in set.records_without_rrsigs() {
                records.push(record.clone());
            }
        }
        Self::from_records(parsed_origin, kind, file, records)
    }

    pub fn name(&self) -> &Name {
        &self.origin
    }

    pub fn info(&self) -> ZoneInfo {
        let data = self.data.load();
        ZoneInfo {
            name: self.origin.clone(),
            kind: self.kind,
            record_count: data
                .records
                .values()
                .flat_map(|types| types.values())
                .map(Vec::len)
                .sum(),
            serial: data.serial,
            file: self.file.clone(),
            dnssec_status: match self.signing().as_deref() {
                Some(overlay) => format!("signed-nsec-{}", overlay.algorithm()),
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

    pub fn records(&self) -> Vec<Record> {
        self.data.load().flatten()
    }

    /// RFC 1034/4592 lookup within this zone.
    pub fn query(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> ZoneAnswer {
        let data = self.data.load();
        let qname = qname.canonical();

        if qname == self.origin {
            return self.query_apex(&data, qtype, dnssec_ok);
        }

        // Delegation: the closest NS below the apex wins.
        let mut node = qname.clone();
        while node != self.origin {
            if let Some(ns) = data.rrset(&node, RecordType::NS) {
                if qtype == RecordType::DS && node == qname {
                    return self.query_ds(&data, &qname, dnssec_ok);
                }
                return self.referral(&data, &node, ns, dnssec_ok);
            }
            match node.parent_name() {
                Some(parent) => node = parent,
                None => break,
            }
        }

        if data.existing.contains(&qname) {
            if let Some(answer) = self.answer_at(&data, &qname, &qname, qtype, dnssec_ok, false) {
                return answer;
            }
            return self.negative(&data, &qname, ResponseCode::NoError, dnssec_ok);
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
            if let Some(answer) = self.answer_at(&data, &wildcard, &qname, qtype, dnssec_ok, true) {
                return answer;
            }
            // The wildcard node exists but has no record of this type: this is
            // NODATA, not NXDOMAIN (RFC 4592).
            return self.negative(&data, &qname, ResponseCode::NoError, dnssec_ok);
        }

        self.negative(&data, &qname, ResponseCode::NXDomain, dnssec_ok)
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
        let lookup = lookup.canonical();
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

        if let Some(rrsets) = data.records.get(&lookup) {
            if qtype != RecordType::CNAME
                && qtype != RecordType::ANY
                && let Some(cnames) = rrsets.get(&RecordType::CNAME)
            {
                return Some(self.chase_cname(
                    data,
                    &lookup,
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
                        if dnssec_ok || !record.record_type().is_dnssec() {
                            answer.answers.push(owner(record));
                        }
                    }
                }
                if dnssec_ok {
                    if let Some(signing) = &signing {
                        answer.answers.extend(
                            signing
                                .records_at(&lookup)
                                .filter(|record| record.record_type() != RecordType::RRSIG)
                                .map(owner),
                        );
                    }
                    self.push_rrsigs(
                        data,
                        signing.as_deref(),
                        &lookup,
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
                        &lookup,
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
        for record in signing.records_at(&lookup) {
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
                &lookup,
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
            // NODATA at an existing name is proven by that name's NSEC; a
            // non-existent name (NXDOMAIN or wildcard NODATA) by the NSEC
            // covering it.
            // TODO: also emit the closest-encloser and wildcard NSECs for
            // wildcard answers (RFC 4035 §3.1.3.3); v1 emits the covering NSEC.
            let exact = rcode != ResponseCode::NXDomain && data.existing.contains(qname);
            self.push_nsec(
                data,
                signing.as_deref(),
                qname,
                exact,
                &mut answer.authorities,
            );
        }
        answer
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
    /// `exact`, otherwise the NSEC covering it.
    fn push_nsec(
        &self,
        data: &ZoneData,
        signing: Option<&SigningOverlay>,
        name: &Name,
        exact: bool,
        out: &mut Vec<Record>,
    ) {
        let Some(signing) = signing else {
            return;
        };
        let nsec = if exact {
            signing.nsec_at(name)
        } else {
            signing.covering_nsec(name)
        };
        let Some(nsec) = nsec.cloned() else {
            return;
        };
        let owner = nsec.name.clone();
        out.push(nsec);
        self.push_rrsigs(
            data,
            Some(signing),
            &owner,
            &owner,
            Some(RecordType::NSEC),
            out,
        );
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
        next.validate(&self.origin)?;
        next.bump_serial(&self.origin)?;
        self.save(&next)?;
        self.resign(&next);
        self.data.store(Arc::new(next));
        Ok(())
    }

    /// Regenerate the signing overlay from freshly committed zone data.
    /// A failure leaves the zone unsigned instead of serving stale signatures.
    fn resign(&self, data: &ZoneData) {
        let current = self.signing.load_full();
        let Some(overlay) = current.as_ref() else {
            return;
        };
        match crate::dnssec::sign_zone(&self.origin, data, overlay.keys(), unix_serial()) {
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
}

impl ZoneStore {
    pub fn new(dir: PathBuf, default_ttl: u32, default_ns: Name) -> Self {
        Self {
            dir,
            default_ttl,
            default_ns: default_ns.canonical(),
            zones: RwLock::new(HashMap::new()),
            admin_lock: Mutex::new(()),
        }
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
            match Zone::from_text(
                None,
                &text,
                Some(path.clone()),
                path.clone(),
                ZoneKind::Primary,
            ) {
                Ok(zone) => {
                    let name = zone.origin.clone();
                    match parsed.entry(name) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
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
        match crate::dnssec::sign_zone(&zone.origin, &zone.data.load_full(), &keys, unix_serial()) {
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

    pub fn find_zone(&self, name: &Name) -> Option<Arc<Zone>> {
        let name = name.canonical();
        self.zones.read().ok()?.get(&name).cloned()
    }

    /// Longest-suffix zone lookup. Returns `None` when no zone covers `name`.
    pub fn query(&self, qname: &Name, qtype: RecordType, dnssec_ok: bool) -> Option<ZoneAnswer> {
        let qname = qname.canonical();
        let zones = self.zones.read().ok()?;
        let zone = zones
            .values()
            .filter(|zone| qname.is_subdomain_of(&zone.origin))
            .max_by_key(|zone| zone.origin.num_labels())?;
        Some(zone.query(&qname, qtype, dnssec_ok))
    }

    pub fn create(&self, name: &Name) -> Result<ZoneInfo> {
        let name = name.canonical();
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        if self.find_zone(&name).is_some() {
            return Err(Error::zone(format!("zone {name} already exists")));
        }
        let file = self.zone_path(&name);
        let serial = unix_serial();
        let text = format!(
            "$ORIGIN {name}\n$TTL {ttl}\n@ IN SOA {ns} hostmaster.{name} {serial} 3600 600 604800 300\n@ IN NS {ns}\n",
            ttl = self.default_ttl,
            ns = self.default_ns,
        );
        let zone = Zone::from_text(
            Some(&name),
            &text,
            Some(file.clone()),
            file,
            ZoneKind::Primary,
        )?;

        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        if zones.contains_key(&name) {
            return Err(Error::zone(format!("zone {name} already exists")));
        }
        zone.save(&zone.data.load_full())?;
        let info = zone.info();
        zones.insert(name, Arc::new(zone));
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
            ZoneKind::Primary,
        )?;

        let mut zones = self
            .zones
            .write()
            .map_err(|_| Error::zone("zone map lock poisoned"))?;
        if zones.contains_key(&origin) {
            return Err(Error::zone(format!("zone {origin} already exists")));
        }
        zone.save(&zone.data.load_full())?;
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

    pub fn axfr(&self, zone: &Name) -> Result<Vec<Record>> {
        self.find_zone(zone)
            .ok_or_else(|| Error::zone(format!("zone {zone} not found")))?
            .axfr_records()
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
    /// use. Signing again with the same algorithm reuses the existing keys.
    pub fn sign_zone(&self, origin: &Name, algorithm: DnssecAlgorithm) -> Result<DnssecStatus> {
        let _admin = self
            .admin_lock
            .lock()
            .map_err(|_| Error::zone("zone admin lock poisoned"))?;
        let zone = self
            .find_zone(origin)
            .ok_or_else(|| Error::zone(format!("zone {origin} not found")))?;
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
        let overlay = crate::dnssec::sign_zone(&zone.origin, &data, &keys, unix_serial())?;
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

    fn zone_path(&self, origin: &Name) -> PathBuf {
        self.dir.join(zone_file_name(origin))
    }
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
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

fn render_zone_text(origin: &Name, data: &ZoneData) -> String {
    let mut out = String::new();
    out.push_str("; Managed by TechnitiumDNSRust. Edits are overwritten.\n");
    out.push_str(&format!("$ORIGIN {origin}\n"));
    let default_ttl = data.soa().map(|record| record.ttl).unwrap_or(300).max(1);
    out.push_str(&format!("$TTL {default_ttl}\n"));
    for record in data.flatten() {
        out.push_str(&record.to_string());
        out.push('\n');
    }
    out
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

fn unix_serial() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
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
    let zone_text = format!("$ORIGIN {origin}\n$TTL 300\n{text}\n");
    let (_, record_map) = Parser::new(&zone_text, None, Some(origin))
        .parse()
        .map_err(|error| Error::zone(format!("cannot parse records: {error}")))?;
    let mut records = Vec::new();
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
            ZoneKind::Primary,
        )
        .unwrap()
    }

    fn lookup(zone: &Zone, qname: &str, qtype: RecordType) -> ZoneAnswer {
        zone.query(&name(qname), qtype, false)
    }

    fn types(records: &[Record]) -> Vec<RecordType> {
        records.iter().map(|record| record.record_type()).collect()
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
        let answer = zone.query(&qname, RecordType::A, false);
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
        assert!(store.delete(&origin).unwrap());
        assert!(!file.exists());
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
            ZoneKind::Primary,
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
            ZoneKind::Primary,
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
        let answer = zone.query(&origin, RecordType::DNSKEY, true);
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
        let answer = zone.query(&name("api.example.com."), RecordType::A, true);
        assert!(
            answer
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::RRSIG)
        );
        assert_rrsigs_verify(&zone, &answer);
        let nsec = zone.query(&name("api.example.com."), RecordType::NSEC, true);
        assert!(
            nsec.answers
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC)
        );

        // NXDOMAIN carries the covering NSEC.
        let missing = zone.query(&name("nope.example.com."), RecordType::A, true);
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
}
