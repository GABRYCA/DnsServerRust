//! RFC 2136 dynamic update processing.
//!
//! The prerequisite evaluation and the add/delete edits are pure functions
//! over a [`ZoneData`] snapshot, so the zone store can commit their result
//! atomically through its usual copy-on-write mutation path.

use std::collections::HashMap;

use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, Name, RData, Record, RecordType},
};
use tdns_proto::name::NameExt;

use crate::zone::ZoneData;

/// A rejected dynamic update, carrying the RFC 2136 response code to return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateError {
    pub rcode: ResponseCode,
    pub detail: String,
}

impl UpdateError {
    pub fn new(rcode: ResponseCode, detail: impl Into<String>) -> Self {
        Self {
            rcode,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}: {}", self.rcode, self.detail)
    }
}

impl std::error::Error for UpdateError {}

/// Apply the prerequisite and update sections to `data`.
///
/// Returns a new snapshot on success. The caller is responsible for the
/// surrounding commit (serial bump, save, swap, NOTIFY, re-sign).
pub(crate) fn process_update(
    data: &ZoneData,
    origin: &Name,
    prereqs: &[Record],
    updates: &[Record],
) -> Result<ZoneData, ResponseCode> {
    let origin = origin.canonical();
    check_prerequisites(data, &origin, prereqs)?;
    let mut next = data.clone();
    for record in updates {
        apply_update_record(&mut next, &origin, record)?;
    }
    next.rebuild_existing(&origin);
    // A structurally invalid result (CNAME exclusivity, apex rules, ...) is a
    // server-side failure: the request was well formed but cannot be applied.
    next.validate(&origin).map_err(|_| ResponseCode::ServFail)?;
    Ok(next)
}

/// RFC 2136 §3.2 prerequisite processing.
///
/// The metavalue table (§3.2.4):
///
/// | CLASS | TYPE  | RDATA | Meaning                        |
/// |-------|-------|-------|--------------------------------|
/// | ANY   | ANY   | empty | Name is in use                 |
/// | ANY   | rrset | empty | RRset exists (value independent) |
/// | NONE  | ANY   | empty | Name is not in use             |
/// | NONE  | rrset | empty | RRset does not exist           |
/// | zone  | rrset | rr    | RRset exists (value dependent) |
fn check_prerequisites(
    data: &ZoneData,
    origin: &Name,
    prereqs: &[Record],
) -> Result<(), ResponseCode> {
    // Value-dependent prerequisites are collected per <name, type> and
    // compared as complete RRsets after the loop (§3.2.3).
    let mut dependent: HashMap<(Name, RecordType), Vec<&Record>> = HashMap::new();

    for record in prereqs {
        if record.ttl != 0 {
            return Err(ResponseCode::FormErr);
        }
        if !record.name.is_subdomain_of(origin) {
            return Err(ResponseCode::NotZone);
        }
        let owner = record.name.canonical();
        let record_type = record.record_type();
        match record.dns_class {
            DNSClass::ANY => {
                if !rdata_is_empty(record) {
                    return Err(ResponseCode::FormErr);
                }
                if record_type == RecordType::ANY {
                    // §2.4.4: not satisfied by empty non-terminals.
                    if !name_in_use(data, &owner) {
                        return Err(ResponseCode::NXDomain);
                    }
                } else if !rrset_exists(data, &owner, record_type) {
                    return Err(ResponseCode::NXRRSet);
                }
            }
            DNSClass::NONE => {
                if !rdata_is_empty(record) {
                    return Err(ResponseCode::FormErr);
                }
                if record_type == RecordType::ANY {
                    // §2.4.5: satisfied by empty non-terminals.
                    if name_in_use(data, &owner) {
                        return Err(ResponseCode::YXDomain);
                    }
                } else if rrset_exists(data, &owner, record_type) {
                    return Err(ResponseCode::YXRRSet);
                }
            }
            DNSClass::IN => {
                dependent
                    .entry((owner, record_type))
                    .or_default()
                    .push(record);
            }
            _ => return Err(ResponseCode::FormErr),
        }
    }

    for ((owner, record_type), set) in dependent {
        let zone_set = data
            .records
            .get(&owner)
            .and_then(|types| types.get(&record_type));
        match zone_set {
            Some(zone_set) if rrset_equal(&set, zone_set) => {}
            _ => return Err(ResponseCode::NXRRSet),
        }
    }
    Ok(())
}

/// A name is "in use" when it owns at least one RR (empty non-terminals do
/// not count, RFC 2136 §2.4.4).
fn name_in_use(data: &ZoneData, owner: &Name) -> bool {
    data.records
        .get(owner)
        .is_some_and(|types| types.values().any(|set| !set.is_empty()))
}

fn rrset_exists(data: &ZoneData, owner: &Name, record_type: RecordType) -> bool {
    data.records
        .get(owner)
        .and_then(|types| types.get(&record_type))
        .is_some_and(|set| !set.is_empty())
}

/// Set equality ignoring TTL and ordering (RFC 2136 §1.1.1).
fn rrset_equal(prereq: &[&Record], zone_set: &[Record]) -> bool {
    prereq.len() == zone_set.len()
        && prereq
            .iter()
            .all(|record| zone_set.iter().any(|existing| existing.data == record.data))
}

/// Apply one RR of the update section (RFC 2136 §3.4).
fn apply_update_record(
    next: &mut ZoneData,
    origin: &Name,
    record: &Record,
) -> Result<(), ResponseCode> {
    // §3.4.1: every name must belong to the zone in the zone section.
    if !record.name.is_subdomain_of(origin) {
        return Err(ResponseCode::NotZone);
    }
    let owner = record.name.canonical();
    let record_type = record.record_type();
    // APP records are app-pipeline data: they are managed through the API
    // (which enforces the app/handler pairing) and never through dynamic
    // updates, where a client could inject an arbitrary handler binding.
    if crate::apps::record::is_app_type(record_type) {
        return Err(ResponseCode::Refused);
    }
    match record.dns_class {
        DNSClass::IN => {
            // Add to an RRset (§2.5.1): needs actual RDATA and a real type.
            if rdata_is_empty(record) {
                return Err(ResponseCode::FormErr);
            }
            if matches!(
                record_type,
                RecordType::ANY | RecordType::AXFR | RecordType::IXFR
            ) {
                return Err(ResponseCode::FormErr);
            }
            add_record(next, origin, &owner, record);
        }
        DNSClass::ANY => {
            // Delete an RRset or every RRset at a name (§2.5.2, §2.5.3).
            if record.ttl != 0 || !rdata_is_empty(record) {
                return Err(ResponseCode::FormErr);
            }
            if matches!(record_type, RecordType::AXFR | RecordType::IXFR) {
                return Err(ResponseCode::FormErr);
            }
            if record_type == RecordType::ANY {
                delete_all_at(next, origin, &owner);
            } else {
                delete_rrset(next, origin, &owner, record_type);
            }
        }
        DNSClass::NONE => {
            // Delete one RR from an RRset (§2.5.4).
            if record.ttl != 0 || rdata_is_empty(record) {
                return Err(ResponseCode::FormErr);
            }
            if matches!(
                record_type,
                RecordType::ANY | RecordType::AXFR | RecordType::IXFR
            ) {
                return Err(ResponseCode::FormErr);
            }
            delete_rr(next, origin, &owner, record);
        }
        _ => return Err(ResponseCode::FormErr),
    }
    Ok(())
}

/// Add one RR, honouring the CNAME and SOA special cases of §3.4.2.
fn add_record(next: &mut ZoneData, origin: &Name, owner: &Name, record: &Record) {
    let record_type = record.record_type();
    let types = next.records.entry(owner.clone()).or_default();

    if record_type == RecordType::CNAME {
        // A CNAME is ignored when the name owns other data; otherwise it
        // replaces the existing CNAME (a name has at most one).
        if types.keys().any(|existing| *existing != RecordType::CNAME) {
            return;
        }
        types.insert(RecordType::CNAME, vec![record.clone()]);
        return;
    }
    if types
        .get(&RecordType::CNAME)
        .is_some_and(|set| !set.is_empty())
    {
        return;
    }

    if record_type == RecordType::SOA {
        // Only the apex SOA can exist, and only a newer (or equal) serial
        // replaces it.
        if owner != origin {
            return;
        }
        let replace = match types.get(&RecordType::SOA).and_then(|set| set.first()) {
            Some(existing) => match (&existing.data, &record.data) {
                (RData::SOA(old), RData::SOA(new)) => new.serial >= old.serial,
                _ => true,
            },
            None => false,
        };
        if replace {
            types.insert(RecordType::SOA, vec![record.clone()]);
            next.soa = Some(record.clone());
        }
        return;
    }

    let set = types.entry(record_type).or_default();
    match set.iter_mut().find(|existing| existing.data == record.data) {
        // A duplicate RR refreshes the TTL instead of being stored twice.
        Some(existing) => *existing = record.clone(),
        None => set.push(record.clone()),
    }
}

/// Delete a whole RRset (§2.5.2). Apex SOA/NS are protected (§7.13).
fn delete_rrset(next: &mut ZoneData, origin: &Name, owner: &Name, record_type: RecordType) {
    if owner == origin && matches!(record_type, RecordType::SOA | RecordType::NS) {
        return;
    }
    let Some(types) = next.records.get_mut(owner) else {
        return;
    };
    types.remove(&record_type);
    let empty = types.is_empty();
    if empty {
        next.records.remove(owner);
    }
}

/// Delete every RRset at a name (§2.5.3). At the apex only SOA and NS stay.
fn delete_all_at(next: &mut ZoneData, origin: &Name, owner: &Name) {
    if owner == origin {
        if let Some(types) = next.records.get_mut(owner) {
            types.retain(|record_type, _| matches!(record_type, RecordType::SOA | RecordType::NS));
        }
        return;
    }
    next.records.remove(owner);
}

/// Delete one RR by RDATA (§2.5.4). SOA is never deleted and the last apex NS
/// is kept (§3.4.2.3).
fn delete_rr(next: &mut ZoneData, origin: &Name, owner: &Name, record: &Record) {
    let record_type = record.record_type();
    if record_type == RecordType::SOA {
        return;
    }
    let Some(types) = next.records.get_mut(owner) else {
        return;
    };
    if record_type == RecordType::NS
        && owner == origin
        && let Some(set) = types.get(&RecordType::NS)
        && set.len() == 1
        && set[0].data == record.data
    {
        return;
    }
    if let Some(set) = types.get_mut(&record_type) {
        set.retain(|existing| existing.data != record.data);
        if set.is_empty() {
            types.remove(&record_type);
        }
    }
    let empty = types.is_empty();
    if empty {
        next.records.remove(owner);
    }
}

/// RDLENGTH == 0. The decoder (and [`Record::update0`]) represent an empty
/// RDATA as [`RData::Update0`], so no re-encoding is needed to detect it.
fn rdata_is_empty(record: &Record) -> bool {
    matches!(record.data, RData::Update0(_))
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Record;
    use tdns_proto::record as rr;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn origin() -> Name {
        name("example.com.")
    }

    fn sample() -> ZoneData {
        let origin = origin();
        let mut data = ZoneData::default();
        data.insert(rr::soa(
            origin.clone(),
            300,
            name("ns1.example.com."),
            name("hostmaster.example.com."),
            10,
            3600,
            600,
            604_800,
            300,
        ));
        data.insert(rr::ns(origin.clone(), 300, name("ns1.example.com.")));
        data.insert(rr::a(
            name("www.example.com."),
            60,
            "192.0.2.1".parse().unwrap(),
        ));
        data.insert(rr::txt(name("www.example.com."), 60, "hello"));
        data.insert(rr::a(
            name("deep.child.example.com."),
            60,
            "192.0.2.2".parse().unwrap(),
        ));
        data.rebuild_existing(&origin);
        data
    }

    fn prereq0(owner: &str, record_type: RecordType, class: DNSClass) -> Record {
        let mut record = Record::update0(name(owner), 0, record_type);
        record.dns_class = class;
        record
    }

    fn with_ttl(mut record: Record, ttl: u32) -> Record {
        record.ttl = ttl;
        record
    }

    fn run(prereqs: &[Record], updates: &[Record]) -> Result<ZoneData, ResponseCode> {
        process_update(&sample(), &origin(), prereqs, updates)
    }

    // ---- prerequisites ----

    #[test]
    fn any_class_exists() {
        // RRset exists (value independent).
        assert!(
            run(
                &[prereq0("www.example.com.", RecordType::A, DNSClass::ANY)],
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            run(
                &[prereq0("www.example.com.", RecordType::MX, DNSClass::ANY)],
                &[]
            )
            .err(),
            Some(ResponseCode::NXRRSet)
        );
        // Name is in use.
        assert!(
            run(
                &[prereq0("www.example.com.", RecordType::ANY, DNSClass::ANY)],
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            run(
                &[prereq0("nope.example.com.", RecordType::ANY, DNSClass::ANY)],
                &[]
            )
            .err(),
            Some(ResponseCode::NXDomain)
        );
        // Empty non-terminals are not "in use".
        assert_eq!(
            run(
                &[prereq0(
                    "child.example.com.",
                    RecordType::ANY,
                    DNSClass::ANY
                )],
                &[]
            )
            .err(),
            Some(ResponseCode::NXDomain)
        );
    }

    #[test]
    fn none_class_absent() {
        // RRset does not exist.
        assert!(
            run(
                &[prereq0("www.example.com.", RecordType::MX, DNSClass::NONE)],
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            run(
                &[prereq0("www.example.com.", RecordType::A, DNSClass::NONE)],
                &[]
            )
            .err(),
            Some(ResponseCode::YXRRSet)
        );
        // Name is not in use (an empty non-terminal satisfies it).
        assert!(
            run(
                &[prereq0(
                    "nope.example.com.",
                    RecordType::ANY,
                    DNSClass::NONE
                )],
                &[]
            )
            .is_ok()
        );
        assert!(
            run(
                &[prereq0(
                    "child.example.com.",
                    RecordType::ANY,
                    DNSClass::NONE
                )],
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            run(
                &[prereq0("www.example.com.", RecordType::ANY, DNSClass::NONE)],
                &[]
            )
            .err(),
            Some(ResponseCode::YXDomain)
        );
    }

    #[test]
    fn in_class_value_dependent() {
        let a = with_ttl(
            rr::a(name("www.example.com."), 0, "192.0.2.1".parse().unwrap()),
            0,
        );
        assert!(run(std::slice::from_ref(&a), &[]).is_ok());

        // Wrong RDATA or incomplete set: NXRRSET.
        let wrong = with_ttl(
            rr::a(name("www.example.com."), 0, "192.0.2.99".parse().unwrap()),
            0,
        );
        assert_eq!(run(&[wrong], &[]).err(), Some(ResponseCode::NXRRSet));
        // An incomplete set (two A records, one in the zone) is not equal.
        let extra = with_ttl(
            rr::a(name("www.example.com."), 0, "192.0.2.2".parse().unwrap()),
            0,
        );
        assert_eq!(run(&[a, extra], &[]).err(), Some(ResponseCode::NXRRSet));
    }

    #[test]
    fn malformed_prerequisites() {
        // A non-zero TTL is always FORMERR.
        assert_eq!(
            run(
                &[with_ttl(
                    prereq0("www.example.com.", RecordType::A, DNSClass::ANY),
                    60
                )],
                &[]
            )
            .err(),
            Some(ResponseCode::FormErr)
        );
        // ANY/NONE prerequisites must have empty RDATA.
        let mut value_dependent = rr::a(name("www.example.com."), 0, "192.0.2.1".parse().unwrap());
        value_dependent.dns_class = DNSClass::ANY;
        assert_eq!(
            run(&[value_dependent], &[]).err(),
            Some(ResponseCode::FormErr)
        );
        // Out of zone.
        assert_eq!(
            run(
                &[prereq0("example.net.", RecordType::ANY, DNSClass::ANY)],
                &[]
            )
            .err(),
            Some(ResponseCode::NotZone)
        );
        // Unsupported class.
        assert_eq!(
            run(
                &[prereq0("www.example.com.", RecordType::A, DNSClass::CH)],
                &[]
            )
            .err(),
            Some(ResponseCode::FormErr)
        );
    }

    // ---- updates ----

    #[test]
    fn adds_records_and_ignores_duplicates() {
        let record = rr::a(name("new.example.com."), 120, "192.0.2.50".parse().unwrap());
        let data = run(&[], &[record.clone(), record]).unwrap();
        let set = data
            .records
            .get(&name("new.example.com."))
            .and_then(|types| types.get(&RecordType::A))
            .unwrap();
        assert_eq!(set.len(), 1);
        assert!(data.existing.contains(&name("new.example.com.")));
    }

    #[test]
    fn deletes_by_rdata_rrset_and_name() {
        let delete_one = {
            let mut record = rr::a(name("www.example.com."), 0, "192.0.2.1".parse().unwrap());
            record.dns_class = DNSClass::NONE;
            record
        };
        let data = run(&[], &[delete_one]).unwrap();
        assert!(
            data.records
                .get(&name("www.example.com."))
                .is_some_and(|types| !types.contains_key(&RecordType::A))
        );

        let delete_rrset = prereq0("www.example.com.", RecordType::TXT, DNSClass::ANY);
        let data = run(&[], &[delete_rrset]).unwrap();
        assert!(
            !data
                .records
                .get(&name("www.example.com."))
                .is_some_and(|types| types.contains_key(&RecordType::TXT))
        );

        let delete_all = prereq0("www.example.com.", RecordType::ANY, DNSClass::ANY);
        let data = run(&[], &[delete_all]).unwrap();
        assert!(!data.records.contains_key(&name("www.example.com.")));
        assert!(!data.existing.contains(&name("www.example.com.")));
    }

    #[test]
    fn apex_soa_and_ns_survive_deletes() {
        let origin = origin();
        let delete_soa = prereq0("example.com.", RecordType::SOA, DNSClass::ANY);
        let delete_ns = prereq0("example.com.", RecordType::NS, DNSClass::ANY);
        let delete_all = prereq0("example.com.", RecordType::ANY, DNSClass::ANY);
        let data = run(&[], &[delete_soa, delete_ns, delete_all]).unwrap();
        let apex = data.records.get(&origin).unwrap();
        assert!(apex.contains_key(&RecordType::SOA));
        assert!(apex.contains_key(&RecordType::NS));
    }

    #[test]
    fn cname_conflicts_are_ignored() {
        let cname = rr::cname(name("www.example.com."), 60, name("target.example.com."));
        let data = run(&[], &[cname]).unwrap();
        let types = data.records.get(&name("www.example.com.")).unwrap();
        assert!(!types.contains_key(&RecordType::CNAME));

        let address = rr::a(name("alias.example.com."), 60, "192.0.2.7".parse().unwrap());
        let cname = rr::cname(name("alias.example.com."), 60, name("target.example.com."));
        let data = run(&[], &[cname, address]).unwrap();
        let types = data.records.get(&name("alias.example.com.")).unwrap();
        assert!(types.contains_key(&RecordType::CNAME));
        assert!(!types.contains_key(&RecordType::A));
    }

    #[test]
    fn malformed_updates_are_rejected() {
        // Out of zone.
        assert_eq!(
            run(
                &[],
                &[rr::a(
                    name("example.net."),
                    60,
                    "192.0.2.1".parse().unwrap()
                )]
            )
            .err(),
            Some(ResponseCode::NotZone)
        );
        // A class IN add without RDATA.
        assert_eq!(
            run(
                &[],
                &[prereq0("www.example.com.", RecordType::A, DNSClass::IN)]
            )
            .err(),
            Some(ResponseCode::FormErr)
        );
        // A class NONE delete with a TTL.
        let mut delete = rr::a(name("www.example.com."), 0, "192.0.2.1".parse().unwrap());
        delete.dns_class = DNSClass::NONE;
        delete.ttl = 60;
        assert_eq!(run(&[], &[delete]).err(), Some(ResponseCode::FormErr));
        // A class ANY delete with RDATA.
        let mut delete = rr::a(name("www.example.com."), 0, "192.0.2.1".parse().unwrap());
        delete.dns_class = DNSClass::ANY;
        assert_eq!(run(&[], &[delete]).err(), Some(ResponseCode::FormErr));
    }

    fn soa_serial(data: &ZoneData) -> u32 {
        match &data.records[&origin()][&RecordType::SOA][0].data {
            RData::SOA(soa) => soa.serial,
            other => panic!("unexpected SOA data {other:?}"),
        }
    }

    #[test]
    fn soa_add_only_replaces_with_a_newer_serial() {
        let soa = |serial: u32| {
            let mut record = rr::soa(
                origin(),
                300,
                name("ns1.example.com."),
                name("hostmaster.example.com."),
                serial,
                3600,
                600,
                604_800,
                300,
            );
            record.dns_class = DNSClass::IN;
            record
        };

        let data = run(&[], &[soa(5)]).unwrap();
        assert_eq!(soa_serial(&data), 10, "an older serial must be ignored");

        let data = run(&[], &[soa(20)]).unwrap();
        assert_eq!(soa_serial(&data), 20);
    }

    #[test]
    fn update_meta_fields_default_and_roundtrip() {
        use crate::zone::ZoneMeta;

        let meta = ZoneMeta::default();
        assert!(meta.update_acl.is_empty());
        assert!(meta.update_tsig_keys.is_empty());

        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("update_acl"));
        let parsed: ZoneMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, meta);

        // Sidecars written before the fields existed still load.
        let legacy: ZoneMeta = serde_json::from_str(r#"{"kind":"primary"}"#).unwrap();
        assert!(legacy.update_acl.is_empty());
        assert!(legacy.update_tsig_keys.is_empty());
    }

    #[test]
    fn store_apply_update_commits_and_bumps_serial() {
        use crate::zone::ZoneStore;

        let dir = tempfile::tempdir().unwrap();
        let origin = origin();
        let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("ns1.example.com."));
        store.create(&origin).unwrap();
        let zone = store.find_zone(&origin).unwrap();
        let before = zone.local_serial();

        let add = rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap());
        store.apply_update(&origin, &[], &[add]).unwrap();
        let after = zone.local_serial();
        assert_eq!(after.wrapping_sub(before), 1);
        let answer = zone
            .query(&name("www.example.com."), RecordType::A, false)
            .unwrap();
        assert_eq!(answer.answers.len(), 1);

        // A failed prerequisite changes neither the data nor the serial.
        let mut prerequisite = Record::update0(name("www.example.com."), 0, RecordType::MX);
        prerequisite.dns_class = DNSClass::ANY;
        let error = store
            .apply_update(&origin, &[prerequisite], &[])
            .unwrap_err();
        assert_eq!(error.rcode, ResponseCode::NXRRSet);
        assert_eq!(zone.local_serial(), after);

        // A non-primary zone refuses updates.
        store
            .create_with_options(
                &name("secondary.example."),
                crate::zone::ZoneCreateOptions {
                    kind: crate::zone::ZoneKind::Stub {
                        primaries: vec!["192.0.2.9:53".parse().unwrap()],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
        let error = store
            .apply_update(&name("secondary.example."), &[], &[])
            .unwrap_err();
        assert_eq!(error.rcode, ResponseCode::Refused);
    }
}
