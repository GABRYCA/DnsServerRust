//! Cluster zone replication through RFC 9432 catalog zones.
//!
//! The provider (cluster primary) keeps a normal primary zone `C` holding the
//! catalog records; consumers (secondaries) transfer it as an ordinary
//! secondary zone and reconcile its members into local zones. This mirrors
//! upstream Technitium's catalog layout (`version.C TXT "2"`, `L.zones.C PTR
//! <member>` plus proprietary `*.ext.L.zones.C` properties) while keeping the
//! state machine a pure desired-vs-actual reconciler over the existing zone
//! store.
//!
//! Deliberate deviations from upstream (documented in COMPATIBILITY.md): no
//! separate cluster DNS zone, deterministic member labels (upstream uses
//! random ones), adoption of already cluster-managed zones, and no automatic
//! apex NS/SOA rewrite of member zones.
//!
//! Loop safety: catalogs are never members of themselves, consumer members
//! never send NOTIFY, and reconciliation only writes real differences (an
//! unchanged cycle does not bump the catalog serial).

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
};

use hickory_proto::rr::{Name, RData, Record, RecordType};
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;
use tracing::{info, warn};

use crate::{
    config::{ClusterRole, ClusterZoneSync},
    control::ServerControl,
    error::{Error, Result},
    zone::{ZoneCreateOptions, ZoneKind},
};

/// The only catalog format version accepted (RFC 9432 "2").
pub const CATALOG_VERSION: &str = "2";

/// Upstream zone-type property suffix (`zone-type.ext.L.zones.C`).
const PROP_ZONE_TYPE: &str = "zone-type.ext";
const PROP_PRIMARIES: &str = "primaries.ext";
const PROP_PRIMARY_ADDRESSES: &str = "primary-addresses.ext";
const PROP_PRIMARY_TSIG: &str = "primary-transfer-tsig-key-name.ext";
const PROP_COO: &str = "coo";

/// Zone role a catalog member is provisioned as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberType {
    Primary,
    Secondary,
    Stub,
    Forwarder,
}

impl MemberType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
            Self::Stub => "stub",
            Self::Forwarder => "forwarder",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "primary" => Some(Self::Primary),
            "secondary" => Some(Self::Secondary),
            "stub" => Some(Self::Stub),
            "forwarder" => Some(Self::Forwarder),
            _ => None,
        }
    }
}

/// One member zone described by a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogMember {
    /// Member zone name (PTR target).
    pub zone: Name,
    /// Opaque unique label under `zones.<catalog>`.
    pub label: Name,
    pub member_type: MemberType,
    /// Transfer primaries; empty means "use the catalog's own primaries".
    pub primaries: Vec<SocketAddr>,
    pub tsig_key: Option<String>,
    /// Change-of-ownership target catalog.
    pub coo: Option<Name>,
}

impl CatalogMember {
    /// The member's effective member type, defaulting to primary (RFC 9432
    /// has no mandatory `zone-type`, upstream defaults to primary).
    fn zone_kind(&self, catalog_primaries: &[SocketAddr], catalog_tsig: Option<&str>) -> ZoneKind {
        let primaries = if self.primaries.is_empty() {
            catalog_primaries.to_vec()
        } else {
            self.primaries.clone()
        };
        let tsig_key = self
            .tsig_key
            .clone()
            .or_else(|| catalog_tsig.map(str::to_owned));
        match self.member_type {
            MemberType::Primary | MemberType::Secondary => ZoneKind::Secondary {
                primaries,
                tsig_key,
            },
            MemberType::Stub => ZoneKind::Stub { primaries },
            // Forwarder members carry FWD records upstream; this server keeps
            // forwarder targets in zone metadata, which a transfer cannot
            // deliver, so the reconciler skips them with a warning.
            MemberType::Forwarder => ZoneKind::Forwarder { targets: vec![] },
        }
    }
}

/// Parsed contents of one catalog zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogState {
    pub members: Vec<CatalogMember>,
}

impl CatalogState {
    pub fn get(&self, zone: &Name) -> Option<&CatalogMember> {
        let zone = zone.canonical();
        self.members.iter().find(|member| member.zone == zone)
    }
}

/// Deterministic member label: lowercase base32hex (RFC 4648 §7, DNSSEC
/// alphabet) of the first 8 bytes of SHA-256 of the canonical zone name - 13
/// characters, like upstream's random labels.
pub fn member_label(zone: &Name) -> Name {
    let digest = Sha256::digest(zone.canonical().to_ascii().to_ascii_lowercase().as_bytes());
    let label = base32hex_lower(&digest[..8]);
    Name::from_ascii(format!("{label}.")).expect("single label is valid")
}

/// The single label of `owner` above `base` (`owner` must be exactly one
/// label deeper), as a one-label `Name`.
fn relative_label(owner: &Name, base: &Name) -> Option<Name> {
    if owner.num_labels() != base.num_labels() + 1 || !owner.is_subdomain_of(base) {
        return None;
    }
    let label = owner.iter().next()?;
    Name::from_ascii(format!("{}.", String::from_utf8_lossy(label))).ok()
}

/// Dot-joined, lowercased labels of `owner` above `base` (the catalog
/// property name, e.g. `zone-type.ext`).
fn relative_labels_text(owner: &Name, base: &Name) -> String {
    // Labels iterate most-specific first, which is also how the property
    // path is written (`zone-type.ext.L.zones.C`).
    owner
        .iter()
        .take(owner.num_labels().saturating_sub(base.num_labels()) as usize)
        .map(|label| String::from_utf8_lossy(label).to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}

/// Unpadded lowercase base32hex.
fn base32hex_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut output = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let mut bits: u32 = 0;
    let mut collected: u32 = 0;
    for byte in bytes {
        bits = (bits << 8) | u32::from(*byte);
        collected += 8;
        while collected >= 5 {
            collected -= 5;
            output.push(ALPHABET[((bits >> collected) & 0x1f) as usize] as char);
        }
    }
    if collected > 0 {
        output.push(ALPHABET[((bits << (5 - collected)) & 0x1f) as usize] as char);
    }
    output
}

/// Parse a catalog zone's records into its member state.
///
/// Unknown `*.ext` properties are ignored (forward compatibility). A missing
/// or non-"2" version record is an error: reconciling an unknown format could
/// remove member zones.
pub fn parse_catalog(catalog: &Name, records: &[Record]) -> Result<CatalogState> {
    let catalog = catalog.canonical();
    let version_owner = Name::from_ascii(format!("version.{catalog}"))
        .map_err(|error| Error::zone(format!("invalid catalog version owner: {error}")))?;
    let version = records
        .iter()
        .find(|record| {
            record.name.canonical() == version_owner && record.record_type() == RecordType::TXT
        })
        .and_then(|record| match &record.data {
            RData::TXT(txt) => Some(txt.to_string()),
            _ => None,
        });
    match version.as_deref() {
        Some(CATALOG_VERSION) => {}
        Some(other) => {
            return Err(Error::zone(format!(
                "catalog {catalog} has unsupported version {other:?}"
            )));
        }
        None => {
            return Err(Error::zone(format!(
                "catalog {catalog} has no version record"
            )));
        }
    }

    let zones_owner = Name::from_ascii(format!("zones.{catalog}"))
        .map_err(|error| Error::zone(format!("invalid catalog owner: {error}")))?;
    // PTR target -> label, from `L.zones.C PTR M`.
    let mut members: HashMap<Name, Name> = HashMap::new();
    for record in records {
        if record.record_type() != RecordType::PTR {
            continue;
        }
        let Some(RData::PTR(target)) = Some(&record.data) else {
            continue;
        };
        let owner = record.name.canonical();
        // Members are exactly one label below `zones.<catalog>`; deeper PTRs
        // (`coo.L.zones.C`, ...) are member properties.
        if !owner.is_subdomain_of(&zones_owner)
            || owner.num_labels().saturating_sub(zones_owner.num_labels()) != 1
        {
            continue;
        }
        // Duplicates collapse: the first PTR wins (upstream uses a dictionary).
        members.entry(target.canonical()).or_insert_with(|| {
            relative_label(&owner, &zones_owner).unwrap_or_else(|| owner.clone())
        });
    }

    let mut state = CatalogState::default();
    for (zone, label) in members {
        let base = Name::from_ascii(format!(
            "{}.zones.{catalog}",
            label.to_ascii().trim_end_matches('.')
        ))
        .map_err(|error| Error::zone(format!("invalid catalog member owner: {error}")))?;

        let mut member = CatalogMember {
            zone: zone.clone(),
            label: label.clone(),
            member_type: MemberType::Primary,
            primaries: Vec::new(),
            tsig_key: None,
            coo: None,
        };
        for record in records {
            let owner = record.name.canonical();
            if !owner.is_subdomain_of(&base) {
                continue;
            }
            // Property name is the owner relative to `<L>.zones.<C>`.
            let property = relative_labels_text(&owner, &base);
            match (property.as_str(), &record.data) {
                (prop, RData::TXT(txt)) if prop == PROP_ZONE_TYPE => {
                    if let Some(kind) = MemberType::parse(&txt.to_string()) {
                        member.member_type = kind;
                    }
                }
                (prop, RData::PTR(target)) if prop == PROP_COO => {
                    member.coo = Some(target.0.canonical());
                }
                (prop, RData::PTR(target)) if prop == PROP_PRIMARY_TSIG => {
                    member.tsig_key = Some(target.0.to_ascii());
                }
                (prop, RData::TXT(txt)) if prop == PROP_PRIMARY_ADDRESSES => {
                    // Multi-string TXT: Display concatenates the strings; a
                    // catalog writes one address per string, so split on it.
                    for text in txt.to_string().split_whitespace() {
                        if let Ok(address) = text.parse::<SocketAddr>() {
                            member.primaries.push(address);
                        } else if let Ok(ip) = text.parse::<std::net::IpAddr>() {
                            member.primaries.push(SocketAddr::new(ip, 53));
                        }
                    }
                }
                (prop, RData::A(address)) if prop == PROP_PRIMARIES => {
                    member.primaries.push(SocketAddr::new(address.0.into(), 53));
                }
                (prop, RData::AAAA(address)) if prop == PROP_PRIMARIES => {
                    member.primaries.push(SocketAddr::new(address.0.into(), 53));
                }
                _ => {}
            }
        }
        // A TSIG key TXT child of the primaries owner (`primaries.ext.L.zones.C`).
        let primaries_base = Name::from_ascii(format!("{PROP_PRIMARIES}.{base}")).ok();
        if let Some(primaries_base) = primaries_base {
            for record in records {
                if record.name.canonical() == primaries_base
                    && let RData::TXT(txt) = &record.data
                {
                    member.tsig_key = Some(txt.to_string().trim().to_string());
                }
            }
        }
        state.members.push(member);
    }
    state.members.sort_by(|a, b| a.zone.cmp(&b.zone));
    Ok(state)
}

/// Summary of one reconciliation pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub added: Vec<Name>,
    pub removed: Vec<Name>,
    pub updated: Vec<Name>,
    pub skipped: Vec<Name>,
}

impl ReconcileReport {
    pub fn changed(&self) -> bool {
        !(self.added.is_empty() && self.removed.is_empty() && self.updated.is_empty())
    }
}

/// Reconcile every catalog this node is responsible for.
pub async fn reconcile_all(control: &Arc<ServerControl>) -> Result<ReconcileReport> {
    let cluster = &control.config().cluster;
    if !cluster.enabled || cluster.zone_sync != ClusterZoneSync::Catalog {
        return Ok(ReconcileReport::default());
    }
    let Some(catalog) = cluster.catalog_zone_name() else {
        return Ok(ReconcileReport::default());
    };
    match control.cluster_role() {
        ClusterRole::Primary => reconcile_provider(control, &catalog).await,
        ClusterRole::Secondary => reconcile_consumer(control.as_ref(), &catalog).await,
    }
}

/// Provider side: keep the catalog zone's member records in sync with the
/// zone store. Writes only real differences (a no-op cycle leaves the serial
/// untouched and sends no NOTIFY).
pub async fn reconcile_provider(
    control: &Arc<ServerControl>,
    catalog: &Name,
) -> Result<ReconcileReport> {
    let catalog = catalog.canonical();
    let zones = control.zones();
    let cluster = &control.config().cluster;
    let mut report = ReconcileReport::default();

    if zones.find_zone(&catalog).is_none() {
        zones.create_with_options(&catalog, ZoneCreateOptions::default())?;
        zones.update_meta(&catalog, |meta| {
            meta.is_catalog = true;
            meta.xfr_tsig_keys = cluster.transfer_tsig_key.clone().into_iter().collect();
            meta.notify_targets = cluster.secondary_dns.clone();
        })?;
        info!(zone = %catalog, "catalog zone created");
    } else {
        // Keep the catalog's transfer policy and NOTIFY peers in sync with
        // the configuration (a no-op when nothing changed).
        zones.update_meta(&catalog, |meta| {
            meta.is_catalog = true;
            meta.xfr_tsig_keys = cluster.transfer_tsig_key.clone().into_iter().collect();
            meta.notify_targets = cluster.secondary_dns.clone();
        })?;
    }

    let catalog_zone = zones
        .find_zone(&catalog)
        .ok_or_else(|| Error::zone(format!("catalog {catalog} not found")))?;
    let existing_records = catalog_zone.records();

    // Desired member set.
    let all_zones = zones.list();
    let desired: Vec<Name> = all_zones
        .iter()
        .filter(|info| info.name != catalog)
        .filter(|info| {
            let Some(zone) = zones.find_zone(&info.name) else {
                return false;
            };
            let meta = zone.meta();
            if meta.is_catalog {
                return false;
            }
            if cluster.catalog_include_all {
                meta.catalog_zone.is_none()
                    || meta.catalog_zone.as_deref() == Some(catalog.to_ascii().as_str())
            } else {
                meta.catalog_zone.as_deref() == Some(catalog.to_ascii().as_str())
            }
        })
        .map(|info| info.name.canonical())
        .collect();

    // Existing members: PTR target -> (label owner, type text record owner).
    let zones_owner = Name::from_ascii(format!("zones.{catalog}"))
        .map_err(|error| Error::zone(format!("invalid catalog owner: {error}")))?;
    let mut existing: HashMap<Name, Name> = HashMap::new();
    for record in &existing_records {
        if record.record_type() == RecordType::PTR
            && record.name.is_subdomain_of(&zones_owner)
            && record.name != zones_owner
            && let RData::PTR(target) = &record.data
            && record
                .name
                .num_labels()
                .saturating_sub(zones_owner.num_labels())
                == 1
        {
            existing.insert(target.0.canonical(), record.name.canonical());
        }
    }

    let existing_set: HashSet<(Name, RecordType, String)> = existing_records
        .iter()
        .map(|record| {
            (
                record.name.canonical(),
                record.record_type(),
                record.data.to_string(),
            )
        })
        .collect();

    let mut to_add: Vec<Record> = Vec::new();
    let mut to_remove: Vec<Record> = Vec::new();

    // Version record: exactly one `version.C TXT "2"`. A catalog imported
    // from upstream may carry another value; replace it.
    let version_owner = Name::from_ascii(format!("version.{catalog}"))
        .map_err(|error| Error::zone(format!("invalid catalog version owner: {error}")))?;
    let version_records: Vec<&Record> = existing_records
        .iter()
        .filter(|record| {
            record.name.canonical() == version_owner && record.record_type() == RecordType::TXT
        })
        .collect();
    let version_ok = version_records.len() == 1
        && matches!(&version_records[0].data, RData::TXT(txt) if txt.to_string() == CATALOG_VERSION);
    if !version_ok {
        to_remove.extend(version_records.into_iter().cloned());
        to_add.push(Record::from_rdata(
            version_owner,
            0,
            RData::TXT(
                hickory_proto::rr::rdata::TXT::try_new(
                    [CATALOG_VERSION.as_bytes().to_vec().into_boxed_slice()].into_iter(),
                )
                .expect("version fits one TXT string"),
            ),
        ));
    }

    // Additions and type fixes.
    for member in &desired {
        let label = member_label(member);
        let ptr_owner = Name::from_ascii(format!(
            "{}.zones.{catalog}",
            label.to_ascii().trim_end_matches('.')
        ))
        .map_err(|error| Error::zone(format!("invalid member owner: {error}")))?;
        let kind = zones
            .find_zone(member)
            .map(|zone| zone.meta().kind.as_str().to_owned())
            .unwrap_or_else(|| "primary".to_owned());
        if !existing.contains_key(member) {
            let ptr = Record::from_rdata(
                ptr_owner.clone(),
                0,
                RData::PTR(hickory_proto::rr::rdata::PTR(member.clone())),
            );
            if !existing_set.contains(&(
                ptr.name.canonical(),
                RecordType::PTR,
                ptr.data.to_string(),
            )) {
                to_add.push(ptr);
            }
        }
        // One `zone-type.ext.<L>` TXT per member, always equal to the kind.
        let type_owner = Name::from_ascii(format!("{PROP_ZONE_TYPE}.{ptr_owner}"))
            .map_err(|error| Error::zone(format!("invalid catalog property owner: {error}")))?;
        let txt = Record::from_rdata(
            type_owner.clone(),
            0,
            RData::TXT(
                hickory_proto::rr::rdata::TXT::try_new(
                    [kind.into_bytes().into_boxed_slice()].into_iter(),
                )
                .expect("TXT fits"),
            ),
        );
        if !existing_set.contains(&(txt.name.canonical(), RecordType::TXT, txt.data.to_string())) {
            // Drop a stale kind value (only the TXT at this exact owner).
            for record in &existing_records {
                if record.name.canonical() == type_owner
                    && record.record_type() == RecordType::TXT
                    && record.data != txt.data
                {
                    to_remove.push(record.clone());
                }
            }
            to_add.push(txt);
        }
    }

    // Removals: every record under `<L>.zones.C` of a member that left.
    let desired_set: HashSet<&Name> = desired.iter().collect();
    for (member, ptr_owner) in &existing {
        if desired_set.contains(member) {
            continue;
        }
        // `ptr_owner` is the full `<L>.zones.<C>` name: every record under it
        // (the PTR and every property) belongs to the departed member.
        for record in &existing_records {
            if record.name.is_subdomain_of(ptr_owner) {
                to_remove.push(record.clone());
            }
        }
    }

    if !to_add.is_empty() {
        report.added = desired.clone();
        zones.add_records(&catalog, &to_add)?;
    }
    if !to_remove.is_empty() {
        report.removed = existing
            .keys()
            .filter(|member| !desired_set.contains(member))
            .cloned()
            .collect();
        zones.remove_records(&catalog, &to_remove)?;
    }
    Ok(report)
}

/// Consumer side: reconcile a transferred catalog into member zones.
pub async fn reconcile_consumer(
    control: &ServerControl,
    catalog: &Name,
) -> Result<ReconcileReport> {
    let catalog = catalog.canonical();
    let zones = control.zones();
    let mut report = ReconcileReport::default();

    // Bootstrap: a secondary creates its catalog zone as an ordinary
    // secondary pointing at the primary's DNS address.
    if zones.find_zone(&catalog).is_none() {
        let cluster = &control.config().cluster;
        let Some(primary_dns) = cluster.primary_dns else {
            return Ok(report);
        };
        let options = ZoneCreateOptions {
            kind: ZoneKind::Secondary {
                primaries: vec![primary_dns],
                tsig_key: cluster.transfer_tsig_key.clone(),
            },
            xfr_tsig_keys: cluster.transfer_tsig_key.clone().into_iter().collect(),
        };
        zones.create_with_options(&catalog, options)?;
        zones.update_meta(&catalog, |meta| {
            meta.is_catalog = true;
            meta.notify = false;
        })?;
        control.trigger_zone_refresh(&catalog);
        info!(zone = %catalog, primary = %primary_dns, "catalog secondary zone created");
        return Ok(report);
    }

    // Preconditions: never remove members because the catalog is missing,
    // inactive or unparsable.
    let Some(catalog_zone) = zones.find_zone(&catalog) else {
        return Ok(report);
    };
    if !catalog_zone.secondary_active() && control.cluster_role() == ClusterRole::Secondary {
        return Ok(report);
    }
    let state = match parse_catalog(&catalog, &catalog_zone.records()) {
        Ok(state) => state,
        Err(error) => {
            warn!(zone = %catalog, %error, "catalog not reconciled");
            return Ok(report);
        }
    };
    let catalog_primaries = catalog_zone.kind().primaries().to_vec();
    let catalog_tsig = match catalog_zone.kind() {
        ZoneKind::Secondary { tsig_key, .. } => tsig_key.clone(),
        _ => None,
    };
    let catalog_text = catalog.to_ascii();

    let desired: HashMap<Name, &CatalogMember> = state
        .members
        .iter()
        .filter(|member| member.zone != catalog)
        .map(|member| (member.zone.clone(), member))
        .collect();

    // Removals: zones currently owned by this catalog that left it.
    let managed: Vec<(Name, Option<String>)> = zones
        .list()
        .into_iter()
        .filter_map(|info| {
            let zone = zones.find_zone(&info.name)?;
            let meta = zone.meta();
            (meta.catalog_zone.as_deref() == Some(catalog_text.as_str()))
                .then(|| (info.name.canonical(), meta.catalog_zone.clone()))
        })
        .collect();
    for (member, _) in &managed {
        if desired.contains_key(member) {
            continue;
        }
        let coo = state
            .members
            .iter()
            .find(|m| &m.zone == member)
            .and_then(|m| m.coo.clone());
        if let Some(target) = coo
            && zones.find_zone(&target).is_some()
        {
            zones.update_meta(member, |meta| {
                meta.catalog_zone = Some(target.to_ascii());
            })?;
            report.updated.push(member.clone());
            continue;
        }
        let cluster_managed = zones
            .find_zone(member)
            .map(|zone| zone.meta().cluster_managed)
            .unwrap_or(false);
        if cluster_managed {
            zones.delete(member)?;
            report.removed.push(member.clone());
        } else {
            zones.update_meta(member, |meta| meta.catalog_zone = None)?;
            report.updated.push(member.clone());
        }
    }

    // Additions and updates.
    for (member, spec) in &desired {
        if catalog.is_subdomain_of(member) {
            // A member above the catalog still works (longest-suffix lookup
            // keeps the catalog authoritative for its own name), but it is
            // almost certainly a catalog mistake: say so once per pass.
            warn!(zone = %member, catalog = %catalog, "catalog member is an ancestor of the catalog");
        }
        let kind = spec.zone_kind(&catalog_primaries, catalog_tsig.as_deref());
        if matches!(kind, ZoneKind::Forwarder { .. }) {
            warn!(zone = %member, "forwarder catalog members are not provisioned (FWD targets cannot be transferred)");
            report.skipped.push(member.clone());
            continue;
        }
        match zones.find_zone(member) {
            None => {
                let options = ZoneCreateOptions {
                    kind: kind.clone(),
                    xfr_tsig_keys: catalog_tsig.clone().into_iter().collect(),
                };
                zones.create_with_options(member, options)?;
                zones.update_meta(member, |meta| {
                    meta.cluster_managed = true;
                    meta.catalog_zone = Some(catalog_text.clone());
                    // A consumer member must never NOTIFY back into the
                    // cluster: loop safety.
                    meta.notify = false;
                })?;
                control.trigger_zone_refresh(member);
                report.added.push(member.clone());
            }
            Some(zone) => {
                let meta = zone.meta();
                let owned = meta.catalog_zone.as_deref() == Some(catalog_text.as_str());
                let adoptable = meta.catalog_zone.is_none() && meta.cluster_managed;
                if !owned && !adoptable {
                    report.skipped.push(member.clone());
                    continue;
                }
                let kind_matches = meta.kind == kind;
                if !kind_matches || !owned {
                    zones.update_meta(member, |meta| {
                        meta.catalog_zone = Some(catalog_text.clone());
                        meta.cluster_managed = true;
                        meta.notify = false;
                        if !kind_matches {
                            meta.kind = kind.clone();
                        }
                    })?;
                    control.trigger_zone_refresh(member);
                    report.updated.push(member.clone());
                }
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{PTR, TXT};

    fn name(value: &str) -> Name {
        Name::from_ascii(value).expect("name")
    }

    fn txt(owner: &str, value: &str) -> Record {
        Record::from_rdata(
            name(owner),
            0,
            RData::TXT(
                TXT::try_new([value.as_bytes().to_vec().into_boxed_slice()].into_iter())
                    .expect("TXT"),
            ),
        )
    }

    fn ptr(owner: &str, target: &str) -> Record {
        Record::from_rdata(name(owner), 0, RData::PTR(PTR(name(target))))
    }

    #[test]
    fn labels_are_deterministic_and_unique() {
        let a = member_label(&name("example.com."));
        let b = member_label(&name("Example.COM."));
        assert_eq!(a, b, "case-insensitive");
        assert_eq!(a.to_ascii().len(), 14, "13 chars + dot");
        assert_ne!(a, member_label(&name("other.example.com.")));
        // Base32hex alphabet only.
        assert!(
            a.to_ascii()[..13]
                .chars()
                .all(|c| "0123456789abcdefghijklmnopqrstuv".contains(c))
        );
    }

    #[test]
    fn parses_upstream_catalog_layout() {
        let catalog = name("cluster-catalog.example.");
        let label = member_label(&name("example.com.")).to_ascii();
        let label = label.trim_end_matches('.');
        let records = vec![
            txt("version.cluster-catalog.example.", "2"),
            ptr(
                &format!("{label}.zones.cluster-catalog.example."),
                "example.com.",
            ),
            txt(
                &format!("zone-type.ext.{label}.zones.cluster-catalog.example."),
                "primary",
            ),
            Record::from_rdata(
                name(&format!(
                    "primaries.ext.{label}.zones.cluster-catalog.example."
                )),
                0,
                RData::A(hickory_proto::rr::rdata::A("192.0.2.1".parse().unwrap())),
            ),
            txt(
                &format!("primaries.ext.{label}.zones.cluster-catalog.example."),
                "transfer-key.",
            ),
            ptr(
                &format!("coo.{label}.zones.cluster-catalog.example."),
                "other-catalog.example.",
            ),
        ];
        let state = parse_catalog(&catalog, &records).expect("parse");
        assert_eq!(state.members.len(), 1);
        let member = &state.members[0];
        assert_eq!(member.zone, name("example.com."));
        assert_eq!(member.member_type, MemberType::Primary);
        assert_eq!(member.primaries, vec!["192.0.2.1:53".parse().unwrap()]);
        assert_eq!(member.tsig_key.as_deref(), Some("transfer-key."));
        assert_eq!(member.coo, Some(name("other-catalog.example.")));
    }

    #[test]
    fn rejects_unknown_or_missing_version() {
        let catalog = name("cluster-catalog.example.");
        assert!(parse_catalog(&catalog, &[]).is_err());
        assert!(parse_catalog(&catalog, &[txt("version.cluster-catalog.example.", "1")]).is_err());
    }

    #[test]
    fn member_zone_kind_defaults_to_catalog_primaries() {
        let member = CatalogMember {
            zone: name("example.com."),
            label: member_label(&name("example.com.")),
            member_type: MemberType::Primary,
            primaries: Vec::new(),
            tsig_key: None,
            coo: None,
        };
        let kind = member.zone_kind(&["127.0.0.1:5353".parse().unwrap()], Some("k."));
        match kind {
            ZoneKind::Secondary {
                primaries,
                tsig_key,
            } => {
                assert_eq!(primaries, vec!["127.0.0.1:5353".parse().unwrap()]);
                assert_eq!(tsig_key.as_deref(), Some("k."));
            }
            other => panic!("unexpected kind {other:?}"),
        }
    }
}
