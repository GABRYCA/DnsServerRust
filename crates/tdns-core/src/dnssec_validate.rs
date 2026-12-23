//! DNSSEC validation for recursive resolution.
//!
//! Pure, synchronous building blocks used by the iterative resolver
//! ([`crate::recursor`]): RRset signature verification, DNSKEY/DS chain
//! validation, authenticated denial of existence (NSEC and NSEC3) and
//! trust-anchor parsing. The recursor threads the validated key sets and the
//! security state of each zone through its resolution loop; everything here
//! takes explicit slices and an injected `now` so it can be unit-tested with
//! signed fixtures.
//!
//! NSEC3 denials follow RFC 5155: the closest-encloser proof (§8.3) for
//! NXDOMAIN, exact-match and wildcard proofs for NODATA (§8.6/§8.7). Opt-Out
//! covering proofs never yield `Secure` (no AD bit, §9.2).
//!
//! Remaining deviations (documented):
//! - NSEC wildcard denial for NXDOMAIN only requires the covering NSEC for
//!   the queried name, without the full closest-encloser/wildcard proof.
//! - NSEC3 iterations above [`MAX_NSEC3_ITERATIONS`] are treated as
//!   `Insecure` (RFC 9276 recommends exactly that).

use std::collections::HashMap;

use hickory_proto::{
    dnssec::{
        Algorithm, DigestType, Nsec3HashAlgorithm, Verifier,
        rdata::{DNSKEY, DNSSECRData, DS, RRSIG},
    },
    rr::{DNSClass, LowerName, Name, RData, Record, RecordType},
};
use tdns_proto::name::NameExt;

use crate::error::{Error, Result};

/// DNSSEC security state of an RRset or a response (RFC 4033 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SecurityStatus {
    /// Signed and validated against a trust anchor.
    Secure,
    /// Provably unsigned (an insecure delegation was crossed) or not
    /// validated at all.
    #[default]
    Insecure,
    /// Signed, but the signatures could not be validated.
    Bogus,
}

impl SecurityStatus {
    pub fn is_secure(self) -> bool {
        self == Self::Secure
    }

    /// Combine two states, keeping the worst one
    /// (`Bogus` > `Insecure` > `Secure`).
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bogus, _) | (_, Self::Bogus) => Self::Bogus,
            (Self::Insecure, _) | (_, Self::Insecure) => Self::Insecure,
            _ => Self::Secure,
        }
    }
}

/// Maximum DNSKEY candidates tried for a single RRSIG (KeyTrap mitigation,
/// CVE-2023-50387).
pub const MAX_KEY_CANDIDATES: usize = 4;

/// Maximum cryptographic verifications attempted for one RRset.
pub const MAX_CRYPTO_FAILURES: usize = 4;

/// NSEC3 iteration cap; above it the zone is treated as insecure (RFC 9276).
pub const MAX_NSEC3_ITERATIONS: u16 = 100;

pub const ROOT_ANCHOR_20326: &str =
    ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D";
pub const ROOT_ANCHOR_38696: &str =
    ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16";

/// Trust anchors keyed by owner name: one or more DS RRsets.
pub type TrustAnchorMap = HashMap<LowerName, Vec<DS>>;

/// Current Unix time in seconds, clamped to `u32` (the RRSIG time field).
pub fn now_unix() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX))
        .unwrap_or_default()
}

// --------------------------------------------------------------------------
// Trust anchors
// --------------------------------------------------------------------------

/// The built-in root trust anchors, as DS records for the root KSKs.
pub fn builtin_root_anchors() -> TrustAnchorMap {
    let mut anchors = TrustAnchorMap::new();
    for line in [ROOT_ANCHOR_20326, ROOT_ANCHOR_38696] {
        if let Ok((name, ds)) = parse_anchor_line(line) {
            anchors.entry(name).or_default().push(ds);
        }
    }
    anchors
}

/// Anchors from the configuration, falling back to the built-in root anchors
/// when nothing is configured.
pub fn anchors_for_config(lines: &[String]) -> Result<TrustAnchorMap> {
    let mut anchors = TrustAnchorMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (name, ds) = parse_anchor_line(line)?;
        anchors.entry(name).or_default().push(ds);
    }
    if anchors.is_empty() {
        Ok(builtin_root_anchors())
    } else {
        Ok(anchors)
    }
}

/// Parse one trust-anchor line: a DS record in presentation format, e.g.
/// `example.com. IN DS 12345 13 2 AB..CD`. The TTL and class are optional.
pub fn parse_anchor_line(line: &str) -> Result<(LowerName, DS)> {
    let text = line.split(';').next().unwrap_or_default().trim();
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let ds_index = tokens
        .iter()
        .position(|token| token.eq_ignore_ascii_case("DS"))
        .ok_or_else(|| {
            Error::Config(format!(
                "trust anchor must be a DS record like \"example.com. IN DS 12345 13 2 AB..CD\": {line:?}"
            ))
        })?;
    if ds_index == 0 {
        return Err(Error::Config(format!(
            "trust anchor {line:?} is missing its owner name"
        )));
    }
    let owner = Name::from_ascii(tokens[0]).map_err(|error| {
        Error::Config(format!(
            "trust anchor {line:?} has an invalid owner name {:?}: {error}",
            tokens[0]
        ))
    })?;
    let rdata = &tokens[ds_index + 1..];
    if rdata.len() < 4 {
        return Err(Error::Config(format!(
            "trust anchor {line:?} needs a key tag, algorithm, digest type and digest"
        )));
    }
    let key_tag: u16 = rdata[0].parse().map_err(|error| {
        Error::Config(format!("trust anchor {line:?}: invalid key tag: {error}"))
    })?;
    let algorithm: u8 = rdata[1].parse().map_err(|error| {
        Error::Config(format!("trust anchor {line:?}: invalid algorithm: {error}"))
    })?;
    let digest_type: u8 = rdata[2].parse().map_err(|error| {
        Error::Config(format!(
            "trust anchor {line:?}: invalid digest type: {error}"
        ))
    })?;
    let digest_hex: String = rdata[3..].concat();
    let digest = hex::decode(&digest_hex).map_err(|error| {
        Error::Config(format!(
            "trust anchor {line:?}: invalid digest hex: {error}"
        ))
    })?;
    if digest.is_empty() {
        return Err(Error::Config(format!(
            "trust anchor {line:?} has an empty digest"
        )));
    }
    Ok((
        LowerName::new(&owner),
        DS::new(
            key_tag,
            Algorithm::from_u8(algorithm),
            DigestType::from(digest_type),
            digest,
        ),
    ))
}

// --------------------------------------------------------------------------
// Record accessors
// --------------------------------------------------------------------------

fn as_dnskey(record: &Record) -> Option<&DNSKEY> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(key)) => Some(key),
        _ => None,
    }
}

fn as_ds(record: &Record) -> Option<&DS> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds),
        _ => None,
    }
}

fn as_rrsig(record: &Record) -> Option<&RRSIG> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(sig),
        _ => None,
    }
}

/// RRSIG records in `records` that cover `covered` at `name`.
pub fn rrsigs_covering(records: &[Record], name: &Name, covered: RecordType) -> Vec<Record> {
    let name = name.canonical();
    records
        .iter()
        .filter(|record| {
            as_rrsig(record)
                .map(|sig| sig.input().type_covered == covered && record.name.canonical() == name)
                .unwrap_or(false)
        })
        .cloned()
        .collect()
}

// --------------------------------------------------------------------------
// RRset and DNSKEY validation
// --------------------------------------------------------------------------

/// RFC 1982 serial-number comparison of a signature's validity window.
fn signature_time_valid(inception: u32, expiration: u32, now: u32) -> bool {
    now.wrapping_sub(inception) < 1 << 31 && expiration.wrapping_sub(now) < 1 << 31
}

/// Whether a number of candidate keys for one RRSIG is acceptable.
fn candidates_within_limit(count: usize) -> bool {
    count <= MAX_KEY_CANDIDATES
}

/// Validate one RRset against the DNSKEY RRset of its zone.
///
/// `rrsigs` are the RRSIG records covering the RRset, `dnskeys` the (already
/// validated) DNSKEY records of the signer zone. Returns [`SecurityStatus`]:
/// - `Secure` when at least one RRSIG fully verifies,
/// - `Insecure` when there is no usable RRSIG (none, or only unsupported
///   algorithms) so the caller decides from the chain,
/// - `Bogus` when a signature claims to cover the RRset but none validates
///   (bad crypto, expired, or too many candidates).
pub fn validate_rrset(
    name: &Name,
    class: DNSClass,
    rrset: &[Record],
    rrsigs: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let Some(first) = rrset.first() else {
        return SecurityStatus::Insecure;
    };
    let covered = first.record_type();
    if covered == RecordType::RRSIG
        || rrset.iter().any(|record| {
            record.record_type() != covered || record.name.canonical() != name.canonical()
        })
    {
        return SecurityStatus::Bogus;
    }

    let keys: Vec<(&Name, &DNSKEY)> = dnskeys
        .iter()
        .filter_map(|record| as_dnskey(record).map(|key| (&record.name, key)))
        .collect();

    let mut saw_signature = false;
    let mut saw_supported = false;
    let mut crypto_failures = 0usize;

    for record in rrsigs {
        let Some(sig) = as_rrsig(record) else {
            continue;
        };
        let input = sig.input();
        if input.type_covered != covered || record.name.canonical() != name.canonical() {
            continue;
        }
        saw_signature = true;
        if !input.algorithm.is_supported() {
            continue;
        }
        saw_supported = true;
        if !signature_time_valid(input.sig_inception.get(), input.sig_expiration.get(), now) {
            continue;
        }

        let signer = input.signer_name.canonical();
        let candidates: Vec<&DNSKEY> = keys
            .iter()
            .filter(|(owner, key)| {
                owner.canonical() == signer
                    && key.algorithm() == input.algorithm
                    && key.calculate_key_tag().ok() == Some(input.key_tag)
            })
            .map(|(_, key)| *key)
            .collect();
        if candidates.is_empty() {
            continue;
        }
        if !candidates_within_limit(candidates.len()) {
            // KeyTrap: a flood of keys sharing one key tag must not buy CPU.
            return SecurityStatus::Bogus;
        }
        for key in candidates {
            match key.verify_rrsig(name, class, sig, rrset.iter()) {
                Ok(()) => return SecurityStatus::Secure,
                Err(_) => {
                    crypto_failures += 1;
                    if crypto_failures > MAX_CRYPTO_FAILURES {
                        return SecurityStatus::Bogus;
                    }
                }
            }
        }
    }

    if saw_signature && saw_supported {
        SecurityStatus::Bogus
    } else {
        SecurityStatus::Insecure
    }
}

/// Validate a DNSKEY RRset against the DS RRset of its zone.
///
/// - `Secure` when a DS record matches a DNSKEY and that key signs the DNSKEY
///   RRset,
/// - `Insecure` when there is no DS (or only unsupported algorithms),
/// - `Bogus` otherwise (DS present but no matching key or no valid signature).
pub fn validate_dnskey_rrset(
    zone: &Name,
    dnskey_records: &[Record],
    ds_records: &[Record],
    now: u32,
) -> SecurityStatus {
    let zone = zone.canonical();
    let ds_set: Vec<&DS> = ds_records
        .iter()
        .filter(|record| record.name.canonical() == zone)
        .filter_map(as_ds)
        .collect();
    if ds_set.is_empty() {
        return SecurityStatus::Insecure;
    }
    let supported: Vec<&DS> = ds_set
        .iter()
        .copied()
        .filter(|ds| ds.algorithm().is_supported() && ds.digest_type().is_supported())
        .collect();
    if supported.is_empty() {
        return SecurityStatus::Insecure;
    }

    let keys: Vec<&DNSKEY> = dnskey_records
        .iter()
        .filter(|record| record.name.canonical() == zone)
        .filter_map(as_dnskey)
        .collect();
    if keys.is_empty() {
        return SecurityStatus::Bogus;
    }

    let rrsigs: Vec<&RRSIG> = dnskey_records
        .iter()
        .filter_map(as_rrsig)
        .filter(|sig| sig.input().type_covered == RecordType::DNSKEY)
        .collect();
    let rrset: Vec<&Record> = dnskey_records
        .iter()
        .filter(|record| record.record_type() == RecordType::DNSKEY)
        .collect();

    for anchor in supported {
        for key in &keys {
            if key.algorithm() != anchor.algorithm()
                || key.calculate_key_tag().ok() != Some(anchor.key_tag())
                || !anchor.covers(&zone, key).unwrap_or(false)
            {
                continue;
            }
            // The DS-matching key must be the one signing the DNSKEY RRset.
            for sig in &rrsigs {
                if sig.input().algorithm != anchor.algorithm()
                    || !signature_time_valid(
                        sig.input().sig_inception.get(),
                        sig.input().sig_expiration.get(),
                        now,
                    )
                {
                    continue;
                }
                if key
                    .verify_rrsig(&zone, DNSClass::IN, sig, rrset.iter().copied())
                    .is_ok()
                {
                    return SecurityStatus::Secure;
                }
            }
        }
    }

    SecurityStatus::Bogus
}

// --------------------------------------------------------------------------
// Authenticated denial of existence
// --------------------------------------------------------------------------

/// RFC 4034 §6.1 canonical interval test.
fn nsec_covers(owner: &Name, next: &Name, name: &Name) -> bool {
    if owner < next {
        owner < name && name < next
    } else if owner > next {
        // Last NSEC of the chain wraps around to the apex.
        name > owner || name < next
    } else {
        // Degenerate single-record chain covers every other name.
        name != owner
    }
}

fn nsec3_hash(
    algorithm: Nsec3HashAlgorithm,
    salt: &[u8],
    name: &Name,
    iterations: u16,
) -> Option<Vec<u8>> {
    algorithm
        .hash(salt, name, iterations)
        .ok()
        .map(|digest| digest.as_ref().to_vec())
}

fn nsec3_owner_hash(record: &Record) -> Option<Vec<u8>> {
    let label = record.name.iter().next()?;
    base32hex_decode(label)
}

fn hash_covers(owner: &[u8], next: &[u8], target: &[u8]) -> bool {
    match owner.cmp(next) {
        std::cmp::Ordering::Less => owner < target && target < next,
        std::cmp::Ordering::Greater => target > owner || target < next,
        std::cmp::Ordering::Equal => target != owner,
    }
}

/// Decode unpadded base32hex (RFC 4648 §7, DNS SEC variant, lower or upper
/// case) as used in NSEC3 owner names.
pub fn base32hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut collected: u32 = 0;
    let mut output = Vec::with_capacity(text.len() * 5 / 8);
    for byte in text {
        let value = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'A'..=b'V' => u32::from(byte - b'A') + 10,
            b'a'..=b'v' => u32::from(byte - b'a') + 10,
            _ => return None,
        };
        bits = (bits << 5) | value;
        collected += 5;
        if collected >= 8 {
            collected -= 8;
            output.push((bits >> collected) as u8);
            bits &= (1 << collected) - 1;
        }
    }
    // Leftover bits must be zero padding.
    if bits == 0 { Some(output) } else { None }
}

/// One NSEC3 record from an authority section, indexed by owner hash.
struct Nsec3Denial<'a> {
    hash: Vec<u8>,
    record: &'a Record,
    nsec3: &'a hickory_proto::dnssec::rdata::NSEC3,
}

fn collect_nsec3_denials<'a>(authority: &'a [Record]) -> Vec<Nsec3Denial<'a>> {
    let mut denials = Vec::new();
    for record in authority {
        if let RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) = &record.data
            && let Some(hash) = nsec3_owner_hash(record)
        {
            denials.push(Nsec3Denial {
                hash,
                record,
                nsec3,
            });
        }
    }
    denials
}

fn denial_signature(
    record: &Record,
    covered: RecordType,
    authority: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let sigs = rrsigs_covering(authority, &record.name, covered);
    validate_rrset(
        &record.name,
        record.dns_class,
        std::slice::from_ref(record),
        &sigs,
        dnskeys,
        now,
    )
}

/// RFC 5155 §8.3 closest-encloser proof for an NSEC3 NXDOMAIN: a matching
/// NSEC3 for the closest encloser, a covering NSEC3 for the next closer name
/// and a covering NSEC3 for `*.<closest encloser>`, each properly signed.
/// An Opt-Out covering proof can never yield Secure (RFC 5155 §9.2).
fn validate_nsec3_nxdomain(
    qname: &Name,
    denials: &[Nsec3Denial<'_>],
    authority: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let first = denials[0].nsec3;
    if first.iterations() > MAX_NSEC3_ITERATIONS {
        return SecurityStatus::Insecure;
    }
    let hash_of = |denial: &Nsec3Denial<'_>, name: &Name| -> Option<Vec<u8>> {
        if denial.nsec3.hash_algorithm() != first.hash_algorithm()
            || denial.nsec3.iterations() != first.iterations()
            || denial.nsec3.salt() != first.salt()
        {
            return None;
        }
        nsec3_hash(
            denial.nsec3.hash_algorithm(),
            denial.nsec3.salt(),
            name,
            denial.nsec3.iterations(),
        )
    };
    let all_params = |name: &Name| -> Option<Vec<u8>> { hash_of(&denials[0], name) };
    let Some(qhash) = all_params(qname) else {
        return SecurityStatus::Insecure;
    };
    if denials.iter().any(|denial| denial.hash == qhash) {
        return SecurityStatus::Bogus;
    }

    // Walk from qname upward; the first match is the closest encloser. The
    // previous (longer) name is the next closer.
    let mut labels: Vec<_> = qname.iter().collect();
    let mut ce: Option<Name> = None;
    let mut next_closer: Option<Name> = None;
    while !labels.is_empty() {
        let Ok(candidate) = Name::from_labels(labels.clone()) else {
            break;
        };
        if let Some(chash) = all_params(&candidate)
            && denials.iter().any(|denial| denial.hash == chash)
        {
            ce = Some(candidate);
            break;
        }
        next_closer = Some(candidate);
        if labels.len() == 1 {
            labels.clear();
        } else {
            labels.remove(0);
        }
    }
    let (Some(ce), Some(next_closer)) = (ce, next_closer) else {
        return SecurityStatus::Bogus;
    };
    let ce_hash = all_params(&ce).expect("closer hash");
    let ce_denial = denials
        .iter()
        .find(|denial| denial.hash == ce_hash)
        .expect("closer denial");
    match denial_signature(ce_denial.record, RecordType::NSEC3, authority, dnskeys, now) {
        SecurityStatus::Secure => {}
        other => return other,
    }

    let nc_hash = all_params(&next_closer).expect("next closer hash");
    let covering = denials.iter().find(|denial| {
        denial.hash != nc_hash
            && hash_covers(
                &denial.hash,
                denial.nsec3.next_hashed_owner_name(),
                &nc_hash,
            )
    });
    let Some(covering) = covering else {
        return SecurityStatus::Bogus;
    };
    if covering.nsec3.opt_out() {
        return SecurityStatus::Insecure;
    }
    match denial_signature(covering.record, RecordType::NSEC3, authority, dnskeys, now) {
        SecurityStatus::Secure => {}
        other => return other,
    }

    // The wildcard below the closest encloser must be proven absent.
    let Ok(wildcard) = Name::from_ascii(format!("*.{}", ce.to_ascii())) else {
        return SecurityStatus::Bogus;
    };
    let whash = all_params(&wildcard).expect("wildcard hash");
    if denials.iter().any(|denial| denial.hash == whash) {
        return SecurityStatus::Bogus;
    }
    let wcovering = denials.iter().find(|denial| {
        denial.hash != whash
            && hash_covers(&denial.hash, denial.nsec3.next_hashed_owner_name(), &whash)
    });
    let Some(wcovering) = wcovering else {
        return SecurityStatus::Bogus;
    };
    if wcovering.nsec3.opt_out() {
        return SecurityStatus::Insecure;
    }
    denial_signature(wcovering.record, RecordType::NSEC3, authority, dnskeys, now)
}

/// RFC 5155 §8.7 wildcard NODATA proof.
fn validate_nsec3_wildcard_nodata(
    owner: &Name,
    qtype: RecordType,
    authority: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let denials = collect_nsec3_denials(authority);
    if denials.is_empty() {
        return SecurityStatus::Bogus;
    }
    let first = denials[0].nsec3;
    if first.iterations() > MAX_NSEC3_ITERATIONS {
        return SecurityStatus::Insecure;
    }
    let hash_of = |name: &Name| {
        nsec3_hash(
            first.hash_algorithm(),
            first.salt(),
            name,
            first.iterations(),
        )
    };
    // Find the closest encloser of `owner` (longest matching ancestor or
    // owner itself is excluded: wildcard synthesis means owner is absent).
    let mut labels: Vec<_> = owner.iter().collect();
    let mut ce: Option<Name> = None;
    let mut next_closer: Option<Name> = None;
    // Start from the parent of owner.
    if !labels.is_empty() {
        labels.remove(0);
    }
    while !labels.is_empty() {
        let Ok(candidate) = Name::from_labels(labels.clone()) else {
            break;
        };
        if let Some(chash) = hash_of(&candidate)
            && denials.iter().any(|denial| denial.hash == chash)
        {
            ce = Some(candidate);
            break;
        }
        next_closer = Some(candidate);
        labels.remove(0);
    }
    let (Some(ce), Some(next_closer)) = (ce, next_closer) else {
        return SecurityStatus::Bogus;
    };
    let ce_hash = hash_of(&ce).expect("ce hash");
    let ce_denial = denials
        .iter()
        .find(|denial| denial.hash == ce_hash)
        .expect("ce denial");
    match denial_signature(ce_denial.record, RecordType::NSEC3, authority, dnskeys, now) {
        SecurityStatus::Secure => {}
        other => return other,
    }
    let nc_hash = hash_of(&next_closer).expect("nc hash");
    let Some(covering) = denials.iter().find(|denial| {
        denial.hash != nc_hash
            && hash_covers(
                &denial.hash,
                denial.nsec3.next_hashed_owner_name(),
                &nc_hash,
            )
    }) else {
        return SecurityStatus::Bogus;
    };
    if covering.nsec3.opt_out() {
        return SecurityStatus::Insecure;
    }
    match denial_signature(covering.record, RecordType::NSEC3, authority, dnskeys, now) {
        SecurityStatus::Secure => {}
        other => return other,
    }
    let Ok(wildcard) = Name::from_ascii(format!("*.{}", ce.to_ascii())) else {
        return SecurityStatus::Bogus;
    };
    let whash = hash_of(&wildcard).expect("wildcard hash");
    let Some(wdenial) = denials.iter().find(|denial| denial.hash == whash) else {
        return SecurityStatus::Bogus;
    };
    if wdenial.nsec3.type_set().contains(qtype)
        || wdenial.nsec3.type_set().contains(RecordType::CNAME)
    {
        return SecurityStatus::Bogus;
    }
    denial_signature(wdenial.record, RecordType::NSEC3, authority, dnskeys, now)
}

/// Prove that `qname` does not exist (NXDOMAIN response from a secure zone).
pub fn validate_nxdomain(
    qname: &Name,
    authority: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let qname = qname.canonical();
    let mut saw_unsupported = false;

    // NSEC3 proofs are decided as a set (RFC 5155 §8.3), never by a single
    // covering record.
    let nsec3_denials = collect_nsec3_denials(authority);
    if !nsec3_denials.is_empty() {
        return validate_nsec3_nxdomain(&qname, &nsec3_denials, authority, dnskeys, now);
    }

    for record in authority {
        match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) => {
                let next = nsec.next_domain_name().canonical();
                if !nsec_covers(&record.name.canonical(), &next, &qname) {
                    continue;
                }
                let sigs = rrsigs_covering(authority, &record.name, RecordType::NSEC);
                match validate_rrset(
                    &record.name,
                    record.dns_class,
                    std::slice::from_ref(record),
                    &sigs,
                    dnskeys,
                    now,
                ) {
                    SecurityStatus::Secure => return SecurityStatus::Secure,
                    SecurityStatus::Bogus => return SecurityStatus::Bogus,
                    SecurityStatus::Insecure => saw_unsupported = true,
                }
            }
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => {
                if nsec3.iterations() > MAX_NSEC3_ITERATIONS {
                    saw_unsupported = true;
                    continue;
                }
                let Some(target) = nsec3_hash(
                    nsec3.hash_algorithm(),
                    nsec3.salt(),
                    &qname,
                    nsec3.iterations(),
                ) else {
                    saw_unsupported = true;
                    continue;
                };
                let Some(owner_hash) = nsec3_owner_hash(record) else {
                    continue;
                };
                if owner_hash == target {
                    // The queried name exists: NXDOMAIN is a lie.
                    return SecurityStatus::Bogus;
                }
                if !hash_covers(&owner_hash, nsec3.next_hashed_owner_name(), &target) {
                    continue;
                }
                let sigs = rrsigs_covering(authority, &record.name, RecordType::NSEC3);
                match validate_rrset(
                    &record.name,
                    record.dns_class,
                    std::slice::from_ref(record),
                    &sigs,
                    dnskeys,
                    now,
                ) {
                    SecurityStatus::Secure => return SecurityStatus::Secure,
                    SecurityStatus::Bogus => return SecurityStatus::Bogus,
                    SecurityStatus::Insecure => saw_unsupported = true,
                }
            }
            _ => {}
        }
    }

    if saw_unsupported {
        SecurityStatus::Insecure
    } else {
        SecurityStatus::Bogus
    }
}

/// Prove that `owner` exists but has no RRset of `qtype` (NODATA response
/// from a secure zone).
pub fn validate_nodata(
    owner: &Name,
    qtype: RecordType,
    authority: &[Record],
    dnskeys: &[Record],
    now: u32,
) -> SecurityStatus {
    let owner = owner.canonical();
    let mut saw_nsec3 = false;
    let mut saw_unsupported = false;

    for record in authority {
        match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) => {
                if record.name.canonical() != owner {
                    continue;
                }
                if nsec.type_set().contains(qtype) || nsec.type_set().contains(RecordType::CNAME) {
                    return SecurityStatus::Bogus;
                }
                let sigs = rrsigs_covering(authority, &record.name, RecordType::NSEC);
                match validate_rrset(
                    &record.name,
                    record.dns_class,
                    std::slice::from_ref(record),
                    &sigs,
                    dnskeys,
                    now,
                ) {
                    SecurityStatus::Secure => return SecurityStatus::Secure,
                    SecurityStatus::Bogus => return SecurityStatus::Bogus,
                    SecurityStatus::Insecure => saw_unsupported = true,
                }
            }
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => {
                saw_nsec3 = true;
                if nsec3.iterations() > MAX_NSEC3_ITERATIONS {
                    saw_unsupported = true;
                    continue;
                }
                let Some(target) = nsec3_hash(
                    nsec3.hash_algorithm(),
                    nsec3.salt(),
                    &owner,
                    nsec3.iterations(),
                ) else {
                    saw_unsupported = true;
                    continue;
                };
                let Some(owner_hash) = nsec3_owner_hash(record) else {
                    continue;
                };
                if owner_hash != target {
                    continue;
                }
                if nsec3.type_set().contains(qtype) || nsec3.type_set().contains(RecordType::CNAME)
                {
                    return SecurityStatus::Bogus;
                }
                let sigs = rrsigs_covering(authority, &record.name, RecordType::NSEC3);
                match validate_rrset(
                    &record.name,
                    record.dns_class,
                    std::slice::from_ref(record),
                    &sigs,
                    dnskeys,
                    now,
                ) {
                    SecurityStatus::Secure => return SecurityStatus::Secure,
                    SecurityStatus::Bogus => return SecurityStatus::Bogus,
                    SecurityStatus::Insecure => saw_unsupported = true,
                }
            }
            _ => {}
        }
    }

    // No exact denial record was found. With NSEC3, try the wildcard NODATA
    // proof (RFC 5155 §8.7): closest-encloser match, covering next closer,
    // and a matching wildcard NSEC3 whose bitmap lacks qtype/CNAME.
    if saw_nsec3 {
        match validate_nsec3_wildcard_nodata(&owner, qtype, authority, dnskeys, now) {
            SecurityStatus::Secure => return SecurityStatus::Secure,
            SecurityStatus::Bogus => return SecurityStatus::Bogus,
            SecurityStatus::Insecure => saw_unsupported = true,
        }
    }

    if saw_nsec3 || saw_unsupported {
        SecurityStatus::Insecure
    } else {
        SecurityStatus::Bogus
    }
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use aws_lc_rs::{
        digest::{SHA1_FOR_LEGACY_USE_ONLY, digest},
        signature::Ed25519KeyPair,
    };
    use hickory_proto::{
        dnssec::{
            DnssecSigner, PublicKey, SigningKey, TBS,
            crypto::Ed25519SigningKey,
            rdata::{DNSKEY, DNSSECRData, NSEC3, SigInput},
        },
        rr::SerialNumber,
    };

    use super::*;
    use crate::{
        dnssec::{DnssecAlgorithm, SigningOverlay, create_keys, sign_zone},
        zone::ZoneData,
    };

    const NOW: u32 = 1_700_000_000;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).expect("name")
    }

    fn zone_data(origin: &Name, extra: &str) -> ZoneData {
        let text = format!(
            "$ORIGIN {origin}\n$TTL 300\n@ IN SOA ns1.{origin} hostmaster.{origin} 2024010101 3600 600 604800 300\n@ IN NS ns1.{origin}\nns1 IN A 192.0.2.53\nwww IN A 192.0.2.1\n{extra}"
        );
        let mut data = ZoneData::default();
        for record in crate::zone::parse_records(origin, &text).expect("records") {
            data.insert(record);
        }
        data.rebuild_existing(origin);
        data.validate(origin).expect("valid zone");
        data
    }

    fn signed_zone(origin: &str, extra: &str) -> (ZoneData, SigningOverlay) {
        let origin = name(origin);
        let data = zone_data(&origin, extra);
        let dir = tempfile::tempdir().expect("tempdir");
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        (data, overlay)
    }

    fn dnskey_rrset(overlay: &SigningOverlay, origin: &Name) -> Vec<Record> {
        overlay
            .records_at(origin)
            .filter(|record| {
                matches!(record.record_type(), RecordType::DNSKEY)
                    || as_rrsig(record)
                        .map(|sig| sig.input().type_covered == RecordType::DNSKEY)
                        .unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    fn ksk(overlay: &SigningOverlay, origin: &Name) -> DNSKEY {
        overlay
            .records_of(origin, RecordType::DNSKEY)
            .filter_map(as_dnskey)
            .find(|key| key.is_key_signing_key())
            .cloned()
            .expect("KSK")
    }

    fn a_rrset(data: &ZoneData, owner: &Name) -> Vec<Record> {
        data.records
            .get(&owner.canonical())
            .and_then(|types| types.get(&RecordType::A))
            .cloned()
            .unwrap_or_default()
    }

    #[test]
    fn dnskey_rrset_validation_follows_ds() {
        let origin = name("example.com.");
        let (_data, overlay) = signed_zone("example.com.", "");
        let keys = dnskey_rrset(&overlay, &origin);
        let ksk = ksk(&overlay, &origin);

        let good = DS::from_key(ksk.public_key(), &origin, DigestType::SHA256).expect("DS");
        let good_record =
            Record::from_rdata(origin.clone(), 3600, RData::DNSSEC(DNSSECRData::DS(good)));
        assert_eq!(
            validate_dnskey_rrset(&origin, &keys, std::slice::from_ref(&good_record), NOW),
            SecurityStatus::Secure
        );

        let tampered = Record::from_rdata(
            origin.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                ksk.calculate_key_tag().unwrap(),
                ksk.public_key().algorithm(),
                DigestType::SHA256,
                vec![0x5a; 32],
            ))),
        );
        assert_eq!(
            validate_dnskey_rrset(&origin, &keys, &[tampered], NOW),
            SecurityStatus::Bogus
        );

        assert_eq!(
            validate_dnskey_rrset(&origin, &keys, &[], NOW),
            SecurityStatus::Insecure
        );
    }

    #[test]
    fn rrset_validation_accepts_signed_data_and_rejects_tampering() {
        let origin = name("example.com.");
        let www = name("www.example.com.");
        let (data, overlay) = signed_zone("example.com.", "");
        let keys = dnskey_rrset(&overlay, &origin);
        let rrset = a_rrset(&data, &www);
        assert!(!rrset.is_empty());
        let sigs = overlay
            .records_of(&www, RecordType::RRSIG)
            .filter(|record| {
                as_rrsig(record)
                    .map(|sig| sig.input().type_covered == RecordType::A)
                    .unwrap_or(false)
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            validate_rrset(&www, DNSClass::IN, &rrset, &sigs, &keys, NOW),
            SecurityStatus::Secure
        );

        let mut tampered = rrset.clone();
        tampered[0].data = RData::A(Ipv4Addr::new(192, 0, 2, 2).into());
        assert_eq!(
            validate_rrset(&www, DNSClass::IN, &tampered, &sigs, &keys, NOW),
            SecurityStatus::Bogus
        );
    }

    #[test]
    fn expired_rrsig_is_bogus() {
        let origin = name("example.com.");
        let www = name("www.example.com.");
        let (data, overlay) = signed_zone("example.com.", "");
        let keys = dnskey_rrset(&overlay, &origin);
        let rrset = a_rrset(&data, &www);
        let sig = overlay
            .records_of(&www, RecordType::RRSIG)
            .filter_map(as_rrsig)
            .find(|sig| sig.input().type_covered == RecordType::A)
            .expect("RRSIG(A)");

        let mut input = sig.input().clone();
        input.sig_inception = SerialNumber::new(NOW - 100_000);
        input.sig_expiration = SerialNumber::new(NOW - 50_000);
        let expired = Record::from_rdata(
            www.clone(),
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                input,
                sig.sig().to_vec(),
            ))),
        );
        assert_eq!(
            validate_rrset(&www, DNSClass::IN, &rrset, &[expired], &keys, NOW),
            SecurityStatus::Bogus
        );
    }

    #[test]
    fn candidate_cap_rejects_keytag_floods() {
        let origin = name("example.com.");
        let www = name("www.example.com.");
        let (data, overlay) = signed_zone("example.com.", "");
        let keys = dnskey_rrset(&overlay, &origin);
        let rrset = a_rrset(&data, &www);
        let sigs = overlay
            .records_of(&www, RecordType::RRSIG)
            .filter(|record| {
                as_rrsig(record)
                    .map(|sig| sig.input().type_covered == RecordType::A)
                    .unwrap_or(false)
            })
            .cloned()
            .collect::<Vec<_>>();
        let zsk = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .filter_map(as_dnskey)
            .find(|key| !key.is_key_signing_key())
            .expect("ZSK");

        // Four extra keys sharing the ZSK's key tag: five candidates for one
        // RRSIG must be rejected before any crypto is attempted.
        let mut flooded = keys.clone();
        for _ in 0..MAX_KEY_CANDIDATES {
            flooded.push(colliding_dnskey(&origin, zsk));
        }
        assert_eq!(
            validate_rrset(&www, DNSClass::IN, &rrset, &sigs, &flooded, NOW),
            SecurityStatus::Bogus
        );
    }

    /// A DNSKEY with the same key tag as `reference` but a different key.
    fn colliding_dnskey(owner: &Name, reference: &DNSKEY) -> Record {
        let target = reference.calculate_key_tag().expect("tag");
        let mut bytes = reference.public_key().public_bytes().to_vec();
        let base = bytes.len();
        bytes.push(0);
        bytes.push(0);
        for suffix in 0..=u16::MAX {
            let [high, low] = suffix.to_be_bytes();
            bytes[base] = high;
            bytes[base + 1] = low;
            let key = DNSKEY::with_flags(
                256,
                hickory_proto::dnssec::PublicKeyBuf::new(
                    bytes.clone(),
                    reference.public_key().algorithm(),
                ),
            );
            if key.calculate_key_tag().expect("tag") == target {
                return Record::from_rdata(
                    owner.clone(),
                    3600,
                    RData::DNSSEC(DNSSECRData::DNSKEY(key)),
                );
            }
        }
        panic!("no key-tag collision found");
    }

    fn nsec_with_sig(overlay: &SigningOverlay, target: &Name) -> (Name, Vec<Record>) {
        let record = overlay
            .covering_nsec(target)
            .expect("covering NSEC")
            .clone();
        let owner = record.name.canonical();
        let next = match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC(data)) => data.next_domain_name().clone(),
            other => panic!("not an NSEC: {other:?}"),
        };
        assert!(
            nsec_covers(&owner, &next, target),
            "fixture NSEC {owner} -> {next} does not cover {target}"
        );
        let sig = overlay
            .records_of(&owner, RecordType::RRSIG)
            .filter(|record| {
                as_rrsig(record)
                    .map(|sig| sig.input().type_covered == RecordType::NSEC)
                    .unwrap_or(false)
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut authority = vec![record];
        authority.extend(sig);
        (owner, authority)
    }

    #[test]
    fn nsec_proves_nxdomain() {
        let origin = name("example.com.");
        let (_data, overlay) = signed_zone("example.com.", "mail IN A 192.0.2.2\n");
        let keys = dnskey_rrset(&overlay, &origin);
        let missing = name("aaa.example.com.");
        let (_owner, authority) = nsec_with_sig(&overlay, &missing);
        assert_eq!(
            validate_nxdomain(&missing, &authority, &keys, NOW),
            SecurityStatus::Secure
        );
        // No denial record at all: the NXDOMAIN is unproven.
        assert_eq!(
            validate_nxdomain(&missing, &[], &keys, NOW),
            SecurityStatus::Bogus
        );
    }

    #[test]
    fn nsec_proves_nodata() {
        let origin = name("example.com.");
        let www = name("www.example.com.");
        let (_data, overlay) = signed_zone("example.com.", "");
        let keys = dnskey_rrset(&overlay, &origin);
        let authority: Vec<Record> = overlay
            .records_at(&www)
            .filter(|record| {
                matches!(record.record_type(), RecordType::NSEC)
                    || as_rrsig(record)
                        .map(|sig| sig.input().type_covered == RecordType::NSEC)
                        .unwrap_or(false)
            })
            .cloned()
            .collect();
        assert_eq!(
            validate_nodata(&www, RecordType::AAAA, &authority, &keys, NOW),
            SecurityStatus::Secure
        );
        // A exists at www: claiming NODATA for A contradicts the NSEC bitmap.
        assert_eq!(
            validate_nodata(&www, RecordType::A, &authority, &keys, NOW),
            SecurityStatus::Bogus
        );
    }

    // ---- NSEC3 fixtures (the signing engine only produces NSEC) ----

    struct TestSigner {
        signer: DnssecSigner,
        dnskey: DNSKEY,
    }

    fn test_signer(origin: &Name) -> TestSigner {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
        let key = Ed25519SigningKey::from_ed25519(pair);
        let public = key.to_public_key().expect("public key");
        let dnskey = DNSKEY::new(true, true, false, public);
        let signer = DnssecSigner::new(
            dnskey.clone(),
            Box::new(key),
            origin.clone(),
            Duration::from_secs(86_400),
        );
        TestSigner { signer, dnskey }
    }

    fn sign_record(
        owner: &Name,
        record_type: RecordType,
        ttl: u32,
        rrset: &[Record],
        signer: &DnssecSigner,
        inception: u32,
        expiration: u32,
    ) -> Record {
        let input = SigInput {
            type_covered: record_type,
            algorithm: signer.key().algorithm(),
            num_labels: owner.num_labels(),
            original_ttl: ttl,
            sig_expiration: SerialNumber::new(expiration),
            sig_inception: SerialNumber::new(inception),
            key_tag: signer.calculate_key_tag().expect("tag"),
            signer_name: signer.signer_name().clone(),
        };
        let tbs = TBS::from_input(owner, DNSClass::IN, &input, rrset.iter()).expect("TBS");
        let signature = signer.sign(&tbs).expect("signature");
        Record::from_rdata(
            owner.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature))),
        )
    }

    /// Independent SHA-1 iterated hash (RFC 5155 §5), not using hickory.
    fn sha1_iterated(name: &Name, salt: &[u8], iterations: u16) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.iter() {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        wire.extend_from_slice(salt);
        let mut hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &wire).as_ref().to_vec();
        for _ in 0..iterations {
            let mut input = hash.clone();
            input.extend_from_slice(salt);
            hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input).as_ref().to_vec();
        }
        hash
    }

    fn base32hex(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
        let mut output = String::new();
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

    #[test]
    fn nsec3_nodata_exact_match_and_iteration_cap() {
        let origin = name("example.com.");
        let owner = name("www.example.com.");
        let signer = test_signer(&origin);
        let keys = vec![Record::from_rdata(
            origin.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(signer.dnskey.clone())),
        )];
        let salt = vec![0xaa, 0xbb];

        for iterations in [0u16, MAX_NSEC3_ITERATIONS + 1] {
            let hash = sha1_iterated(&owner, &salt, iterations);
            let owner_name = Name::from_ascii(format!("{}.example.com.", base32hex(&hash)))
                .expect("nsec3 owner");
            let nsec3 = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                false,
                iterations,
                salt.clone(),
                vec![0xff; hash.len()],
                [RecordType::A, RecordType::RRSIG],
            )
            .expect("NSEC3");
            let record = Record::from_rdata(
                owner_name.clone(),
                3600,
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
            );
            let sig = sign_record(
                &owner_name,
                RecordType::NSEC3,
                3600,
                std::slice::from_ref(&record),
                &signer.signer,
                NOW - 3600,
                NOW + 86_400,
            );
            let authority = vec![record, sig];
            let status = validate_nodata(&owner, RecordType::AAAA, &authority, &keys, NOW);
            if iterations == 0 {
                assert_eq!(status, SecurityStatus::Secure);
            } else {
                assert_eq!(
                    status,
                    SecurityStatus::Insecure,
                    "high iteration counts must not be validated"
                );
            }
        }
    }

    #[test]
    fn nsec3_nxdomain_covering_range() {
        // RFC 5155 §8.3 proof: matching closest encloser (the apex), a
        // covering NSEC3 for the next closer (the queried name) and a
        // covering NSEC3 for the wildcard below the encloser.
        let origin = name("example.com.");
        let signer = test_signer(&origin);
        let keys = vec![Record::from_rdata(
            origin.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(signer.dnskey.clone())),
        )];
        let salt = vec![0x01, 0x02, 0x03];
        let missing = name("zzz.example.com.");

        let mut records: Vec<Record> = Vec::new();
        {
            let (owner, types) = (&origin, vec![RecordType::SOA, RecordType::RRSIG]);
            let hash = sha1_iterated(owner, &salt, 0);
            let owner_name =
                Name::from_ascii(format!("{}.example.com.", base32hex(&hash))).expect("owner");
            // A degenerate self-covering chain link (next == owner) covers
            // every other hash, keeping the fixture independent of the
            // relative order of the hashed owner names.
            let nsec3 = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                salt.clone(),
                hash.clone(),
                types,
            )
            .expect("NSEC3");
            let record = Record::from_rdata(
                owner_name.clone(),
                3600,
                RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
            );
            let sig = sign_record(
                &owner_name,
                RecordType::NSEC3,
                3600,
                std::slice::from_ref(&record),
                &signer.signer,
                NOW - 3600,
                NOW + 86_400,
            );
            records.push(record);
            records.push(sig);
        }
        // The apex NSEC3 (next = 0xff..) covers both the next closer and the
        // wildcard, so the full proof validates.
        assert_eq!(
            validate_nxdomain(&missing, &records, &keys, NOW),
            SecurityStatus::Secure
        );
        // Without the closest-encloser match the proof must not validate.
        let without_ce: Vec<Record> = records
            .into_iter()
            .filter(|record| {
                let hash = sha1_iterated(&origin, &salt, 0);
                record.name
                    != Name::from_ascii(format!("{}.example.com.", base32hex(&hash))).unwrap()
            })
            .collect();
        assert_eq!(
            validate_nxdomain(&missing, &without_ce, &keys, NOW),
            SecurityStatus::Bogus
        );
    }

    #[test]
    fn trust_anchor_parsing() {
        let anchors = anchors_for_config(&[]).expect("defaults");
        assert_eq!(anchors.len(), 1, "root anchors share one owner");
        assert_eq!(anchors[&LowerName::new(&Name::root())].len(), 2);

        let line = "Example.COM. 3600 IN DS 12345 13 2 ABcd0123 ; comment".to_owned();
        let anchors = anchors_for_config(&[line]).expect("parsed");
        let ds = &anchors[&LowerName::new(&name("example.com."))][0];
        assert_eq!(ds.key_tag(), 12345);
        assert_eq!(ds.digest(), &[0xab, 0xcd, 0x01, 0x23]);

        assert!(anchors_for_config(&["not-an-anchor".into()]).is_err());
        assert!(anchors_for_config(&["example.com. IN DS 1 2 3 zz".into()]).is_err());
        assert!(anchors_for_config(&["DS 1 2 3 AB".into()]).is_err());
    }

    #[test]
    fn base32hex_roundtrip() {
        let bytes = sha1_iterated(&name("www.example.com."), b"", 0);
        let encoded = base32hex(&bytes);
        assert_eq!(base32hex_decode(encoded.as_bytes()), Some(bytes));
        assert_eq!(base32hex_decode(b"0189"), None, "non-zero padding bits");
        assert_eq!(base32hex_decode(b"!!"), None);
    }
}
