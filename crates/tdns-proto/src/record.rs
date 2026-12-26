//! Resource-record construction and TTL helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dns::{Name, RData, Record};

/// Smallest TTL among `records`.
pub fn min_ttl<'a>(records: impl Iterator<Item = &'a Record>) -> Option<u32> {
    records.map(|record| record.ttl).min()
}

/// Clamp a record's TTL into `[min, max]`.
pub fn clamp_ttl(record: &mut Record, min: u32, max: u32) {
    record.ttl = record.ttl.clamp(min, max);
}

/// Reduce a record's TTL by `elapsed` seconds, never below zero.
pub fn decrement_ttl(record: &mut Record, elapsed: u32) {
    record.decrement_ttl(elapsed);
}

fn rr(name: Name, ttl: u32, rdata: RData) -> Record {
    Record::from_rdata(name, ttl, rdata)
}

fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

pub fn a(name: Name, ttl: u32, address: Ipv4Addr) -> Record {
    rr(name, ttl, RData::A(address.into()))
}

pub fn aaaa(name: Name, ttl: u32, address: Ipv6Addr) -> Record {
    rr(name, ttl, RData::AAAA(address.into()))
}

pub fn ns(name: Name, ttl: u32, target: Name) -> Record {
    rr(name, ttl, RData::NS(hickory_proto::rr::rdata::NS(target)))
}

pub fn cname(name: Name, ttl: u32, target: Name) -> Record {
    rr(
        name,
        ttl,
        RData::CNAME(hickory_proto::rr::rdata::CNAME(target)),
    )
}

pub fn ptr(name: Name, ttl: u32, target: Name) -> Record {
    rr(name, ttl, RData::PTR(hickory_proto::rr::rdata::PTR(target)))
}

pub fn txt(name: Name, ttl: u32, text: impl Into<String>) -> Record {
    let chunks = chunk_txt(text.into());
    let txt = hickory_proto::rr::rdata::TXT::try_new(
        chunks
            .into_iter()
            .map(|chunk| chunk.into_bytes().into_boxed_slice()),
    )
    .expect("chunked TXT data is always valid");
    rr(name, ttl, RData::TXT(txt))
}

/// Split text into DNS character-strings of at most 255 bytes, on UTF-8
/// boundaries.
fn chunk_txt(text: String) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let mut end = rest.len().min(255);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        chunks.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

pub fn mx(name: Name, ttl: u32, preference: u16, exchange: Name) -> Record {
    rr(
        name,
        ttl,
        RData::MX(hickory_proto::rr::rdata::MX::new(preference, exchange)),
    )
}

pub fn srv(name: Name, ttl: u32, priority: u16, weight: u16, port: u16, target: Name) -> Record {
    rr(
        name,
        ttl,
        RData::SRV(hickory_proto::rr::rdata::SRV::new(
            priority, weight, port, target,
        )),
    )
}

/// Build a TXT record from raw character-strings (each at most 255 bytes).
pub fn txt_chunks(name: Name, ttl: u32, chunks: Vec<Vec<u8>>) -> crate::Result<Record> {
    let chunks = chunks.into_iter().map(Vec::into_boxed_slice);
    let txt = hickory_proto::rr::rdata::TXT::try_new(chunks)
        .map_err(|error| crate::ProtoError::InvalidRequest(format!("invalid TXT data: {error}")))?;
    Ok(rr(name, ttl, RData::TXT(txt)))
}

/// Build an ANAME record.
pub fn aname(name: Name, ttl: u32, target: Name) -> Record {
    rr(
        name,
        ttl,
        RData::ANAME(hickory_proto::rr::rdata::ANAME(target)),
    )
}

/// Build a CAA record.
///
/// hickory's CAA struct is non-exhaustive without a generic constructor, so
/// the record is built by parsing its presentation format.
pub fn caa(name: Name, ttl: u32, flags: u8, tag: &str, value: &str) -> crate::Result<Record> {
    use crate::name::NameExt;
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    let origin = name.canonical();
    let text = format!("$ORIGIN {origin}\n{name} {ttl} IN CAA {flags} {tag} \"{escaped}\"\n");
    let (_, record_map) = hickory_proto::serialize::txt::Parser::new(&text, None, Some(origin))
        .parse()
        .map_err(|error| {
            crate::ProtoError::InvalidRequest(format!("invalid CAA record: {error}"))
        })?;
    let mut records = Vec::new();
    for set in record_map.into_values() {
        for record in set.records_without_rrsigs() {
            records.push(record.clone());
        }
    }
    records
        .into_iter()
        .next()
        .ok_or_else(|| crate::ProtoError::InvalidRequest("invalid CAA record".to_owned()))
}

/// Build a DS record.
pub fn ds(
    name: Name,
    ttl: u32,
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: Vec<u8>,
) -> Record {
    use hickory_proto::dnssec::{Algorithm, DigestType, rdata::DS};
    rr(
        name,
        ttl,
        RData::DNSSEC(crate::dns::DNSSECRData::DS(DS::new(
            key_tag,
            Algorithm::from_u8(algorithm),
            DigestType::from(digest_type),
            digest,
        ))),
    )
}

/// Build an SSHFP record.
pub fn sshfp(
    name: Name,
    ttl: u32,
    algorithm: u8,
    fingerprint_type: u8,
    fingerprint: Vec<u8>,
) -> Record {
    use hickory_proto::rr::rdata::sshfp::{Algorithm, FingerprintType};
    rr(
        name,
        ttl,
        RData::SSHFP(hickory_proto::rr::rdata::SSHFP::new(
            Algorithm::from(algorithm),
            FingerprintType::from(fingerprint_type),
            fingerprint,
        )),
    )
}

/// Build a TLSA record.
pub fn tlsa(
    name: Name,
    ttl: u32,
    cert_usage: u8,
    selector: u8,
    matching: u8,
    data: Vec<u8>,
) -> Record {
    use hickory_proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};
    rr(
        name,
        ttl,
        RData::TLSA(hickory_proto::rr::rdata::TLSA::new(
            CertUsage::from(cert_usage),
            Selector::from(selector),
            Matching::from(matching),
            data,
        )),
    )
}

/// Build a NAPTR record.
#[allow(clippy::too_many_arguments)]
pub fn naptr(
    name: Name,
    ttl: u32,
    order: u16,
    preference: u16,
    flags: &[u8],
    services: &[u8],
    regexp: &[u8],
    replacement: Name,
) -> Record {
    rr(
        name,
        ttl,
        RData::NAPTR(hickory_proto::rr::rdata::NAPTR::new(
            order,
            preference,
            flags.into(),
            services.into(),
            regexp.into(),
            replacement,
        )),
    )
}

/// Build a SOA record.
#[allow(clippy::too_many_arguments)]
pub fn soa(
    name: Name,
    ttl: u32,
    primary_ns: Name,
    admin: Name,
    serial: u32,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
) -> Record {
    rr(
        name,
        ttl,
        RData::SOA(hickory_proto::rr::rdata::SOA::new(
            primary_ns,
            admin,
            serial,
            to_i32(refresh),
            to_i32(retry),
            to_i32(expire),
            minimum,
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn ttl_helpers() {
        let mut record = a(name("example.com."), 300, "192.0.2.1".parse().unwrap());
        clamp_ttl(&mut record, 60, 120);
        assert_eq!(record.ttl, 120);
        decrement_ttl(&mut record, 200);
        assert_eq!(record.ttl, 0);
        decrement_ttl(&mut record, 1);
        assert_eq!(record.ttl, 0);
    }

    #[test]
    fn min_ttl_of_empty_is_none() {
        assert_eq!(min_ttl(std::iter::empty()), None);
    }
}
