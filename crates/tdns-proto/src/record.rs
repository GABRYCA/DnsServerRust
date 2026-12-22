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
