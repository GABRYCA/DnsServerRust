//! Shared response-sanitisation helpers.

use std::{collections::HashSet, io::Write, path::Path, sync::Arc};

use tdns_proto::{
    dns::{Message, Name, RData, Record, RecordType},
    name::NameExt,
};

/// Install the aws-lc-rs rustls crypto provider once per process and return
/// the process provider.
///
/// The dependency graph can compile both rustls providers (aws-lc-rs through
/// this workspace's rustls/quinn/hickory stack, ring through third-party
/// crates such as the OIDC client), and rustls panics when it has to pick one
/// implicitly. Installing explicitly makes the choice deterministic; an
/// install from an earlier call wins and is reused.
pub fn install_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    match rustls::crypto::CryptoProvider::install_default((*provider).clone()) {
        Ok(()) => provider,
        Err(installed) => installed,
    }
}

/// Target of a CNAME record.
pub fn cname_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::CNAME(cname) => Some(cname.0.clone()),
        _ => None,
    }
}

/// Keep only answer records that belong to the CNAME chain starting at
/// `qname`. Unrelated records injected by an upstream server are dropped.
pub fn filter_answer_chain(qname: &Name, answers: impl IntoIterator<Item = Record>) -> Vec<Record> {
    let mut allowed = HashSet::new();
    allowed.insert(qname.canonical());
    let mut remaining: Vec<Record> = answers.into_iter().collect();
    let mut kept = Vec::new();

    // Repeat until no new record becomes reachable: upstreams do not always
    // order a CNAME before the records it points at.
    loop {
        let before = kept.len();
        let mut index = 0;
        while index < remaining.len() {
            if allowed.contains(&remaining[index].name.canonical()) {
                let record = remaining.remove(index);
                if let Some(target) = cname_target(&record) {
                    allowed.insert(target.canonical());
                }
                kept.push(record);
            } else {
                index += 1;
            }
        }
        if kept.len() == before {
            return kept;
        }
    }
}

/// Names referenced by the data of a record (for additional-section glue).
pub fn referenced_names(record: &Record) -> Vec<Name> {
    match &record.data {
        RData::NS(ns) => vec![ns.0.clone()],
        RData::CNAME(cname) => vec![cname.0.clone()],
        RData::MX(mx) => vec![mx.exchange.clone()],
        RData::SRV(srv) => vec![srv.target.clone()],
        RData::SOA(soa) => vec![soa.mname.clone()],
        _ => Vec::new(),
    }
}

/// Strip records that a recursive upstream should never have sent for this
/// question: unrelated answer owners, out-of-bailiwick authority data and
/// unreferenced additional addresses.
pub fn sanitize_forwarded_response(qname: &Name, message: &mut Message) {
    let qname = qname.canonical();
    message.answers = filter_answer_chain(&qname, std::mem::take(&mut message.answers));

    let answer_names: HashSet<Name> = message
        .answers
        .iter()
        .map(|record| record.name.canonical())
        .collect();
    message.authorities.retain(|record| {
        let owner = record.name.canonical();
        qname.is_subdomain_of(&owner) || answer_names.contains(&owner)
    });

    let referenced: HashSet<Name> = message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .flat_map(referenced_names)
        .map(|name| name.canonical())
        .collect();
    message.additionals.retain(|record| {
        matches!(record.record_type(), RecordType::A | RecordType::AAAA)
            && referenced.contains(&record.name.canonical())
    });
}

/// Write `bytes` to `path` atomically: a sibling temp file is written and
/// flushed, then renamed over the destination. Parent directories are
/// created when missing. On Unix the file is created with owner-only
/// permissions because snapshots can hold DNS query history.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("state");
    let temp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let result = (|| {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)?
        };
        #[cfg(not(unix))]
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        let mut file = file;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use tdns_proto::record as rr;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    #[test]
    fn drops_unrelated_answer_records() {
        let qname = name("www.example.com.");
        let answers = vec![
            rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            rr::a(name("evil.other."), 60, "203.0.113.1".parse().unwrap()),
        ];
        let filtered = filter_answer_chain(&qname, answers);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, name("www.example.com."));
    }

    #[test]
    fn keeps_the_cname_chain() {
        let qname = name("alias.example.com.");
        let answers = vec![
            rr::cname(qname.clone(), 60, name("www.example.com.")),
            rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            rr::a(name("other.example.com."), 60, "192.0.2.2".parse().unwrap()),
        ];
        let filtered = filter_answer_chain(&qname, answers);
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn chain_filter_is_order_independent() {
        let qname = name("alias.example.com.");
        // The target record arrives before the CNAME that makes it reachable.
        let answers = vec![
            rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
            rr::cname(qname.clone(), 60, name("www.example.com.")),
        ];
        let filtered = filter_answer_chain(&qname, answers);
        assert_eq!(filtered.len(), 2);
        assert!(
            filtered
                .iter()
                .any(|record| record.record_type() == RecordType::A)
        );
    }

    #[test]
    fn sanitizes_authority_and_additional_sections() {
        let qname = name("missing.example.com.");
        let mut message = Message::response(1, tdns_proto::dns::OpCode::Query);
        message.add_authority(rr::soa(
            name("example.com."),
            300,
            name("ns1.example.com."),
            name("hostmaster.example.com."),
            1,
            3600,
            600,
            604800,
            300,
        ));
        message.add_additional(rr::a(
            name("ns1.example.com."),
            300,
            "192.0.2.53".parse().unwrap(),
        ));
        message.add_authority(rr::ns(name("evil.other."), 300, name("ns.evil.other.")));
        message.add_additional(rr::a(
            name("ns.evil.other."),
            300,
            "203.0.113.9".parse().unwrap(),
        ));

        sanitize_forwarded_response(&qname, &mut message);
        assert!(
            message
                .authorities
                .iter()
                .all(|record| record.name.canonical() != name("evil.other."))
        );
        assert!(
            message
                .additionals
                .iter()
                .all(|record| record.name.canonical() != name("ns.evil.other."))
        );
        assert!(
            message
                .additionals
                .iter()
                .any(|record| record.name.canonical() == name("ns1.example.com."))
        );
    }
}
