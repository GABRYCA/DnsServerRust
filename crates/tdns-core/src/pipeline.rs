//! Query resolution pipeline: built-ins, blocking, authoritative zones,
//! cache and upstream forwarding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tdns_proto::{
    dns::{DNSClass, Message, Name, OpCode, Record, RecordType, ResponseCode},
    message::{RequestView, ResponseBuilder},
    name::NameExt,
    record as rr,
};
use tracing::warn;

use crate::{
    blocklist::BlockMatch, cache::DnsCache, config::BlockingMode, control::ServerControl,
    stats::QuerySource,
};

const BUILTIN_TTL: u32 = 300;

/// Resolve one validated request into a complete response message.
pub async fn resolve(control: &ServerControl, request: &RequestView<'_>, peer: IpAddr) -> Message {
    let recursion = control.recursion_allowed(peer);
    let builder = ResponseBuilder::from_request(request, recursion)
        .with_max_payload(control.config().server.max_udp_payload);

    if request.edns_version() > 0 {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::BADVERS).message(),
            QuerySource::Error,
        );
    }
    if request.op_code() != OpCode::Query {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::NotImp).message(),
            QuerySource::Error,
        );
    }

    let question = request.question();
    if question.query_class() != DNSClass::IN {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::Refused).message(),
            QuerySource::Refused,
        );
    }
    let qtype = question.query_type();
    if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        // Zone transfers are handled on the TCP path with their own ACL.
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::Refused).message(),
            QuerySource::Refused,
        );
    }

    match builtin(control, request, peer, builder) {
        BuiltinOutcome::Answered(response) => response,
        BuiltinOutcome::NotHandled(builder) => {
            resolve_after_builtin(control, request, peer, builder).await
        }
    }
}

async fn resolve_after_builtin(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    builder: ResponseBuilder,
) -> Message {
    let qname = request.question().name().canonical();
    let qtype = request.question().query_type();
    let recursion = control.recursion_allowed(peer);
    if let Some(matched) = control.blocklist().check(&qname) {
        let response = blocked(control, request, builder, &matched);
        return finish(control, request, peer, response, QuerySource::Blocked);
    }

    if let Some(answer) = control.zones().query(&qname, qtype, request.dnssec_ok()) {
        let mut builder = builder
            .rcode(answer.rcode)
            .authoritative(answer.authoritative);
        for record in answer.answers {
            builder.add_answer(record);
        }
        for record in answer.authorities {
            builder.add_authority(record);
        }
        for record in answer.additionals {
            builder.add_additional(record);
        }
        return finish(
            control,
            request,
            peer,
            builder.message(),
            QuerySource::Authoritative,
        );
    }

    if !request.recursion_desired() || !recursion {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::Refused).message(),
            QuerySource::Refused,
        );
    }

    let key = DnsCache::key_for(request);
    if let Some(cached) = control.cache().get(&key).await {
        let message = from_records(
            request,
            builder,
            cached.metadata.response_code,
            cached.metadata.authentic_data,
            cached.answers,
            cached.authorities,
            cached.additionals,
        );
        return finish(control, request, peer, message, QuerySource::Cache);
    }

    if control.forwarder().is_configured() {
        match control.forwarder().resolve(request.message()).await {
            Ok(upstream) => {
                control.cache().insert(key, &upstream).await;
                let message = from_records(
                    request,
                    builder,
                    upstream.metadata.response_code,
                    upstream.metadata.authentic_data,
                    upstream.answers,
                    upstream.authorities,
                    upstream.additionals,
                );
                return finish(control, request, peer, message, QuerySource::Forwarder);
            }
            Err(error) => {
                warn!(%error, qname = %qname, "upstream resolution failed");
                return finish(
                    control,
                    request,
                    peer,
                    builder.rcode(ResponseCode::ServFail).message(),
                    QuerySource::Error,
                );
            }
        }
    }

    if let Some(recursor) = control.recursor() {
        match recursor.resolve(request.message()).await {
            Ok(upstream) => {
                control.cache().insert(key, &upstream).await;
                let message = from_records(
                    request,
                    builder,
                    upstream.metadata.response_code,
                    upstream.metadata.authentic_data,
                    upstream.answers,
                    upstream.authorities,
                    upstream.additionals,
                );
                return finish(control, request, peer, message, QuerySource::Recursor);
            }
            Err(error) => {
                warn!(%error, qname = %qname, "recursive resolution failed");
                return finish(
                    control,
                    request,
                    peer,
                    builder.rcode(ResponseCode::ServFail).message(),
                    QuerySource::Error,
                );
            }
        }
    }

    warn!(qname = %qname, "no resolver available");
    finish(
        control,
        request,
        peer,
        builder.rcode(ResponseCode::ServFail).message(),
        QuerySource::Error,
    )
}

#[allow(clippy::too_many_arguments)]
fn from_records(
    request: &RequestView<'_>,
    builder: ResponseBuilder,
    rcode: ResponseCode,
    authentic_data: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Message {
    let ad = authentic_data && (request.dnssec_ok() || request.checking_disabled());
    let mut builder = builder.rcode(rcode).authentic_data(ad);
    for record in answers.into_iter().filter(|record| keep(record, request)) {
        builder.add_answer(record);
    }
    for record in authorities
        .into_iter()
        .filter(|record| keep(record, request))
    {
        builder.add_authority(record);
    }
    for record in additionals
        .into_iter()
        .filter(|record| keep(record, request))
    {
        builder.add_additional(record);
    }
    builder.message()
}

/// Hide DNSSEC records from clients that did not ask for them.
fn keep(record: &Record, request: &RequestView<'_>) -> bool {
    if request.dnssec_ok() || request.question().query_type().is_dnssec() {
        return true;
    }
    !record.record_type().is_dnssec()
}

fn builtin(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    builder: ResponseBuilder,
) -> BuiltinOutcome {
    let qname = request.question().name().canonical();
    let qtype = request.question().query_type();
    let Some(localhost) = Name::from_ascii("localhost.").ok() else {
        return BuiltinOutcome::NotHandled(builder);
    };

    if qname.is_subdomain_of(&localhost) {
        let mut builder = builder.authoritative(true);
        match qtype {
            RecordType::A => {
                builder.add_answer(rr::a(qname, BUILTIN_TTL, Ipv4Addr::LOCALHOST));
            }
            RecordType::AAAA => {
                builder.add_answer(rr::aaaa(qname, BUILTIN_TTL, Ipv6Addr::LOCALHOST));
            }
            RecordType::ANY => {
                builder.add_answer(rr::a(qname.clone(), BUILTIN_TTL, Ipv4Addr::LOCALHOST));
                builder.add_answer(rr::aaaa(qname, BUILTIN_TTL, Ipv6Addr::LOCALHOST));
            }
            _ => {}
        }
        return BuiltinOutcome::Answered(finish(
            control,
            request,
            peer,
            builder.message(),
            QuerySource::Authoritative,
        ));
    }

    for special in ["invalid.", "onion.", "local."] {
        if let Ok(zone) = Name::from_ascii(special)
            && qname.is_subdomain_of(&zone)
        {
            return BuiltinOutcome::Answered(finish(
                control,
                request,
                peer,
                builder.rcode(ResponseCode::NXDomain).message(),
                QuerySource::Authoritative,
            ));
        }
    }
    BuiltinOutcome::NotHandled(builder)
}

enum BuiltinOutcome {
    Answered(Message),
    NotHandled(ResponseBuilder),
}

fn blocked(
    control: &ServerControl,
    request: &RequestView<'_>,
    mut builder: ResponseBuilder,
    matched: &BlockMatch,
) -> Message {
    let config = &control.config().blocklist;
    match config.mode {
        BlockingMode::NxDomain => builder.rcode(ResponseCode::NXDomain).message(),
        BlockingMode::Refused => builder.rcode(ResponseCode::Refused).message(),
        BlockingMode::Address => {
            let qname = request.question().name().clone();
            match request.question().query_type() {
                RecordType::A => {
                    builder.add_answer(rr::a(qname, config.block_ttl, config.block_a));
                }
                RecordType::AAAA => {
                    builder.add_answer(rr::aaaa(qname, config.block_ttl, config.block_aaaa));
                }
                RecordType::ANY => {
                    builder.add_answer(rr::a(qname.clone(), config.block_ttl, config.block_a));
                    builder.add_answer(rr::aaaa(qname, config.block_ttl, config.block_aaaa));
                }
                _ => {}
            }
            if config.txt_report
                && matches!(
                    request.question().query_type(),
                    RecordType::TXT | RecordType::ANY
                )
            {
                builder.add_answer(rr::txt(
                    request.question().name().clone(),
                    config.block_ttl,
                    format!("Blocked by rule: {}", matched.rule),
                ));
            }
            builder.message()
        }
    }
}

fn finish(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    message: Message,
    source: QuerySource,
) -> Message {
    control.stats().record(
        source,
        message.metadata.response_code,
        request.question().query_type(),
    );
    if control.config().logging.query_log {
        tracing::info!(
            client = %peer,
            qname = %request.question().name(),
            qtype = ?request.question().query_type(),
            rcode = ?message.metadata.response_code,
            source = source.as_str(),
            answers = message.answers.len(),
            "query"
        );
    }
    message
}
