//! Query resolution pipeline: built-ins, blocking, authoritative zones,
//! cache (with serve-stale and prefetch) and upstream forwarding.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use tdns_proto::{
    dns::{DNSClass, Message, Name, OpCode, Record, RecordType, ResponseCode},
    message::{RequestView, ResponseBuilder, Transport},
    name::NameExt,
    record as rr,
};
use tracing::{trace, warn};

use crate::{
    blocklist::BlockMatch,
    cache::{CacheKey, DnsCache, StaleHit},
    config::{BlockingMode, ForwarderProtocol},
    control::{RefreshReason, ServerControl},
    forwarder::Forwarder,
    recursor::Recursor,
    stats::QuerySource,
    xfr,
    zone::{FwdProtocol, ZoneKind},
};

const BUILTIN_TTL: u32 = 300;

/// Resolve one validated request into a complete response message.
pub async fn resolve(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
) -> Message {
    trace!(
        ?transport,
        client = %peer,
        qname = %request.question().name(),
        "resolving query"
    );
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
    // NOTIFY (RFC 1996) is a query-opcode message handled before the
    // "not implemented" reply for every other non-QUERY opcode.
    if request.op_code() == OpCode::Notify {
        return handle_notify(control, request, peer, builder);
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
        // A secondary zone that expired (or has not transferred yet) must not
        // leak the query into recursion: refuse it instead.
        if answer.inactive {
            return finish(
                control,
                request,
                peer,
                builder.rcode(ResponseCode::Refused).message(),
                QuerySource::Refused,
            );
        }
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

    // Stub and forwarder zones resolve through their own upstream set. Both
    // need recursion to be allowed (v1 decision, matching the global
    // forwarder gate) and are handled before the shared cache: the cache key
    // is only the question, so their answers are cached globally like
    // conditional-forwarder answers are upstream (documented limitation).
    if let Some((zone, kind)) = control.zones().find_kind_zone(&qname) {
        match kind {
            ZoneKind::Stub { .. } => {
                let Some(recursor) = control.recursor() else {
                    return finish(
                        control,
                        request,
                        peer,
                        builder.rcode(ResponseCode::ServFail).message(),
                        QuerySource::Error,
                    );
                };
                let servers = zone.stub_servers();
                if servers.is_empty() {
                    return finish(
                        control,
                        request,
                        peer,
                        builder.rcode(ResponseCode::ServFail).message(),
                        QuerySource::Error,
                    );
                }
                // Note: delegation glue found while iterating is turned into
                // addresses with the recursor's default port, so a stub zone
                // on a non-standard port resolves directly answered names but
                // may lose glue-only delegations (v1 limitation).
                match recursor
                    .resolve_from(request.message(), &servers, zone.name())
                    .await
                {
                    Ok(upstream) => {
                        let key = DnsCache::key_for(request);
                        control.cache().insert(key, &upstream).await;
                        let message = from_records(
                            request,
                            builder,
                            upstream.metadata.response_code,
                            upstream.answers,
                            upstream.authorities,
                            upstream.additionals,
                        );
                        return finish(control, request, peer, message, QuerySource::Recursor);
                    }
                    Err(error) => {
                        warn!(%error, qname = %qname, "stub zone resolution failed");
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
            ZoneKind::Forwarder { targets } => {
                let mut forwarder_config = control.config().recursion.clone();
                forwarder_config.forwarders = targets.iter().map(|target| target.socket).collect();
                // Mixed target protocols use UDP for all of them (v1).
                forwarder_config.forwarder_protocol = if !targets.is_empty()
                    && targets
                        .iter()
                        .all(|target| target.protocol == FwdProtocol::Tcp)
                {
                    ForwarderProtocol::Tcp
                } else {
                    ForwarderProtocol::Udp
                };
                let resolved = match Forwarder::new(&forwarder_config) {
                    Ok(forwarder) => forwarder.resolve(request.message()).await,
                    Err(error) => Err(error),
                };
                match resolved {
                    Ok(mut upstream) => {
                        crate::util::sanitize_forwarded_response(&qname, &mut upstream);
                        let key = DnsCache::key_for(request);
                        control.cache().insert(key, &upstream).await;
                        let message = from_records(
                            request,
                            builder,
                            upstream.metadata.response_code,
                            upstream.answers,
                            upstream.authorities,
                            upstream.additionals,
                        );
                        return finish(control, request, peer, message, QuerySource::Forwarder);
                    }
                    Err(error) => {
                        warn!(%error, qname = %qname, "forwarder zone resolution failed");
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
            ZoneKind::Primary | ZoneKind::Secondary { .. } => {}
        }
    }

    let key = DnsCache::key_for(request);

    // Fresh cache hit: answer immediately and refresh in the background when
    // the entry is close to expiry.
    if let Some(cached) = control.cache().get(&key).await {
        maybe_prefetch(control, request, &key).await;
        let message = from_records(
            request,
            builder,
            cached.metadata.response_code,
            cached.answers,
            cached.authorities,
            cached.additionals,
        );
        return finish(control, request, peer, message, QuerySource::Cache);
    }

    // Expired entry still inside the serve-stale window: try a singleflight
    // refresh and serve the stale answer if it does not arrive in time.
    if let Some(stale) = control.cache().get_stale(&key).await {
        let message = serve_stale(control, request, builder, &key, stale).await;
        return finish(control, request, peer, message, QuerySource::Cache);
    }

    let upstream = fetch_upstream(
        control.cache(),
        control.forwarder(),
        control.recursor().map(AsRef::as_ref),
        request,
    )
    .await;
    match upstream {
        Ok((upstream, source)) => {
            let message = from_records(
                request,
                builder,
                upstream.metadata.response_code,
                upstream.answers,
                upstream.authorities,
                upstream.additionals,
            );
            finish(control, request, peer, message, source)
        }
        Err(error) => {
            warn!(%error, qname = %qname, "upstream resolution failed");
            finish(
                control,
                request,
                peer,
                builder.rcode(ResponseCode::ServFail).message(),
                QuerySource::Error,
            )
        }
    }
}

/// Handle a NOTIFY (RFC 1996) for one of our secondary/stub zones.
///
/// The sender must be one of the zone's primaries (compared by IP, since the
/// source port is ephemeral) or a peer allowed to transfer zones. A serial
/// newer than the local one wakes the zone's refresher; an older or equal
/// serial is acknowledged without doing anything.
fn handle_notify(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    builder: ResponseBuilder,
) -> Message {
    let qname = request.question().name().canonical();
    let Some(zone) = control.zones().find_zone(&qname) else {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::Refused).message(),
            QuerySource::Refused,
        );
    };
    let primaries = zone.kind().primaries().to_vec();
    let accepted_kind = matches!(
        zone.kind(),
        ZoneKind::Secondary { .. } | ZoneKind::Stub { .. }
    );
    let accepted_peer =
        primaries.iter().any(|primary| primary.ip() == peer) || control.axfr_allowed(peer);
    if !accepted_kind || !accepted_peer {
        return finish(
            control,
            request,
            peer,
            builder.rcode(ResponseCode::Refused).message(),
            QuerySource::Refused,
        );
    }

    let remote_serial = request
        .message()
        .answers
        .iter()
        .find(|record| record.record_type() == RecordType::SOA && record.name.canonical() == qname)
        .and_then(xfr::soa_serial);
    if let Some(remote) = remote_serial
        && !xfr::serial_is_newer(remote, zone.local_serial())
    {
        return finish(
            control,
            request,
            peer,
            builder
                .authoritative(true)
                .rcode(ResponseCode::NoError)
                .message(),
            QuerySource::Authoritative,
        );
    }
    control.trigger_zone_refresh(&qname);
    finish(
        control,
        request,
        peer,
        builder
            .authoritative(true)
            .rcode(ResponseCode::NoError)
            .message(),
        QuerySource::Authoritative,
    )
}

/// Resolve through the configured upstream (forwarder first, then recursor),
/// sanitize the response and cache it.
///
/// Shared by the client path and background refreshes; deliberately does not
/// touch built-ins, block lists, recursion policy or client statistics.
async fn fetch_upstream(
    cache: &DnsCache,
    forwarder: &Forwarder,
    recursor: Option<&Recursor>,
    request: &RequestView<'_>,
) -> crate::Result<(Message, QuerySource)> {
    let qname = request.question().name().canonical();
    let key = DnsCache::key_for(request);
    if forwarder.is_configured() {
        let mut upstream = forwarder.resolve(request.message()).await?;
        crate::util::sanitize_forwarded_response(&qname, &mut upstream);
        cache.insert(key, &upstream).await;
        return Ok((upstream, QuerySource::Forwarder));
    }
    if let Some(recursor) = recursor {
        let upstream = recursor.resolve(request.message()).await?;
        cache.insert(key, &upstream).await;
        return Ok((upstream, QuerySource::Recursor));
    }
    Err(crate::Error::Upstream("no resolver available".into()))
}

/// Start a singleflight background refresh for `key` when one is not
/// already running.
fn spawn_refresh(control: &ServerControl, query: Message, key: CacheKey, reason: RefreshReason) {
    if !control.forwarder().is_configured() && control.recursor().is_none() {
        return;
    }
    let Some(guard) = control.refresh().start(key.clone()) else {
        return;
    };
    let cache = control.cache_handle();
    let forwarder = control.forwarder_handle();
    let recursor = control.recursor_handle();
    let reset_secs = control.config().cache.serve_stale_reset_ttl_secs;
    tokio::spawn(async move {
        // Held until the refresh finishes so waiters are woken afterwards.
        let _guard = guard;
        let Ok(request) = RequestView::new(&query) else {
            return;
        };
        match fetch_upstream(&cache, &forwarder, recursor.as_deref(), &request).await {
            Ok(_) => {}
            Err(error) => {
                warn!(
                    %error,
                    qname = %request.question().name(),
                    "background cache refresh failed"
                );
                if reason == RefreshReason::Stale {
                    cache.reset_ttl(&key, reset_secs).await;
                }
            }
        }
    });
}

/// Prefetch a fresh entry that is about to expire.
async fn maybe_prefetch(control: &ServerControl, request: &RequestView<'_>, key: &CacheKey) {
    let config = &control.config().cache;
    if !config.prefetch_enabled || config.prefetch_trigger_secs == 0 {
        return;
    }
    let Some((remaining_secs, original_ttl_secs, is_stale)) = control.cache().lifetime(key).await
    else {
        return;
    };
    if is_stale {
        // Expired between the two lookups; the next query takes the stale
        // path.
        return;
    }
    let remaining = u64::try_from(remaining_secs.max(0)).unwrap_or(0);
    if remaining > config.prefetch_trigger_secs
        || original_ttl_secs < config.prefetch_eligibility_secs
    {
        return;
    }
    spawn_refresh(
        control,
        request.message().clone(),
        key.clone(),
        RefreshReason::Prefetch,
    );
}

/// Serve an expired entry, waiting briefly for a singleflight refresh.
async fn serve_stale(
    control: &ServerControl,
    request: &RequestView<'_>,
    builder: ResponseBuilder,
    key: &CacheKey,
    stale: StaleHit,
) -> Message {
    if !stale.is_stale {
        // A refresh completed between the two lookups; serve it as fresh.
        return from_records(
            request,
            builder,
            stale.message.metadata.response_code,
            stale.message.answers,
            stale.message.authorities,
            stale.message.additionals,
        );
    }
    spawn_refresh(
        control,
        request.message().clone(),
        key.clone(),
        RefreshReason::Stale,
    );
    let max_wait = Duration::from_millis(control.config().cache.serve_stale_max_wait_ms);
    control.refresh().wait(key, max_wait).await;

    // The refresh may have produced a fresh entry in the meantime.
    if let Some(hit) = control.cache().get_stale(key).await
        && !hit.is_stale
    {
        return from_records(
            request,
            builder,
            hit.message.metadata.response_code,
            hit.message.answers,
            hit.message.authorities,
            hit.message.additionals,
        );
    }

    control.stats().record_stale_served();
    let answer_ttl = control.config().cache.serve_stale_answer_ttl_secs;
    let mut message = stale.message;
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        record.ttl = answer_ttl;
    }
    from_records(
        request,
        builder,
        message.metadata.response_code,
        message.answers,
        message.authorities,
        message.additionals,
    )
}

#[allow(clippy::too_many_arguments)]
fn from_records(
    request: &RequestView<'_>,
    builder: ResponseBuilder,
    rcode: ResponseCode,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Message {
    // No DNSSEC validation is performed, so the AD bit is never set.
    let mut builder = builder.rcode(rcode);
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
