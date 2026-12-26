//! Query resolution pipeline: built-ins, blocking, authoritative zones,
//! cache (with serve-stale and prefetch) and upstream forwarding.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::rr::rdata::opt::ClientSubnet;
use tdns_proto::{
    dns::{DNSClass, Message, OpCode, Record, RecordType, ResponseCode},
    message::{RequestView, ResponseBuilder, Transport},
    name::NameExt,
    record as rr, wire,
};
use tracing::{trace, warn};

use crate::{
    apps::record::is_app_type,
    apps::{
        AppRecordContext, AppResponse, ControllerAction, PostAction, RequestInfo, call_app_record,
        call_authoritative, call_blocking, call_controller, call_log_query, call_post_process,
    },
    blocklist::BlockMatch,
    cache::{CacheKey, DnsCache, StaleHit},
    config::{BlockingMode, ForwarderProtocol, UpstreamEndpointConfig},
    control::{RefreshReason, ServerControl},
    dnssec_validate::SecurityStatus,
    forwarder::{Forwarder, derive_ecs},
    recursor::Recursor,
    stats::QuerySource,
    tsig::{self, TsigKey},
    xfr,
    zone::{AppRecordHit, FwdProtocol, Zone, ZoneKind},
};

const BUILTIN_TTL: u32 = 300;

/// Resolve one validated request into a complete response message.
///
/// Returns `None` when an app asked for the query to be dropped silently: the
/// transport must then send nothing back.
pub async fn resolve(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
) -> Option<Message> {
    trace!(
        ?transport,
        client = %peer,
        qname = %request.question().name(),
        "resolving query"
    );
    let recursion = control.recursion_allowed(peer);
    let mut builder = ResponseBuilder::from_request(request, recursion)
        .with_max_payload(control.config().server.max_udp_payload);
    // RFC 7871 section 7.2.2: echo the client's ECS option (source prefix as
    // received, scope 0) on every response we build from the request. Error
    // responses built from raw headers in server.rs bypass this builder.
    builder.set_client_subnet_echo(
        request
            .client_subnet()
            .map(|subnet| ClientSubnet::new(subnet.addr(), subnet.source_prefix(), 0)),
    );

    if request.edns_version() > 0 {
        return Some(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::BADVERS).into_message(),
            QuerySource::Error,
        ));
    }
    // EDNS Client Cookies (RFC 7873): when enabled, a well-formed COOKIE
    // option gets a server cookie on every response built from this
    // builder; a malformed length is FORMERR. Disabled (the default, for
    // upstream parity) the option is ignored entirely.
    if control.config().server.edns_cookies_enabled {
        match control
            .cookies()
            .evaluate(request.cookie(), peer, crate::cookies::now_unix())
        {
            Some(crate::cookies::CookieDecision::Malformed) => {
                return Some(finish(
                    control,
                    request,
                    peer,
                    transport,
                    builder.rcode(ResponseCode::FormErr).into_message(),
                    QuerySource::Error,
                ));
            }
            Some(crate::cookies::CookieDecision::Send(cookie)) => {
                builder.set_cookie_option(&cookie);
            }
            None => {}
        }
    }
    // NOTIFY (RFC 1996) is a query-opcode message handled before the
    // "not implemented" reply for every other non-QUERY opcode.
    if request.op_code() == OpCode::Notify {
        return Some(handle_notify(control, request, peer, transport, builder));
    }
    // Dynamic updates (RFC 2136): the zone section is RequestView's single
    // question, the prerequisite and update sections are the message's answer
    // and authority sections.
    if request.op_code() == OpCode::Update {
        return Some(handle_update(control, request, peer, transport, builder));
    }
    if request.op_code() != OpCode::Query {
        return Some(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::NotImp).into_message(),
            QuerySource::Error,
        ));
    }

    let question = request.question();
    if question.query_class() != DNSClass::IN {
        return Some(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
            QuerySource::Refused,
        ));
    }
    let qtype = question.query_type();
    if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        // Zone transfers are handled on the TCP path with their own ACL.
        return Some(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
            QuerySource::Refused,
        ));
    }
    // APP records are internal app bindings, not client data: they are only
    // processed implicitly when a query reaches their owner.
    if is_app_type(qtype) {
        return Some(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
            QuerySource::Refused,
        ));
    }

    // Request-controller apps run after the request-shape checks and before
    // the built-in answers, mirroring upstream's controller stage: they may
    // allow the query, drop it silently or refuse it.
    let info = RequestInfo::from_request(request, peer, transport);
    if !control.apps().is_empty() {
        match apps_controller(control, &info) {
            ControllerAction::Allow => {}
            ControllerAction::DropSilently => return None,
            ControllerAction::Refuse => {
                return app_post(
                    control,
                    &info,
                    finish(
                        control,
                        request,
                        peer,
                        transport,
                        builder.rcode(ResponseCode::Refused).into_message(),
                        QuerySource::Refused,
                    ),
                );
            }
        }
    }

    let message = match builtin(control, request, peer, transport, builder) {
        BuiltinOutcome::Answered(response) => response,
        BuiltinOutcome::NotHandled(builder) => {
            resolve_after_builtin(control, request, peer, transport, &info, builder).await
        }
    };
    app_post(control, &info, message)
}

async fn resolve_after_builtin(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
    info: &RequestInfo,
    builder: ResponseBuilder,
) -> Message {
    let qname = request.question().name().canonical();
    let qtype = request.question().query_type();
    let recursion = control.recursion_allowed(peer);

    // App blocking hooks wrap the block list: an explicit block from any app
    // wins, otherwise an explicit allow bypasses the list, and apps that
    // abstain leave the normal block-list decision in place.
    let matched = match apps_blocking(control, info) {
        Some(false) => Some(BlockMatch {
            rule: "app".into(),
            source: "app".into(),
        }),
        Some(true) => None,
        None => control.blocklist().check(&qname),
    };
    if let Some(matched) = matched {
        let response = blocked(control, request, builder, &matched);
        return finish(
            control,
            request,
            peer,
            transport,
            response,
            QuerySource::Blocked,
        );
    }

    if let Some(answer) = control.zones().query(&qname, qtype, request.dnssec_ok()) {
        // A secondary zone that expired (or has not transferred yet) must not
        // leak the query into recursion: refuse it instead.
        if answer.inactive {
            return finish(
                control,
                request,
                peer,
                transport,
                builder.rcode(ResponseCode::Refused).into_message(),
                QuerySource::Refused,
            );
        }
        if let Some(hit) = &answer.app {
            let soa = answer
                .authorities
                .iter()
                .find(|record| record.record_type() == RecordType::SOA)
                .cloned();
            if let Some(reply) = app_record_reply(control, info, hit, soa.as_ref(), false) {
                return build_app_message(builder, reply);
            }
        }
        let mut builder = builder
            .rcode(answer.rcode)
            .authoritative(answer.authoritative);
        // RFC 7314: an authoritative SOA answer advertises our EXPIRE value
        // when the request asked for it with the empty EXPIRE option.
        if qtype == RecordType::SOA
            && request.expire_requested()
            && let Some(expire) = control
                .zones()
                .find_kind_zone(&qname)
                .and_then(|(zone, _)| zone.expire_value())
        {
            builder.set_expire_option(expire);
        }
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
            transport,
            builder.into_message(),
            QuerySource::Authoritative,
        );
    }

    // App authoritative hook: a matching app answers the zone-miss before the
    // recursion gate, like a zone would. The response is shaped through the
    // same record-filtering path as upstream answers and counted as
    // authoritative.
    if !control.apps().is_empty()
        && let Some(app_answer) = apps_authoritative(control, info)
    {
        return finish(
            control,
            request,
            peer,
            transport,
            from_records(
                request,
                builder.authoritative(app_answer.authoritative),
                app_answer.rcode,
                app_answer.answers,
                app_answer.authorities,
                app_answer.additionals,
                // App answers are synthesized locally; they get no AD bit.
                SecurityStatus::Insecure,
            ),
            QuerySource::Authoritative,
        );
    }

    if !request.recursion_desired() || !recursion {
        return finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
            QuerySource::Refused,
        );
    }

    // Derive EDNS Client Subnet once per query (RFC 7871): it keys the cache
    // and is attached to every upstream query. When ECS is disabled this is
    // `None`, so responses are shared regardless of the client's subnet.
    let runtime = control.runtime();
    let derived_ecs = derive_ecs(runtime.recursion(), peer, request.client_subnet());
    let key = DnsCache::key_for_with_ecs(request, derived_ecs);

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
                        transport,
                        builder.rcode(ResponseCode::ServFail).into_message(),
                        QuerySource::Error,
                    );
                };
                let servers = zone.stub_servers();
                if servers.is_empty() {
                    return finish(
                        control,
                        request,
                        peer,
                        transport,
                        builder.rcode(ResponseCode::ServFail).into_message(),
                        QuerySource::Error,
                    );
                }
                // Note: delegation glue found while iterating is turned into
                // addresses with the recursor's default port, so a stub zone
                // on a non-standard port resolves directly answered names but
                // may lose glue-only delegations (v1 limitation).
                match recursor
                    .resolve_from_validated_with_ecs(
                        request.message(),
                        &servers,
                        zone.name(),
                        key.ecs,
                    )
                    .await
                {
                    Ok((upstream, security)) => {
                        control
                            .cache()
                            .insert(key.clone(), &upstream, security)
                            .await;
                        let message = from_records(
                            request,
                            builder,
                            upstream.metadata.response_code,
                            upstream.answers,
                            upstream.authorities,
                            upstream.additionals,
                            security,
                        );
                        return finish(
                            control,
                            request,
                            peer,
                            transport,
                            message,
                            QuerySource::Recursor,
                        );
                    }
                    Err(error) => {
                        warn!(%error, qname = %qname, "stub zone resolution failed");
                        return finish(
                            control,
                            request,
                            peer,
                            transport,
                            builder.rcode(ResponseCode::ServFail).into_message(),
                            QuerySource::Error,
                        );
                    }
                }
            }
            ZoneKind::Forwarder { targets } => {
                // APP records in a forwarder zone are processed first; with
                // no handler result the query continues to the upstreams.
                if let Some(hit) = zone.app_lookup(&qname) {
                    let soa = zone.local_soa();
                    if let Some(reply) = app_record_reply(control, info, &hit, soa.as_ref(), true) {
                        return build_app_message(builder, reply);
                    }
                }
                let mut forwarder_config = runtime.recursion().clone();
                forwarder_config.forwarders.clear();
                // Per-target transports (UDP/TCP/DoT/DoH) are honoured
                // individually: the socket is the dial address, and a
                // target host pins the TLS identity on top of it.
                forwarder_config.upstream_endpoints = targets
                    .iter()
                    .map(|target| {
                        let protocol = match target.protocol {
                            FwdProtocol::Udp => ForwarderProtocol::Udp,
                            FwdProtocol::Tcp => ForwarderProtocol::Tcp,
                            FwdProtocol::Tls => ForwarderProtocol::Tls,
                            FwdProtocol::Https => ForwarderProtocol::Https,
                            FwdProtocol::Doq => ForwarderProtocol::Doq,
                        };
                        let host_is_ip = target
                            .host
                            .as_deref()
                            .is_some_and(|host| host.parse::<IpAddr>().is_ok());
                        UpstreamEndpointConfig {
                            protocol,
                            host: target
                                .host
                                .clone()
                                .unwrap_or_else(|| target.socket.ip().to_string()),
                            ip: target
                                .host
                                .as_ref()
                                .filter(|_| !host_is_ip)
                                .map(|_| target.socket.ip()),
                            port: Some(target.socket.port()),
                            path: target.path.clone(),
                            sni: target.sni.clone(),
                        }
                    })
                    .collect();
                let resolved = match Forwarder::new(&forwarder_config) {
                    Ok(forwarder) => forwarder.resolve_with_ecs(request.message(), key.ecs).await,
                    Err(error) => Err(error),
                };
                match resolved {
                    Ok(mut upstream) => {
                        crate::util::sanitize_forwarded_response(&qname, &mut upstream);
                        // Forwarder answers are not validated (per-forwarder
                        // validation is an upstream opt-in we do not model in
                        // v1): they are cached as Insecure and never get AD.
                        control
                            .cache()
                            .insert(key.clone(), &upstream, SecurityStatus::Insecure)
                            .await;
                        // RFC 7314: a forwarder zone answers SOA EXPIRE
                        // requests with its own SOA expire timer.
                        let mut builder = builder;
                        if qtype == RecordType::SOA
                            && request.expire_requested()
                            && let Some(expire) = zone.expire_value()
                        {
                            builder.set_expire_option(expire);
                        }
                        let message = from_records(
                            request,
                            builder,
                            upstream.metadata.response_code,
                            upstream.answers,
                            upstream.authorities,
                            upstream.additionals,
                            SecurityStatus::Insecure,
                        );
                        return finish(
                            control,
                            request,
                            peer,
                            transport,
                            message,
                            QuerySource::Forwarder,
                        );
                    }
                    Err(error) => {
                        warn!(%error, qname = %qname, "forwarder zone resolution failed");
                        return finish(
                            control,
                            request,
                            peer,
                            transport,
                            builder.rcode(ResponseCode::ServFail).into_message(),
                            QuerySource::Error,
                        );
                    }
                }
            }
            ZoneKind::Primary | ZoneKind::Secondary { .. } => {}
        }
    }

    // Fresh cache hit: answer immediately and refresh in the background when
    // the entry is close to expiry.
    if let Some((cached, security)) = control.cache().get(&key).await {
        maybe_prefetch(control, request, &key).await;
        let message = from_records(
            request,
            builder,
            cached.metadata.response_code,
            cached.answers,
            cached.authorities,
            cached.additionals,
            security,
        );
        return finish(
            control,
            request,
            peer,
            transport,
            message,
            QuerySource::Cache,
        );
    }

    // Expired entry still inside the serve-stale window: try a singleflight
    // refresh and serve the stale answer if it does not arrive in time.
    if let Some(stale) = control.cache().get_stale(&key).await {
        let message = serve_stale(control, request, builder, &key, stale).await;
        return finish(
            control,
            request,
            peer,
            transport,
            message,
            QuerySource::Cache,
        );
    }

    let forwarder = control.forwarder();
    let upstream = fetch_upstream(
        control.cache(),
        &forwarder,
        control.recursor().map(AsRef::as_ref),
        request,
        &key,
    )
    .await;
    match upstream {
        Ok((upstream, source, security)) => {
            let message = from_records(
                request,
                builder,
                upstream.metadata.response_code,
                upstream.answers,
                upstream.authorities,
                upstream.additionals,
                security,
            );
            finish(control, request, peer, transport, message, source)
        }
        Err(error) => {
            warn!(%error, qname = %qname, "upstream resolution failed");
            finish(
                control,
                request,
                peer,
                transport,
                builder.rcode(ResponseCode::ServFail).into_message(),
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
    transport: Transport,
    builder: ResponseBuilder,
) -> Message {
    // TSIG, when present, must verify against a configured key. This is
    // defense in depth: the peer gate below still applies in v1 (a valid
    // TSIG does not bypass it, because key-to-zone bindings are not modeled).
    // A failed verification is answered REFUSED (not NOTAUTH) and never
    // triggers a refresh.
    if let Some(signature) = request.message().signature() {
        // The pipeline only sees the decoded message while TSIG verifies the
        // wire bytes, so re-encode. This reproduces the sender's bytes for
        // standard encoders; anything else fails closed.
        let verified = match (
            control.tsig_key(&signature.name),
            wire::encode(request.message()),
        ) {
            (Some(key), Ok(bytes)) => tsig::verify_request(&bytes, &key).is_ok(),
            _ => false,
        };
        if !verified {
            warn!(
                %peer,
                qname = %request.question().name(),
                key = %signature.name,
                "NOTIFY with an invalid TSIG refused"
            );
            return finish(
                control,
                request,
                peer,
                transport,
                builder.rcode(ResponseCode::Refused).into_message(),
                QuerySource::Refused,
            );
        }
    }

    let qname = request.question().name().canonical();
    let Some(zone) = control.zones().find_zone(&qname) else {
        return finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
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
            transport,
            builder.rcode(ResponseCode::Refused).into_message(),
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
            transport,
            builder
                .authoritative(true)
                .rcode(ResponseCode::NoError)
                .into_message(),
            QuerySource::Authoritative,
        );
    }
    control.trigger_zone_refresh(&qname);
    finish(
        control,
        request,
        peer,
        transport,
        builder
            .authoritative(true)
            .rcode(ResponseCode::NoError)
            .into_message(),
        QuerySource::Authoritative,
    )
}

/// Handle an RFC 2136 UPDATE for a primary zone.
///
/// The zone section is the request's single question; the prerequisite and
/// update sections are the answer and authority sections. Rcodes follow
/// RFC 2136 §3:
///
/// - `FORMERR` (1): malformed zone, prerequisite or update section.
/// - `NXDOMAIN` (3) / `YXDOMAIN` (6) / `YXRRSET` (7) / `NXRRSET` (8):
///   prerequisite failures.
/// - `NOTAUTH` (9): the zone section does not name one of our zones (or is
///   not class IN), or a TSIG signature cannot be authenticated.
/// - `NOTZONE` (10): a prerequisite or update name is outside the zone.
/// - `REFUSED` (5): the zone is not a primary zone, or the peer is not
///   authorized.
/// - `SERVFAIL` (2): the resulting zone would be invalid or cannot be saved.
fn handle_update(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
    builder: ResponseBuilder,
) -> Message {
    let message = request.message();
    if message.queries.len() != 1 {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::FormErr,
            None,
        );
    }
    let Some(zone_query) = message.queries.first() else {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::FormErr,
            None,
        );
    };
    if zone_query.query_type() != RecordType::SOA {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::FormErr,
            None,
        );
    }
    if zone_query.query_class() != DNSClass::IN {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::NotAuth,
            None,
        );
    }
    let origin = zone_query.name().canonical();
    let Some(zone) = control.zones().find_zone(&origin) else {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::NotAuth,
            None,
        );
    };
    if !zone.kind().is_primary() {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::Refused,
            None,
        );
    }

    // Authorization comes before prerequisite evaluation so an unauthorized
    // peer cannot probe the zone contents through the rcode.
    let tsig_auth = if control.update_allowed(peer, &origin) {
        None
    } else if message.signature().is_some() {
        match authorize_update_tsig(control, &zone, message) {
            Ok(auth) => Some(auth),
            Err(rcode) => {
                return update_response(control, request, peer, transport, builder, rcode, None);
            }
        }
    } else {
        return update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::Refused,
            None,
        );
    };

    match control
        .zones()
        .apply_update(&origin, &message.answers, &message.authorities)
    {
        Ok(()) => update_response(
            control,
            request,
            peer,
            transport,
            builder,
            ResponseCode::NoError,
            tsig_auth,
        ),
        Err(error) => {
            warn!(
                zone = %origin,
                client = %peer,
                rcode = ?error.rcode,
                detail = %error.detail,
                "dynamic update failed"
            );
            update_response(
                control,
                request,
                peer,
                transport,
                builder,
                error.rcode,
                tsig_auth,
            )
        }
    }
}

/// Authenticate an UPDATE with TSIG: the signature must be valid and its key
/// must be listed in the zone's `update_tsig_keys` metadata.
fn authorize_update_tsig(
    control: &ServerControl,
    zone: &Zone,
    message: &Message,
) -> Result<(Arc<TsigKey>, Vec<u8>), ResponseCode> {
    let signature = message.signature().ok_or(ResponseCode::Refused)?;
    let key = control
        .tsig_key(&signature.name)
        .ok_or(ResponseCode::NotAuth)?;
    if !zone.allows_update_tsig_key(key.name()) {
        return Err(ResponseCode::NotAuth);
    }
    // The pipeline only sees the decoded message while TSIG verifies the wire
    // bytes, so re-encode. This reproduces the sender's bytes for standard
    // encoders; anything else fails closed.
    let bytes = wire::encode(message).map_err(|_| ResponseCode::NotAuth)?;
    let mac = tsig::verify_request(&bytes, &key).map_err(|error| {
        warn!(
            zone = %zone.name(),
            key = %key.name(),
            %error,
            "dynamic update TSIG verification failed"
        );
        ResponseCode::NotAuth
    })?;
    Ok((key, mac))
}

/// Build the UPDATE response (question echoed, opcode preserved) and record
/// it in the stats. A TSIG-authenticated request gets a signed response.
fn update_response(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
    builder: ResponseBuilder,
    rcode: ResponseCode,
    tsig_auth: Option<(Arc<TsigKey>, Vec<u8>)>,
) -> Message {
    let mut response = builder.rcode(rcode).authoritative(true).into_message();
    if let Some((key, mac)) = tsig_auth {
        // RFC 8945: the response is signed with the request's key, chained to
        // the request MAC.
        match tsig::sign_response(&mut response, &key, &mac, true) {
            Ok(bytes) => {
                if let Ok(signed) = wire::decode(&bytes) {
                    response = signed;
                }
            }
            Err(error) => warn!(%error, "cannot sign dynamic update response"),
        }
    }
    let source = match rcode {
        ResponseCode::NoError => QuerySource::Authoritative,
        ResponseCode::Refused => QuerySource::Refused,
        _ => QuerySource::Error,
    };
    finish(control, request, peer, transport, response, source)
}

/// Resolve through the configured upstream (forwarder first, then recursor),
/// sanitize the response and cache it under `key` (which carries the derived
/// EDNS Client Subnet, so the upstream query and the cache entry agree).
///
/// Shared by the client path and background refreshes; deliberately does not
/// touch built-ins, block lists, recursion policy or client statistics.
async fn fetch_upstream(
    cache: &DnsCache,
    forwarder: &Forwarder,
    recursor: Option<&Recursor>,
    request: &RequestView<'_>,
    key: &CacheKey,
) -> crate::Result<(Message, QuerySource, SecurityStatus)> {
    let qname = request.question().name().canonical();
    if forwarder.is_configured() {
        let mut upstream = forwarder
            .resolve_with_ecs(request.message(), key.ecs)
            .await?;
        crate::util::sanitize_forwarded_response(&qname, &mut upstream);
        // Forwarded answers are not validated in v1 (documented): Insecure.
        cache
            .insert(key.clone(), &upstream, SecurityStatus::Insecure)
            .await;
        return Ok((upstream, QuerySource::Forwarder, SecurityStatus::Insecure));
    }
    if let Some(recursor) = recursor {
        let (upstream, security) = recursor
            .resolve_validated_with_ecs(request.message(), key.ecs)
            .await?;
        cache.insert(key.clone(), &upstream, security).await;
        return Ok((upstream, QuerySource::Recursor, security));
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
    let reset_secs = control.runtime().cache().serve_stale_reset_ttl_secs;
    tokio::spawn(async move {
        // Held until the refresh finishes so waiters are woken afterwards.
        let _guard = guard;
        let Ok(request) = RequestView::new(&query) else {
            return;
        };
        match fetch_upstream(&cache, &forwarder, recursor.as_deref(), &request, &key).await {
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
    let runtime = control.runtime();
    let config = runtime.cache();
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
            stale.security,
        );
    }
    spawn_refresh(
        control,
        request.message().clone(),
        key.clone(),
        RefreshReason::Stale,
    );
    let max_wait = Duration::from_millis(control.runtime().cache().serve_stale_max_wait_ms);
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
            hit.security,
        );
    }

    control.stats().record_stale_served();
    let answer_ttl = control.runtime().cache().serve_stale_answer_ttl_secs;
    let security = stale.security;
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
        security,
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
    security: SecurityStatus,
) -> Message {
    // Assert AD only for fully validated data, never for CD=1 clients, and
    // only when the client signalled it understands the bit (DO or AD in the
    // query, RFC 6840 §5.7).
    let authentic = security.is_secure()
        && !request.checking_disabled()
        && (request.dnssec_ok() || request.message().metadata.authentic_data);
    let mut builder = builder.rcode(rcode).authentic_data(authentic);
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
    builder.into_message()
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
    transport: Transport,
    builder: ResponseBuilder,
) -> BuiltinOutcome {
    let original = request.question().name();
    let qname = original.canonical();
    let qtype = request.question().query_type();

    // A name is below a single-label zone exactly when its last label is that
    // zone's label, compared case-insensitively without building a `Name` per
    // query (the previous code parsed four constant names on every query).
    let Some(last) = original.iter().next_back() else {
        return BuiltinOutcome::NotHandled(builder);
    };
    if last.eq_ignore_ascii_case(b"localhost") {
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
            transport,
            builder.into_message(),
            QuerySource::Authoritative,
        ));
    }

    let special = [b"invalid".as_slice(), b"onion", b"local"];
    if special.iter().any(|zone| last.eq_ignore_ascii_case(zone)) {
        return BuiltinOutcome::Answered(finish(
            control,
            request,
            peer,
            transport,
            builder.rcode(ResponseCode::NXDomain).into_message(),
            QuerySource::Authoritative,
        ));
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
    let runtime = control.runtime();
    let config = runtime.blocklist();
    match config.mode {
        BlockingMode::NxDomain => builder.rcode(ResponseCode::NXDomain).into_message(),
        BlockingMode::Refused => builder.rcode(ResponseCode::Refused).into_message(),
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
            builder.into_message()
        }
    }
}

fn finish(
    control: &ServerControl,
    request: &RequestView<'_>,
    peer: IpAddr,
    transport: Transport,
    message: Message,
    source: QuerySource,
) -> Message {
    control.stats().record_response(
        source,
        message.metadata.response_code,
        request.question().query_type(),
        peer,
        request.question().name(),
        transport,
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

// ---- App hook drivers -----------------------------------------------------
//
// The registry is always iterated in preference order over one snapshot per
// query, so an app reload never changes the app set in the middle of a
// query. Every trait call goes through the panic-isolating wrappers in
// `crate::apps`.

/// Reply produced by an APP record handler (or by its absence).
#[derive(Debug, Default)]
struct AppRecordReply {
    rcode: ResponseCode,
    authoritative: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
}

fn build_app_message(builder: ResponseBuilder, reply: AppRecordReply) -> Message {
    let mut builder = builder
        .rcode(reply.rcode)
        .authoritative(reply.authoritative);
    for record in reply.answers {
        builder.add_answer(record);
    }
    for record in reply.authorities {
        builder.add_authority(record);
    }
    for record in reply.additionals {
        builder.add_additional(record);
    }
    builder.into_message()
}

/// Dispatch one APP record to its `(app name, class path)` handler.
///
/// Returns `None` only for a forwarder zone whose handler produced nothing:
/// the caller then continues with the FWD upstreams. A missing handler is a
/// SERVFAIL with the zone SOA. An explicit empty NOERROR answer is terminal:
/// NODATA with the SOA in an authoritative zone (upstream apps such as
/// Auto PTR rely on this for non-PTR queries below the owner), or the
/// handler's own empty answer in a forwarder zone (NoDataApp). An abstention
/// (`None`) is NODATA when the question equals the APP owner (or the owner
/// is a wildcard) and NXDOMAIN otherwise, again with the SOA, and falls
/// through to the FWD upstreams in a forwarder zone.
fn app_record_reply(
    control: &ServerControl,
    info: &RequestInfo,
    hit: &AppRecordHit,
    soa: Option<&Record>,
    forwarder: bool,
) -> Option<AppRecordReply> {
    let negative = |rcode: ResponseCode| AppRecordReply {
        rcode,
        authoritative: true,
        authorities: soa.cloned().into_iter().collect(),
        ..AppRecordReply::default()
    };
    let Some(handler) = control
        .apps()
        .app_handler(hit.record.app_name(), hit.record.class_path())
    else {
        warn!(
            app = hit.record.app_name(),
            class_path = hit.record.class_path(),
            owner = %hit.owner,
            "APP record references a DNS app handler that is not loaded"
        );
        return Some(negative(ResponseCode::ServFail));
    };
    let context = AppRecordContext {
        zone: &hit.zone,
        owner: &hit.owner,
        ttl: hit.ttl,
        data: &hit.record,
    };
    match call_app_record(handler.as_ref(), info, &context) {
        Some(response)
            if !response.answers.is_empty() || response.rcode != ResponseCode::NoError =>
        {
            Some(AppRecordReply {
                rcode: response.rcode,
                authoritative: response.authoritative,
                answers: response.answers,
                authorities: response.authorities,
                additionals: response.additionals,
            })
        }
        Some(response) => {
            // Explicit empty NOERROR answer: the handler deliberately claimed
            // the name (unlike an abstention). In an authoritative zone that
            // is NODATA with the SOA, even below the APP owner; in a
            // forwarder zone it is terminal too — upstream conditional
            // forwarders rely on it to suppress forwarding (NoDataApp).
            if forwarder {
                Some(AppRecordReply {
                    rcode: response.rcode,
                    authoritative: response.authoritative,
                    answers: response.answers,
                    authorities: response.authorities,
                    additionals: response.additionals,
                })
            } else {
                Some(negative(ResponseCode::NoError))
            }
        }
        _ => {
            if forwarder {
                return None;
            }
            let qname = info.name.canonical();
            let rcode = if qname == hit.owner.canonical() || hit.is_wildcard() {
                ResponseCode::NoError
            } else {
                ResponseCode::NXDomain
            };
            Some(negative(rcode))
        }
    }
}

fn apps_controller(control: &ServerControl, info: &RequestInfo) -> ControllerAction {
    let apps = control.apps().snapshot();
    for app in apps.apps() {
        let action = call_controller(app.as_ref(), info);
        if action != ControllerAction::Allow {
            return action;
        }
    }
    ControllerAction::Allow
}

/// Any explicit block wins; otherwise an explicit allow bypasses the block
/// list; otherwise every app abstained.
fn apps_blocking(control: &ServerControl, info: &RequestInfo) -> Option<bool> {
    // Called for every query: do not snapshot the registry when no app is
    // loaded (the common case).
    if control.apps().is_empty() {
        return None;
    }
    let apps = control.apps().snapshot();
    let mut allow = false;
    for app in apps.apps() {
        match call_blocking(app.as_ref(), info) {
            Some(false) => return Some(false),
            Some(true) => allow = true,
            None => {}
        }
    }
    allow.then_some(true)
}

fn apps_authoritative(control: &ServerControl, info: &RequestInfo) -> Option<AppResponse> {
    let apps = control.apps().snapshot();
    apps.apps()
        .iter()
        .find_map(|app| call_authoritative(app.as_ref(), info))
}

fn apps_post_process(
    control: &ServerControl,
    info: &RequestInfo,
    response: &mut AppResponse,
) -> PostAction {
    let apps = control.apps().snapshot();
    for app in apps.apps() {
        if call_post_process(app.as_ref(), info, response) == PostAction::Drop {
            return PostAction::Drop;
        }
    }
    PostAction::Continue
}

fn apps_log_query(control: &ServerControl, info: &RequestInfo, response: &AppResponse) {
    let apps = control.apps().snapshot();
    for app in apps.apps() {
        call_log_query(app.as_ref(), info, response);
    }
}

/// Run the post-resolution hooks over a completed response.
///
/// Apps may modify the modelled response fields; the changes are written back
/// onto the message. Returns `None` when an app asked for the response to be
/// dropped. Query-logger apps are notified with the final response - even one
/// a later hook drops, but never for queries the controller hook dropped,
/// which produce no response at all. Statistics were already recorded by
/// [`finish`], so a post-process rcode change is not re-counted.
fn app_post(control: &ServerControl, info: &RequestInfo, message: Message) -> Option<Message> {
    if control.apps().is_empty() {
        return Some(message);
    }
    let mut response = AppResponse::from_message(&message);
    let drop = apps_post_process(control, info, &mut response) == PostAction::Drop;
    apps_log_query(control, info, &response);
    if drop {
        return None;
    }
    let mut message = message;
    response.apply_to(&mut message);
    Some(message)
}
