//! Upstream forwarder with UDP/TCP fallback and response validation.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use tdns_proto::dns::{Edns, Message, ResponseCode};
use tracing::debug;

use crate::{
    config::{ForwarderProtocol, RecursionConfig},
    error::{Error, Result},
    recursor::randomize_case,
};

/// Forwards validated client queries to configured recursive resolvers.
#[derive(Debug, Clone)]
pub struct Forwarder {
    upstreams: Arc<[SocketAddr]>,
    protocol: ForwarderProtocol,
    timeout: Duration,
    retries: u8,
    /// Randomise question-name case upstream (0x20 encoding).
    randomize_name: bool,
}

impl Forwarder {
    pub fn new(config: &RecursionConfig) -> Result<Self> {
        let mut upstreams = config.forwarders.clone();
        upstreams.sort_unstable();
        upstreams.dedup();
        if config.prefer_ipv6 {
            upstreams.sort_by_key(|address| !address.is_ipv6());
        }
        if !upstreams.is_empty() && config.timeout_ms == 0 {
            return Err(Error::Config(
                "recursion.timeout_ms must be greater than zero".into(),
            ));
        }
        Ok(Self {
            upstreams: upstreams.into(),
            protocol: config.forwarder_protocol,
            timeout: Duration::from_millis(config.timeout_ms.max(1)),
            retries: config.retries,
            randomize_name: config.randomize_name,
        })
    }

    pub fn is_configured(&self) -> bool {
        !self.upstreams.is_empty()
    }

    pub fn upstreams(&self) -> &[SocketAddr] {
        &self.upstreams
    }

    /// Resolve `request` using the configured upstreams.
    pub async fn resolve(&self, request: &Message) -> Result<Message> {
        self.resolve_with_ecs(request, None).await
    }

    /// Like [`resolve`](Self::resolve), attaching EDNS Client Subnet
    /// (RFC 7871) to the upstream query when `ecs` is `Some`.
    pub async fn resolve_with_ecs(
        &self,
        request: &Message,
        ecs: Option<ClientSubnet>,
    ) -> Result<Message> {
        if self.upstreams.is_empty() {
            return Err(Error::Upstream("no forwarders configured".into()));
        }

        let mut use_edns = true;
        let mut last_error = None;
        let mut attempt = 0u8;
        loop {
            let query = build_query(request, use_edns, ecs, self.randomize_name);
            let mut edns_fallback = false;
            for upstream in self.upstreams.iter().copied() {
                match self.query_one(&query, upstream).await {
                    Ok(response) => {
                        if use_edns
                            && matches!(
                                response.metadata.response_code,
                                ResponseCode::FormErr | ResponseCode::BADVERS
                            )
                        {
                            // The upstream may not understand EDNS; retry the
                            // whole round without it. This does not consume a
                            // retry.
                            edns_fallback = true;
                            break;
                        }
                        if is_retryable(&response) {
                            continue;
                        }
                        return Ok(response);
                    }
                    Err(error) => {
                        debug!(%upstream, %error, "forwarder attempt failed");
                        last_error = Some(error);
                    }
                }
            }
            if edns_fallback {
                use_edns = false;
                continue;
            }
            if attempt >= self.retries {
                break;
            }
            attempt += 1;
        }

        Err(last_error.unwrap_or_else(|| Error::Upstream("all forwarders failed".into())))
    }

    async fn query_one(&self, query: &Message, upstream: SocketAddr) -> Result<Message> {
        match (self.protocol, self.randomize_name) {
            (ForwarderProtocol::Udp, false) => {
                crate::client::exchange_udp(query, upstream, self.timeout).await
            }
            (ForwarderProtocol::Udp, true) => {
                crate::client::exchange_udp_strict_case(query, upstream, self.timeout).await
            }
            (ForwarderProtocol::Tcp, false) => {
                crate::client::exchange_tcp(query, upstream, self.timeout).await
            }
            (ForwarderProtocol::Tcp, true) => {
                crate::client::exchange_tcp_strict_case(query, upstream, self.timeout).await
            }
        }
    }
}

/// Copy the question and relevant flags into a fresh upstream query with a
/// random ID, optionally with EDNS Client Subnet and 0x20 name randomisation.
fn build_query(
    request: &Message,
    use_edns: bool,
    ecs: Option<ClientSubnet>,
    randomize: bool,
) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.metadata.checking_disabled = request.metadata.checking_disabled;
    for question in &request.queries {
        let mut question = question.clone();
        if randomize {
            question.set_name(randomize_case(question.name()));
        }
        query.add_query(question);
    }
    if use_edns {
        let mut edns = Edns::new();
        let requested = request
            .edns
            .as_ref()
            .map(Edns::max_payload)
            .unwrap_or(1232)
            .clamp(512, 4096);
        edns.set_max_payload(requested);
        edns.set_dnssec_ok(
            request
                .edns
                .as_ref()
                .map(|edns| edns.flags().dnssec_ok)
                .unwrap_or(false),
        );
        if let Some(subnet) = ecs {
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
        }
        query.set_edns(edns);
    }
    query
}

/// Derive the EDNS Client Subnet (RFC 7871) to send upstream for `peer`.
///
/// Returns `None` when ECS is disabled. Otherwise the address is, in order of
/// precedence: the configured override for the peer's family, the client's
/// own ECS option (when it carries a prefix and a routable address, capped to
/// the configured prefix), or the peer address itself. The address is always
/// masked to the source prefix and the scope is 0 (we are not a subnet-aware
/// authority).
pub(crate) fn derive_ecs(
    cfg: &RecursionConfig,
    peer: IpAddr,
    client_ecs: Option<ClientSubnet>,
) -> Option<ClientSubnet> {
    if !cfg.ecs_enabled {
        return None;
    }
    let prefix_for = |addr: IpAddr| match addr {
        IpAddr::V4(_) => cfg.ecs_ipv4_prefix.min(32),
        IpAddr::V6(_) => cfg.ecs_ipv6_prefix.min(128),
    };
    let override_for_peer = match peer {
        IpAddr::V4(_) => cfg.ecs_ipv4_override.map(IpAddr::V4),
        IpAddr::V6(_) => cfg.ecs_ipv6_override.map(IpAddr::V6),
    };
    if let Some(address) = override_for_peer {
        let prefix = prefix_for(address);
        return Some(ClientSubnet::new(mask_address(address, prefix), prefix, 0));
    }
    if let Some(client) = client_ecs {
        let address = client.addr();
        let source = client.source_prefix();
        if source > 0 && !is_non_public(address) {
            let prefix = source.min(prefix_for(address));
            return Some(ClientSubnet::new(mask_address(address, prefix), prefix, 0));
        }
    }
    // Synthesised from the peer: even a private peer is kept, since operators
    // enabling ECS want upstreams to see their LAN's subnet.
    let prefix = prefix_for(peer);
    Some(ClientSubnet::new(mask_address(peer, prefix), prefix, 0))
}

/// Zero every host bit beyond `prefix`.
fn mask_address(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let prefix = prefix.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            let prefix = prefix.min(128);
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
        }
    }
}

/// Addresses that must never be forwarded as ECS: private, loopback,
/// link-local and unspecified.
fn is_non_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address.is_loopback()
                || address.is_unspecified()
                // fc00::/7 unique local and fe80::/10 link-local.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

fn is_retryable(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp
    )
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::opt::EdnsCode;
    use tdns_proto::{
        dns::{Name, Query, RecordType},
        record, wire,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        task::JoinHandle,
    };

    use crate::client::validate_response;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn client_query() -> Message {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name("example.com."), RecordType::A));
        message
    }

    fn config(upstreams: Vec<SocketAddr>, timeout_ms: u64) -> RecursionConfig {
        RecursionConfig {
            forwarders: upstreams,
            timeout_ms,
            retries: 0,
            ..RecursionConfig::default()
        }
    }

    fn answer_for(query: &Message) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        for question in &query.queries {
            response.add_query(question.clone());
        }
        response.metadata.recursion_available = true;
        let owner = query
            .queries
            .first()
            .map(|question| question.name().clone())
            .unwrap_or_else(|| name("example.com."));
        response.add_answer(record::a(owner, 60, "192.0.2.10".parse().unwrap()));
        response
    }

    async fn spawn_udp(
        handler: impl Fn(&Message) -> Option<Message> + Send + 'static,
    ) -> (SocketAddr, JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((received, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = wire::decode(&buffer[..received]) else {
                    continue;
                };
                if let Some(response) = handler(&query) {
                    let _ = socket
                        .send_to(&wire::encode(&response).unwrap(), peer)
                        .await;
                }
            }
        });
        (address, task)
    }

    #[tokio::test]
    async fn resolves_via_udp() {
        let (upstream, task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn ignores_mismatched_id_then_accepts_valid_response() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (received, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut wrong = answer_for(&query);
            wrong.metadata.id = wrong.metadata.id.wrapping_add(1);
            let _ = socket.send_to(&wire::encode(&wrong).unwrap(), peer).await;
            let _ = socket
                .send_to(&wire::encode(&answer_for(&query)).unwrap(), peer)
                .await;
        });
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn falls_back_to_tcp_on_truncation() {
        // UDP returns TC, TCP returns the full answer on the same port.
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(address).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (received, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = answer_for(&query);
            response.metadata.truncation = true;
            response.answers.clear();
            let _ = udp.send_to(&wire::encode(&response).unwrap(), peer).await;
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer).unwrap();
            let response = answer_for(&query);
            let framed = wire::tcp_frame(&wire::encode(&response).unwrap()).unwrap();
            stream.write_all(&framed).await.unwrap();
        });

        let forwarder = Forwarder::new(&config(vec![address], 5000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        udp_task.abort();
        tcp_task.abort();
    }

    #[tokio::test]
    async fn retries_without_edns_on_formerr() {
        let (upstream, task) = spawn_udp(|query| {
            if query.edns.is_some() {
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                for question in &query.queries {
                    response.add_query(question.clone());
                }
                response.metadata.response_code = ResponseCode::FormErr;
                Some(response)
            } else {
                Some(answer_for(query))
            }
        })
        .await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn fails_over_to_second_upstream() {
        let (bad, bad_task) = spawn_udp(|query| {
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.response_code = ResponseCode::ServFail;
            Some(response)
        })
        .await;
        let (good, good_task) = spawn_udp(|query| Some(answer_for(query))).await;
        let forwarder = Forwarder::new(&config(vec![bad, good], 2000)).unwrap();
        let response = forwarder.resolve(&client_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        bad_task.abort();
        good_task.abort();
    }

    #[tokio::test]
    async fn times_out_when_upstream_is_silent() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let forwarder = Forwarder::new(&config(vec![address], 50)).unwrap();
        let error = forwarder.resolve(&client_query()).await.unwrap_err();
        assert!(matches!(error, Error::Upstream(_)));
    }

    #[tokio::test]
    async fn errors_without_upstreams() {
        let forwarder = Forwarder::new(&config(Vec::new(), 500)).unwrap();
        assert!(!forwarder.is_configured());
        assert!(forwarder.resolve(&client_query()).await.is_err());
    }

    fn ecs_config() -> RecursionConfig {
        RecursionConfig {
            ecs_enabled: true,
            ..RecursionConfig::default()
        }
    }

    #[test]
    fn derive_ecs_matrix() {
        let peer: IpAddr = "192.0.2.123".parse().unwrap();
        assert_eq!(
            derive_ecs(&RecursionConfig::default(), peer, None),
            None,
            "disabled by default"
        );

        // Synthesised from the peer and masked.
        let cfg = ecs_config();
        let subnet = derive_ecs(&cfg, peer, None).expect("synthesised");
        assert_eq!(subnet.addr(), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);

        // The override wins over the client's option.
        let cfg = RecursionConfig {
            ecs_ipv4_override: Some("203.0.113.7".parse().unwrap()),
            ..ecs_config()
        };
        let client = ClientSubnet::new("198.51.100.77".parse().unwrap(), 32, 0);
        let subnet = derive_ecs(&cfg, peer, Some(client)).expect("override");
        assert_eq!(subnet.addr(), "203.0.113.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);

        // The client's prefix is capped to the configured one...
        let cfg = ecs_config();
        let subnet = derive_ecs(&cfg, peer, Some(client)).expect("client");
        assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);

        // ...while a shorter prefix is kept and masked.
        let short = ClientSubnet::new("198.51.100.77".parse().unwrap(), 20, 0);
        let subnet = derive_ecs(&cfg, peer, Some(short)).expect("client");
        assert_eq!(subnet.addr(), "198.51.96.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 20);

        // A zero prefix and non-public client addresses are ignored.
        let zero = ClientSubnet::new("198.51.100.77".parse().unwrap(), 0, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(zero)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        let private = ClientSubnet::new("10.1.2.3".parse().unwrap(), 16, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(private)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        let loopback = ClientSubnet::new("127.0.0.1".parse().unwrap(), 8, 0);
        assert_eq!(
            derive_ecs(&cfg, peer, Some(loopback)).unwrap().addr(),
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );

        // A private peer is still synthesised: that is the point of ECS.
        let lan: IpAddr = "10.0.1.42".parse().unwrap();
        let subnet = derive_ecs(&cfg, lan, None).unwrap();
        assert_eq!(subnet.addr(), "10.0.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 24);

        // IPv6 has its own prefix and override.
        let v6peer: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let subnet = derive_ecs(&cfg, v6peer, None).unwrap();
        assert_eq!(
            subnet.addr(),
            "2001:db8:abcd:1200::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(subnet.source_prefix(), 56);
        let cfg = RecursionConfig {
            ecs_ipv6_override: Some("2001:db8:ffff::7".parse().unwrap()),
            ..ecs_config()
        };
        let subnet = derive_ecs(&cfg, v6peer, None).unwrap();
        assert_eq!(subnet.addr(), "2001:db8:ffff::".parse::<IpAddr>().unwrap());
        assert_eq!(subnet.source_prefix(), 56);
    }

    #[tokio::test]
    async fn forwards_ecs_option_upstream() {
        let captured: Arc<std::sync::Mutex<Option<ClientSubnet>>> = Arc::default();
        let seen = Arc::clone(&captured);
        let (upstream, task) = spawn_udp(move |query| {
            let subnet = query
                .edns
                .as_ref()
                .and_then(|edns| match edns.option(EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                });
            *seen.lock().unwrap() = subnet;
            Some(answer_for(query))
        })
        .await;
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        let ecs = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
        forwarder
            .resolve_with_ecs(&client_query(), Some(ecs))
            .await
            .unwrap();
        let seen = captured.lock().unwrap().expect("upstream saw ECS");
        assert_eq!(seen.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
        assert_eq!(seen.source_prefix(), 24);
        assert_eq!(seen.scope_prefix(), 0);
        task.abort();
    }

    /// Change the case of the first ASCII letter, guaranteeing a mismatch
    /// with the (randomised or not) query name.
    fn flip_first_letter(name: &Name) -> Name {
        let mut labels: Vec<Vec<u8>> = name.iter().map(|label| label.to_vec()).collect();
        'outer: for label in &mut labels {
            for byte in label.iter_mut() {
                if byte.is_ascii_alphabetic() {
                    *byte = if byte.is_ascii_uppercase() {
                        byte.to_ascii_lowercase()
                    } else {
                        byte.to_ascii_uppercase()
                    };
                    break 'outer;
                }
            }
        }
        Name::from_labels(labels).unwrap()
    }

    #[tokio::test]
    async fn strict_case_validation_rejects_a_case_changing_echo() {
        let (upstream, task) = spawn_udp(|query| {
            let mut response = answer_for(query);
            for question in &mut response.queries {
                let flipped = flip_first_letter(question.name());
                question.set_name(flipped);
            }
            Some(response)
        })
        .await;

        // Lenient (default): the case change is tolerated.
        let forwarder = Forwarder::new(&config(vec![upstream], 2000)).unwrap();
        assert!(forwarder.resolve(&client_query()).await.is_ok());

        // 0x20: the echoed case must match exactly.
        let mut strict_config = config(vec![upstream], 100);
        strict_config.randomize_name = true;
        strict_config.retries = 0;
        let strict = Forwarder::new(&strict_config).unwrap();
        assert!(strict.resolve(&client_query()).await.is_err());
        task.abort();
    }

    #[test]
    fn rejects_mismatched_questions() {
        let query = client_query();
        let mut response = answer_for(&query);
        response.queries[0] = Query::query(name("other.example."), RecordType::A);
        assert!(!validate_response(&query, &response));
    }

    #[tokio::test]
    async fn prefers_ipv6_when_configured() {
        let config = RecursionConfig {
            forwarders: vec![
                "1.1.1.1:53".parse().unwrap(),
                "[2606:4700:4700::1111]:53".parse().unwrap(),
            ],
            prefer_ipv6: true,
            ..RecursionConfig::default()
        };
        let forwarder = Forwarder::new(&config).unwrap();
        assert!(forwarder.upstreams()[0].is_ipv6());
    }
}
