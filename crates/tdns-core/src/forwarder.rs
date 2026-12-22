//! Upstream forwarder with UDP/TCP fallback and response validation.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tdns_proto::dns::{Edns, Message, ResponseCode};
use tracing::debug;

use crate::{
    config::{ForwarderProtocol, RecursionConfig},
    error::{Error, Result},
};

/// Forwards validated client queries to configured recursive resolvers.
#[derive(Debug, Clone)]
pub struct Forwarder {
    upstreams: Arc<[SocketAddr]>,
    protocol: ForwarderProtocol,
    timeout: Duration,
    retries: u8,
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
        if self.upstreams.is_empty() {
            return Err(Error::Upstream("no forwarders configured".into()));
        }

        let mut use_edns = true;
        let mut last_error = None;
        let mut attempt = 0u8;
        loop {
            let query = build_query(request, use_edns);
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
        match self.protocol {
            ForwarderProtocol::Udp => {
                crate::client::exchange_udp(query, upstream, self.timeout).await
            }
            ForwarderProtocol::Tcp => {
                crate::client::exchange_tcp(query, upstream, self.timeout).await
            }
        }
    }
}

/// Copy the question and relevant flags into a fresh upstream query with a
/// random ID.
fn build_query(request: &Message, use_edns: bool) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.metadata.checking_disabled = request.metadata.checking_disabled;
    for question in &request.queries {
        query.add_query(question.clone());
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
        query.set_edns(edns);
    }
    query
}

fn is_retryable(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::NotImp
    )
}

#[cfg(test)]
mod tests {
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
