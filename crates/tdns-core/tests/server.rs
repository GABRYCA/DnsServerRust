//! End-to-end tests for the DNS transports and query pipeline.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RecordType},
};
use tdns_core::{
    auth::AuthService,
    config::{Config, QpmLimitConfig, RecursionMode},
    control::ServerControl,
    server::DnsServer,
};
use tdns_proto::{record as rr, wire};
use tokio::{
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

struct Running {
    control: Arc<ServerControl>,
    task: JoinHandle<tdns_core::Result<()>>,
    udp: SocketAddr,
    tcp: SocketAddr,
    dot: Vec<SocketAddr>,
    doq: Vec<SocketAddr>,
    _dir: tempfile::TempDir,
}

impl Running {
    async fn stop(self) {
        self.control.shutdown().cancel();
        let _ = timeout(Duration::from_secs(5), self.task).await;
    }
}

async fn start(mut config: Config) -> Running {
    let dir = tempfile::tempdir().unwrap();
    config.zones.dir = dir.path().join("zones");
    config.api.auth_file = dir.path().join("auth.json");
    config.server.listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.logging.console = false;
    // Keep a cluster test from reading or writing the state file of the
    // checkout it runs in.
    if config.cluster.enabled && config.cluster.state_file.is_none() {
        config.cluster.state_file = Some(dir.path().join("cluster-state.json"));
    }

    let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
    let server = DnsServer::bind(config, auth).await.unwrap();
    let udp = server.udp_addresses()[0];
    let tcp = server.tcp_addresses()[0];
    let dot = server.dot_addresses();
    let doq = server.doq_addresses();
    let control = Arc::clone(server.control());
    let task = tokio::spawn(server.run());
    Running {
        control,
        task,
        udp,
        tcp,
        dot,
        doq,
        _dir: dir,
    }
}

fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}

fn query(qname: &str, qtype: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name(qname), qtype));
    message
}

async fn udp_query_raw(address: SocketAddr, message: &Message) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(message).unwrap(), address)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("response timeout")
        .unwrap();
    buffer[..received].to_vec()
}

async fn udp_query(address: SocketAddr, message: &Message) -> Message {
    wire::decode(&udp_query_raw(address, message).await).unwrap()
}

async fn tcp_query(address: SocketAddr, message: &Message) -> Vec<Message> {
    use tokio::io::AsyncWriteExt;
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(&wire::tcp_frame(&wire::encode(message).unwrap()).unwrap())
        .await
        .unwrap();
    read_framed_responses(&mut stream).await
}

/// Read length-prefixed DNS responses until EOF, an error rcode or the end of
/// an AXFR (a second SOA matching the first).
async fn read_framed_responses<S>(stream: &mut S) -> Vec<Message>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut responses = Vec::new();
    loop {
        let mut length = [0u8; 2];
        match timeout(Duration::from_secs(5), stream.read_exact(&mut length)).await {
            Err(_) => break,
            Ok(Err(_)) => break,
            Ok(Ok(_)) => {}
        }
        let length = usize::from(u16::from_be_bytes(length));
        let mut payload = vec![0u8; length];
        timeout(Duration::from_secs(5), stream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        responses.push(wire::decode(&payload).unwrap());
        if responses.last().unwrap().metadata.response_code != ResponseCode::NoError {
            break;
        }
        // AXFR ends with a second SOA; the server closes the connection.
        if responses.len() > 1
            && responses.last().unwrap().answers.iter().any(|record| {
                record.record_type() == RecordType::SOA
                    && responses.first().unwrap().answers.iter().any(|first| {
                        first.record_type() == RecordType::SOA && first.data == record.data
                    })
            })
        {
            break;
        }
    }
    responses
}

#[tokio::test]
async fn truncates_to_the_client_payload_size() {
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    for index in 0..8 {
        running
            .control
            .zones()
            .add_record(
                &origin,
                rr::txt(
                    name("big.example.com."),
                    60,
                    format!("record-{index}-{}", "x".repeat(120)),
                ),
            )
            .unwrap();
    }

    // A classic 512-byte client must never receive more than 512 bytes.
    let raw = udp_query_raw(running.udp, &query("big.example.com.", RecordType::TXT)).await;
    assert!(raw.len() <= 512, "got {} bytes", raw.len());
    assert!(wire::decode(&raw).unwrap().metadata.truncation);

    // An EDNS client advertising 600 bytes gets at most 600.
    let mut message = query("big.example.com.", RecordType::TXT);
    let mut edns = tdns_proto::dns::Edns::new();
    edns.set_max_payload(600);
    message.set_edns(edns);
    let raw = udp_query_raw(running.udp, &message).await;
    assert!(raw.len() <= 600, "got {} bytes", raw.len());
    running.stop().await;
}

#[tokio::test]
async fn answers_authoritative_zone_queries_over_udp_and_tcp() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running
        .control
        .zones()
        .add_record(
            &name("example.com."),
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();

    let response = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);

    let responses = tcp_query(running.tcp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(responses[0].answers.len(), 1);
    running.stop().await;
}

#[tokio::test]
async fn returns_nxdomain_with_soa_for_missing_names() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    let response = udp_query(running.udp, &query("missing.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    running.stop().await;
}

#[tokio::test]
async fn forwards_and_caches_upstream_answers() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let (received, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            seen_task.fetch_add(1, Ordering::SeqCst);
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.recursion_available = true;
            response.add_answer(rr::a(
                name("example.net."),
                60,
                "192.0.2.99".parse().unwrap(),
            ));
            upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await
                .unwrap();
        }
    });

    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Allow;
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;

    let first = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(first.answers.len(), 1);
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    let second = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(second.answers.len(), 1);
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "second query must hit cache"
    );
    running.stop().await;
}

#[tokio::test]
async fn forwards_ecs_for_the_client_subnet() {
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Option<ClientSubnet>>::new()));
    let captured_task = Arc::clone(&captured);
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let (received, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = wire::decode(&buffer[..received]).unwrap();
            let subnet = query
                .edns
                .as_ref()
                .and_then(|edns| match edns.option(EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                });
            captured_task.lock().unwrap().push(subnet);
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.recursion_available = true;
            response.add_answer(rr::a(
                name("example.net."),
                60,
                "192.0.2.99".parse().unwrap(),
            ));
            upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await
                .unwrap();
        }
    });

    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Allow;
    config.recursion.forwarders = vec![upstream_address];
    config.recursion.ecs_enabled = true;
    let running = start(config).await;

    // A client that sends its own ECS: capped to /24 upstream, echoed back
    // with its own source prefix and scope 0.
    let mut message = query("example.net.", RecordType::A);
    let mut edns = tdns_proto::dns::Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.77".parse().unwrap(),
            32,
            0,
        )));
    message.set_edns(edns);
    let response = udp_query(running.udp, &message).await;
    assert_eq!(response.answers.len(), 1);
    match response
        .edns
        .as_ref()
        .and_then(|edns| edns.option(EdnsCode::Subnet))
    {
        Some(EdnsOption::Subnet(subnet)) => {
            assert_eq!(subnet.source_prefix(), 32);
            assert_eq!(subnet.scope_prefix(), 0);
            assert_eq!(
                subnet.addr(),
                "198.51.100.77".parse::<std::net::IpAddr>().unwrap()
            );
        }
        other => panic!("expected an ECS echo, got {other:?}"),
    }

    // Without a client ECS the peer address is synthesised: the test client
    // is 127.0.0.1, so the upstream sees 127.0.0.0/24.
    let plain = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(plain.answers.len(), 1);
    assert!(
        plain
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Subnet))
            .is_none(),
        "nothing to echo when the client sent no ECS"
    );

    {
        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let subnet = seen[0].expect("upstream saw the capped client ECS");
        assert_eq!(
            subnet.addr(),
            "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);
        let subnet = seen[1].expect("upstream saw the synthesised peer ECS");
        assert_eq!(
            subnet.addr(),
            "127.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(subnet.source_prefix(), 24);
    }
    running.stop().await;
}

#[tokio::test]
async fn refuses_recursion_when_policy_denies() {
    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Deny;
    let running = start(config).await;
    let response = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    running.stop().await;
}

#[tokio::test]
async fn blocks_names_from_configured_lists() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("block.txt");
    std::fs::write(&list, "0.0.0.0 ads.example\n").unwrap();

    let mut config = Config::default();
    config.blocklist.enabled = true;
    config.blocklist.files = vec![list];
    let running = start(config).await;
    let response = udp_query(running.udp, &query("ads.example.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    running.stop().await;
}

#[tokio::test]
async fn serves_axfr_only_to_allowed_clients() {
    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let running = start(config).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running
        .control
        .zones()
        .add_record(
            &name("example.com."),
            rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
        )
        .unwrap();

    let responses = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    let records: Vec<_> = responses
        .iter()
        .flat_map(|message| &message.answers)
        .collect();
    assert!(records.len() >= 4);
    assert_eq!(records.first().unwrap().record_type(), RecordType::SOA);
    assert_eq!(records.last().unwrap().record_type(), RecordType::SOA);
    running.stop().await;
}

#[tokio::test]
async fn rejects_axfr_when_acl_is_empty() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    let responses = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    assert_eq!(responses[0].metadata.response_code, ResponseCode::Refused);
    running.stop().await;
}

#[tokio::test]
async fn rate_limits_udp_with_tc_then_drop_and_refuses_tcp() {
    let mut config = Config::default();
    config.server.qpm_limits = vec![QpmLimitConfig {
        network: "127.0.0.0/8".into(),
        udp_per_min: 1,
        tcp_per_min: 1,
    }];
    config.server.qpm_sample_minutes = 1;
    let running = start(config).await;

    // First excess UDP query slips a truncated (empty) answer.
    let response = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert!(response.metadata.truncation);
    assert!(response.answers.is_empty());

    // The next one is dropped (slip and drop alternate).
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(
            &wire::encode(&query("example.net.", RecordType::A)).unwrap(),
            running.udp,
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 512];
    assert!(
        timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "dropped query must not be answered"
    );

    // Excess TCP queries are refused without a response in v1.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(running.tcp).await.unwrap();
    let framed =
        wire::tcp_frame(&wire::encode(&query("example.net.", RecordType::A)).unwrap()).unwrap();
    stream.write_all(&framed).await.unwrap();
    let mut length = [0u8; 2];
    assert!(
        timeout(Duration::from_millis(300), stream.read_exact(&mut length))
            .await
            .is_err(),
        "refused TCP query must not be answered"
    );

    running.stop().await;
}

#[tokio::test]
async fn prefetches_entries_close_to_expiry() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                return;
            };
            seen_task.fetch_add(1, Ordering::SeqCst);
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.recursion_available = true;
            response.add_answer(rr::a(
                name("example.net."),
                10,
                "192.0.2.99".parse().unwrap(),
            ));
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Allow;
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;

    let first = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(first.answers.len(), 1);
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // One second later the remaining TTL (9s) is inside the prefetch
    // trigger, so a cache hit refreshes in the background.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(second.answers.len(), 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while seen.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "background prefetch must query the upstream once"
    );
    running.stop().await;
}

#[tokio::test]
async fn serves_stale_answers_when_upstream_fails() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                return;
            };
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.recursion_available = true;
            response.add_answer(rr::a(
                name("example.net."),
                1,
                "192.0.2.99".parse().unwrap(),
            ));
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Allow;
    config.recursion.forwarders = vec![upstream_address];
    config.recursion.timeout_ms = 100;
    config.recursion.retries = 0;
    config.cache.serve_stale_max_wait_ms = 200;
    let running = start(config).await;

    let first = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(first.answers.len(), 1);

    // The upstream disappears and the one-second TTL runs out.
    upstream_task.abort();
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let stale = udp_query(running.udp, &query("example.net.", RecordType::A)).await;
    assert_eq!(stale.answers.len(), 1);
    assert_eq!(stale.answers[0].ttl, 30, "stale answers get the reset TTL");
    running.stop().await;
}

#[tokio::test]
async fn ignores_response_packets() {
    let running = start(Config::default()).await;
    let mut response = query("example.com.", RecordType::A);
    response.metadata.message_type = MessageType::Response;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(&response).unwrap(), running.udp)
        .await
        .unwrap();
    let mut buffer = [0u8; 512];
    assert!(
        timeout(Duration::from_millis(200), socket.recv_from(&mut buffer))
            .await
            .is_err()
    );
    running.stop().await;
}

/// Self-signed certificate for `localhost`, written as PEM files.
fn test_certificate(dir: &Path) -> (PathBuf, PathBuf, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let certificate = dir.join("cert.pem");
    let private_key = dir.join("key.pem");
    std::fs::write(&certificate, &certificate_pem).unwrap();
    std::fs::write(&private_key, key_pem).unwrap();
    (certificate, private_key, certificate_pem)
}

/// rustls client configuration trusting exactly the test certificate.
fn client_tls_config(certificate_pem: &str, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let certificate =
        rustls::pki_types::CertificateDer::from_pem_slice(certificate_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

async fn dot_connect(
    address: SocketAddr,
    certificate_pem: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let connector = tokio_rustls::TlsConnector::from(client_tls_config(certificate_pem, &[]));
    let stream = TcpStream::connect(address).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost".to_owned()).unwrap();
    timeout(
        Duration::from_secs(5),
        connector.connect(server_name, stream),
    )
    .await
    .expect("TLS handshake timeout")
    .unwrap()
}

async fn dot_query(address: SocketAddr, certificate_pem: &str, message: &Message) -> Message {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = dot_connect(address, certificate_pem).await;
    stream
        .write_all(&wire::tcp_frame(&wire::encode(message).unwrap()).unwrap())
        .await
        .unwrap();
    let mut length = [0u8; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut length))
        .await
        .expect("response timeout")
        .unwrap();
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut payload).await.unwrap();
    wire::decode(&payload).unwrap()
}

async fn dot_transfer(
    address: SocketAddr,
    certificate_pem: &str,
    message: &Message,
) -> Vec<Message> {
    use tokio::io::AsyncWriteExt;
    let mut stream = dot_connect(address, certificate_pem).await;
    stream
        .write_all(&wire::tcp_frame(&wire::encode(message).unwrap()).unwrap())
        .await
        .unwrap();
    read_framed_responses(&mut stream).await
}

async fn doq_query(address: SocketAddr, certificate_pem: &str, message: &Message) -> Message {
    let client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_config(
            certificate_pem,
            &[b"doq"],
        ))
        .unwrap(),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .expect("DoQ connect timeout")
    .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&wire::tcp_frame(&wire::encode(message).unwrap()).unwrap())
        .await
        .unwrap();
    send.finish().unwrap();
    let mut length = [0u8; 2];
    timeout(Duration::from_secs(5), recv.read_exact(&mut length))
        .await
        .expect("DoQ response timeout")
        .unwrap();
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
    recv.read_exact(&mut payload).await.unwrap();
    let response = wire::decode(&payload).unwrap();
    connection.close(0u32.into(), b"done");
    response
}

#[tokio::test]
async fn answers_zone_queries_and_axfr_over_dot() {
    let certificate_dir = tempfile::tempdir().unwrap();
    let (certificate, private_key, certificate_pem) = test_certificate(certificate_dir.path());
    let mut config = Config::default();
    config.transports.dot_enabled = true;
    config.transports.dot_listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.transports.tls_certificate = Some(certificate);
    config.transports.tls_private_key = Some(private_key);
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let running = start(config).await;
    assert_eq!(running.dot.len(), 1);

    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let record = rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap());
    running
        .control
        .zones()
        .add_record(&origin, record.clone())
        .unwrap();

    let response = dot_query(
        running.dot[0],
        &certificate_pem,
        &query("www.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data, record.data);

    // AXFR is served over DoT just like over plain TCP.
    let responses = dot_transfer(
        running.dot[0],
        &certificate_pem,
        &query("example.com.", RecordType::AXFR),
    )
    .await;
    assert!(!responses.is_empty());
    assert_eq!(
        responses.first().unwrap().answers[0].record_type(),
        RecordType::SOA
    );
    running.stop().await;
}

#[tokio::test]
async fn answers_zone_queries_over_doq() {
    let certificate_dir = tempfile::tempdir().unwrap();
    let (certificate, private_key, certificate_pem) = test_certificate(certificate_dir.path());
    let mut config = Config::default();
    config.transports.doq_enabled = true;
    config.transports.doq_listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.transports.tls_certificate = Some(certificate);
    config.transports.tls_private_key = Some(private_key);
    let running = start(config).await;
    assert_eq!(running.doq.len(), 1);

    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let record = rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap());
    running
        .control
        .zones()
        .add_record(&origin, record.clone())
        .unwrap();

    // RFC 9250 requires the DNS message ID to be zero on the wire.
    let mut message = query("www.example.com.", RecordType::A);
    message.metadata.id = 0;
    let response = doq_query(running.doq[0], &certificate_pem, &message).await;
    assert_eq!(response.metadata.id, 0);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data, record.data);
    running.stop().await;
}

// ---- Secondary/stub/forwarder zones, IXFR, NOTIFY and TSIG ----

/// Poll `condition` every 25 ms for at most 5 seconds.
async fn wait_for(mut condition: impl FnMut() -> bool, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Send a raw (possibly TSIG-signed) payload over TCP and collect every
/// response frame until the server closes the connection.
async fn raw_tcp_exchange(address: SocketAddr, payload: &[u8]) -> Vec<(Vec<u8>, Message)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(&wire::tcp_frame(payload).unwrap())
        .await
        .unwrap();
    let mut responses = Vec::new();
    loop {
        let mut length = [0u8; 2];
        match timeout(Duration::from_secs(5), stream.read_exact(&mut length)).await {
            Err(_) => break,
            Ok(Err(_)) => break,
            Ok(Ok(_)) => {}
        }
        let length = usize::from(u16::from_be_bytes(length));
        let mut frame = vec![0u8; length];
        timeout(Duration::from_secs(5), stream.read_exact(&mut frame))
            .await
            .unwrap()
            .unwrap();
        let message = wire::decode(&frame).unwrap();
        responses.push((frame, message));
    }
    responses
}

fn soa_serial(record: &tdns_proto::dns::Record) -> Option<u32> {
    match &record.data {
        tdns_proto::dns::RData::SOA(soa) => Some(soa.serial),
        _ => None,
    }
}

fn soa_expire(record: &tdns_proto::dns::Record) -> u32 {
    match &record.data {
        tdns_proto::dns::RData::SOA(soa) => u32::try_from(soa.expire).unwrap(),
        _ => panic!("not a SOA record"),
    }
}

fn apex_soa(control: &ServerControl, origin: &Name) -> tdns_proto::dns::Record {
    use tdns_proto::name::NameExt;
    control
        .zones()
        .records(origin)
        .unwrap()
        .into_iter()
        .find(|record| {
            record.record_type() == RecordType::SOA && record.name.canonical() == origin.canonical()
        })
        .expect("zone has an apex SOA")
}

#[tokio::test]
async fn forwarder_zone_answers_through_its_targets() {
    use tdns_core::zone::{FwdProtocol, FwdTarget, ZoneCreateOptions, ZoneKind};

    // Upstream authoritative server for example.com.
    let upstream = start(Config::default()).await;
    let origin = name("example.com.");
    upstream.control.zones().create(&origin).unwrap();
    upstream
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap()),
        )
        .unwrap();

    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Forwarder {
                    targets: vec![FwdTarget {
                        socket: upstream.udp,
                        protocol: FwdProtocol::Udp,
                        host: None,
                        path: None,
                        sni: None,
                    }],
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();

    let response = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers[0].data,
        rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap()).data
    );
    running.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn stub_zone_resolves_through_its_primaries() {
    use tdns_core::zone::{ZoneCreateOptions, ZoneKind};

    let upstream = start(Config::default()).await;
    let origin = name("example.com.");
    upstream.control.zones().create(&origin).unwrap();
    upstream
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.88".parse().unwrap()),
        )
        .unwrap();

    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Stub {
                    primaries: vec![upstream.udp],
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();

    let response = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].record_type(), RecordType::A);
    running.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn secondary_zone_transfers_and_accepts_notify() {
    use tdns_core::zone::{ZoneCreateOptions, ZoneKind};
    use tdns_proto::dns::OpCode;

    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let primary = start(config).await;
    let origin = name("example.com.");
    primary.control.zones().create(&origin).unwrap();
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.5".parse().unwrap()),
        )
        .unwrap();
    let first_serial = primary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();

    let secondary = start(Config::default()).await;
    secondary
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Secondary {
                    primaries: vec![primary.tcp],
                    tsig_key: None,
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();
    let refresher = tokio::spawn({
        let control = Arc::clone(&secondary.control);
        async move { control.run_zone_refreshers().await }
    });
    secondary.control.trigger_zone_refresh(&origin);

    // The zone is inactive until the first transfer and then answers.
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.secondary_active() && zone.local_serial() == first_serial)
                .unwrap_or(false)
        },
        "secondary AXFR",
    )
    .await;
    let response = udp_query(secondary.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);

    // A change on the primary plus a NOTIFY makes the secondary pull it.
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("api.example.com."), 60, "192.0.2.6".parse().unwrap()),
        )
        .unwrap();
    let second_serial = primary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    let mut notify = Message::query();
    notify.metadata.op_code = OpCode::Notify;
    notify.metadata.authoritative = true;
    notify.add_query(Query::query(origin.clone(), RecordType::SOA));
    notify.add_answer(apex_soa(&primary.control, &origin));

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(&notify).unwrap(), secondary.udp)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("NOTIFY response timeout")
        .unwrap();
    let response = wire::decode(&buffer[..received]).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);

    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.local_serial() == second_serial)
                .unwrap_or(false)
        },
        "secondary IXFR after NOTIFY",
    )
    .await;
    let response = udp_query(secondary.udp, &query("api.example.com.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1);

    // A NOTIFY for a primary zone is refused (only secondaries/stubs accept).
    let mut notify = Message::query();
    notify.metadata.op_code = OpCode::Notify;
    notify.add_query(Query::query(origin.clone(), RecordType::SOA));
    notify.add_answer(apex_soa(&primary.control, &origin));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(&notify).unwrap(), primary.udp)
        .await
        .unwrap();
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("NOTIFY response timeout")
        .unwrap();
    let response = wire::decode(&buffer[..received]).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    refresher.abort();
    secondary.stop().await;
    primary.stop().await;
}

#[tokio::test]
async fn catalog_zone_provisions_and_removes_secondary_member_zones() {
    use tdns_core::{
        catalog,
        config::{ClusterRole, ClusterZoneSync},
        zone::ZoneKind,
    };
    use tdns_proto::dns::OpCode;

    let catalog_name = name("cluster-catalog.example.");

    // Provider: a primary that publishes every zone in its catalog.
    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    config.cluster.enabled = true;
    config.cluster.role = ClusterRole::Primary;
    config.cluster.zone_sync = ClusterZoneSync::Catalog;
    config.cluster.catalog_zone = Some(catalog_name.to_ascii());
    let primary = start(config).await;
    let origin = name("example.com.");
    primary.control.zones().create(&origin).unwrap();
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.5".parse().unwrap()),
        )
        .unwrap();
    let member_serial = primary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    catalog::reconcile_provider(&primary.control, &catalog_name)
        .await
        .expect("provider reconcile");
    let catalog_zone = primary.control.zones().find_zone(&catalog_name).unwrap();
    assert!(catalog_zone.meta().is_catalog);
    assert!(
        catalog_zone
            .records()
            .iter()
            .any(|record| record.record_type() == RecordType::PTR),
        "member PTR written"
    );
    // A no-op reconcile must not bump the serial (no NOTIFY/AXFR churn).
    let serial_after_first = catalog_zone.local_serial();
    catalog::reconcile_provider(&primary.control, &catalog_name)
        .await
        .expect("provider reconcile");
    assert_eq!(
        primary
            .control
            .zones()
            .find_zone(&catalog_name)
            .unwrap()
            .local_serial(),
        serial_after_first,
        "unchanged catalog keeps its serial"
    );

    // Consumer: a secondary that transfers the catalog and provisions the
    // member zone from it.
    let mut config = Config::default();
    config.cluster.enabled = true;
    config.cluster.role = ClusterRole::Secondary;
    config.cluster.zone_sync = ClusterZoneSync::Catalog;
    config.cluster.catalog_zone = Some(catalog_name.to_ascii());
    config.cluster.primary_dns = Some(primary.tcp);
    let secondary = start(config).await;
    let refresher = tokio::spawn({
        let control = Arc::clone(&secondary.control);
        async move { control.run_zone_refreshers().await }
    });
    secondary.control.trigger_zone_refresh(&catalog_name);

    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&catalog_name)
                .map(|zone| zone.secondary_active())
                .unwrap_or(false)
        },
        "catalog AXFR",
    )
    .await;
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| {
                    zone.meta().catalog_zone.as_deref() == Some(catalog_name.to_ascii().as_str())
                        && matches!(zone.kind(), ZoneKind::Secondary { .. })
                })
                .unwrap_or(false)
        },
        "member zone provisioned",
    )
    .await;
    secondary.control.trigger_zone_refresh(&origin);
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.secondary_active() && zone.local_serial() == member_serial)
                .unwrap_or(false)
        },
        "member AXFR",
    )
    .await;
    let response = udp_query(secondary.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);

    // Removing the member on the provider removes it on the consumer after
    // the next catalog transfer. The catalog refresher is asleep until its
    // SOA refresh timer, so push a NOTIFY like a cluster peer would.
    let serial_before = primary
        .control
        .zones()
        .find_zone(&catalog_name)
        .unwrap()
        .local_serial();
    primary.control.zones().delete(&origin).unwrap();
    catalog::reconcile_provider(&primary.control, &catalog_name)
        .await
        .expect("provider reconcile");
    let serial_after = primary
        .control
        .zones()
        .find_zone(&catalog_name)
        .unwrap()
        .local_serial();
    assert_ne!(
        serial_before, serial_after,
        "member removal must bump the catalog serial"
    );
    let mut notify = Message::query();
    notify.metadata.op_code = OpCode::Notify;
    notify.metadata.authoritative = true;
    notify.add_query(Query::query(catalog_name.clone(), RecordType::SOA));
    notify.add_answer(apex_soa(&primary.control, &catalog_name));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(&notify).unwrap(), secondary.udp)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("NOTIFY response timeout")
        .unwrap();
    let response = wire::decode(&buffer[..received]).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    wait_for(
        || secondary.control.zones().find_zone(&origin).is_none(),
        "member zone removed",
    )
    .await;

    refresher.abort();
    secondary.stop().await;
    primary.stop().await;
}

#[tokio::test]
async fn ixfr_serves_deltas_over_tcp() {
    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
        )
        .unwrap();
    let after_one = running
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
        )
        .unwrap();
    let after_two = running
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    assert!(after_two.wrapping_sub(after_one) > 0);

    // IXFR query carrying the client's SOA (the after_one version).
    let mut client_soa = apex_soa(&running.control, &origin);
    if let tdns_proto::dns::RData::SOA(mut data) = client_soa.data.clone() {
        data.serial = after_one;
        client_soa = tdns_proto::dns::Record::from_rdata(
            client_soa.name.clone(),
            client_soa.ttl,
            tdns_proto::dns::RData::SOA(data),
        );
    }
    let mut ixfr = query("example.com.", RecordType::IXFR);
    ixfr.add_authority(client_soa);

    let responses = tcp_query(running.tcp, &ixfr).await;
    let answers: Vec<_> = responses
        .iter()
        .flat_map(|message| message.answers.clone())
        .collect();
    assert_eq!(answers.first().and_then(soa_serial), Some(after_two));
    assert_eq!(answers.last().and_then(soa_serial), Some(after_two));
    assert!(
        answers
            .iter()
            .any(|record| record.name == name("two.example.com.")),
        "the delta must add the new record"
    );
    assert!(
        !answers
            .iter()
            .any(|record| record.name == name("one.example.com.")),
        "IXFR must not resend the whole zone"
    );
    running.stop().await;
}

#[tokio::test]
async fn soa_answer_carries_edns_expire_when_requested() {
    use tdns_proto::{
        dns::Edns,
        message::{expire_option, set_expire_request},
    };

    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let expire = soa_expire(&apex_soa(&running.control, &origin));

    // A plain SOA query gets no OPT record at all.
    let response = udp_query(running.udp, &query("example.com.", RecordType::SOA)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.edns.is_none());

    // The empty EXPIRE option asks for the value: it is the SOA expire timer.
    let mut message = query("example.com.", RecordType::SOA);
    let mut edns = Edns::new();
    set_expire_request(&mut edns);
    message.set_edns(edns);
    let response = udp_query(running.udp, &message).await;
    assert_eq!(response.edns.as_ref().and_then(expire_option), Some(expire));

    // Only SOA answers carry it, even when the option is requested.
    let mut message = query("example.com.", RecordType::NS);
    let mut edns = Edns::new();
    set_expire_request(&mut edns);
    message.set_edns(edns);
    let response = udp_query(running.udp, &message).await;
    assert!(response.edns.is_some());
    assert!(response.edns.as_ref().and_then(expire_option).is_none());

    running.stop().await;
}

#[tokio::test]
async fn edns_cookies_are_issued_only_when_enabled() {
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

    fn cookie_option(message: &Message) -> Option<Vec<u8>> {
        match message
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Cookie))
        {
            Some(EdnsOption::Unknown(10, data)) => Some(data.clone()),
            _ => None,
        }
    }

    fn cookie_query(cookie: Vec<u8>) -> Message {
        let mut message = query("www.example.com.", RecordType::A);
        let mut edns = tdns_proto::dns::Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(10, cookie));
        message.set_edns(edns);
        message
    }

    // Disabled by default (upstream parity): the option is ignored.
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();
    let response = udp_query(running.udp, &cookie_query(vec![1, 2, 3, 4, 5, 6, 7, 8])).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(cookie_option(&response).is_none());
    running.stop().await;

    // Enabled: an 8-byte client cookie bootstraps a 24-byte server cookie,
    // replaying it is echoed, and a malformed length is FORMERR.
    let mut config = Config::default();
    config.server.edns_cookies_enabled = true;
    config.server.cookie_secret = Some("00".repeat(16));
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();

    let response = udp_query(running.udp, &cookie_query(vec![1, 2, 3, 4, 5, 6, 7, 8])).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1);
    let cookie = cookie_option(&response).expect("server cookie issued");
    assert_eq!(cookie.len(), 24);
    assert_eq!(&cookie[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(cookie[8], 1);

    let response = udp_query(running.udp, &cookie_query(cookie.clone())).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(cookie_option(&response), Some(cookie));

    let response = udp_query(running.udp, &cookie_query(vec![0u8; 12])).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::FormErr,
        "{response:?}"
    );
    running.stop().await;
}

#[tokio::test]
async fn edns_padding_applies_only_on_encrypted_transports() {
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

    fn padding_option(message: &Message) -> Option<Vec<u8>> {
        match message
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Padding))
        {
            Some(EdnsOption::Unknown(12, data)) => Some(data.clone()),
            _ => None,
        }
    }

    fn padded_query() -> Message {
        let mut message = query("www.example.com.", RecordType::A);
        let mut edns = tdns_proto::dns::Edns::new();
        edns.set_max_payload(4096);
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, Vec::new()));
        message.set_edns(edns);
        message
    }

    // UDP: padding is never applied (RFC 7830 section 6).
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();
    let response = udp_query(running.udp, &padded_query()).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(padding_option(&response).is_none());
    running.stop().await;

    // DoT: the response is padded to a 468-byte multiple, zero-filled.
    let certificate_dir = tempfile::tempdir().unwrap();
    let (certificate, private_key, certificate_pem) = test_certificate(certificate_dir.path());
    let mut config = Config::default();
    config.transports.dot_enabled = true;
    config.transports.dot_listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.transports.tls_certificate = Some(certificate);
    config.transports.tls_private_key = Some(private_key);
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();

    let response = dot_query(running.dot[0], &certificate_pem, &padded_query()).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    let padding = padding_option(&response).expect("padding option on DoT");
    assert!(padding.iter().all(|byte| *byte == 0));
    assert_eq!(wire::encode(&response).unwrap().len() % 468, 0);

    // Without the Padding option in the request, DoT answers stay unpadded.
    let mut plain = query("www.example.com.", RecordType::A);
    let mut edns = tdns_proto::dns::Edns::new();
    edns.set_max_payload(4096);
    plain.set_edns(edns);
    let response = dot_query(running.dot[0], &certificate_pem, &plain).await;
    assert!(padding_option(&response).is_none());
    running.stop().await;
}

#[tokio::test]
async fn transfer_responses_carry_edns_expire_when_requested() {
    use tdns_proto::{
        dns::Edns,
        message::{expire_option, set_expire_request},
    };

    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let expire = soa_expire(&apex_soa(&running.control, &origin));

    // Without the option, transfer messages have no OPT record.
    let responses = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    assert!(!responses.is_empty());
    assert!(responses.iter().all(|message| message.edns.is_none()));

    // With it, every response message advertises the zone's EXPIRE value.
    let mut request = query("example.com.", RecordType::AXFR);
    let mut edns = Edns::new();
    set_expire_request(&mut edns);
    request.set_edns(edns);
    let responses = tcp_query(running.tcp, &request).await;
    assert!(!responses.is_empty());
    for message in &responses {
        assert_eq!(message.edns.as_ref().and_then(expire_option), Some(expire));
    }

    running.stop().await;
}

#[tokio::test]
async fn secondary_probe_records_an_expire_deadline() {
    use tdns_core::{
        config::ForwarderProtocol,
        zone::{ZoneCreateOptions, ZoneKind},
    };

    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let primary = start(config).await;
    let origin = name("example.com.");
    primary.control.zones().create(&origin).unwrap();

    // The SOA probe carries the EXPIRE request and reads the value back.
    let probe = tdns_core::xfr::soa_info_at(primary.udp, &origin, ForwarderProtocol::Udp)
        .await
        .expect("primary answers the SOA probe");
    assert_eq!(
        probe.expire_option,
        Some(soa_expire(&apex_soa(&primary.control, &origin)))
    );

    let secondary = start(Config::default()).await;
    secondary
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Secondary {
                    primaries: vec![primary.tcp],
                    tsig_key: None,
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();
    let refresher = tokio::spawn({
        let control = Arc::clone(&secondary.control);
        async move { control.run_zone_refreshers().await }
    });
    secondary.control.trigger_zone_refresh(&origin);
    let serial = primary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.secondary_active() && zone.local_serial() == serial)
                .unwrap_or(false)
        },
        "secondary transfer with EXPIRE",
    )
    .await;

    let zone = secondary.control.zones().find_zone(&origin).unwrap();
    assert!(zone.secondary_expire_deadline().is_some());
    let remaining = zone.current_expire_value();
    assert!(
        remaining > 0 && remaining <= 604_800,
        "remaining {remaining}"
    );

    refresher.abort();
    secondary.stop().await;
    primary.stop().await;
}

#[tokio::test]
async fn tsig_protects_zone_transfers() {
    use base64::Engine;
    use tdns_core::{
        config::TsigKeyConfig,
        tsig::{TsigKey, sign_request, verify_response},
        zone::{ZoneCreateOptions, ZoneKind},
    };

    let secret = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123");
    let other_secret =
        base64::engine::general_purpose::STANDARD.encode(b"another-secret-value-1234");
    let mut config = Config::default();
    // Empty transfer ACL: only TSIG authorizes.
    config.zones.tsig_keys = vec![
        TsigKeyConfig {
            name: "k1.".into(),
            secret_base64: secret.clone(),
        },
        TsigKeyConfig {
            name: "k2.".into(),
            secret_base64: other_secret.clone(),
        },
    ];
    let running = start(config).await;
    let origin = name("example.com.");
    running
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Primary,
                xfr_tsig_keys: vec!["k1.".into()],
            },
        )
        .unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.9".parse().unwrap()),
        )
        .unwrap();

    // Unsigned AXFR is refused even though the peer is local.
    let responses = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    assert_eq!(responses[0].metadata.response_code, ResponseCode::Refused);

    // Signed AXFR with the listed key is accepted and the response verifies.
    let key = TsigKey::from_config("k1.", &secret).unwrap();
    let mut message = query("example.com.", RecordType::AXFR);
    let signed = sign_request(&mut message, &key).unwrap();
    let request_mac = message.signature().unwrap().data.mac.clone();
    let responses = raw_tcp_exchange(running.tcp, &signed).await;
    assert!(!responses.is_empty());
    let (raw, first) = &responses[0];
    assert_eq!(first.metadata.response_code, ResponseCode::NoError);
    verify_response(raw, &key, Some(&request_mac), true).unwrap();
    let answers: Vec<_> = responses
        .iter()
        .flat_map(|(_, message)| message.answers.clone())
        .collect();
    assert_eq!(answers.first().unwrap().record_type(), RecordType::SOA);
    assert_eq!(answers.last().unwrap().record_type(), RecordType::SOA);

    // A signed request with a key the zone does not list is refused.
    let other_key = TsigKey::from_config("k2.", &other_secret).unwrap();
    let mut message = query("example.com.", RecordType::AXFR);
    let signed = sign_request(&mut message, &other_key).unwrap();
    let responses = raw_tcp_exchange(running.tcp, &signed).await;
    assert_eq!(responses[0].1.metadata.response_code, ResponseCode::Refused);

    // A bad MAC gets NOTAUTH: flip one byte of the TSIG MAC itself.
    let mac = message.signature().unwrap().data.mac.clone();
    let position = signed
        .windows(mac.len())
        .position(|window| window == mac.as_slice())
        .expect("MAC present in the signed payload");
    let mut tampered = signed.clone();
    tampered[position] ^= 0xff;
    let responses = raw_tcp_exchange(running.tcp, &tampered).await;
    assert_eq!(responses[0].1.metadata.response_code, ResponseCode::NotAuth);

    running.stop().await;
}

// ---- Wave 3 parity fixes: signed AXFR, IXFR fallback, QPM on transfers, NOTIFY TSIG ----

/// Query with EDNS DO set, so authoritative DNSSEC records are returned.
fn dnssec_query(qname: &str, qtype: RecordType) -> Message {
    let mut message = query(qname, qtype);
    let mut edns = tdns_proto::dns::Edns::new();
    edns.set_dnssec_ok(true);
    edns.set_max_payload(1232);
    message.set_edns(edns);
    message
}

#[tokio::test]
async fn signed_zone_secondary_serves_dnssec_records_across_reload() {
    use tdns_core::{
        dnssec::DnssecAlgorithm,
        zone::{ZoneCreateOptions, ZoneKind},
    };

    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let primary = start(config).await;
    let origin = name("example.com.");
    primary.control.zones().create(&origin).unwrap();
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.5".parse().unwrap()),
        )
        .unwrap();
    primary
        .control
        .zones()
        .sign_zone(&origin, DnssecAlgorithm::Ed25519)
        .unwrap();
    let primary_serial = primary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();

    let secondary = start(Config::default()).await;
    secondary
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Secondary {
                    primaries: vec![primary.tcp],
                    tsig_key: None,
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();
    let refresher = tokio::spawn({
        let control = Arc::clone(&secondary.control);
        async move { control.run_zone_refreshers().await }
    });
    secondary.control.trigger_zone_refresh(&origin);
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.secondary_active() && zone.local_serial() == primary_serial)
                .unwrap_or(false)
        },
        "secondary AXFR of the signed zone",
    )
    .await;

    // The transferred RRSIG and DNSKEY records are served with DO.
    let response = udp_query(
        secondary.udp,
        &dnssec_query("www.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG),
        "A answer must carry its RRSIG: {:?}",
        response
            .answers
            .iter()
            .map(|record| record.record_type())
            .collect::<Vec<_>>()
    );
    let response = udp_query(
        secondary.udp,
        &dnssec_query("example.com.", RecordType::DNSKEY),
    )
    .await;
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::DNSKEY)
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG)
    );

    // Persistence: a reload from disk keeps the transferred RRSIGs instead of
    // stripping them like a primary zone file.
    refresher.abort();
    secondary.control.zones().reload_dir().unwrap();
    let response = udp_query(
        secondary.udp,
        &dnssec_query("www.example.com.", RecordType::A),
    )
    .await;
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG),
        "transferred RRSIG lost on reload: {:?}",
        response
            .answers
            .iter()
            .map(|record| record.record_type())
            .collect::<Vec<_>>()
    );

    secondary.stop().await;
    primary.stop().await;
}

#[tokio::test]
async fn ixfr_against_signed_zone_returns_full_axfr() {
    use tdns_core::dnssec::DnssecAlgorithm;

    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("one.example.com."), 60, "192.0.2.1".parse().unwrap()),
        )
        .unwrap();
    let after_one = running
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("two.example.com."), 60, "192.0.2.2".parse().unwrap()),
        )
        .unwrap();
    running
        .control
        .zones()
        .sign_zone(&origin, DnssecAlgorithm::Ed25519)
        .unwrap();
    let current = running
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();

    let mut client_soa = apex_soa(&running.control, &origin);
    if let tdns_proto::dns::RData::SOA(mut data) = client_soa.data.clone() {
        data.serial = after_one;
        client_soa = tdns_proto::dns::Record::from_rdata(
            client_soa.name.clone(),
            client_soa.ttl,
            tdns_proto::dns::RData::SOA(data),
        );
    }
    let mut ixfr = query("example.com.", RecordType::IXFR);
    ixfr.add_authority(client_soa);

    let responses = tcp_query(running.tcp, &ixfr).await;
    let answers: Vec<_> = responses
        .iter()
        .flat_map(|message| message.answers.clone())
        .collect();
    assert_eq!(answers.first().and_then(soa_serial), Some(current));
    assert_eq!(answers.last().and_then(soa_serial), Some(current));
    assert!(
        answers
            .iter()
            .any(|record| record.record_type() == RecordType::DNSKEY),
        "a signed zone must answer IXFR with a full AXFR"
    );
    // AXFR framing: exactly the two SOA bookends, no delta SOAs in between.
    assert_eq!(
        answers
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .count(),
        2
    );
    running.stop().await;
}

#[tokio::test]
async fn qpm_limits_zone_transfers() {
    let mut config = Config::default();
    config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    config.server.qpm_limits = vec![QpmLimitConfig {
        network: "127.0.0.0/8".into(),
        udp_per_min: 0,
        tcp_per_min: 2,
    }];
    config.server.qpm_sample_minutes = 1;
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.1".parse().unwrap()),
        )
        .unwrap();

    let first = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    assert!(
        first
            .iter()
            .flat_map(|message| &message.answers)
            .any(|record| record.record_type() == RecordType::SOA),
        "the first AXFR is under the QPM budget and must be served"
    );

    let second = tcp_query(running.tcp, &query("example.com.", RecordType::AXFR)).await;
    assert!(
        second.is_empty(),
        "the second AXFR within the QPM window must be closed without an answer"
    );
    running.stop().await;
}

#[tokio::test]
async fn notify_with_invalid_tsig_is_refused_and_does_not_refresh() {
    use base64::Engine;
    use tdns_core::{
        config::TsigKeyConfig,
        tsig::{TsigKey, sign_request},
        zone::{ZoneCreateOptions, ZoneKind},
    };
    use tdns_proto::dns::OpCode;

    let mut primary_config = Config::default();
    primary_config.zones.allow_axfr_from = vec!["127.0.0.1".into()];
    let primary = start(primary_config).await;
    let origin = name("example.com.");
    primary.control.zones().create(&origin).unwrap();
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.5".parse().unwrap()),
        )
        .unwrap();

    let secret = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123");
    let wrong_secret = base64::engine::general_purpose::STANDARD.encode(b"wrong-secret-value-1234");
    let mut secondary_config = Config::default();
    secondary_config.zones.tsig_keys = vec![TsigKeyConfig {
        name: "k1.".into(),
        secret_base64: secret.clone(),
    }];
    let secondary = start(secondary_config).await;
    secondary
        .control
        .zones()
        .create_with_options(
            &origin,
            ZoneCreateOptions {
                kind: ZoneKind::Secondary {
                    primaries: vec![primary.tcp],
                    tsig_key: None,
                },
                xfr_tsig_keys: Vec::new(),
            },
        )
        .unwrap();
    let refresher = tokio::spawn({
        let control = Arc::clone(&secondary.control);
        async move { control.run_zone_refreshers().await }
    });
    secondary.control.trigger_zone_refresh(&origin);
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.secondary_active())
                .unwrap_or(false)
        },
        "secondary AXFR",
    )
    .await;
    let first_serial = secondary
        .control
        .zones()
        .find_zone(&origin)
        .unwrap()
        .local_serial();

    // New data on the primary: a successful refresh would change the serial.
    primary
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("api.example.com."), 60, "192.0.2.6".parse().unwrap()),
        )
        .unwrap();

    let notify = || {
        let mut notify = Message::query();
        notify.metadata.op_code = OpCode::Notify;
        notify.metadata.authoritative = true;
        notify.add_query(Query::query(origin.clone(), RecordType::SOA));
        notify.add_answer(apex_soa(&primary.control, &origin));
        notify
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0u8; 4096];

    // Signed with the configured key name but the wrong secret: REFUSED.
    let wrong_key = TsigKey::from_config("k1.", &wrong_secret).unwrap();
    let mut bad = notify();
    let signed = sign_request(&mut bad, &wrong_key).unwrap();
    socket.send_to(&signed, secondary.udp).await.unwrap();
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("NOTIFY response timeout")
        .unwrap();
    let response = wire::decode(&buffer[..received]).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    // No refresh was triggered.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        secondary
            .control
            .zones()
            .find_zone(&origin)
            .unwrap()
            .local_serial(),
        first_serial,
        "an invalid TSIG NOTIFY must not refresh the zone"
    );

    // The correctly signed NOTIFY is accepted (TSIG is defense in depth, the
    // peer gate still applies).
    let key = TsigKey::from_config("k1.", &secret).unwrap();
    let mut good = notify();
    let signed = sign_request(&mut good, &key).unwrap();
    socket.send_to(&signed, secondary.udp).await.unwrap();
    let (received, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("NOTIFY response timeout")
        .unwrap();
    let response = wire::decode(&buffer[..received]).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    wait_for(
        || {
            secondary
                .control
                .zones()
                .find_zone(&origin)
                .map(|zone| zone.local_serial() != first_serial)
                .unwrap_or(false)
        },
        "refresh after a valid TSIG NOTIFY",
    )
    .await;

    refresher.abort();
    secondary.stop().await;
    primary.stop().await;
}

// ---- RFC 2136 dynamic updates ----

/// Build an UPDATE request: zone section, prerequisites, updates.
fn update_message(
    origin: &str,
    prereqs: Vec<tdns_proto::dns::Record>,
    updates: Vec<tdns_proto::dns::Record>,
) -> Message {
    use tdns_proto::dns::OpCode;
    let mut message = Message::query();
    message.metadata.op_code = OpCode::Update;
    message.add_query(Query::query(name(origin), RecordType::SOA));
    message.add_answers(prereqs);
    message.add_authorities(updates);
    message
}

fn serial_of(running: &Running, origin: &Name) -> u32 {
    running
        .control
        .zones()
        .find_zone(origin)
        .expect("zone exists")
        .local_serial()
}

/// Point a zone's metadata sidecar at new values and reload it.
fn rewrite_zone_meta(
    running: &Running,
    origin: &Name,
    change: impl FnOnce(&mut tdns_core::zone::ZoneMeta),
) {
    let file = running
        .control
        .zones()
        .find_zone(origin)
        .expect("zone exists")
        .file()
        .to_path_buf();
    let meta_path = file.with_extension("meta.json");
    let mut meta: tdns_core::zone::ZoneMeta =
        serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
    change(&mut meta);
    std::fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();
    running.control.zones().reload_dir().unwrap();
}

#[tokio::test]
async fn dynamic_update_adds_records_and_bumps_serial() {
    use tdns_proto::dns::OpCode;

    let mut config = Config::default();
    config.zones.allow_update_from = vec!["127.0.0.1/32".into()];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let before = serial_of(&running, &origin);

    let add = rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap());
    let response = udp_query(
        running.udp,
        &update_message("example.com.", Vec::new(), vec![add]),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.metadata.op_code, OpCode::Update);
    assert_eq!(response.queries.len(), 1);
    assert_eq!(response.queries[0].name(), &origin);

    // The record is served and the serial moved forward exactly once.
    let answer = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(serial_of(&running, &origin).wrapping_sub(before), 1);
    running.stop().await;
}

#[tokio::test]
async fn dynamic_update_prerequisite_failure_leaves_zone_unchanged() {
    use tdns_proto::dns::{DNSClass, Record};

    let mut config = Config::default();
    config.zones.allow_update_from = vec!["127.0.0.1/32".into()];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    let before = serial_of(&running, &origin);

    // "RRset exists" for an absent TXT set fails with NXRRSET and must not
    // apply the accompanying add.
    let mut prerequisite = Record::update0(name("www.example.com."), 0, RecordType::TXT);
    prerequisite.dns_class = DNSClass::ANY;
    let add = rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap());
    let response = udp_query(
        running.udp,
        &update_message("example.com.", vec![prerequisite], vec![add]),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXRRSet);

    let answer = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert!(answer.answers.is_empty(), "the add must be rolled back");
    assert_eq!(serial_of(&running, &origin), before);
    running.stop().await;
}

#[tokio::test]
async fn dynamic_update_is_refused_without_acl() {
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();

    let add = rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap());
    let response = udp_query(
        running.udp,
        &update_message("example.com.", Vec::new(), vec![add]),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    let answer = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert!(answer.answers.is_empty());
    running.stop().await;
}

#[tokio::test]
async fn zone_meta_update_acl_grants_updates() {
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    rewrite_zone_meta(&running, &origin, |meta| {
        meta.update_acl = vec!["127.0.0.1/32".into()];
    });

    let add = rr::a(name("www.example.com."), 60, "192.0.2.78".parse().unwrap());
    let response = udp_query(
        running.udp,
        &update_message("example.com.", Vec::new(), vec![add]),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let answer = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(answer.answers.len(), 1);
    running.stop().await;
}

#[tokio::test]
async fn tsig_key_in_zone_meta_authorizes_updates() {
    use base64::Engine;
    use tdns_core::{
        config::TsigKeyConfig,
        tsig::{TsigKey, sign_request, verify_response},
    };

    let secret = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123");
    let mut config = Config::default();
    config.zones.tsig_keys = vec![TsigKeyConfig {
        name: "k1.".into(),
        secret_base64: secret.clone(),
    }];
    let running = start(config).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    rewrite_zone_meta(&running, &origin, |meta| {
        meta.update_tsig_keys = vec!["k1.".into()];
    });

    let key = TsigKey::from_config("k1.", &secret).unwrap();
    let add = rr::a(name("www.example.com."), 60, "192.0.2.79".parse().unwrap());
    let mut message = update_message("example.com.", Vec::new(), vec![add]);
    sign_request(&mut message, &key).unwrap();
    let request_mac = message.signature().unwrap().data.mac.clone();

    let raw = udp_query_raw(running.udp, &message).await;
    let response = wire::decode(&raw).unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    // The response to a signed request is signed and chains to the request.
    verify_response(&raw, &key, Some(&request_mac), true).unwrap();

    let answer = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(answer.answers.len(), 1);
    running.stop().await;
}

#[tokio::test]
async fn dynamic_update_zone_section_errors() {
    use tdns_proto::dns::OpCode;

    let running = start(Config::default()).await;

    // No such zone: NOTAUTH (RFC 2136 section 3.1.2).
    let add = rr::a(name("www.example.com."), 60, "192.0.2.77".parse().unwrap());
    let response = udp_query(
        running.udp,
        &update_message("example.com.", Vec::new(), vec![add]),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NotAuth);

    // The zone section must be a single SOA.
    let mut message = Message::query();
    message.metadata.op_code = OpCode::Update;
    message.add_query(Query::query(name("example.com."), RecordType::A));
    let response = udp_query(running.udp, &message).await;
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
    running.stop().await;
}

#[tokio::test]
async fn validates_signed_stub_zone_answers() {
    use hickory_proto::dnssec::{
        DigestType,
        rdata::{DNSSECRData, DS},
    };
    use tdns_core::{
        dnssec::DnssecAlgorithm,
        zone::{ZoneCreateOptions, ZoneKind},
    };

    fn dnssec_query(qname: &str, qtype: RecordType) -> Message {
        let mut message = query(qname, qtype);
        let mut edns = tdns_proto::dns::Edns::new();
        edns.set_dnssec_ok(true);
        message.set_edns(edns);
        message
    }

    fn stub(control: &ServerControl, origin: &Name, server: SocketAddr) {
        control
            .zones()
            .create_with_options(
                origin,
                ZoneCreateOptions {
                    kind: ZoneKind::Stub {
                        primaries: vec![server],
                    },
                    xfr_tsig_keys: Vec::new(),
                },
            )
            .unwrap();
    }

    // Authoritative upstream hosting a signed example.com.
    let upstream = start(Config::default()).await;
    let origin = name("example.com.");
    upstream.control.zones().create(&origin).unwrap();
    upstream
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("www.example.com."), 60, "192.0.2.88".parse().unwrap()),
        )
        .unwrap();
    upstream
        .control
        .zones()
        .sign_zone(&origin, DnssecAlgorithm::Ed25519)
        .unwrap();

    // DS trust anchor for the zone's KSK, in configuration text format.
    let anchor = {
        let answer = upstream
            .control
            .zones()
            .query(&origin, RecordType::DNSKEY, true)
            .expect("signed zone answers DNSKEY");
        let ksk = answer
            .answers
            .iter()
            .find_map(|record| match &record.data {
                tdns_proto::dns::RData::DNSSEC(DNSSECRData::DNSKEY(key))
                    if key.is_key_signing_key() =>
                {
                    Some(key.clone())
                }
                _ => None,
            })
            .expect("KSK");
        let ds = DS::from_key(ksk.public_key(), &origin, DigestType::SHA256).unwrap();
        format!("{origin} IN DS {ds}")
    };

    // A recursive instance trusting that anchor: the signed answer validates
    // and AD is set for a DO client.
    let mut config = Config::default();
    config.recursion.mode = RecursionMode::Allow;
    config.recursion.trust_anchors = vec![anchor];
    let running = start(config).await;
    stub(&running.control, &origin, upstream.udp);

    let response = udp_query(
        running.udp,
        &dnssec_query("www.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response.metadata.authentic_data,
        "a validated answer must set AD"
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG)
    );

    // A trust anchor that does not match the zone makes the answer bogus:
    // SERVFAIL, no AD.
    let mut wrong = Config::default();
    wrong.recursion.mode = RecursionMode::Allow;
    wrong.recursion.trust_anchors = vec![format!("{origin} IN DS 1 8 2 {}", "00".repeat(32))];
    let bogus = start(wrong).await;
    stub(&bogus.control, &origin, upstream.udp);
    let response = udp_query(bogus.udp, &dnssec_query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert!(!response.metadata.authentic_data);

    // No anchor and an unsigned zone: the answer is served Insecure, no AD.
    let unsigned = name("example.net.");
    upstream.control.zones().create(&unsigned).unwrap();
    upstream
        .control
        .zones()
        .add_record(
            &unsigned,
            rr::a(name("www.example.net."), 60, "192.0.2.89".parse().unwrap()),
        )
        .unwrap();
    stub(&running.control, &unsigned, upstream.udp);
    let response = udp_query(
        running.udp,
        &dnssec_query("www.example.net.", RecordType::A),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        !response.metadata.authentic_data,
        "insecure answer must not set AD"
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );

    bogus.stop().await;
    running.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn apps_hooks_synthesize_refuse_and_log() {
    let log_dir = tempfile::tempdir().unwrap();
    let log_path = log_dir.path().join("queries.log");

    let mut config = Config::default();
    config.apps.enabled = vec![
        "synthesizer".into(),
        "refuse-list".into(),
        "query-logger".into(),
    ];
    config.apps.configs.insert(
        "synthesizer".into(),
        r#"{"suffix":"synth.example.com","a":"192.0.2.77","ttl":30}"#.into(),
    );
    config.apps.configs.insert(
        "refuse-list".into(),
        r#"{"names":["refused.example"]}"#.into(),
    );
    config.apps.configs.insert(
        "query-logger".into(),
        serde_json::json!({ "path": log_path.display().to_string() }).to_string(),
    );
    let running = start(config).await;

    // The controller hook allows ordinary names and the authoritative hook
    // synthesizes an answer even without recursion (RD=0).
    let mut synth = query("host.synth.example.com.", RecordType::A);
    synth.metadata.recursion_desired = false;
    let response = udp_query(running.udp, &synth).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].record_type(), RecordType::A);

    // A listed name is refused by the controller hook.
    let response = udp_query(running.udp, &query("refused.example.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    // The query logger appends one line per completed query.
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running
        .control
        .zones()
        .add_record(
            &name("example.com."),
            rr::a(name("www.example.com."), 60, "192.0.2.55".parse().unwrap()),
        )
        .unwrap();
    let response = udp_query(running.udp, &query("www.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);

    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("host.synth.example.com."), "log: {log}");
    assert!(log.contains("refused.example."), "log: {log}");
    assert!(log.contains("www.example.com."), "log: {log}");

    running.stop().await;
}
