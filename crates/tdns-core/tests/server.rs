//! End-to-end tests for the DNS transports and query pipeline.

use std::{
    net::SocketAddr,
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
    config::{Config, RecursionMode},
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

    let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
    let server = DnsServer::bind(config, auth).await.unwrap();
    let udp = server.udp_addresses()[0];
    let tcp = server.tcp_addresses()[0];
    let control = Arc::clone(server.control());
    let task = tokio::spawn(server.run());
    Running {
        control,
        task,
        udp,
        tcp,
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(&wire::tcp_frame(&wire::encode(message).unwrap()).unwrap())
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
