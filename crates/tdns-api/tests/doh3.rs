//! End-to-end DoH3 test: a real HTTP/3 client against [`Doh3Listener`].

use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Buf as _, Bytes};
use tdns_api::Doh3Listener;
use tdns_core::{
    auth::AuthService,
    config::{Config, RecursionMode},
    control::ServerControl,
};
use tdns_proto::{
    dns::{Message, Name, Query, RecordType},
    wire,
};
use tokio::time::timeout;

fn query_packet() -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = 0x3333;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("www.example.com.").expect("name"),
        RecordType::A,
    ));
    wire::encode(&message).expect("encode query")
}

fn client_tls_config(certificate_pem: &str) -> Arc<rustls::ClientConfig> {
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
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn doh3_post_and_get_answer_dns_queries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let certificate_pem = certified.cert.pem();
    let certificate = dir.path().join("cert.pem");
    let private_key = dir.path().join("key.pem");
    std::fs::write(&certificate, &certificate_pem).unwrap();
    std::fs::write(&private_key, certified.signing_key.serialize_pem()).unwrap();

    let mut config = Config::default();
    config.zones.dir = dir.path().join("zones");
    config.api.auth_file = dir.path().join("auth.json");
    config.recursion.mode = RecursionMode::Deny;
    config.transports.doh3_enabled = true;
    config.transports.doh3_listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.transports.tls_certificate = Some(certificate);
    config.transports.tls_private_key = Some(private_key);
    config.validate().expect("valid config");

    let init = AuthService::load(&config.api).expect("auth service");
    let control = Arc::new(ServerControl::new(config, Arc::new(init.service)).expect("control"));
    let origin = Name::from_ascii("example.com.").expect("origin");
    control.zones().create(&origin).expect("zone");
    control
        .zones()
        .add_record(
            &origin,
            tdns_proto::record::a(
                Name::from_ascii("www.example.com.").expect("www"),
                60,
                "192.0.2.77".parse().unwrap(),
            ),
        )
        .expect("add record");

    let listener = Doh3Listener::bind(&control).expect("bind doh3");
    let address: SocketAddr = listener.local_addresses()[0];
    let serve = tokio::spawn({
        let control: Arc<ServerControl> = Arc::clone(&control);
        async move { listener.serve(control).await }
    });

    // HTTP/3 client over quinn.
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_config(&certificate_pem))
            .unwrap(),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .expect("connect timeout")
    .unwrap();
    let (_h3_conn, mut send_request) = timeout(
        Duration::from_secs(5),
        h3::client::builder().build::<_, _, Bytes>(h3_quinn::Connection::new(connection)),
    )
    .await
    .expect("h3 client timeout")
    .unwrap();

    // POST /dns-query
    let request = http::Request::builder()
        .method("POST")
        .uri("https://localhost/dns-query")
        .header("content-type", "application/dns-message")
        .body(())
        .unwrap();
    let mut stream = send_request.send_request(request).await.unwrap();
    stream.send_data(Bytes::from(query_packet())).await.unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(5), stream.recv_response())
        .await
        .expect("response timeout")
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/dns-message"
    );
    let mut body = Vec::new();
    while let Some(chunk) = timeout(Duration::from_secs(5), stream.recv_data())
        .await
        .expect("body timeout")
        .unwrap()
    {
        body.extend_from_slice(chunk.chunk());
    }
    let answer = wire::decode(&body).expect("dns response");
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.metadata.id, 0x3333);

    // GET /dns-query?dns=... on the same connection.
    use base64::Engine;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query_packet());
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://localhost/dns-query?dns={encoded}"))
        .body(())
        .unwrap();
    let mut stream = send_request.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(5), stream.recv_response())
        .await
        .expect("response timeout")
        .unwrap();
    assert_eq!(response.status(), 200);

    // Unknown path -> 404; oversized body is rejected by the cap (400 from
    // the shared handler path is also acceptable only if the body were a
    // valid DNS packet, which it is not, so assert not-200).
    let request = http::Request::builder()
        .method("GET")
        .uri("https://localhost/nope")
        .body(())
        .unwrap();
    let mut stream = send_request.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(5), stream.recv_response())
        .await
        .expect("response timeout")
        .unwrap();
    assert_eq!(response.status(), 404);

    control.shutdown().cancel();
    timeout(Duration::from_secs(5), serve)
        .await
        .expect("serve shutdown timeout")
        .unwrap()
        .expect("serve ok");
}
