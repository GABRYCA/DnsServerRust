//! Integration tests for APP records and dynamic app loading.
//!
//! The dynamic-loading tests use the `tdns-app-example` cdylib when it has
//! been built for this target directory; they skip (with a note) otherwise.
//! `cargo build -p tdns-app-example && cargo test -p tdns-core` runs them.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tdns_core::{
    apps::{self, AppRecordContext, AppResponse, DnsApp, RequestInfo, record::AppRecordData},
    auth::AuthService,
    config::Config,
    control::ServerControl,
    server::DnsServer,
    zone::{FwdProtocol, FwdTarget, ZoneCreateOptions, ZoneKind},
};
use tdns_proto::{
    dns::{Message, Name, Query, RecordType, ResponseCode},
    record as rr, wire,
};
use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};

struct Running {
    control: Arc<ServerControl>,
    task: JoinHandle<tdns_core::Result<()>>,
    udp: SocketAddr,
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
    let control = Arc::clone(server.control());
    let task = tokio::spawn(server.run());
    Running {
        control,
        task,
        udp,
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

async fn udp_query(address: SocketAddr, message: &Message) -> Message {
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
    wire::decode(&buffer[..received]).unwrap()
}

fn add_app_record(
    control: &ServerControl,
    zone: &str,
    owner: &str,
    app: &str,
    class: &str,
    data: &str,
) {
    let record = AppRecordData::new(app, class, data)
        .unwrap()
        .to_record(name(owner), 60)
        .unwrap();
    control.zones().add_record(&name(zone), record).unwrap();
}

/// Answers A queries with a fixed address for its APP records.
struct WildApp {
    address: Ipv4Addr,
}

impl DnsApp for WildApp {
    fn name(&self) -> &str {
        "wild-app"
    }

    fn app_class_path(&self) -> Option<&str> {
        Some("Wild.App")
    }

    fn app_record(
        &self,
        request: &RequestInfo,
        context: &AppRecordContext<'_>,
    ) -> Option<AppResponse> {
        assert_eq!(context.data.app_name(), "wild-app");
        if request.qtype != RecordType::A {
            return None;
        }
        Some(AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: true,
            answers: vec![rr::a(request.name.clone(), 30, self.address)],
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}

/// Explicitly claims every name with an empty authoritative answer.
struct ExplicitNodataApp;

impl DnsApp for ExplicitNodataApp {
    fn name(&self) -> &str {
        "explicit-nodata-app"
    }

    fn app_class_path(&self) -> Option<&str> {
        Some("ExplicitNodata.App")
    }

    fn app_record(
        &self,
        _request: &RequestInfo,
        _context: &AppRecordContext<'_>,
    ) -> Option<AppResponse> {
        Some(AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: true,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}

/// Never produces a response.
struct SilentApp;

impl DnsApp for SilentApp {
    fn name(&self) -> &str {
        "silent-app"
    }

    fn app_class_path(&self) -> Option<&str> {
        Some("Silent.App")
    }
}

#[tokio::test]
async fn app_record_answers_through_the_pipeline() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running.control.apps().replace(vec![Arc::new(WildApp {
        address: Ipv4Addr::new(192, 0, 2, 77),
    })]);
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "wild-app",
        "Wild.App",
        "-",
    );

    let response = udp_query(running.udp, &query("app.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1);
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 77)),
        other => panic!("unexpected answer {other:?}"),
    }
    running.stop().await;
}

#[tokio::test]
async fn app_record_matches_ancestors_and_wildcards() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running.control.apps().replace(vec![Arc::new(WildApp {
        address: Ipv4Addr::new(192, 0, 2, 78),
    })]);
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "wild-app",
        "Wild.App",
        "-",
    );
    add_app_record(
        &running.control,
        "example.com.",
        "*.wild.example.com.",
        "wild-app",
        "Wild.App",
        "-",
    );

    // APP at an ancestor of the question.
    let response = udp_query(running.udp, &query("deep.app.example.com.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1, "{response:?}");

    // APP at a wildcard owner.
    let response = udp_query(running.udp, &query("x.wild.example.com.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1, "{response:?}");

    // A name with an ordinary record does not consult the ancestor APP.
    running
        .control
        .zones()
        .add_record(
            &name("example.com."),
            rr::a(name("plain.example.com."), 60, Ipv4Addr::new(192, 0, 2, 1)),
        )
        .unwrap();
    let response = udp_query(running.udp, &query("plain.example.com.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1);
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 1)),
        other => panic!("unexpected answer {other:?}"),
    }
    running.stop().await;
}

#[tokio::test]
async fn missing_app_handler_is_servfail_with_soa() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    // No apps registered at all.
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "not-loaded",
        "Nope.App",
        "-",
    );
    let response = udp_query(running.udp, &query("app.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    running.stop().await;
}

#[tokio::test]
async fn silent_handler_is_nodata_at_owner_and_nxdomain_below() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running.control.apps().replace(vec![Arc::new(SilentApp)]);
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "silent-app",
        "Silent.App",
        "-",
    );

    // Owner match with no handler records: NODATA + SOA.
    let response = udp_query(running.udp, &query("app.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );

    // Below the owner: NXDOMAIN + SOA.
    let response = udp_query(running.udp, &query("sub.app.example.com.", RecordType::A)).await;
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
async fn explicit_empty_app_answer_is_nodata_below_the_owner() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running
        .control
        .apps()
        .replace(vec![Arc::new(ExplicitNodataApp)]);
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "explicit-nodata-app",
        "ExplicitNodata.App",
        "-",
    );

    // Below the owner the handler's explicit empty answer is NODATA + SOA,
    // not the NXDOMAIN an abstention (None) would produce.
    let response = udp_query(running.udp, &query("sub.app.example.com.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    running.stop().await;
}

#[tokio::test]
async fn app_queries_are_refused_and_any_hides_app() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running.control.apps().replace(vec![Arc::new(SilentApp)]);
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "silent-app",
        "Silent.App",
        "-",
    );

    let response = udp_query(
        running.udp,
        &query("app.example.com.", apps::record::APP_RECORD_TYPE),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    let response = udp_query(running.udp, &query("app.example.com.", RecordType::ANY)).await;
    assert!(
        response
            .answers
            .iter()
            .all(|record| !apps::record::is_app_type(record.record_type()))
    );
    running.stop().await;
}

#[tokio::test]
async fn forwarder_zone_falls_through_to_upstream() {
    // Upstream that answers every query with 192.0.2.99.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
                response.add_answer(rr::a(
                    question.name().clone(),
                    60,
                    Ipv4Addr::new(192, 0, 2, 99),
                ));
            }
            response.metadata.recursion_available = true;
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;
    running
        .control
        .zones()
        .create_with_options(
            &name("fwd.example."),
            ZoneCreateOptions {
                kind: ZoneKind::Forwarder {
                    targets: vec![FwdTarget {
                        socket: upstream_address,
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
    running.control.apps().replace(vec![Arc::new(SilentApp)]);
    add_app_record(
        &running.control,
        "fwd.example.",
        "app.fwd.example.",
        "silent-app",
        "Silent.App",
        "-",
    );

    // The APP handler produced nothing, so the query is forwarded.
    let response = udp_query(running.udp, &query("sub.app.fwd.example.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    running.stop().await;
}

#[tokio::test]
async fn explicit_empty_app_answer_short_circuits_forwarder_zone() {
    // Upstream that answers every query with 192.0.2.99.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
                response.add_answer(rr::a(
                    question.name().clone(),
                    60,
                    Ipv4Addr::new(192, 0, 2, 99),
                ));
            }
            response.metadata.recursion_available = true;
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;
    running
        .control
        .zones()
        .create_with_options(
            &name("fwd.example."),
            ZoneCreateOptions {
                kind: ZoneKind::Forwarder {
                    targets: vec![FwdTarget {
                        socket: upstream_address,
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
    running
        .control
        .apps()
        .replace(vec![Arc::new(ExplicitNodataApp)]);
    add_app_record(
        &running.control,
        "fwd.example.",
        "app.fwd.example.",
        "explicit-nodata-app",
        "ExplicitNodata.App",
        "-",
    );

    // The handler's explicit empty answer is terminal: the upstream is
    // never queried (it would have answered 192.0.2.99).
    let response = udp_query(running.udp, &query("sub.app.fwd.example.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.answers.is_empty(), "{response:?}");
    running.stop().await;
}

/// Locate the example plugin built for this target directory.
fn example_library() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let target = executable.parent()?.parent()?;
    let candidates = if cfg!(windows) {
        vec!["tdns_app_example.dll"]
    } else if cfg!(target_os = "macos") {
        vec!["libtdns_app_example.dylib"]
    } else {
        vec!["libtdns_app_example.so"]
    };
    candidates
        .into_iter()
        .map(|candidate| target.join(candidate))
        .find(|path| path.is_file())
}

#[tokio::test]
async fn example_plugin_loads_from_app_folder() {
    let Some(library) = example_library() else {
        eprintln!("skipping: tdns-app-example has not been built");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let apps_folder = dir.path().join("apps");
    let app_folder = apps_folder.join("Wild-IP");
    std::fs::create_dir_all(&app_folder).unwrap();
    std::fs::copy(&library, app_folder.join(library.file_name().unwrap())).unwrap();
    std::fs::write(
        app_folder.join("app.toml"),
        format!(
            "library = {:?}\nname = \"Wild IP\"\npreference = 10\nconfig = \"ip=192.0.2.9;ttl=30\"\n",
            library.file_name().unwrap().to_string_lossy()
        ),
    )
    .unwrap();

    let mut config = Config::default();
    config.apps.folder = apps_folder;
    let running = start(config).await;

    let loaded = running.control.apps().find("Wild IP").expect("app loaded");
    assert_eq!(loaded.app_class_path(), Some("WildIp.App"));

    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    add_app_record(
        &running.control,
        "example.com.",
        "wild.example.com.",
        "Wild IP",
        "WildIp.App",
        "-",
    );
    let response = udp_query(running.udp, &query("wild.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1, "{response:?}");
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 9)),
        other => panic!("unexpected answer {other:?}"),
    }
    running.stop().await;
}

/// Locate the Auto PTR plugin built for this target directory.
fn autoptr_library() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let target = executable.parent()?.parent()?;
    let candidates = if cfg!(windows) {
        vec!["tdns_app_autoptr.dll"]
    } else if cfg!(target_os = "macos") {
        vec!["libtdns_app_autoptr.dylib"]
    } else {
        vec!["libtdns_app_autoptr.so"]
    };
    candidates
        .into_iter()
        .map(|candidate| target.join(candidate))
        .find(|path| path.is_file())
}

#[tokio::test]
async fn autoptr_plugin_answers_ptr_and_nodata_from_app_folder() {
    let Some(library) = autoptr_library() else {
        eprintln!("skipping: tdns-app-autoptr has not been built");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let apps_folder = dir.path().join("apps");
    let app_folder = apps_folder.join("Auto-PTR");
    std::fs::create_dir_all(&app_folder).unwrap();
    std::fs::copy(&library, app_folder.join(library.file_name().unwrap())).unwrap();
    std::fs::write(
        app_folder.join("app.toml"),
        format!(
            "library = {:?}\nname = \"Auto PTR\"\npreference = 10\n",
            library.file_name().unwrap().to_string_lossy()
        ),
    )
    .unwrap();

    let mut config = Config::default();
    config.apps.folder = apps_folder;
    let running = start(config).await;

    let loaded = running.control.apps().find("Auto PTR").expect("app loaded");
    assert_eq!(loaded.app_class_path(), Some("AutoPtr.App"));

    running
        .control
        .zones()
        .create(&name("168.192.in-addr.arpa."))
        .unwrap();
    add_app_record(
        &running.control,
        "168.192.in-addr.arpa.",
        "168.192.in-addr.arpa.",
        "Auto PTR",
        "AutoPtr.App",
        r#"{"prefix":"","suffix":".example.com","ipSeparator":"-"}"#,
    );

    // PTR below the owner is synthesized from the reverse name.
    let response = udp_query(
        running.udp,
        &query("1.0.168.192.in-addr.arpa.", RecordType::PTR),
    )
    .await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.metadata.authoritative);
    assert_eq!(response.answers.len(), 1, "{response:?}");
    assert_eq!(response.answers[0].ttl, 60);
    match &response.answers[0].data {
        tdns_proto::dns::RData::PTR(target) => {
            assert_eq!(target.0, name("192-168-0-1.example.com."))
        }
        other => panic!("unexpected answer {other:?}"),
    }

    // Non-PTR below the owner is an explicit NODATA with the zone SOA.
    let response = udp_query(
        running.udp,
        &query("1.0.168.192.in-addr.arpa.", RecordType::A),
    )
    .await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    running.stop().await;
}

#[tokio::test]
async fn weighted_round_robin_builtin_answers_address_and_cname() {
    let running = start(Config::default()).await;
    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    running
        .control
        .apps()
        .replace(vec![Arc::new(apps::WeightedRoundRobinApp)]);

    // Single surviving entry (the other is disabled / weight 0), so the
    // weighted pick is deterministic.
    add_app_record(
        &running.control,
        "example.com.",
        "app.example.com.",
        "Weighted Round Robin",
        "WeightedRoundRobin.Address",
        r#"{"ipv4Addresses":[
            {"address":"192.0.2.1","weight":5,"enabled":false},
            {"address":"192.0.2.2","weight":0},
            {"address":"192.0.2.3","weight":1}
        ]}"#,
    );
    let response = udp_query(running.udp, &query("app.example.com.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1, "{response:?}");
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 3)),
        other => panic!("unexpected answer {other:?}"),
    }

    add_app_record(
        &running.control,
        "example.com.",
        "alias.example.com.",
        "Weighted Round Robin",
        "WeightedRoundRobin.CNAME",
        r#"{"cnames":[{"domain":"target.example.com","weight":1}]}"#,
    );
    let response = udp_query(running.udp, &query("alias.example.com.", RecordType::CNAME)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1, "{response:?}");
    match &response.answers[0].data {
        tdns_proto::dns::RData::CNAME(target) => {
            assert_eq!(target.0, name("target.example.com."))
        }
        other => panic!("unexpected answer {other:?}"),
    }
    running.stop().await;
}

/// Locate the Wild IP plugin built for this target directory.
fn wildip_library() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let target = executable.parent()?.parent()?;
    let candidates = if cfg!(windows) {
        vec!["tdns_app_wildip.dll"]
    } else if cfg!(target_os = "macos") {
        vec!["libtdns_app_wildip.dylib"]
    } else {
        vec!["libtdns_app_wildip.so"]
    };
    candidates
        .into_iter()
        .map(|candidate| target.join(candidate))
        .find(|path| path.is_file())
}

#[tokio::test]
async fn wildip_plugin_answers_embedded_ips_from_app_folder() {
    let Some(library) = wildip_library() else {
        eprintln!("skipping: tdns-app-wildip has not been built");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let apps_folder = dir.path().join("apps");
    let app_folder = apps_folder.join("Wild-IP-Full");
    std::fs::create_dir_all(&app_folder).unwrap();
    std::fs::copy(&library, app_folder.join(library.file_name().unwrap())).unwrap();
    std::fs::write(
        app_folder.join("app.toml"),
        format!(
            "library = {:?}\nname = \"Wild IP\"\npreference = 10\n",
            library.file_name().unwrap().to_string_lossy()
        ),
    )
    .unwrap();

    let mut config = Config::default();
    config.apps.folder = apps_folder;
    let running = start(config).await;

    let loaded = running.control.apps().find("Wild IP").expect("app loaded");
    assert_eq!(loaded.app_class_path(), Some("WildIp.App"));

    running
        .control
        .zones()
        .create(&name("example.com."))
        .unwrap();
    add_app_record(
        &running.control,
        "example.com.",
        "ip.example.com.",
        "Wild IP",
        "WildIp.App",
        "",
    );

    // Dotted decimal IPv4 embedded in the subdomain.
    let response = udp_query(
        running.udp,
        &query("192.168.1.10.ip.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1, "{response:?}");
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => {
            assert_eq!(address.0, Ipv4Addr::new(192, 168, 1, 10))
        }
        other => panic!("unexpected answer {other:?}"),
    }

    // Non-A/AAAA below the owner is an explicit NODATA with the zone SOA.
    let response = udp_query(
        running.udp,
        &query("192.168.1.10.ip.example.com.", RecordType::TXT),
    )
    .await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    running.stop().await;
}

#[tokio::test]
async fn rebinding_protection_strips_private_answers_through_the_pipeline() {
    // Upstream that answers every A query with a private address.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            for question in &query.queries {
                response.add_query(question.clone());
                response.add_answer(rr::a(
                    question.name().clone(),
                    60,
                    Ipv4Addr::new(192, 168, 55, 5),
                ));
            }
            response.metadata.recursion_available = true;
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;
    let mut protection = apps::RebindingProtectionApp::default();
    protection.initialize("").expect("rebinding defaults");
    running.control.apps().replace(vec![Arc::new(protection)]);

    // Public name resolving to a private address: stripped by the app.
    let response = udp_query(running.udp, &query("rebind.example.com.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert!(response.answers.is_empty(), "{response:?}");

    // Private domain (home.arpa by default): the answer survives.
    let response = udp_query(running.udp, &query("host.home.arpa.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1, "{response:?}");
    running.stop().await;
}

#[tokio::test]
async fn nxdomain_override_rewrites_upstream_nxdomain_through_the_pipeline() {
    // Upstream that answers every query with NXDOMAIN.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((received, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let query = wire::decode(&buffer[..received]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.metadata.response_code = ResponseCode::NXDomain;
            for question in &query.queries {
                response.add_query(question.clone());
            }
            response.metadata.recursion_available = true;
            let _ = upstream
                .send_to(&wire::encode(&response).unwrap(), peer)
                .await;
        }
    });

    let mut config = Config::default();
    config.recursion.forwarders = vec![upstream_address];
    let running = start(config).await;
    let mut app = apps::NxDomainOverrideApp::default();
    app.initialize(
        r#"{"defaultTtl":120,"domainSetMap":{"*":["fallback"]},"sets":[{"name":"fallback","addresses":["192.0.2.99"]}]}"#,
    )
    .expect("nxdomain-override config");
    running.control.apps().replace(vec![Arc::new(app)]);

    let response = udp_query(running.udp, &query("missing.example.com.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1, "{response:?}");
    assert_eq!(response.answers[0].ttl, 120);
    match &response.answers[0].data {
        tdns_proto::dns::RData::A(address) => {
            assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 99))
        }
        other => panic!("unexpected answer {other:?}"),
    }
    running.stop().await;
}

#[tokio::test]
async fn nx_domain_blocks_names_through_the_pipeline() {
    let running = start(Config::default()).await;
    let mut app = apps::NxDomainApp::default();
    app.set_server_domain("dns-server");
    app.initialize(
        r#"{"enableBlocking":true,"allowTxtBlockingReport":true,"blocked":["mask.icloud.com"]}"#,
    )
    .expect("nx-domain config");
    running.control.apps().replace(vec![Arc::new(app)]);

    let response = udp_query(running.udp, &query("mask.icloud.com.", RecordType::A)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NXDomain,
        "{response:?}"
    );
    assert!(!response.metadata.authoritative);
    assert_eq!(response.authorities.len(), 1, "{response:?}");
    assert_eq!(response.authorities[0].record_type(), RecordType::SOA);
    assert_eq!(response.authorities[0].name.to_string(), "icloud.com.");

    let response = udp_query(running.udp, &query("sub.mask.icloud.com.", RecordType::TXT)).await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NoError,
        "{response:?}"
    );
    assert_eq!(response.answers.len(), 1, "{response:?}");
    running.stop().await;
}

async fn expect_no_udp_response(address: SocketAddr, message: &Message) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&wire::encode(message).unwrap(), address)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    match timeout(Duration::from_millis(250), socket.recv_from(&mut buffer)).await {
        Err(_) => {}
        Ok(Ok((received, _))) => {
            panic!(
                "unexpected response: {:?}",
                wire::decode(&buffer[..received])
            );
        }
        Ok(Err(error)) => panic!("recv error: {error}"),
    }
}

#[tokio::test]
async fn drop_requests_controller_drops_blocked_queries_through_the_pipeline() {
    let running = start(Config::default()).await;
    let origin = name("example.com.");
    running.control.zones().create(&origin).unwrap();
    running
        .control
        .zones()
        .add_record(
            &origin,
            rr::a(name("ok.example.com."), 60, Ipv4Addr::new(192, 0, 2, 1)),
        )
        .unwrap();

    let mut app = apps::DropRequestsApp::default();
    app.initialize(
        r#"{
            "enableBlocking": true,
            "blockedQuestions": [
                {"name": "blocked.example.com", "blockZone": true, "type": "A"},
                {"type": "ANY"}
            ]
        }"#,
    )
    .expect("drop-requests config");
    running.control.apps().replace(vec![Arc::new(app)]);

    // Unmatched query answered normally.
    let response = udp_query(running.udp, &query("ok.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);

    // Blocked question is silently dropped, including subdomains.
    expect_no_udp_response(running.udp, &query("blocked.example.com.", RecordType::A)).await;
    expect_no_udp_response(
        running.udp,
        &query("sub.blocked.example.com.", RecordType::A),
    )
    .await;
    // Type filter: AAAA for the same name is not dropped.
    let response = udp_query(
        running.udp,
        &query("blocked.example.com.", RecordType::AAAA),
    )
    .await;
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::NXDomain,
        "{response:?}"
    );
    assert!(response.answers.is_empty());
    // Type-only ANY blocks ANY queries only.
    expect_no_udp_response(running.udp, &query("ok.example.com.", RecordType::ANY)).await;
    let response = udp_query(running.udp, &query("ok.example.com.", RecordType::A)).await;
    assert_eq!(response.answers.len(), 1);

    // Allowed networks win over blocked networks and blocked questions.
    let mut app = apps::DropRequestsApp::default();
    app.initialize(
        r#"{
            "enableBlocking": true,
            "allowedNetworks": ["127.0.0.0/8"],
            "blockedNetworks": ["127.0.0.0/8"],
            "blockedQuestions": [{"name": "example.com", "blockZone": true}]
        }"#,
    )
    .expect("config");
    running.control.apps().replace(vec![Arc::new(app)]);
    let response = udp_query(running.udp, &query("ok.example.com.", RecordType::A)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);

    // Blocked network drops silently.
    let mut app = apps::DropRequestsApp::default();
    app.initialize(r#"{"enableBlocking": true, "blockedNetworks": ["127.0.0.0/8"]}"#)
        .expect("config");
    running.control.apps().replace(vec![Arc::new(app)]);
    expect_no_udp_response(running.udp, &query("ok.example.com.", RecordType::A)).await;

    running.stop().await;
}

#[test]
fn loader_and_registry_are_reexported() {
    // Keep the module paths used above stable.
    let _ = Path::new(".");
    assert!(apps::builtin_names().contains(&"synthesizer"));
}
