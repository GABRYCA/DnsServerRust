//! End-to-end tests for the Technitium-compatible HTTP API routes.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tdns_api::{ApiState, router};
use tdns_core::{
    auth::AuthService,
    cache::CacheKey,
    config::{ClusterConfig, ClusterRole, Config, ForwarderProtocol, RecursionMode},
    control::ServerControl,
    dnssec_validate::SecurityStatus,
    stats::QuerySource,
};
use tdns_proto::{
    dns::{DNSClass, Message, Name, OpCode, Query, RecordType, ResponseCode},
    message::Transport,
    name::NameExt,
    record,
};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";

struct TestServer {
    app: Router,
    control: Arc<ServerControl>,
    dir: tempfile::TempDir,
}

impl TestServer {
    fn new() -> Self {
        Self::with_config(|_, _| {})
    }

    fn with_config(configure: impl FnOnce(&mut Config, &std::path::Path)) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.apps.folder = dir.path().join("apps");
        config.recursion.mode = RecursionMode::Deny;
        configure(&mut config, dir.path());

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");

        Self {
            app: router(ApiState::new(Arc::clone(&control))),
            control,
            dir,
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, headers, body)
    }

    async fn get_json(&self, uri: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.send(get_request(uri)).await;
        (status, body_json(&body))
    }

    async fn post_form_json(&self, uri: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let (status, _, body) = self.send(form_request(uri, pairs)).await;
        (status, body_json(&body))
    }

    async fn login(&self) -> String {
        self.login_as("admin", PASSWORD).await
    }

    async fn login_as(&self, username: &str, password: &str) -> String {
        let (status, value) = self
            .post_form_json("/api/user/login", &[("user", username), ("pass", password)])
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["status"], "ok", "{value}");
        value["token"].as_str().expect("token").to_owned()
    }
}

fn body_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).expect("json body")
}

fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn with_peer(mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))));
    request
}

fn get_request(uri: &str) -> Request<Body> {
    with_peer(
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("request"),
    )
}

fn form_request(uri: &str, pairs: &[(&str, &str)]) -> Request<Body> {
    with_peer(
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(encode_pairs(pairs)))
            .expect("request"),
    )
}

fn bearer_request(method: Method, uri: &str, token: &str) -> Request<Body> {
    with_peer(
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request"),
    )
}

fn json_request(method: Method, uri: &str, token: &str, body: &Value) -> Request<Body> {
    with_peer(
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request"),
    )
}

async fn create_zone(server: &TestServer, token: &str, zone: &str) -> Value {
    let query = encode_pairs(&[("zone", zone), ("token", token)]);
    let (status, value) = server.get_json(&format!("/api/zones/create?{query}")).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

async fn add_record(server: &TestServer, token: &str, pairs: &[(&str, &str)]) -> Value {
    let mut all = pairs.to_vec();
    all.push(("token", token));
    let (status, value) = server.post_form_json("/api/zones/records/add", &all).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

#[tokio::test]
async fn status_is_public_and_authenticated_shape() {
    let server = TestServer::new();

    for request in [
        get_request("/api/status"),
        with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/status")
                .body(Body::empty())
                .expect("request"),
        ),
    ] {
        let (status, _, body) = server.send(request).await;
        assert_eq!(status, StatusCode::OK);
        let value = body_json(&body);
        assert_eq!(value["hasDefaultCredentials"], false);
        assert_eq!(value["ssoEnabled"], false);
        assert_eq!(value["server"], "dns-server");
        assert_eq!(value["status"], "ok");
        assert!(value["version"].is_null());
    }

    let token = server.login().await;
    let (status, _, body) = server
        .send(get_request(&format!("/api/status?token={token}")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(value["hasDefaultCredentials"], false);
    assert_eq!(value["ssoEnabled"], false);
    assert_eq!(value["server"], "dns-server");
    assert_eq!(value["status"], "ok");
    assert!(value["zones"].is_number());
    assert!(value["stats"].is_object());
}

#[tokio::test]
async fn login_logout_and_session_details() {
    let server = TestServer::new();

    // POST form login with includeInfo.
    let (status, value) = server
        .post_form_json(
            "/api/user/login",
            &[
                ("user", "admin"),
                ("pass", PASSWORD),
                ("includeInfo", "true"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["username"], "admin");
    assert_eq!(value["displayName"], "admin");
    assert_eq!(value["type"], "Local");
    assert_eq!(value["isSsoUser"], false);
    assert_eq!(value["totpEnabled"], false);
    let token = value["token"].as_str().expect("token").to_owned();
    assert_eq!(value["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(value["info"]["dnsServerDomain"], "dns-server");
    assert_eq!(value["info"]["permissions"]["Zones"]["canView"], true);
    assert_eq!(value["info"]["permissions"]["Zones"]["canModify"], true);
    assert_eq!(value["info"]["permissions"]["Zones"]["canDelete"], true);
    assert!(value["info"]["uptimestamp"].is_string());

    // GET query login works too.
    let query = encode_pairs(&[("user", "admin"), ("pass", PASSWORD)]);
    let (status, value) = server.get_json(&format!("/api/user/login?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert!(value["token"].is_string());

    // Wrong password: HTTP 200 with upstream error envelope.
    let (status, value) = server
        .post_form_json("/api/user/login", &[("user", "admin"), ("pass", "wrong")])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "error");
    assert!(value["errorMessage"].is_string());
    assert!(value.get("token").is_none());

    // Missing token on a protected route.
    let (status, value) = server.get_json("/api/zones/list").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "invalid-token");

    // The token parameter authenticates, and a Bearer header does as well.
    let (status, value) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert!(value["response"]["zones"].is_array());

    let (status, _, body) = server
        .send(bearer_request(Method::GET, "/api/zones/list", &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["status"], "ok");

    // Session details include permissions even without includeInfo at login.
    let (status, value) = server
        .get_json(&format!("/api/user/session/get?token={token}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["username"], "admin");
    assert_eq!(value["info"]["permissions"]["Zones"]["canView"], true);
    assert!(value["info"]["dnsServerDomain"].is_string());

    // Logout revokes the token.
    let (status, value) = server
        .get_json(&format!("/api/user/logout?token={token}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    let (_, value) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    assert_eq!(value["status"], "invalid-token");
}

#[tokio::test]
async fn zone_and_record_compat_lifecycle() {
    let server = TestServer::new();
    let token = server.login().await;

    let created = create_zone(&server, &token, "example.com").await;
    assert_eq!(created["status"], "ok");
    assert_eq!(created["response"]["domain"], "example.com");

    let (_, duplicate) = server
        .get_json(&format!("/api/zones/create?zone=example.com&token={token}"))
        .await;
    assert_eq!(duplicate["status"], "error");
    assert!(
        duplicate["errorMessage"]
            .as_str()
            .expect("message")
            .contains("Zone already exists")
    );

    let (_, list) = server
        .get_json(&format!(
            "/api/zones/list?filterName=example*&pageNumber=1&zonesPerPage=10&token={token}"
        ))
        .await;
    assert_eq!(list["status"], "ok");
    assert_eq!(list["response"]["pageNumber"], 1);
    assert_eq!(list["response"]["totalPages"], 1);
    assert_eq!(list["response"]["totalZones"], 1);
    let zone = &list["response"]["zones"][0];
    assert_eq!(zone["name"], "example.com");
    assert_eq!(zone["type"], "Primary");
    assert!(zone["soaSerial"].is_number());
    assert_eq!(zone["disabled"], false);
    assert_eq!(zone["dnssecStatus"], "Unsigned");

    // A record with a suffixed TTL.
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "www.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.10"),
            ("ttl", "5m"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok");
    assert_eq!(added["response"]["zone"]["name"], "example.com");
    let record = &added["response"]["addedRecord"];
    assert_eq!(record["name"], "www.example.com");
    assert_eq!(record["type"], "A");
    assert_eq!(record["ttl"], 300);
    assert_eq!(record["ttlString"], "5m");
    assert_eq!(record["rData"]["ipAddress"], "192.0.2.10");

    // Duplicate add without overwrite fails.
    let duplicate = add_record(
        &server,
        &token,
        &[
            ("domain", "www.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.10"),
        ],
    )
    .await;
    assert_eq!(duplicate["status"], "error");
    assert!(
        duplicate["errorMessage"]
            .as_str()
            .expect("message")
            .contains("already exists")
    );

    // A second A record and a TXT / MX / AAAA / SRV record.
    add_record(
        &server,
        &token,
        &[
            ("domain", "www.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.11"),
        ],
    )
    .await;
    let txt = add_record(
        &server,
        &token,
        &[
            ("domain", "txt.example.com"),
            ("type", "TXT"),
            ("text", "hello world"),
            ("ttl", "60"),
        ],
    )
    .await;
    assert_eq!(
        txt["response"]["addedRecord"]["rData"]["text"],
        "hello world"
    );
    assert_eq!(
        txt["response"]["addedRecord"]["rData"]["characterStrings"][0],
        "hello world"
    );
    let mx = add_record(
        &server,
        &token,
        &[
            ("domain", "example.com"),
            ("type", "MX"),
            ("preference", "10"),
            ("exchange", "mail.example.com"),
        ],
    )
    .await;
    assert_eq!(mx["response"]["addedRecord"]["rData"]["preference"], 10);
    assert_eq!(
        mx["response"]["addedRecord"]["rData"]["exchange"],
        "mail.example.com"
    );
    add_record(
        &server,
        &token,
        &[
            ("domain", "v6.example.com"),
            ("type", "AAAA"),
            ("ipAddress", "2001:db8::1"),
        ],
    )
    .await;
    let srv = add_record(
        &server,
        &token,
        &[
            ("domain", "_sip._tcp.example.com"),
            ("type", "SRV"),
            ("priority", "1"),
            ("weight", "2"),
            ("port", "5060"),
            ("target", "sip.example.com"),
        ],
    )
    .await;
    assert_eq!(srv["response"]["addedRecord"]["rData"]["port"], 5060);
    assert_eq!(
        srv["response"]["addedRecord"]["rData"]["target"],
        "sip.example.com"
    );

    // CNAME forces overwrite after the first one.
    let cname = add_record(
        &server,
        &token,
        &[
            ("domain", "alias.example.com"),
            ("type", "CNAME"),
            ("cname", "www.example.com"),
        ],
    )
    .await;
    assert_eq!(
        cname["response"]["addedRecord"]["rData"]["cname"],
        "www.example.com"
    );
    let cname_again = add_record(
        &server,
        &token,
        &[
            ("domain", "alias.example.com"),
            ("type", "CNAME"),
            ("cname", "v6.example.com"),
        ],
    )
    .await;
    assert_eq!(cname_again["status"], "error");
    assert!(
        cname_again["errorMessage"]
            .as_str()
            .expect("message")
            .contains("Record already exists")
    );
    let cname_overwrite = add_record(
        &server,
        &token,
        &[
            ("domain", "alias.example.com"),
            ("type", "CNAME"),
            ("cname", "v6.example.com"),
            ("overwrite", "true"),
        ],
    )
    .await;
    assert_eq!(cname_overwrite["status"], "ok");

    // records/get for one owner and for the whole zone.
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=www.example.com&zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(got["status"], "ok");
    assert_eq!(got["response"]["zone"]["name"], "example.com");
    let records = got["response"]["records"].as_array().expect("records");
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|record| record["type"] == "A"));
    assert_eq!(records[0]["ttl"], 300);

    let (_, all) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=example.com&zone=example.com&listZone=true&token={token}"
        ))
        .await;
    let all_records = all["response"]["records"].as_array().expect("records");
    let types: Vec<&str> = all_records
        .iter()
        .map(|record| record["type"].as_str().expect("type"))
        .collect();
    for expected in ["SOA", "NS", "A", "AAAA", "TXT", "MX", "SRV", "CNAME"] {
        assert!(types.contains(&expected), "missing {expected} in {types:?}");
    }

    // Delete a specific A record.
    let deleted = add_record_delete(
        &server,
        &token,
        &[
            ("domain", "www.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.10"),
        ],
    )
    .await;
    assert_eq!(deleted["status"], "ok");
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=www.example.com&zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(
        got["response"]["records"]
            .as_array()
            .expect("records")
            .len(),
        1
    );
    assert_eq!(
        got["response"]["records"][0]["rData"]["ipAddress"],
        "192.0.2.11"
    );

    // Deleting a CNAME removes the RRset without a target.
    let deleted = add_record_delete(
        &server,
        &token,
        &[("domain", "alias.example.com"), ("type", "CNAME")],
    )
    .await;
    assert_eq!(deleted["status"], "ok");
    let deleted_again = add_record_delete(
        &server,
        &token,
        &[("domain", "alias.example.com"), ("type", "CNAME")],
    )
    .await;
    assert_eq!(deleted_again["status"], "error");
    assert!(
        deleted_again["errorMessage"]
            .as_str()
            .expect("message")
            .contains("no such record exists")
    );

    // Export is plain text with an attachment filename.
    let (status, headers, body) = server
        .send(get_request(&format!(
            "/api/zones/export?zone=example.com&token={token}"
        )))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/plain")
    );
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment;filename=example.com.zone"
    );
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(text.contains("$ORIGIN example.com."));
    assert!(text.contains("www.example.com."));

    // Resync only applies to secondary/stub zones.
    let (_, resync) = server
        .get_json(&format!("/api/zones/resync?zone=example.com&token={token}"))
        .await;
    assert_eq!(resync["status"], "error");

    // Disable removes the zone from service; enable brings it back.
    let (_, disabled) = server
        .get_json(&format!(
            "/api/zones/disable?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(disabled["status"], "ok");
    let (_, listed) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    let disabled_zone = listed["response"]["zones"]
        .as_array()
        .and_then(|zones| zones.iter().find(|zone| zone["name"] == "example.com"))
        .expect("disabled zone is listed");
    assert_eq!(disabled_zone["disabled"], true);
    assert_eq!(disabled_zone["type"], "Primary");
    let (_, enabled) = server
        .get_json(&format!("/api/zones/enable?zone=example.com&token={token}"))
        .await;
    assert_eq!(enabled["status"], "ok");
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=www.example.com&zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(got["status"], "ok");

    // Reverse-zone notation for literal IP addresses.
    let reverse = create_zone(&server, &token, "192.0.2.1").await;
    assert_eq!(reverse["status"], "ok");
    assert_eq!(reverse["response"]["domain"], "1.2.0.192.in-addr.arpa");

    // Secondary zone creation; non-TCP transfer protocols are rejected.
    let secondary = create_zone_with(
        &server,
        &token,
        &[
            ("zone", "secondary.example"),
            ("type", "Secondary"),
            ("primaryNameServerAddresses", "192.0.2.53"),
        ],
    )
    .await;
    assert_eq!(secondary["status"], "ok");
    assert_eq!(secondary["response"]["domain"], "secondary.example");
    let bad_secondary = create_zone_with(
        &server,
        &token,
        &[
            ("zone", "bad-secondary.example"),
            ("type", "Secondary"),
            ("primaryNameServerAddresses", "192.0.2.53"),
            ("zoneTransferProtocol", "Tls"),
        ],
    )
    .await;
    assert_eq!(bad_secondary["status"], "error");

    // Bulk delete reports deleted and failed names.
    let (_, bulk) = server
        .get_json(&format!(
            "/api/zones/delete?zones=example.com,missing.example&token={token}"
        ))
        .await;
    assert_eq!(bulk["status"], "ok");
    assert_eq!(bulk["response"]["deleted"], json!(["example.com"]));
    assert!(bulk["response"]["failed"]["missing.example"].is_string());
    let (_, list) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    let names: Vec<&str> = list["response"]["zones"]
        .as_array()
        .expect("zones")
        .iter()
        .map(|zone| zone["name"].as_str().expect("name"))
        .collect();
    assert!(!names.contains(&"example.com"));
    assert!(names.contains(&"secondary.example"));
}

async fn create_zone_with(server: &TestServer, token: &str, pairs: &[(&str, &str)]) -> Value {
    let mut all = pairs.to_vec();
    all.push(("token", token));
    let (status, value) = server.post_form_json("/api/zones/create", &all).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

async fn add_record_delete(server: &TestServer, token: &str, pairs: &[(&str, &str)]) -> Value {
    let mut all = pairs.to_vec();
    all.push(("token", token));
    let (status, value) = server
        .post_form_json("/api/zones/records/delete", &all)
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

#[tokio::test]
async fn read_only_secondary_blocks_compat_mutations_with_compat_envelope() {
    let server = TestServer::with_config(|config, dir| {
        config.cluster = ClusterConfig {
            enabled: true,
            role: ClusterRole::Secondary,
            primary_url: Some("http://127.0.0.1:9".into()),
            state_file: Some(dir.join("cluster-state.json")),
            ..ClusterConfig::default()
        };
        assert!(config.cluster.secondary_read_only);
    });
    let token = server.login().await;

    let (_, list) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    assert_eq!(list["status"], "ok");
    assert_eq!(list["response"]["zones"], json!([]));

    // GET mutation, POST form mutation and form cache flush all get the
    // compatibility error envelope instead of a native HTTP 409.
    let (status, value) = server
        .get_json(&format!(
            "/api/zones/create?zone=blocked.example&token={token}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "error");
    assert!(
        value["errorMessage"]
            .as_str()
            .expect("message")
            .contains("read-only cluster secondary"),
        "{value}"
    );

    let (status, value) = server
        .post_form_json(
            "/api/zones/create",
            &[("zone", "blocked2.example"), ("token", &token)],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "error");
    assert!(
        value["errorMessage"]
            .as_str()
            .expect("message")
            .contains("read-only cluster secondary"),
        "{value}"
    );

    let (status, value) = server
        .post_form_json("/api/cache/flush", &[("token", &token)])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "error");
    assert!(
        value["errorMessage"]
            .as_str()
            .expect("message")
            .contains("read-only cluster secondary"),
        "{value}"
    );
    let (_, list) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    assert_eq!(list["response"]["zones"], json!([]));

    // Dashboard blocking controls and manual overrides are mutations too.
    for path in [
        "/api/settings/set?enableBlocking=true",
        "/api/settings/temporaryDisableBlocking?minutes=5",
        "/api/blocked/add?domain=example.com",
        "/api/blocked/delete?domain=example.com",
        "/api/allowed/add?domain=example.com",
        "/api/allowed/delete?domain=example.com",
    ] {
        let (_, value) = server.get_json(&format!("{path}&token={token}")).await;
        assert_eq!(value["status"], "error", "{path}: {value}");
        assert!(
            value["errorMessage"]
                .as_str()
                .expect("message")
                .contains("read-only cluster secondary"),
            "{path}: {value}"
        );
    }
    // Read-only dashboard endpoints keep working.
    let (_, stats) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastHour&token={token}"
        ))
        .await;
    assert_eq!(stats["status"], "ok");
    let (_, logs) = server
        .get_json(&format!("/api/logs/query?token={token}"))
        .await;
    assert_eq!(logs["status"], "ok");

    // Native flush keeps its HTTP 409 and node-local logout still works.
    let (status, _, _) = server
        .send(bearer_request(Method::POST, "/api/cache/flush", &token))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, value) = server
        .get_json(&format!("/api/user/logout?token={token}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
}

#[tokio::test]
async fn metrics_and_cache_flush_modes() {
    let server = TestServer::new();
    let token = server.login().await;
    server.control.stats().record(
        QuerySource::Authoritative,
        ResponseCode::NoError,
        RecordType::A,
    );

    let (status, value) = server
        .get_json(&format!("/api/dashboard/metrics/json?token={token}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert!(value["response"]["uptimestamp"].is_string());
    assert!(value["response"]["uptimeSeconds"].is_number());
    let counters = &value["response"]["lifetimeCounters"];
    assert_eq!(counters["totalQueries"], 1);
    assert_eq!(counters["totalNoError"], 1);
    assert_eq!(counters["totalAuthoritative"], 1);
    assert_eq!(counters["totalClients"], 0);

    let (status, headers, body) = server
        .send(get_request(&format!(
            "/api/dashboard/metrics/text?token={token}"
        )))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/plain")
    );
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(text.contains("# TYPE queries_total counter"));
    assert!(text.contains("queries_total 1"));
    assert!(text.contains("no_error_total 1"));
    assert!(text.contains("authoritative_total 1"));
    assert!(text.contains("uptime_seconds "));
    assert!(text.contains("start_time "));

    // Compatibility mode: token parameter, HTTP 200 envelope.
    let (_, value) = server
        .get_json(&format!("/api/cache/flush?token={token}"))
        .await;
    assert_eq!(value["status"], "ok");
    assert_eq!(value["response"], json!({}));
    assert_eq!(value["server"], "dns-server");

    let (_, value) = server.get_json("/api/cache/flush?token=not-a-token").await;
    assert_eq!(value["status"], "invalid-token");

    // Native mode: Bearer header, HTTP 200 with both shapes.
    let (status, _, body) = server
        .send(bearer_request(Method::POST, "/api/cache/flush", &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["response"], json!({}));

    // Native mode auth errors keep HTTP semantics.
    let (status, _, _) = server
        .send(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/api/cache/flush")
                .body(Body::empty())
                .expect("request"),
        ))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, body) = server
        .send(bearer_request(
            Method::POST,
            "/api/cache/flush",
            "not-a-token",
        ))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body_json(&body)["error"].is_string());
}

#[tokio::test]
async fn compat_permissions_and_rbac() {
    let server = TestServer::new();
    let admin = server.login().await;
    create_zone(&server, &admin, "rbac.example").await;

    server
        .control
        .auth()
        .create_user("viewer", "viewer password", &["Everyone".to_owned()], false)
        .expect("viewer");
    let viewer = server.login_as("viewer", "viewer password").await;

    // Everyone can view dashboard metrics, lists and apps.
    let (_, metrics) = server
        .get_json(&format!("/api/dashboard/metrics/json?token={viewer}"))
        .await;
    assert_eq!(metrics["status"], "ok");
    let (_, zones) = server
        .get_json(&format!("/api/zones/list?token={viewer}"))
        .await;
    assert_eq!(zones["status"], "ok");
    let (_, apps) = server
        .get_json(&format!("/api/apps/list?token={viewer}"))
        .await;
    assert_eq!(apps["status"], "ok");
    assert!(apps["response"]["apps"].is_array());

    // Viewer cannot create/delete zones or records.
    let denied = create_zone_with(&server, &viewer, &[("zone", "denied.example")]).await;
    assert_eq!(denied["status"], "error");
    assert_eq!(denied["errorMessage"], "Access was denied.");
    let denied = add_record(
        &server,
        &viewer,
        &[
            ("domain", "www.rbac.example"),
            ("type", "A"),
            ("ipAddress", "192.0.2.1"),
        ],
    )
    .await;
    assert_eq!(denied["status"], "error");
    assert_eq!(denied["errorMessage"], "Access was denied.");
    let (_, denied) = server
        .get_json(&format!("/api/cache/flush?token={viewer}"))
        .await;
    assert_eq!(denied["status"], "error");
    assert_eq!(denied["errorMessage"], "Access was denied.");

    // Native Bearer flush denies the viewer with 403.
    let (status, _, _) = server
        .send(bearer_request(Method::POST, "/api/cache/flush", &viewer))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn apps_compat_list_config_and_uninstall() {
    let server = TestServer::new();
    let token = server.login().await;

    let app_dir = server.dir.path().join("apps").join("Test-App");
    std::fs::create_dir_all(&app_dir).expect("app dir");
    std::fs::write(
        app_dir.join("app.toml"),
        "library = \"missing.dll\"\nname = \"Test App\"\nconfig = \"manifest\"\n",
    )
    .expect("manifest");

    let (_, listed) = server
        .get_json(&format!("/api/apps/list?token={token}"))
        .await;
    assert_eq!(listed["status"], "ok");
    let apps = listed["response"]["apps"].as_array().expect("apps");
    assert!(apps.iter().any(|app| app["name"] == "Test-App"));

    let (_, config) = server
        .get_json(&format!("/api/apps/config/get?name=Test-App&token={token}"))
        .await;
    assert_eq!(config["status"], "ok");
    assert_eq!(config["response"]["config"], "manifest");

    let (_, saved) = server
        .post_form_json(
            "/api/apps/config/set",
            &[
                ("name", "Test-App"),
                ("config", "from-compat"),
                ("token", &token),
            ],
        )
        .await;
    assert_eq!(saved["status"], "ok");
    assert_eq!(
        std::fs::read_to_string(app_dir.join("dnsApp.config")).expect("config"),
        "from-compat"
    );

    let (_, missing) = server
        .post_form_json(
            "/api/apps/config/set",
            &[("name", "Test-App"), ("token", &token)],
        )
        .await;
    assert_eq!(missing["status"], "error");
    assert!(
        missing["errorMessage"]
            .as_str()
            .expect("message")
            .contains("config")
    );

    let (_, removed) = server
        .get_json(&format!("/api/apps/uninstall?name=Test-App&token={token}"))
        .await;
    assert_eq!(removed["status"], "ok");
    assert!(!app_dir.exists());

    let (_, missing) = server
        .get_json(&format!("/api/apps/uninstall?name=Test-App&token={token}"))
        .await;
    assert_eq!(missing["status"], "error");
}

#[tokio::test]
async fn dashboard_stats_get_and_get_top_match_upstream_shape() {
    let server = TestServer::new();
    let token = server.login().await;
    let stats = server.control.stats();
    stats.record_response(
        QuerySource::Cache,
        ResponseCode::NoError,
        RecordType::A,
        "192.0.2.10".parse().unwrap(),
        &Name::from_ascii("Example.COM.").unwrap(),
        Transport::Udp,
    );
    stats.record_response(
        QuerySource::Blocked,
        ResponseCode::NXDomain,
        RecordType::AAAA,
        "192.0.2.10".parse().unwrap(),
        &Name::from_ascii("ads.example.com.").unwrap(),
        Transport::Tcp,
    );
    stats.record_response(
        QuerySource::Forwarder,
        ResponseCode::NoError,
        RecordType::A,
        "198.51.100.5".parse().unwrap(),
        &Name::from_ascii("other.example.").unwrap(),
        Transport::Doh,
    );

    let (status, value) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastHour&utc=true&token={token}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok", "{value}");
    let response = &value["response"];
    let stats_json = &response["stats"];
    assert_eq!(stats_json["totalQueries"], 3);
    assert_eq!(stats_json["totalNoError"], 2);
    assert_eq!(stats_json["totalNxDomain"], 1);
    assert_eq!(stats_json["totalCached"], 1);
    assert_eq!(stats_json["totalBlocked"], 1);
    assert_eq!(stats_json["totalRecursive"], 1);
    assert_eq!(stats_json["totalClients"], 2);
    assert_eq!(stats_json["zones"], 0);
    assert_eq!(stats_json["blockedZones"], 0);
    assert_eq!(stats_json["allowListZones"], 0);
    assert_eq!(stats_json["blockListZones"], 0);

    let main = &response["mainChartData"];
    assert_eq!(main["labelFormat"], "HH:mm");
    assert_eq!(main["labels"].as_array().unwrap().len(), 60);
    let datasets = main["datasets"].as_array().unwrap();
    assert_eq!(datasets.len(), 11);
    assert_eq!(datasets[0]["label"], "Total");
    let total_points: u64 = datasets[0]["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_u64)
        .sum();
    assert_eq!(total_points, 3);
    assert_eq!(datasets[10]["label"], "Clients");

    let response_chart = &response["queryResponseChartData"];
    assert_eq!(
        response_chart["labels"],
        json!(["Authoritative", "Recursive", "Cached", "Blocked", "Dropped"])
    );
    assert_eq!(
        response_chart["datasets"][0]["data"],
        json!([0, 1, 1, 1, 0])
    );
    assert_eq!(
        response_chart["datasets"][0]["backgroundColor"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    let query_types = &response["queryTypeChartData"];
    assert_eq!(query_types["labels"], json!(["A", "AAAA"]));
    assert_eq!(query_types["datasets"][0]["data"], json!([2, 1]));
    let protocols = &response["protocolTypeChartData"];
    let protocol_labels = protocols["labels"].as_array().unwrap();
    assert!(protocol_labels.contains(&json!("Udp")));
    assert!(protocol_labels.contains(&json!("Tcp")));
    assert!(protocol_labels.contains(&json!("Https")));

    let top_clients = response["topClients"].as_array().unwrap();
    assert_eq!(top_clients[0]["name"], "192.0.2.10");
    assert_eq!(top_clients[0]["hits"], 2);
    assert_eq!(top_clients[0]["rateLimited"], false);
    let top_domains = response["topDomains"].as_array().unwrap();
    assert!(
        top_domains
            .iter()
            .any(|item| item["name"] == "example.com" && item["hits"] == 1)
    );
    assert!(
        top_domains
            .iter()
            .all(|item| item["name"] != "ads.example.com")
    );
    assert_eq!(response["topBlockedDomains"][0]["name"], "ads.example.com");

    // Other fixed ranges and a custom range produce the upstream label formats.
    let (_, day) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastDay&utc=true&token={token}"
        ))
        .await;
    assert_eq!(
        day["response"]["mainChartData"]["labels"]
            .as_array()
            .unwrap()
            .len(),
        24
    );
    assert_eq!(day["response"]["stats"]["totalQueries"], 3);
    let (_, week) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastWeek&utc=true&token={token}"
        ))
        .await;
    assert_eq!(week["response"]["mainChartData"]["labelFormat"], "MM/DD");
    let (_, year) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastYear&utc=true&token={token}"
        ))
        .await;
    assert_eq!(year["response"]["mainChartData"]["labelFormat"], "MM/YYYY");
    assert_eq!(
        year["response"]["mainChartData"]["labels"]
            .as_array()
            .unwrap()
            .len(),
        12
    );

    let end = "2026-12-26T12:00:00.000Z";
    let start = "2026-12-26T10:00:00.000Z";
    let (_, custom) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=custom&start={start}&end={end}&utc=true&token={token}"
        ))
        .await;
    assert_eq!(custom["status"], "ok", "{custom}");
    assert_eq!(
        custom["response"]["mainChartData"]["labelFormat"],
        "MM/DD HH:mm"
    );
    assert_eq!(
        custom["response"]["mainChartData"]["labels"]
            .as_array()
            .unwrap()
            .len(),
        121
    );

    let (_, bad) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=custom&start={end}&end={start}&token={token}"
        ))
        .await;
    assert_eq!(bad["status"], "error");
    let (_, bad) = server
        .get_json(&format!("/api/dashboard/stats/get?type=nope&token={token}"))
        .await;
    assert_eq!(bad["status"], "error");

    // getTop returns the selected list.
    let (_, top) = server
        .get_json(&format!(
            "/api/dashboard/stats/getTop?type=lastHour&statsType=TopClients&limit=1&token={token}"
        ))
        .await;
    assert_eq!(top["status"], "ok", "{top}");
    let clients = top["response"]["topClients"].as_array().unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["name"], "192.0.2.10");
    let (_, top) = server
        .get_json(&format!(
            "/api/dashboard/stats/getTop?type=lastHour&statsType=TopDomains&limit=1000&token={token}"
        ))
        .await;
    assert_eq!(top["response"]["topDomains"].as_array().unwrap().len(), 2);
    let (_, top) = server
        .get_json(&format!(
            "/api/dashboard/stats/getTop?type=lastHour&statsType=TopBlockedDomains&limit=1000&token={token}"
        ))
        .await;
    assert_eq!(
        top["response"]["topBlockedDomains"][0]["name"],
        "ads.example.com"
    );

    // Missing token uses the compatibility envelope.
    let (_, denied) = server.get_json("/api/dashboard/stats/get").await;
    assert_eq!(denied["status"], "invalid-token");
}

#[tokio::test]
async fn blocking_controls_and_domain_overrides() {
    let server = TestServer::new();
    let token = server.login().await;

    let (_, settings) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(settings["status"], "ok", "{settings}");
    assert_eq!(settings["response"]["enableBlocking"], false);
    assert_eq!(settings["response"]["dnsServerDomain"], "dns-server");

    let (_, enabled) = server
        .get_json(&format!(
            "/api/settings/set?enableBlocking=true&token={token}"
        ))
        .await;
    assert_eq!(enabled["status"], "ok", "{enabled}");
    let (_, settings) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(settings["response"]["enableBlocking"], true);

    let blocked_name = Name::from_ascii("ads.example.").unwrap();
    assert!(server.control.blocklist().check(&blocked_name).is_none());
    let (_, added) = server
        .get_json(&format!(
            "/api/blocked/add?domain=ads.example&token={token}"
        ))
        .await;
    assert_eq!(added["status"], "ok", "{added}");
    assert!(server.control.blocklist().check(&blocked_name).is_some());

    let (_, dashboard) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastHour&token={token}"
        ))
        .await;
    assert_eq!(dashboard["response"]["stats"]["blockedZones"], 1);
    assert_eq!(dashboard["response"]["stats"]["allowedZones"], 0);

    let (_, allowed) = server
        .get_json(&format!(
            "/api/allowed/add?domain=ads.example&token={token}"
        ))
        .await;
    assert_eq!(allowed["status"], "ok", "{allowed}");
    assert!(server.control.blocklist().check(&blocked_name).is_none());
    let (_, dashboard) = server
        .get_json(&format!(
            "/api/dashboard/stats/get?type=lastHour&token={token}"
        ))
        .await;
    assert_eq!(dashboard["response"]["stats"]["blockedZones"], 0);
    assert_eq!(dashboard["response"]["stats"]["allowedZones"], 1);

    let (_, removed) = server
        .get_json(&format!(
            "/api/allowed/delete?domain=ads.example&token={token}"
        ))
        .await;
    assert_eq!(removed["status"], "ok");
    let (_, added) = server
        .get_json(&format!(
            "/api/blocked/add?domain=ads.example&token={token}"
        ))
        .await;
    assert_eq!(added["status"], "ok");
    let (_, removed) = server
        .get_json(&format!(
            "/api/blocked/delete?domain=ads.example&token={token}"
        ))
        .await;
    assert_eq!(removed["status"], "ok");
    assert!(server.control.blocklist().blocked_overrides().is_empty());

    let (_, temporary) = server
        .get_json(&format!(
            "/api/settings/temporaryDisableBlocking?minutes=5&token={token}"
        ))
        .await;
    assert_eq!(temporary["status"], "ok", "{temporary}");
    assert!(temporary["response"]["temporaryDisableBlockingTill"].is_string());
    let (_, settings) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(settings["response"]["enableBlocking"], false);
    assert!(settings["response"]["temporaryDisableBlockingTill"].is_string());

    // Re-enabling clears the temporary deadline.
    let (_, enabled) = server
        .get_json(&format!(
            "/api/settings/set?enableBlocking=true&token={token}"
        ))
        .await;
    assert_eq!(enabled["status"], "ok");
    let (_, settings) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(settings["response"]["enableBlocking"], true);
    assert!(settings["response"]["temporaryDisableBlockingTill"].is_null());

    // A viewer cannot toggle blocking or override domains.
    server
        .control
        .auth()
        .create_user("viewer", "viewer password", &["Everyone".to_owned()], false)
        .expect("viewer");
    let viewer = server.login_as("viewer", "viewer password").await;
    let (_, denied) = server
        .get_json(&format!(
            "/api/settings/set?enableBlocking=false&token={viewer}"
        ))
        .await;
    assert_eq!(denied["status"], "error");
    assert_eq!(denied["errorMessage"], "Access was denied.");
    let (_, denied) = server
        .get_json(&format!(
            "/api/blocked/add?domain=bad.example&token={viewer}"
        ))
        .await;
    assert_eq!(denied["status"], "error");
}

#[tokio::test]
async fn query_logs_compat_lists_filters_and_paginates_recent_queries() {
    let server = TestServer::new();
    let token = server.login().await;
    let stats = server.control.stats();
    for (source, rcode, qtype, client, domain, transport) in [
        (
            QuerySource::Cache,
            ResponseCode::NoError,
            RecordType::A,
            "192.0.2.10",
            "one.example.com.",
            Transport::Udp,
        ),
        (
            QuerySource::Blocked,
            ResponseCode::NXDomain,
            RecordType::AAAA,
            "192.0.2.11",
            "ads.example.com.",
            Transport::Tcp,
        ),
        (
            QuerySource::Forwarder,
            ResponseCode::NoError,
            RecordType::A,
            "192.0.2.10",
            "two.example.org.",
            Transport::Doh,
        ),
    ] {
        stats.record_response(
            source,
            rcode,
            qtype,
            client.parse().unwrap(),
            &Name::from_ascii(domain).unwrap(),
            transport,
        );
    }

    let (_, logs) = server
        .get_json(&format!("/api/logs/query?token={token}"))
        .await;
    assert_eq!(logs["status"], "ok", "{logs}");
    let response = &logs["response"];
    assert_eq!(response["pageNumber"], 1);
    assert_eq!(response["totalPages"], 1);
    assert_eq!(response["totalEntries"], 3);
    let entries = response["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    // Newest first by default.
    assert_eq!(entries[0]["qname"], "two.example.org");
    assert_eq!(entries[0]["clientIpAddress"], "192.0.2.10");
    assert_eq!(entries[0]["protocol"], "Https");
    assert_eq!(entries[0]["responseType"], "Recursive");
    assert_eq!(entries[0]["rcode"], "NOERROR");
    assert_eq!(entries[0]["qtype"], "A");
    assert_eq!(entries[0]["qclass"], "IN");
    assert_eq!(entries[0]["rowNumber"], 1);
    assert!(entries[0]["timestamp"].as_str().unwrap().ends_with('Z'));
    assert_eq!(entries[1]["qname"], "ads.example.com");
    assert_eq!(entries[1]["responseType"], "Blocked");

    // Ascending order and domain filtering.
    let (_, ascending) = server
        .get_json(&format!(
            "/api/logs/query?descendingOrder=false&qname=one.example.com&token={token}"
        ))
        .await;
    let entries = ascending["response"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["qname"], "one.example.com");
    // The exact filter is not a suffix match.
    let (_, suffix) = server
        .get_json(&format!("/api/logs/query?qname=example.com&token={token}"))
        .await;
    assert_eq!(suffix["response"]["totalEntries"], 0);
    // Wildcards use SQL LIKE semantics.
    let (_, wildcard) = server
        .get_json(&format!(
            "/api/logs/query?qname=*.example.com&token={token}"
        ))
        .await;
    assert_eq!(wildcard["response"]["totalEntries"], 2);
    // Client, protocol, response type and rcode filters.
    let (_, filtered) = server
        .get_json(&format!(
            "/api/logs/query?clientIpAddress=192.0.2.10&protocol=udp&rcode=noerror&qtype=a&token={token}"
        ))
        .await;
    assert_eq!(filtered["response"]["totalEntries"], 1);
    assert_eq!(
        filtered["response"]["entries"][0]["qname"],
        "one.example.com"
    );
    let (_, filtered) = server
        .get_json(&format!(
            "/api/logs/query?responseType=blocked&token={token}"
        ))
        .await;
    assert_eq!(filtered["response"]["totalEntries"], 1);
    assert_eq!(
        filtered["response"]["entries"][0]["qname"],
        "ads.example.com"
    );

    // Pagination clamps out-of-range pages like upstream.
    let (_, page) = server
        .get_json(&format!(
            "/api/logs/query?entriesPerPage=1&pageNumber=2&token={token}"
        ))
        .await;
    assert_eq!(page["response"]["pageNumber"], 2);
    assert_eq!(page["response"]["totalPages"], 3);
    assert_eq!(page["response"]["entries"][0]["rowNumber"], 2);
    assert_eq!(page["response"]["entries"][0]["qname"], "ads.example.com");
    let (_, last) = server
        .get_json(&format!(
            "/api/logs/query?entriesPerPage=1&pageNumber=99&token={token}"
        ))
        .await;
    assert_eq!(last["response"]["pageNumber"], 3);
    assert_eq!(last["response"]["entries"][0]["rowNumber"], 3);

    let (_, bad) = server
        .get_json(&format!("/api/logs/query?protocol=nope&token={token}"))
        .await;
    assert_eq!(bad["status"], "error");
    let (_, denied) = server.get_json("/api/logs/query").await;
    assert_eq!(denied["status"], "invalid-token");
}

#[tokio::test]
async fn cache_list_and_delete_compat() {
    let server = TestServer::new();
    let token = server.login().await;
    let cache = server.control.cache();
    for label in ["cache.example.", "sub.cache.example.", "other.example."] {
        let name = Name::from_ascii(label).unwrap();
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::A));
        message.add_answer(record::a(name.clone(), 300, "192.0.2.7".parse().unwrap()));
        cache
            .insert(
                CacheKey {
                    name: name.canonical(),
                    qtype: RecordType::A,
                    qclass: DNSClass::IN,
                    dnssec_ok: false,
                    checking_disabled: false,
                    ecs: None,
                },
                &message,
                SecurityStatus::Insecure,
            )
            .await;
    }

    let (status, value) = server
        .get_json(&format!(
            "/api/cache/list?domain=cache.example&token={token}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok", "{value}");
    let response = &value["response"];
    assert_eq!(response["domain"], "cache.example");
    assert_eq!(response["zones"], json!(["sub.cache.example"]));
    let records = response["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    let record = records
        .iter()
        .find(|entry| entry["name"] == "sub.cache.example")
        .expect("cached record");
    assert_eq!(record["type"], "A");
    assert_eq!(record["class"], "IN");
    assert_eq!(record["security"], "insecure");
    assert!(record["ttl"].is_number());
    assert!(!record["records"].as_array().unwrap().is_empty());

    let (_, deleted) = server
        .get_json(&format!(
            "/api/cache/delete?domain=cache.example&token={token}"
        ))
        .await;
    assert_eq!(deleted["status"], "ok", "{deleted}");
    assert_eq!(deleted["response"]["deleted"], 2);
    let (_, remaining) = server
        .get_json(&format!("/api/cache/list?token={token}"))
        .await;
    let names: Vec<&str> = remaining["response"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["other.example"]);

    // Deleting everything with an empty domain flushes the cache.
    let (_, flushed) = server
        .get_json(&format!("/api/cache/delete?token={token}"))
        .await;
    assert_eq!(flushed["response"]["deleted"], 1);
}

#[tokio::test]
async fn override_lists_import_export_and_flush() {
    let server = TestServer::new();
    let token = server.login().await;

    for uri in [
        "/api/blocked/add?domain=ads.example",
        "/api/allowed/add?domain=ok.example",
    ] {
        let (_, value) = server.get_json(&format!("{uri}&token={token}")).await;
        assert_eq!(value["status"], "ok", "{value}");
    }

    let (_, blocked) = server
        .get_json(&format!("/api/blocked/list?token={token}"))
        .await;
    assert_eq!(blocked["status"], "ok", "{blocked}");
    assert_eq!(blocked["response"]["domains"], json!(["ads.example"]));
    assert_eq!(blocked["response"]["records"], json!([]));
    let (_, allowed) = server
        .get_json(&format!("/api/allowed/list?token={token}"))
        .await;
    assert_eq!(allowed["response"]["domains"], json!(["ok.example"]));

    let (_, imported) = server
        .post_form_json(
            "/api/blocked/import",
            &[
                ("token", &token),
                ("blockedZones", "one.example\ntwo.example"),
            ],
        )
        .await;
    assert_eq!(imported["status"], "ok", "{imported}");
    let (_, blocked) = server
        .get_json(&format!("/api/blocked/list?token={token}"))
        .await;
    let domains = blocked["response"]["domains"].as_array().unwrap();
    assert!(domains.contains(&json!("ads.example")));
    assert!(domains.contains(&json!("one.example")));
    assert!(domains.contains(&json!("two.example")));

    let (status, headers, body) = server
        .send(get_request(&format!("/api/blocked/export?token={token}")))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("ads.example"));
    assert!(text.contains("one.example"));

    for (kind, param) in [("blocked", "blockedZones"), ("allowed", "allowedZones")] {
        let (_, flushed) = server
            .post_form_json(&format!("/api/{kind}/flush"), &[("token", &token)])
            .await;
        assert_eq!(flushed["status"], "ok", "{flushed}");
        let (_, list) = server
            .get_json(&format!("/api/{kind}/list?token={token}"))
            .await;
        assert_eq!(list["response"]["domains"], json!([]), "{param}");
    }
}

#[tokio::test]
async fn settings_set_reports_live_and_restart_fields() {
    let server = TestServer::new();
    let token = server.login().await;
    let (_, before) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(before["response"]["dnsServerDomain"], "dns-server");
    let old_ttl = before["response"]["defaultRecordTtl"].clone();

    let (_, saved) = server
        .post_form_json(
            "/api/settings/set",
            &[
                ("token", &token),
                ("dnsServerDomain", "ns.rust.example"),
                ("defaultRecordTtl", "600"),
                ("randomizeName", "true"),
                ("resolverRetries", "4"),
                ("recursion", "Allow"),
                ("forwarders", "9.9.9.9\n1.1.1.1:5353"),
            ],
        )
        .await;
    assert_eq!(saved["status"], "ok", "{saved}");
    let restart = saved["response"]["restartRequired"].as_array().unwrap();
    assert!(restart.contains(&json!("dnsServerDomain")));
    assert!(restart.contains(&json!("defaultRecordTtl")));
    assert!(!restart.contains(&json!("randomizeName")));
    assert!(!restart.contains(&json!("recursion")));

    let (_, after) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(after["response"]["randomizeName"], true);
    assert_eq!(after["response"]["resolverRetries"], 4);
    assert_eq!(after["response"]["recursion"], "Allow");
    assert_eq!(
        after["response"]["forwarders"],
        json!(["9.9.9.9:53", "1.1.1.1:5353"])
    );
    // Startup-only settings are not applied to the running server.
    assert_eq!(after["response"]["dnsServerDomain"], "dns-server");
    assert_eq!(after["response"]["defaultRecordTtl"], old_ttl);

    let (_, bad) = server
        .post_form_json(
            "/api/settings/set",
            &[("token", &token), ("resolverRetries", "abc")],
        )
        .await;
    assert_eq!(bad["status"], "error");

    let (_, updated) = server
        .get_json(&format!(
            "/api/settings/forceUpdateBlockLists?token={token}"
        ))
        .await;
    assert_eq!(updated["status"], "ok", "{updated}");
    let (_, names) = server
        .get_json(&format!("/api/settings/getTsigKeyNames?token={token}"))
        .await;
    assert_eq!(names["status"], "ok", "{names}");
    assert!(names["response"]["tsigKeyNames"].is_array());
}

#[tokio::test]
async fn settings_forwarders_accept_urls_hostnames_and_pinned_ips() {
    let server = TestServer::new();
    let token = server.login().await;
    let list = "https://dns10.quad9.net/dns-query (149.112.112.10)\n\
                doq://dns.quad9.net (149.112.112.10)\n\
                tls://cloudflare-dns.com (1.1.1.1)\n\
                dns.adguard-dns.com (94.140.15.15)";
    // `forwarders` comes before `forwarderProtocol` on purpose: the protocol
    // applies to the scheme-less entry regardless of field order.
    let (_, saved) = server
        .post_form_json(
            "/api/settings/set",
            &[
                ("token", &token),
                ("forwarders", list),
                ("forwarderProtocol", "Https"),
            ],
        )
        .await;
    assert_eq!(saved["status"], "ok", "{saved}");
    let config = server.control.effective_config();
    assert!(config.recursion.forwarders.is_empty());
    assert_eq!(
        config.recursion.forwarder_protocol,
        ForwarderProtocol::Https
    );
    let endpoints = &config.recursion.upstream_endpoints;
    assert_eq!(endpoints.len(), 4);
    assert_eq!(endpoints[0].protocol, ForwarderProtocol::Https);
    assert_eq!(endpoints[0].host, "dns10.quad9.net");
    assert_eq!(endpoints[0].path.as_deref(), Some("/dns-query"));
    assert_eq!(
        endpoints[0].ip.map(|ip| ip.to_string()).as_deref(),
        Some("149.112.112.10")
    );
    assert_eq!(endpoints[1].protocol, ForwarderProtocol::Doq);
    assert_eq!(endpoints[2].protocol, ForwarderProtocol::Tls);
    assert_eq!(endpoints[3].protocol, ForwarderProtocol::Https);

    let (_, after) = server
        .get_json(&format!("/api/settings/get?token={token}"))
        .await;
    assert_eq!(after["response"]["forwarderProtocol"], "Https");
    assert_eq!(
        after["response"]["forwarders"],
        json!([
            "https://dns10.quad9.net/dns-query (149.112.112.10)",
            "doq://dns.quad9.net (149.112.112.10)",
            "tls://cloudflare-dns.com (1.1.1.1)",
            "https://dns.adguard-dns.com (94.140.15.15)",
        ])
    );

    // DoH3 upstreams are rejected and leave the current list untouched.
    let (_, bad) = server
        .post_form_json(
            "/api/settings/set",
            &[
                ("token", &token),
                (
                    "forwarders",
                    "h3://dns.quad9.net/dns-query (149.112.112.10)",
                ),
            ],
        )
        .await;
    assert_eq!(bad["status"], "error", "{bad}");
    assert!(
        bad["errorMessage"]
            .as_str()
            .expect("errorMessage")
            .contains("h3://")
    );
    assert_eq!(
        server
            .control
            .effective_config()
            .recursion
            .upstream_endpoints
            .len(),
        4
    );
}

#[tokio::test]
async fn zone_options_get_set_and_admin_sessions() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "options.example").await;

    let (_, options) = server
        .get_json(&format!(
            "/api/zones/options/get?zone=options.example&token={token}"
        ))
        .await;
    assert_eq!(options["status"], "ok", "{options}");
    assert_eq!(options["response"]["type"], "Primary");
    assert_eq!(options["response"]["disabled"], false);
    assert_eq!(options["response"]["notify"], true);
    assert_eq!(options["response"]["dnssecStatus"], "Unsigned");
    assert!(options["response"]["tsigKeyNames"].is_array());

    let (_, saved) = server
        .post_form_json(
            "/api/zones/options/set",
            &[
                ("token", &token),
                ("zone", "options.example"),
                ("notify", "false"),
                ("disabled", "true"),
            ],
        )
        .await;
    assert_eq!(saved["status"], "ok", "{saved}");
    let (_, options) = server
        .get_json(&format!(
            "/api/zones/options/get?zone=options.example&token={token}"
        ))
        .await;
    assert_eq!(options["response"]["notify"], false);
    assert_eq!(options["response"]["disabled"], true);
    let (_, bad) = server
        .post_form_json(
            "/api/zones/options/set",
            &[
                ("token", &token),
                ("zone", "options.example"),
                ("bogus", "1"),
            ],
        )
        .await;
    assert_eq!(bad["status"], "error");

    // Native admin API: sessions list/revoke and user patch.
    let (status, _, body) = server
        .send(bearer_request(Method::GET, "/api/sessions", &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let sessions = body_json(&body);
    let list = sessions["sessions"].as_array().unwrap();
    assert!(!list.is_empty());
    let session_id = list[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(list[0]["username"], "admin");

    let (status, _, body) = server
        .send(json_request(
            Method::POST,
            "/api/users",
            &token,
            &json!({"username": "alice", "password": "alice password", "groups": ["Everyone"]}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = server
        .send(json_request(
            Method::PATCH,
            "/api/users/alice",
            &token,
            &json!({"disabled": true}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, body) = server
        .send(bearer_request(Method::GET, "/api/users", &token))
        .await;
    let users = body_json(&body);
    let alice = users["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == "alice")
        .expect("alice");
    assert_eq!(alice["disabled"], true);

    // Custom group permissions patch.
    let (status, _, _) = server
        .send(json_request(
            Method::POST,
            "/api/groups",
            &token,
            &json!({"name": "ops", "description": "Ops", "permissions": {"zones": 7}}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = server
        .send(json_request(
            Method::PATCH,
            "/api/groups/ops",
            &token,
            &json!({"permissions": {"cache": 3}, "members": ["alice"]}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, body) = server
        .send(bearer_request(Method::GET, "/api/groups", &token))
        .await;
    let groups = body_json(&body);
    let ops = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["name"] == "ops")
        .expect("ops");
    assert_eq!(ops["permissions"]["cache"], 3);
    assert_eq!(ops["members"], json!(["alice"]));

    let (status, _, _) = server
        .send(bearer_request(
            Method::DELETE,
            &format!("/api/sessions/{session_id}"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = server
        .send(bearer_request(Method::GET, "/api/sessions", &token))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn compat_extended_record_types_txt_options_update_and_ptr() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "example.com").await;

    // CAA
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "example.com"),
            ("type", "CAA"),
            ("flags", "0"),
            ("tag", "issue"),
            ("value", "letsencrypt.org"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    assert_eq!(added["response"]["addedRecord"]["rData"]["tag"], "issue");
    assert_eq!(
        added["response"]["addedRecord"]["rData"]["value"],
        "letsencrypt.org"
    );

    // DS
    let digest = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "child.example.com"),
            ("type", "DS"),
            ("keyTag", "12345"),
            ("algorithm", "ECDSAP256SHA256"),
            ("digestType", "2"),
            ("digest", digest),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["keyTag"], 12345);
    assert_eq!(rdata["algorithm"], "ECDSAP256SHA256");
    assert_eq!(rdata["algorithmNumber"], 13);
    assert_eq!(rdata["digestType"], "SHA256");
    assert_eq!(rdata["digest"], digest);

    // SSHFP
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "host.example.com"),
            ("type", "SSHFP"),
            ("sshfpAlgorithm", "2"),
            ("sshfpFingerprintType", "1"),
            ("sshfpFingerprint", "aabb"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["algorithm"], "DSA");
    assert_eq!(rdata["fingerprintType"], "SHA1");
    assert_eq!(rdata["fingerprint"], "AABB");

    // TLSA
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "_443._tcp.example.com"),
            ("type", "TLSA"),
            ("tlsaCertificateUsage", "3"),
            ("tlsaSelector", "1"),
            ("tlsaMatchingType", "1"),
            ("tlsaCertificateAssociationData", "0011"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["certificateUsage"], "DANE-EE");
    assert_eq!(rdata["selector"], "SPKI");
    assert_eq!(rdata["matchingType"], "SHA2-256");
    assert_eq!(rdata["certificateAssociationData"], "0011");

    // NAPTR
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "example.com"),
            ("type", "NAPTR"),
            ("naptrOrder", "100"),
            ("naptrPreference", "10"),
            ("naptrFlags", "S"),
            ("naptrServices", "SIP+D2U"),
            ("naptrRegexp", ""),
            ("naptrReplacement", "sip.example.com"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["order"], 100);
    assert_eq!(rdata["preference"], 10);
    assert_eq!(rdata["flags"], "S");
    assert_eq!(rdata["services"], "SIP+D2U");
    assert_eq!(rdata["replacement"], "sip.example.com");

    // ANAME
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "apex-alias.example.com"),
            ("type", "ANAME"),
            ("aname", "target.example.com"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    assert_eq!(
        added["response"]["addedRecord"]["rData"]["aname"],
        "target.example.com"
    );

    // TXT with repeated characterStringsBase64 values.
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "b64.example.com"),
            ("type", "TXT"),
            ("characterStringsBase64", "aGVsbG8="),
            ("characterStringsBase64", "d29ybGQ="),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["text"], "helloworld");
    assert_eq!(rdata["characterStrings"], json!(["hello", "world"]));
    assert_eq!(
        rdata["characterStringsBase64"],
        json!(["aGVsbG8=", "d29ybGQ="])
    );

    // TXT splitText separates character-strings on newlines.
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "split.example.com"),
            ("type", "TXT"),
            ("text", "one\ntwo"),
            ("splitText", "true"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let rdata = &added["response"]["addedRecord"]["rData"];
    assert_eq!(rdata["characterStrings"], json!(["one", "two"]));

    // A record with ptr=true needs a reverse zone.
    let failed = add_record(
        &server,
        &token,
        &[
            ("domain", "host.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.10"),
            ("ptr", "true"),
        ],
    )
    .await;
    assert_eq!(failed["status"], "error");
    assert!(
        failed["errorMessage"]
            .as_str()
            .unwrap()
            .contains("No reverse zone available")
    );

    // createPtrZone creates the /24 reverse zone and the PTR record.
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "host.example.com"),
            ("type", "A"),
            ("ipAddress", "192.0.2.10"),
            ("ptr", "true"),
            ("createPtrZone", "true"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let (_, zones) = server
        .get_json(&format!("/api/zones/list?token={token}"))
        .await;
    let names: Vec<&str> = zones["response"]["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| zone["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"2.0.192.in-addr.arpa"), "{names:?}");
    let (_, ptr) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=10.2.0.192.in-addr.arpa&zone=2.0.192.in-addr.arpa&token={token}"
        ))
        .await;
    let records = ptr["response"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["type"], "PTR");
    assert_eq!(records[0]["rData"]["ptrName"], "host.example.com");

    // records/update changes an A record target and TTL.
    let updated = server
        .post_form_json(
            "/api/zones/records/update",
            &[
                ("domain", "host.example.com"),
                ("type", "A"),
                ("ipAddress", "192.0.2.10"),
                ("newIpAddress", "192.0.2.55"),
                ("ttl", "600"),
                ("token", &token),
            ],
        )
        .await
        .1;
    assert_eq!(updated["status"], "ok", "{updated}");
    assert_eq!(
        updated["response"]["updatedRecord"]["rData"]["ipAddress"],
        "192.0.2.55"
    );
    assert_eq!(updated["response"]["updatedRecord"]["ttl"], 600);
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=host.example.com&zone=example.com&token={token}"
        ))
        .await;
    let records: Vec<&Value> = got["response"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["type"] == "A")
        .collect();
    assert_eq!(records.len(), 1, "{got}");
    assert_eq!(records[0]["rData"]["ipAddress"], "192.0.2.55");

    // Delete a typed record by its rdata.
    let deleted = add_record_delete(
        &server,
        &token,
        &[
            ("domain", "example.com"),
            ("type", "CAA"),
            ("flags", "0"),
            ("tag", "issue"),
            ("value", "letsencrypt.org"),
        ],
    )
    .await;
    assert_eq!(deleted["status"], "ok", "{deleted}");
}

#[tokio::test]
async fn compat_zone_import_clone_convert_and_dnssec() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "example.com").await;

    // Form import of record lines into an existing zone.
    let imported = server
        .post_form_json(
            "/api/zones/import",
            &[
                ("zone", "example.com"),
                (
                    "records",
                    "imp IN A 192.0.2.5\nmail IN MX 10 mail.example.com.",
                ),
                ("token", &token),
            ],
        )
        .await
        .1;
    assert_eq!(imported["status"], "ok", "{imported}");
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=imp.example.com&zone=example.com&token={token}"
        ))
        .await;
    let records = got["response"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["rData"]["ipAddress"], "192.0.2.5");

    // text/plain body import.
    let request = with_peer(
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/zones/import?zone=example.com&token={token}"))
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("plain IN TXT \"from-body\"\n"))
            .expect("request"),
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["status"], "ok", "{value}");
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=plain.example.com&zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(got["response"]["records"][0]["rData"]["text"], "from-body");

    // Clone a zone.
    create_zone(&server, &token, "template.example").await;
    let added = add_record(
        &server,
        &token,
        &[
            ("domain", "www.template.example"),
            ("type", "A"),
            ("ipAddress", "192.0.2.7"),
        ],
    )
    .await;
    assert_eq!(added["status"], "ok", "{added}");
    let cloned = server
        .get_json(&format!(
            "/api/zones/clone?zone=clone.example&sourceZone=template.example&token={token}"
        ))
        .await
        .1;
    assert_eq!(cloned["status"], "ok", "{cloned}");
    let (_, got) = server
        .get_json(&format!(
            "/api/zones/records/get?domain=www.clone.example&zone=clone.example&token={token}"
        ))
        .await;
    assert_eq!(
        got["response"]["records"][0]["rData"]["ipAddress"],
        "192.0.2.7"
    );

    // Convert the clone to a secondary zone.
    let converted = server
        .get_json(&format!(
            "/api/zones/convert?zone=clone.example&type=Secondary&primaryNameServerAddresses=192.0.2.53&token={token}"
        ))
        .await
        .1;
    assert_eq!(converted["status"], "ok", "{converted}");
    let (_, options) = server
        .get_json(&format!(
            "/api/zones/options/get?zone=clone.example&token={token}"
        ))
        .await;
    assert_eq!(options["response"]["type"], "Secondary");
    assert_eq!(
        options["response"]["primaryNameServerAddresses"],
        json!(["192.0.2.53:53"])
    );

    // DNSSEC sign with NSEC3, inspect properties and DS, convert and unsign.
    let signed = server
        .get_json(&format!(
            "/api/zones/dnssec/sign?zone=example.com&algorithm=ECDSA&curve=P256&nxProof=NSEC3&iterations=0&saltLength=0&token={token}"
        ))
        .await
        .1;
    assert_eq!(signed["status"], "ok", "{signed}");
    let (_, properties) = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/get?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(properties["response"]["dnssecStatus"], "SignedWithNSEC3");
    assert_eq!(properties["response"]["dnsKeyTtl"], 3600);
    let keys = properties["response"]["dnssecPrivateKeys"]
        .as_array()
        .unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .any(|key| key["keyType"] == "KeySigningKey" && key["algorithm"] == "ECDSAP256SHA256")
    );
    assert!(
        keys.iter()
            .any(|key| key["keyType"] == "ZoneSigningKey" && key["state"] == "Active")
    );

    let (_, ds) = server
        .get_json(&format!(
            "/api/zones/dnssec/viewDS?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(ds["response"]["dnssecStatus"], "SignedWithNSEC3");
    let ds_records = ds["response"]["dsRecords"].as_array().unwrap();
    assert_eq!(ds_records.len(), 1);
    assert_eq!(ds_records[0]["algorithm"], "ECDSAP256SHA256");
    let digests = ds_records[0]["digests"].as_array().unwrap();
    assert!(
        digests
            .iter()
            .any(|digest| digest["digestType"] == "SHA256")
    );
    assert!(
        digests
            .iter()
            .any(|digest| digest["digestType"] == "SHA384")
    );
    assert!(ds_records[0]["publicKey"].as_str().unwrap().len() > 20);

    let converted_nsec = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/convertToNSEC?zone=example.com&token={token}"
        ))
        .await
        .1;
    assert_eq!(converted_nsec["status"], "ok", "{converted_nsec}");
    let (_, properties) = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/get?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(properties["response"]["dnssecStatus"], "SignedWithNSEC");

    let updated = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/updateNSEC3Params?zone=example.com&token={token}"
        ))
        .await
        .1;
    assert_eq!(updated["status"], "error");

    let converted_nsec3 = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/convertToNSEC3?zone=example.com&iterations=1&saltLength=4&token={token}"
        ))
        .await
        .1;
    assert_eq!(converted_nsec3["status"], "ok", "{converted_nsec3}");
    let (_, properties) = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/get?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(properties["response"]["dnssecStatus"], "SignedWithNSEC3");

    let unsigned = server
        .get_json(&format!(
            "/api/zones/dnssec/unsign?zone=example.com&token={token}"
        ))
        .await
        .1;
    assert_eq!(unsigned["status"], "ok", "{unsigned}");
    let (_, properties) = server
        .get_json(&format!(
            "/api/zones/dnssec/properties/get?zone=example.com&token={token}"
        ))
        .await;
    assert_eq!(properties["response"]["dnssecStatus"], "Unsigned");
    assert!(properties["response"]["dnssecPrivateKeys"].is_null());
}

#[tokio::test]
async fn zone_options_acl_tsig_keys_and_notify_targets_round_trip() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "acl-options.example").await;

    let (_, saved) = server
        .post_form_json(
            "/api/zones/options/set",
            &[
                ("token", &token),
                ("zone", "acl-options.example"),
                ("notify", "true"),
                ("updateAcl", "192.0.2.0/24, 10.0.0.0/8"),
                ("updateTsigKeys", "update-key.\nother-key."),
                ("xfrTsigKeyNames", "xfr-key."),
                ("notifyNameServers", "192.0.2.53:53\n192.0.2.54"),
            ],
        )
        .await;
    assert_eq!(saved["status"], "ok", "{saved}");

    let (_, options) = server
        .get_json(&format!(
            "/api/zones/options/get?zone=acl-options.example&token={token}"
        ))
        .await;
    assert_eq!(
        options["response"]["updateAcl"],
        json!(["192.0.2.0/24", "10.0.0.0/8"])
    );
    assert_eq!(
        options["response"]["dynamicUpdateNetworkACL"],
        json!(["192.0.2.0/24", "10.0.0.0/8"])
    );
    assert_eq!(
        options["response"]["updateTsigKeys"],
        json!(["update-key.", "other-key."])
    );
    assert_eq!(
        options["response"]["zoneTransferTsigKeyNames"],
        json!(["xfr-key."])
    );
    assert_eq!(
        options["response"]["notifyNameServers"],
        json!(["192.0.2.53:53", "192.0.2.54:53"])
    );

    // An invalid ACL is rejected and leaves the stored ACL untouched.
    let (_, bad) = server
        .post_form_json(
            "/api/zones/options/set",
            &[
                ("token", &token),
                ("zone", "acl-options.example"),
                ("updateAcl", "not-a-network"),
            ],
        )
        .await;
    assert_eq!(bad["status"], "error", "{bad}");
    let (_, options) = server
        .get_json(&format!(
            "/api/zones/options/get?zone=acl-options.example&token={token}"
        ))
        .await;
    assert_eq!(
        options["response"]["updateAcl"],
        json!(["192.0.2.0/24", "10.0.0.0/8"])
    );
}
