//! End-to-end tests for the HTTP API using an in-memory axum service.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tdns_api::{ApiState, router};
use tdns_core::{
    auth::AuthService,
    config::{Config, RecursionMode},
    control::ServerControl,
};
use tdns_proto::{
    dns::{Message, MessageType, Name, Query, RecordType},
    wire,
};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";

struct TestServer {
    app: Router,
    control: Arc<ServerControl>,
    _dir: tempfile::TempDir,
}

impl TestServer {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        // Deny recursion so tests never reach the network.
        config.recursion.mode = RecursionMode::Deny;

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");

        Self {
            app: router(ApiState::new(Arc::clone(&control))),
            control,
            _dir: dir,
        }
    }

    fn new_cluster() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        config.cluster.enabled = true;
        config.cluster.role = tdns_core::config::ClusterRole::Primary;
        config.cluster.state_file = Some(dir.path().join("cluster-state.json"));

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");

        Self {
            app: router(ApiState::new(Arc::clone(&control))),
            control,
            _dir: dir,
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

    async fn login(&self) -> String {
        self.login_as(None, PASSWORD).await
    }

    async fn login_as(&self, username: Option<&str>, password: &str) -> String {
        let mut body = json!({ "password": password });
        if let Some(username) = username {
            body["username"] = json!(username);
        }
        let request = with_connect_info(json_request(Method::POST, "/api/login", body));
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        let value: Value = serde_json::from_slice(&body).expect("login json");
        value["token"].as_str().expect("token").to_owned()
    }

    async fn create_user(&self, token: &str, username: &str, password: &str, groups: Value) {
        let request = with_token(
            json_request(
                Method::POST,
                "/api/users",
                json!({ "username": username, "password": password, "groups": groups }),
            ),
            token,
        );
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
    }
}

fn request(method: Method, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request")
}

fn json_request(method: Method, uri: &str, value: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .expect("request")
}

fn with_connect_info(mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))));
    request
}

fn with_token(mut request: Request<Body>, token: &str) -> Request<Body> {
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().expect("header"),
    );
    request
}

fn body_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).expect("json body")
}

fn query_packet(name: &str, record_type: RecordType) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = 0x2222;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("name"),
        record_type,
    ));
    wire::encode(&message).expect("encode query")
}

async fn create_zone(server: &TestServer, token: &str, zone: &str) {
    let request = with_token(
        json_request(Method::POST, "/api/zones", json!({ "name": zone })),
        token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
}

async fn add_record(server: &TestServer, token: &str, zone: &str, record: &str) {
    let request = with_token(
        json_request(
            Method::POST,
            &format!("/api/zones/{zone}/records"),
            json!({ "record": record }),
        ),
        token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
}

#[tokio::test]
async fn health_is_public() {
    let server = TestServer::new();
    let (status, headers, body) = server.send(request(Method::GET, "/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::HeaderName::from_static("x-content-type-options"))
            .expect("nosniff header"),
        "nosniff"
    );
    let value = body_json(&body);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn dashboard_is_embedded_html() {
    let server = TestServer::new();
    let (status, headers, body) = server.send(request(Method::GET, "/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/html")
    );
    let html = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(html.contains("TechnitiumDNSRust"));
}

#[tokio::test]
async fn status_requires_and_accepts_bearer_token() {
    let server = TestServer::new();

    // Unauthenticated callers get the upstream Technitium public status shape.
    let (status, _, body) = server.send(request(Method::GET, "/api/status")).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["hasDefaultCredentials"], false);
    assert_eq!(value["status"], "ok");
    assert!(value["version"].is_null());

    let token = server.login().await;
    let (status, headers, body) = server
        .send(with_token(request(Method::GET, "/api/status"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let value = body_json(&body);
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    assert!(value["zones"].is_number());
    assert!(value["cache"].is_object());
    assert!(value["stats"].is_object());
    assert_eq!(value["hasDefaultCredentials"], false);
    assert_eq!(value["status"], "ok");
}

#[tokio::test]
async fn invalid_token_is_rejected() {
    let server = TestServer::new();
    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/status"),
            "not-a-token",
        ))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body_json(&body)["error"].is_string());
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let server = TestServer::new();
    let request = with_connect_info(json_request(
        Method::POST,
        "/api/login",
        json!({ "password": "wrong password" }),
    ));
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn zone_lifecycle() {
    let server = TestServer::new();
    let token = server.login().await;

    create_zone(&server, &token, "example.com").await;
    add_record(&server, &token, "example.com", "www 300 IN A 192.0.2.1").await;

    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/zones"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let zones = body_json(&body);
    let zones = zones.as_array().expect("zones array");
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0]["name"], "example.com.");
    assert_eq!(zones[0]["kind"], "primary");

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/zones/example.com"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let detail = body_json(&body);
    assert!(
        detail["records"]
            .as_array()
            .expect("records")
            .iter()
            .any(|record| record.as_str().unwrap_or_default().contains("192.0.2.1"))
    );

    let (status, headers, body) = server
        .send(with_token(
            request(Method::GET, "/api/zones/example.com/export"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/plain")
    );
    assert!(
        String::from_utf8(body.to_vec())
            .expect("utf8")
            .contains("192.0.2.1")
    );

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/zones/example.com/records"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body_json(&body).as_array().expect("records").len() >= 3);

    let (status, _, body) = server
        .send(with_token(
            request(Method::DELETE, "/api/zones/example.com"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["deleted"], true);
}

#[tokio::test]
async fn unknown_zone_is_404() {
    let server = TestServer::new();
    let token = server.login().await;
    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/zones/missing.example"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body_json(&body)["error"].is_string());
}

#[tokio::test]
async fn cache_flush_and_blocklist_reload() {
    let server = TestServer::new();
    let token = server.login().await;

    let (status, _, _) = server
        .send(with_token(
            request(Method::POST, "/api/cache/flush"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = server
        .send(with_token(
            request(Method::POST, "/api/blocklist/reload"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body_json(&body)["blocked_rules"].is_number());
}

#[tokio::test]
async fn metrics_are_prometheus_text() {
    let server = TestServer::new();
    let token = server.login().await;
    let (status, headers, body) = server
        .send(with_token(request(Method::GET, "/metrics"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .expect("content type")
            .starts_with("text/plain")
    );
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(text.contains("tdns_queries_total"));
}

#[tokio::test]
async fn doh_post_returns_wire_response() {
    let server = TestServer::new();
    let packet = query_packet("example.com.", RecordType::A);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(header::CONTENT_TYPE, "application/dns-message")
        .body(Body::from(packet))
        .expect("request");

    let (status, headers, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/dns-message");
    let response = wire::decode(&body).expect("response decodes");
    assert_eq!(response.metadata.id, 0x2222);
    assert_eq!(response.metadata.message_type, MessageType::Response);
}

#[tokio::test]
async fn doh_get_decodes_base64url() {
    let server = TestServer::new();
    let packet = query_packet("example.com.", RecordType::AAAA);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&packet);

    let (status, headers, body) = server
        .send(request(Method::GET, &format!("/dns-query?dns={encoded}")))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/dns-message");
    let response = wire::decode(&body).expect("response decodes");
    assert_eq!(response.metadata.message_type, MessageType::Response);
}

#[tokio::test]
async fn doh_rejects_invalid_input() {
    let server = TestServer::new();

    let post = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("not dns"))
        .expect("request");
    let (status, _, _) = server.send(post).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = server
        .send(request(Method::GET, "/dns-query?dns=%%%"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn doh_body_size_is_limited() {
    let server = TestServer::new();
    let post = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(header::CONTENT_TYPE, "application/dns-message")
        .body(Body::from(vec![0u8; 70_000]))
        .expect("request");
    let (status, _, _) = server.send(post).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn dns_client_resolves_zone_record() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "example.com").await;
    add_record(&server, &token, "example.com", "www 300 IN A 192.0.2.1").await;

    let request = with_connect_info(with_token(
        request(
            Method::GET,
            "/api/dnsClient/resolve?name=www.example.com&type=A",
        ),
        &token,
    ));
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["rcode"], "NOERROR");
    assert_eq!(value["authoritative"], true);
    assert!(
        value["answers"]
            .as_array()
            .expect("answers")
            .iter()
            .any(|answer| answer.as_str().unwrap_or_default().contains("192.0.2.1"))
    );
}

#[tokio::test]
async fn dns_client_options_are_validated() {
    let server = TestServer::new();
    let token = server.login().await;
    create_zone(&server, &token, "example.com").await;
    add_record(&server, &token, "example.com", "www 300 IN A 192.0.2.1").await;

    let query = with_connect_info(with_token(
        request(
            Method::GET,
            "/api/dnsClient/resolve?name=www.example.com&type=A&do=true&rd=false&ecs=198.51.100.0/24",
        ),
        &token,
    ));
    let (status, _, body) = server.send(query).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(value["rcode"], "NOERROR");
    assert_eq!(value["authenticatedData"], false);
    assert!(value.get("recursionAvailable").is_some());

    for query in ["ecs=not-an-ip", "ecs=198.51.100.0/33", "ecs=2001:db8::/129"] {
        let request = with_connect_info(with_token(
            request(
                Method::GET,
                &format!("/api/dnsClient/resolve?name=www.example.com&{query}"),
            ),
            &token,
        ));
        let (status, _, _) = server.send(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
async fn api_token_can_authenticate() {
    let server = TestServer::new();
    let token = server.login().await;

    let (status, _, body) = server
        .send(with_token(request(Method::POST, "/api/auth/token"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let api_token = body_json(&body)["token"]
        .as_str()
        .expect("token")
        .to_owned();

    let (status, _, _) = server
        .send(with_token(request(Method::GET, "/api/status"), &api_token))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn unknown_route_is_json_404() {
    let server = TestServer::new();
    let (status, _, body) = server.send(request(Method::GET, "/api/nope")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body_json(&body)["error"].is_string());
}

const ZONE_FILE: &str = "\
$TTL 300
@ IN SOA ns1.imported.example. hostmaster.imported.example. 2024010101 3600 600 604800 300
@ IN NS ns1.imported.example.
www IN A 192.0.2.10
";

#[tokio::test]
async fn zone_import_and_record_removal() {
    let server = TestServer::new();
    let token = server.login().await;

    let import = with_token(
        json_request(
            Method::POST,
            "/api/zones/imported.example/import",
            json!({ "zone_file": ZONE_FILE }),
        ),
        &token,
    );
    let (status, _, body) = server.send(import).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["name"], "imported.example.");

    // Importing over an existing zone is rejected.
    let reimport = with_token(
        json_request(
            Method::POST,
            "/api/zones/imported.example/import",
            json!({ "zone_file": ZONE_FILE }),
        ),
        &token,
    );
    let (status, _, _) = server.send(reimport).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let remove = with_token(
        json_request(
            Method::DELETE,
            "/api/zones/imported.example/records",
            json!({ "record": "www 300 IN A 192.0.2.10" }),
        ),
        &token,
    );
    let (status, _, body) = server.send(remove).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["removed"], 1);

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/zones/imported.example/records"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body_json(&body)
            .as_array()
            .expect("records")
            .iter()
            .any(|record| record.as_str().unwrap_or_default().contains("192.0.2.10"))
    );
}

#[tokio::test]
async fn api_token_can_be_revoked() {
    let server = TestServer::new();
    let token = server.login().await;

    let (status, _, body) = server
        .send(with_token(request(Method::POST, "/api/auth/token"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let api_token = body_json(&body)["token"]
        .as_str()
        .expect("token")
        .to_owned();

    let (status, _, _) = server
        .send(with_token(
            request(Method::DELETE, "/api/auth/token"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = server
        .send(with_token(request(Method::GET, "/api/status"), &api_token))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_can_be_changed() {
    let server = TestServer::new();
    let token = server.login().await;

    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/password",
            json!({ "current_password": PASSWORD, "new_password": "new correct horse" }),
        ),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    let old = with_connect_info(json_request(
        Method::POST,
        "/api/login",
        json!({ "password": PASSWORD }),
    ));
    let (status, _, _) = server.send(old).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let new = with_connect_info(json_request(
        Method::POST,
        "/api/login",
        json!({ "password": "new correct horse" }),
    ));
    let (status, _, _) = server.send(new).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn viewer_can_read_dashboard_but_not_modify_zones() {
    let server = TestServer::new();
    let admin = server.login().await;
    server
        .create_user(&admin, "viewer", "viewer password", json!(["Everyone"]))
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;

    let (status, _, _) = server
        .send(with_token(
            request(Method::GET, "/api/dashboard/stats"),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = server
        .send(with_token(
            json_request(
                Method::POST,
                "/api/zones",
                json!({ "name": "blocked.example" }),
            ),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
    assert!(body_json(&body)["error"].is_string());

    // The administrator is not affected by the viewer's denial.
    create_zone(&server, &admin, "blocked.example").await;
}

#[tokio::test]
async fn cluster_snapshot_requires_administration_modify() {
    let server = TestServer::new_cluster();
    let admin = server.login().await;
    let (status, _, body) = server
        .send(with_token(
            json_request(
                Method::POST,
                "/api/groups",
                json!({
                    "name": "auditors",
                    "description": "Read-only administrators",
                    "permissions": { "administration": 1 }
                }),
            ),
            &admin,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    server
        .create_user(&admin, "auditor", "auditor password", json!(["auditors"]))
        .await;
    let auditor = server.login_as(Some("auditor"), "auditor password").await;

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/cluster/transferConfig"),
            &auditor,
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/cluster/transferConfig"),
            &admin,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
}

#[tokio::test]
async fn restart_requires_settings_modify_and_stops_server() {
    let server = TestServer::new();
    let admin = server.login().await;
    server
        .create_user(&admin, "viewer", "viewer password", json!(["Everyone"]))
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;

    let (status, _, _) = server
        .send(json_request(Method::POST, "/api/restart", json!({})))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/restart", json!({})),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
    assert!(!server.control.shutdown().is_cancelled());

    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/restart", json!({})),
            &admin,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["status"], "ok");

    // The response is sent first; the delayed shutdown then stops the server.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !server.control.shutdown().is_cancelled() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(server.control.shutdown().is_cancelled());
    assert!(server.control.restart_requested());
}

#[tokio::test]
async fn user_management_requires_administration() {
    let server = TestServer::new();
    let admin = server.login().await;
    server
        .create_user(&admin, "viewer", "viewer password", json!(["Everyone"]))
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;

    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/users"), &admin))
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    // Hashes must never leave the server.
    assert!(!text.contains("password_hash"));
    assert!(!text.contains("argon2"));
    let users = body_json(&body)["users"]
        .as_array()
        .cloned()
        .expect("users");
    assert!(users.iter().any(|user| user["username"] == "admin"));
    assert!(users.iter().any(|user| user["username"] == "viewer"));

    let (status, _, _) = server
        .send(with_token(request(Method::GET, "/api/users"), &viewer))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn malformed_json_is_a_json_400() {
    let server = TestServer::new();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{"))
        .expect("request");
    let (status, _, body) = server.send(with_connect_info(request)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body_json(&body)["error"].is_string());
}

// -- DHCP API ---------------------------------------------------------------

use std::{collections::HashMap, net::Ipv4Addr, time::Duration};

use tdns_core::{
    config::{DhcpConfig, DhcpScopeConfig},
    dhcp::{DhcpMessage, DhcpServer},
};
use tokio::{net::UdpSocket, time::timeout};

/// Like [`TestServer`], but with a DHCP section and access to the control
/// handle so tests can register a running DHCP server.
struct DhcpTestServer {
    app: Router,
    control: Arc<ServerControl>,
    _dir: tempfile::TempDir,
}

impl DhcpTestServer {
    fn new(dhcp: DhcpConfig) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        config.dhcp = dhcp;

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");
        Self {
            app: router(ApiState::new(Arc::clone(&control))),
            control,
            _dir: dir,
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

    async fn login_as(&self, username: Option<&str>, password: &str) -> String {
        let mut body = json!({ "password": password });
        if let Some(username) = username {
            body["username"] = json!(username);
        }
        let request = with_connect_info(json_request(Method::POST, "/api/login", body));
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        body_json(&body)["token"]
            .as_str()
            .expect("token")
            .to_owned()
    }

    async fn create_user(&self, token: &str, username: &str, password: &str, groups: Value) {
        let request = with_token(
            json_request(
                Method::POST,
                "/api/users",
                json!({ "username": username, "password": password, "groups": groups }),
            ),
            token,
        );
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
    }
}

fn dhcp_test_scope() -> DhcpScopeConfig {
    DhcpScopeConfig {
        name: "lan".into(),
        bind: "127.0.0.1:0".parse().expect("bind"),
        starting_address: "192.168.50.100".parse().expect("start"),
        ending_address: "192.168.50.102".parse().expect("end"),
        subnet_mask: "255.255.255.0".parse().expect("mask"),
        lease_time_secs: 600,
        domain_name: Some("lan.test".into()),
        dns_servers: vec!["192.168.50.1".parse().expect("dns")],
        router: Some("192.168.50.1".parse().expect("router")),
        exclusions: vec!["192.168.50.101".parse().expect("exclusion")],
        reservations: HashMap::from([(
            "02:00:00:00:00:09".into(),
            "192.168.50.100".parse().expect("reservation"),
        )]),
        ..DhcpScopeConfig::default()
    }
}

fn dhcp_test_config() -> DhcpConfig {
    DhcpConfig {
        enabled: true,
        scopes: vec![dhcp_test_scope()],
        leases_file: None,
    }
}

const DHCP_CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x42];

fn client_key(mac: [u8; 6]) -> String {
    mac.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// Hand-built DISCOVER/REQUEST packet: option 53 message type and, when
/// requested, option 50 requested address.
fn dhcp_packet(message_type: u8, xid: u32, requested: Option<Ipv4Addr>) -> DhcpMessage {
    let mut chaddr = [0u8; 16];
    chaddr[..6].copy_from_slice(&DHCP_CLIENT_MAC);
    let mut options = vec![(53u8, vec![message_type])];
    if let Some(address) = requested {
        options.push((50u8, address.octets().to_vec()));
    }
    DhcpMessage {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid,
        secs: 0,
        flags: 0x8000,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        chaddr,
        sname: [0; 64],
        file: [0; 128],
        options,
    }
}

/// Register a DHCP server on an ephemeral loopback port in `control`, obtain
/// a real lease for [`DHCP_CLIENT_MAC`] over UDP, then stop the server.
async fn seed_dhcp_lease(server: &DhcpTestServer) -> String {
    let running = DhcpServer::new(dhcp_test_config(), None).expect("dhcp server");
    let sockets = running.bind().await.expect("bind dhcp");
    let address = sockets[0].local_addr().expect("dhcp local addr");
    server.control.set_dhcp_server(Arc::clone(&running));
    let shutdown = server.control.shutdown().clone();
    let task = tokio::spawn(Arc::clone(&running).serve(sockets, shutdown.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let mut buffer = [0u8; 2048];

    client
        .send_to(&dhcp_packet(1, 0x4242, None).encode(), address)
        .await
        .expect("discover");
    let (len, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("offer timeout")
        .expect("offer");
    let offer = DhcpMessage::parse(&buffer[..len]).expect("offer parse");
    assert_eq!(offer.message_type(), Some(2), "expected DHCPOFFER");

    client
        .send_to(
            &dhcp_packet(3, 0x4242, Some(offer.yiaddr)).encode(),
            address,
        )
        .await
        .expect("request");
    let (len, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("ack timeout")
        .expect("ack");
    let ack = DhcpMessage::parse(&buffer[..len]).expect("ack parse");
    assert_eq!(ack.message_type(), Some(5), "expected DHCPACK");

    shutdown.cancel();
    timeout(Duration::from_secs(5), task)
        .await
        .expect("dhcp task stops")
        .expect("dhcp task joins")
        .expect("dhcp task result");
    client_key(DHCP_CLIENT_MAC)
}

#[tokio::test]
async fn dhcp_scopes_are_listed() {
    let server = DhcpTestServer::new(dhcp_test_config());
    let admin = server.login_as(None, PASSWORD).await;
    server
        .create_user(&admin, "viewer", "viewer password", json!(["Everyone"]))
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;

    // Everyone holds DhcpServer view, so a plain viewer may list scopes.
    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/dhcp/scopes"),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["enabled"], true);
    let scopes = value["scopes"].as_array().expect("scopes");
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0]["name"], "lan");
    assert_eq!(scopes[0]["bind"], "127.0.0.1:0");
    assert_eq!(scopes[0]["starting_address"], "192.168.50.100");
    assert_eq!(scopes[0]["ending_address"], "192.168.50.102");
    assert_eq!(scopes[0]["lease_time_secs"], 600);
    assert_eq!(scopes[0]["domain_name"], "lan.test");
    assert_eq!(
        scopes[0]["reservations"]["02:00:00:00:00:09"],
        "192.168.50.100"
    );
    assert_eq!(scopes[0]["exclusions"][0], "192.168.50.101");
    assert_eq!(scopes[0]["dns_updates"], true);
}

#[tokio::test]
async fn dhcp_leases_empty_without_server() {
    let server = DhcpTestServer::new(DhcpConfig::default());
    let admin = server.login_as(None, PASSWORD).await;

    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/dhcp/leases"), &admin))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["leases"], json!([]));

    // Scopes still come from the configuration while DHCP is disabled.
    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/dhcp/scopes"), &admin))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["enabled"], false);
    assert_eq!(body_json(&body)["scopes"], json!([]));
}

#[tokio::test]
async fn dhcp_release_without_server_is_503() {
    let server = DhcpTestServer::new(DhcpConfig::default());
    let admin = server.login_as(None, PASSWORD).await;

    let release = with_token(
        json_request(
            Method::POST,
            "/api/dhcp/leases/release",
            json!({ "client_key": "020000000042" }),
        ),
        &admin,
    );
    let (status, _, body) = server.send(release).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body:?}");
    assert!(body_json(&body)["error"].is_string());
}

#[tokio::test]
async fn dhcp_lease_release_lifecycle_and_rbac() {
    let server = DhcpTestServer::new(dhcp_test_config());
    let admin = server.login_as(None, PASSWORD).await;
    server
        .create_user(&admin, "viewer", "viewer password", json!(["Everyone"]))
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;

    let key = seed_dhcp_lease(&server).await;

    let (status, _, body) = server
        .send(with_token(
            request(Method::GET, "/api/dhcp/leases"),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let leases = body_json(&body)["leases"]
        .as_array()
        .cloned()
        .expect("leases");
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["client_key"], key);
    assert_eq!(leases[0]["mac"], "02:00:00:00:00:42");
    assert!(
        leases[0]["ip"]
            .as_str()
            .expect("ip")
            .starts_with("192.168.50.")
    );
    assert!(leases[0]["expires_unix"].as_u64().expect("expiry") > 0);

    // Everyone holds DhcpServer view but not modify.
    let release = with_token(
        json_request(
            Method::POST,
            "/api/dhcp/leases/release",
            json!({ "client_key": key }),
        ),
        &viewer,
    );
    let (status, _, body) = server.send(release).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");

    let release = with_token(
        json_request(
            Method::POST,
            "/api/dhcp/leases/release",
            json!({ "client_key": key }),
        ),
        &admin,
    );
    let (status, _, body) = server.send(release).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["released"], true);

    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/dhcp/leases"), &admin))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["leases"], json!([]));

    // Unknown client keys are 404.
    let release = with_token(
        json_request(
            Method::POST,
            "/api/dhcp/leases/release",
            json!({ "client_key": "deadbeef" }),
        ),
        &admin,
    );
    let (status, _, _) = server.send(release).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// -- Cluster API ------------------------------------------------------------

use tdns_core::{
    cluster::{ClusterState, sync_once},
    config::{ClusterConfig, ClusterRole},
};

fn cluster_config(
    role: ClusterRole,
    primary_url: Option<String>,
    api_token: Option<String>,
) -> ClusterConfig {
    ClusterConfig {
        enabled: true,
        role,
        primary_url,
        api_token,
        ..ClusterConfig::default()
    }
}

fn cluster_node(dir: &tempfile::TempDir, mut cluster: ClusterConfig) -> Arc<ServerControl> {
    let mut config = Config::default();
    config.zones.dir = dir.path().join("zones");
    config.api.auth_file = dir.path().join("auth.json");
    config.recursion.mode = RecursionMode::Deny;
    if cluster.state_file.is_none() {
        // Never read or write the state file of the checkout the test runs in.
        cluster.state_file = Some(dir.path().join("cluster-state.json"));
    }
    config.cluster = cluster;
    let init = AuthService::load(&config.api).expect("auth service");
    ServerControl::new(config, Arc::new(init.service)).expect("control")
}

async fn send_app(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
    let response = app.clone().oneshot(request).await.expect("response");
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

/// Serve `control`'s API on an ephemeral loopback port. Returns the base URL
/// and the server task (abort it when done).
async fn serve_router(control: Arc<ServerControl>) -> (String, tokio::task::JoinHandle<()>) {
    let app = router(ApiState::new(control));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{address}"), server)
}

/// A fake secondary: accepts `/api/cluster/notify` and counts the requests.
async fn mock_notify_server() -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let counter = Arc::new(AtomicUsize::new(0));
    let app = {
        let counter = Arc::clone(&counter);
        Router::new().route(
            "/api/cluster/notify",
            axum::routing::post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{address}"), counter, server)
}

/// Wait until the mock secondary has received `expected` notify requests.
async fn wait_for_pushes(counter: &Arc<std::sync::atomic::AtomicUsize>, expected: usize) {
    use std::sync::atomic::Ordering;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while counter.load(Ordering::SeqCst) < expected {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {expected} cluster pushes (got {})",
            counter.load(Ordering::SeqCst)
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn cluster_state_etag_transfer_and_secondary_sync() {
    // -- Primary node with one zone.
    let primary_dir = tempfile::tempdir().expect("tempdir");
    let primary = cluster_node(
        &primary_dir,
        cluster_config(ClusterRole::Primary, None, None),
    );
    let origin = Name::from_ascii("example.com.").expect("origin");
    primary.zones().create(&origin).expect("zone");
    let records =
        tdns_core::zone::parse_records(&origin, "www 300 IN A 192.0.2.1").expect("records");
    primary
        .zones()
        .add_records(&origin, &records)
        .expect("record");
    let api_token = primary.auth().rotate_api_token().expect("api token");

    // Real HTTP server on an ephemeral loopback port.
    let app = router(ApiState::new(Arc::clone(&primary)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    // -- State: hash in body and ETag, 304 with If-None-Match.
    let state_app = router(ApiState::new(Arc::clone(&primary)));
    let (status, headers, body) = send_app(
        &state_app,
        with_token(request(Method::GET, "/api/cluster/state"), &api_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let etag = headers[header::ETAG].to_str().expect("etag").to_owned();
    let value = body_json(&body);
    assert_eq!(value["role"], "primary");
    assert_eq!(value["zone_count"], 1);
    let config_hash = value["config_hash"].as_str().expect("hash").to_owned();
    assert_eq!(etag.trim_matches('"'), config_hash);

    let mut conditional = with_token(request(Method::GET, "/api/cluster/state"), &api_token);
    conditional
        .headers_mut()
        .insert(header::IF_NONE_MATCH, etag.parse().expect("header"));
    let (status, _, body) = send_app(&state_app, conditional).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());

    // The snapshot endpoint serves the zone.
    let (status, _, body) = send_app(
        &state_app,
        with_token(
            request(Method::GET, "/api/cluster/transferConfig"),
            &api_token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let snapshot: Value = body_json(&body);
    assert_eq!(snapshot["version"], tdns_core::cluster::SNAPSHOT_VERSION);
    assert_eq!(snapshot["zones"].as_array().expect("zones").len(), 1);
    assert_eq!(snapshot["zones"][0]["origin"], "example.com.");
    assert!(
        snapshot["zones"][0]["zone_text"]
            .as_str()
            .expect("text")
            .contains("192.0.2.1")
    );

    // -- Secondary pulls over HTTP.
    let secondary_dir = tempfile::tempdir().expect("tempdir");
    let secondary = cluster_node(
        &secondary_dir,
        cluster_config(
            ClusterRole::Secondary,
            Some(format!("http://{address}")),
            Some(api_token.clone()),
        ),
    );
    let cfg = secondary.config().cluster.clone();
    let (outcome, hash) = sync_once(&secondary, &cfg, None).await.expect("first sync");
    assert!(!outcome.unchanged);
    assert_eq!(outcome.imported, 1);
    let hash = hash.expect("hash");
    assert_eq!(
        secondary.zones().export(&origin).expect("export"),
        primary.zones().export(&origin).expect("export")
    );
    assert!(
        secondary
            .zones()
            .find_zone(&origin)
            .expect("zone")
            .meta()
            .cluster_managed
    );

    // The second sync is short-circuited by the 304.
    let (outcome, hash2) = sync_once(&secondary, &cfg, Some(&hash))
        .await
        .expect("second sync");
    assert!(outcome.unchanged);
    assert_eq!(outcome.imported, 0);
    assert_eq!(hash2.as_deref(), Some(hash.as_str()));

    // -- Notify: 409 on the primary, accepted (and wakes) on the secondary.
    let (status, _, body) = send_app(
        &state_app,
        with_token(request(Method::POST, "/api/cluster/notify"), &api_token),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert!(body_json(&body)["error"].is_string());

    let secondary_app = router(ApiState::new(Arc::clone(&secondary)));
    // The primary's API token is the configured cluster token: the notify
    // receiver accepts it even though it is not in the secondary's auth file.
    let (status, _, body) = send_app(
        &secondary_app,
        with_token(request(Method::POST, "/api/cluster/notify"), &api_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["notified"], true);
    let wake = secondary.cluster_wake();
    tokio::time::timeout(std::time::Duration::from_millis(100), wake.notified())
        .await
        .expect("wake permit");

    // A local administration token is accepted as well.
    let secondary_token = secondary
        .auth()
        .rotate_api_token()
        .expect("secondary token");
    let (status, _, body) = send_app(
        &secondary_app,
        with_token(
            request(Method::POST, "/api/cluster/notify"),
            &secondary_token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // Without a token the endpoint is unauthorized.
    let (status, _, _) =
        send_app(&secondary_app, request(Method::POST, "/api/cluster/notify")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn cluster_runtime_role_change_flips_the_read_only_middleware() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control = cluster_node(
        &dir,
        cluster_config(
            ClusterRole::Secondary,
            Some("http://127.0.0.1:9".into()),
            None,
        ),
    );
    let token = control.auth().rotate_api_token().expect("api token");
    let app = router(ApiState::new(Arc::clone(&control)));

    // A mutating call on a secondary is refused.
    let (status, _, body) = send_app(
        &app,
        with_token(request(Method::POST, "/api/cache/flush"), &token),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");

    // Promote at runtime: the same router accepts the call, no restart.
    let next = control
        .cluster_state()
        .transition(ClusterRole::Primary, None);
    control.set_cluster_state(next).expect("promote");
    let (status, _, body) = send_app(
        &app,
        with_token(request(Method::POST, "/api/cache/flush"), &token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    let (status, _, body) = send_app(
        &app,
        with_token(request(Method::GET, "/api/cluster/status"), &token),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["role"], "primary");
    assert_eq!(value["generation"], 1);
    assert_eq!(value["primary_url"], Value::Null);
}

#[tokio::test]
async fn cluster_promote_steps_down_the_former_primary() {
    // -- A real primary server with one zone.
    let primary_dir = tempfile::tempdir().expect("tempdir");
    let primary = cluster_node(
        &primary_dir,
        cluster_config(ClusterRole::Primary, None, None),
    );
    let origin = Name::from_ascii("example.com.").expect("origin");
    primary.zones().create(&origin).expect("zone");
    let cluster_token = primary.auth().rotate_api_token().expect("api token");
    let (primary_url, primary_server) = serve_router(Arc::clone(&primary)).await;

    // -- A secondary that knows the primary and shares its token.
    let secondary_dir = tempfile::tempdir().expect("tempdir");
    let mut cluster = cluster_config(
        ClusterRole::Secondary,
        Some(primary_url),
        Some(cluster_token),
    );
    cluster.self_url = Some("http://127.0.0.1:5381".into());
    let secondary = cluster_node(&secondary_dir, cluster);
    let secondary_token = secondary
        .auth()
        .rotate_api_token()
        .expect("secondary token");
    let secondary_app = router(ApiState::new(Arc::clone(&secondary)));

    // The final sync imports the zone, then the role flips.
    let (status, _, body) = send_app(
        &secondary_app,
        with_token(
            json_request(Method::POST, "/api/cluster/promote", json!({})),
            &secondary_token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["role"], "primary");
    assert_eq!(secondary.cluster_role(), ClusterRole::Primary);
    assert_eq!(secondary.cluster_primary_url(), None);
    assert!(
        secondary.zones().find_zone(&origin).is_some(),
        "final sync ran"
    );
    let persisted = ClusterState::load(&secondary_dir.path().join("cluster-state.json"))
        .expect("state")
        .expect("state file");
    assert_eq!(persisted.role, ClusterRole::Primary);

    // The former primary was told to step down and point at the new one.
    assert_eq!(primary.cluster_role(), ClusterRole::Secondary);
    assert_eq!(
        primary.cluster_primary_url().as_deref(),
        Some("http://127.0.0.1:5381")
    );

    primary_server.abort();
    let _ = primary_server.await;
}

#[tokio::test]
async fn cluster_promote_force_skips_the_final_sync() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control = cluster_node(
        &dir,
        cluster_config(
            ClusterRole::Secondary,
            Some("http://127.0.0.1:1".into()),
            None,
        ),
    );
    let token = control.auth().rotate_api_token().expect("api token");
    let app = router(ApiState::new(Arc::clone(&control)));

    // Nothing listens on the primary URL: the promotion is refused...
    let (status, _, body) = send_app(
        &app,
        with_token(
            json_request(Method::POST, "/api/cluster/promote", json!({})),
            &token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert_eq!(control.cluster_role(), ClusterRole::Secondary);

    // ...unless forced. self_url is unset, so no peer call is attempted.
    let (status, _, body) = send_app(
        &app,
        with_token(
            json_request(
                Method::POST,
                "/api/cluster/promote",
                json!({ "force": true }),
            ),
            &token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(control.cluster_role(), ClusterRole::Primary);
}

#[tokio::test]
async fn cluster_step_down_points_the_secondaries_at_the_new_primary() {
    const SHARED_TOKEN: &str = "shared-cluster-token";

    // A secondary reachable over real HTTP.
    let secondary_dir = tempfile::tempdir().expect("tempdir");
    let secondary = cluster_node(
        &secondary_dir,
        cluster_config(
            ClusterRole::Secondary,
            Some("http://127.0.0.1:1".into()),
            Some(SHARED_TOKEN.into()),
        ),
    );
    let (secondary_url, secondary_server) = serve_router(Arc::clone(&secondary)).await;

    // A primary that knows the secondary's API URL.
    let primary_dir = tempfile::tempdir().expect("tempdir");
    let mut primary_cluster = cluster_config(ClusterRole::Primary, None, Some(SHARED_TOKEN.into()));
    primary_cluster.secondary_urls = vec![secondary_url];
    let primary = cluster_node(&primary_dir, primary_cluster);
    let primary_app = router(ApiState::new(Arc::clone(&primary)));

    // Without a credential the endpoint refuses the call.
    let (status, _, _) = send_app(
        &primary_app,
        json_request(
            Method::POST,
            "/api/cluster/stepDown",
            json!({ "primary_url": "http://127.0.0.1:5399" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An invalid URL is rejected before anything changes.
    let (status, _, body) = send_app(
        &primary_app,
        with_token(
            json_request(
                Method::POST,
                "/api/cluster/stepDown",
                json!({ "primary_url": "not a url" }),
            ),
            SHARED_TOKEN,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert_eq!(primary.cluster_role(), ClusterRole::Primary);

    // The step-down is accepted with the shared cluster token.
    let new_primary = "http://127.0.0.1:5399";
    let (status, _, body) = send_app(
        &primary_app,
        with_token(
            json_request(
                Method::POST,
                "/api/cluster/stepDown",
                json!({ "primary_url": new_primary }),
            ),
            SHARED_TOKEN,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(primary.cluster_role(), ClusterRole::Secondary);
    assert_eq!(primary.cluster_primary_url().as_deref(), Some(new_primary));

    // The secondary was told the new primary and its sync loop was woken.
    assert_eq!(
        secondary.cluster_primary_url().as_deref(),
        Some(new_primary)
    );
    assert_eq!(secondary.cluster_role(), ClusterRole::Secondary);
    let wake = secondary.cluster_wake();
    tokio::time::timeout(std::time::Duration::from_millis(100), wake.notified())
        .await
        .expect("wake permit");

    // A notify can carry a primary URL too: it goes through updatePrimary.
    let secondary_app = router(ApiState::new(Arc::clone(&secondary)));
    let (status, _, body) = send_app(
        &secondary_app,
        with_token(
            json_request(
                Method::POST,
                "/api/cluster/notify",
                json!({ "primary_url": "http://127.0.0.1:5398" }),
            ),
            SHARED_TOKEN,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        secondary.cluster_primary_url().as_deref(),
        Some("http://127.0.0.1:5398")
    );

    secondary_server.abort();
    let _ = secondary_server.await;
}

#[tokio::test]
async fn cluster_primary_pushes_a_debounced_notify() {
    use std::sync::atomic::Ordering;

    let (mock_url, counter, mock_server) = mock_notify_server().await;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut cluster = cluster_config(ClusterRole::Primary, None, Some("push-token".into()));
    cluster.secondary_urls = vec![mock_url];
    let primary = cluster_node(&dir, cluster);

    // The zone notifier feeds the push task; the supervisor runs both the
    // push task and (idle) role handling.
    let refreshers = tokio::spawn({
        let control = Arc::clone(&primary);
        async move { control.run_zone_refreshers().await }
    });
    let supervisor = tokio::spawn({
        let control = Arc::clone(&primary);
        async move { control.run_cluster_sync().await }
    });

    let origin = Name::from_ascii("push.example.").expect("origin");
    primary.zones().create(&origin).expect("zone");
    // Two quick changes collapse into one push.
    for address in ["192.0.2.1", "192.0.2.2"] {
        let records = tdns_core::zone::parse_records(&origin, &format!("host 60 IN A {address}"))
            .expect("records");
        primary.zones().add_records(&origin, &records).expect("add");
    }
    wait_for_pushes(&counter, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "a burst of changes must push once"
    );

    // A later change pushes exactly once more.
    let records =
        tdns_core::zone::parse_records(&origin, "later 60 IN A 192.0.2.9").expect("records");
    primary.zones().add_records(&origin, &records).expect("add");
    wait_for_pushes(&counter, 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(counter.load(Ordering::SeqCst), 2);

    primary.shutdown().cancel();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), supervisor).await;
    refreshers.abort();
    mock_server.abort();
    let _ = mock_server.await;
}
