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
            app: router(ApiState::new(control)),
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

    let (status, _, _) = server.send(request(Method::GET, "/api/status")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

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
