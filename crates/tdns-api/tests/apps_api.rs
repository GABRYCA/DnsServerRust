//! End-to-end tests for the DNS app management API.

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
use tdns_proto::dns::Name;
use tower::ServiceExt;

struct TestServer {
    app: Router,
    control: Arc<ServerControl>,
    token: String,
    dir: tempfile::TempDir,
}

impl TestServer {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.apps.folder = dir.path().join("apps");
        config.recursion.mode = RecursionMode::Deny;

        let init = AuthService::load(&config.api).expect("auth service");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");
        let token = control.auth().rotate_api_token().expect("api token");
        Self {
            app: router(ApiState::new(Arc::clone(&control))),
            control,
            token,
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

    fn request(&self, method: Method, uri: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))));
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", self.token).parse().expect("header"),
        );
        request
    }

    fn json(&self, method: Method, uri: &str, value: Value) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .expect("request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))));
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", self.token).parse().expect("header"),
        );
        request
    }

    fn apps_folder(&self) -> std::path::PathBuf {
        self.dir.path().join("apps")
    }
}

fn body_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).expect("json body")
}

/// Build a stored-only zip archive.
fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    const LOCAL: u32 = 0x0403_4b50;
    const CENTRAL: u32 = 0x0201_4b50;
    const EOCD: u32 = 0x0605_4b50;
    let mut local = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = local.len() as u32;
        local.extend_from_slice(&LOCAL.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes()); // stored
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(data);

        central.extend_from_slice(&CENTRAL.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let directory_offset = local.len() as u32;
    let directory_size = central.len() as u32;
    local.extend_from_slice(&central);
    local.extend_from_slice(&EOCD.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(&(files.len() as u16).to_le_bytes());
    local.extend_from_slice(&(files.len() as u16).to_le_bytes());
    local.extend_from_slice(&directory_size.to_le_bytes());
    local.extend_from_slice(&directory_offset.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local
}

#[tokio::test]
async fn lists_apps() {
    let server = TestServer::new();
    let (status, _, body) = server.send(server.request(Method::GET, "/api/apps")).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert!(value["apps"].is_array());
    assert!(value["warnings"].is_array());
}

#[tokio::test]
async fn install_config_and_delete_an_app() {
    let server = TestServer::new();
    let zip = build_zip(&[
        (
            "Test-App/app.toml",
            b"library = \"missing.dll\"\nname = \"Test App\"\nconfig = \"manifest\"\n",
        ),
        ("Test-App/missing.dll", b"not a library"),
    ]);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&zip);

    // Install.
    let (status, _, body) = server
        .send(server.json(
            Method::POST,
            "/api/apps/install",
            json!({ "zipBase64": encoded }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["installed"], "Test-App");
    assert!(
        server
            .apps_folder()
            .join("Test-App")
            .join("app.toml")
            .is_file()
    );

    // A second install without overwrite is refused.
    let (status, _, _) = server
        .send(server.json(
            Method::POST,
            "/api/apps/install",
            json!({ "zipBase64": base64::engine::general_purpose::STANDARD.encode(build_zip(&[("Test-App/app.toml", b"library = \"x\"\n")])) }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Listed with its manifest metadata (the library itself failed to load,
    // which must not break the listing).
    let (status, _, body) = server.send(server.request(Method::GET, "/api/apps")).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    let listed = value["apps"]
        .as_array()
        .expect("apps")
        .iter()
        .find(|app| app["name"] == "Test-App")
        .expect("installed app listed");
    assert_eq!(listed["displayName"], "Test App");
    assert_eq!(listed["config"], "manifest");

    // Read and write the configuration.
    let (status, _, body) = server
        .send(server.request(Method::GET, "/api/apps/Test-App/config"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["config"], "manifest");

    let (status, _, body) = server
        .send(server.json(
            Method::PUT,
            "/api/apps/Test-App/config",
            json!({ "config": "from-api" }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["config"], "from-api");
    assert_eq!(
        std::fs::read_to_string(server.apps_folder().join("Test-App").join("dnsApp.config"))
            .expect("config file"),
        "from-api"
    );

    // Reload is an explicit no-op endpoint.
    let (status, _, body) = server
        .send(server.request(Method::POST, "/api/apps/reload"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // Delete removes the folder.
    let (status, _, body) = server
        .send(server.request(Method::DELETE, "/api/apps/Test-App"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert!(!server.apps_folder().join("Test-App").exists());

    // Path traversal names are rejected.
    let (status, _, _) = server
        .send(server.request(Method::DELETE, "/api/apps/.."))
        .await;
    assert!(status.is_client_error());
}

#[tokio::test]
async fn app_records_through_the_zones_api() {
    let server = TestServer::new();
    let origin = Name::from_ascii("example.com.").expect("origin");
    server.control.zones().create(&origin).expect("zone");

    // Technitium zone-file presentation.
    let (status, _, body) = server
        .send(server.json(
            Method::POST,
            "/api/zones/example.com/records",
            json!({ "record": "app 60 IN APP \"Wild IP\" \"WildIp.App\" aGVsbG8=" }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["added"], 1);

    // Structured APP fields.
    let (status, _, body) = server
        .send(server.json(
            Method::POST,
            "/api/zones/example.com/records",
            json!({
                "owner": "structured.example.com.",
                "ttl": 30,
                "appName": "Wild IP",
                "classPath": "WildIp.App",
                "data": "hello",
            }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["added"], 1);

    // The records endpoint renders the Technitium presentation, and export
    // keeps it in the zone file.
    let (status, _, body) = server
        .send(server.request(Method::GET, "/api/zones/example.com/records"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = body_json(&body).to_string();
    assert!(text.contains("APP"), "{text}");
    assert!(text.contains("WildIp.App"), "{text}");

    let (status, _, body) = server
        .send(server.request(Method::GET, "/api/zones/example.com/export"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let exported = String::from_utf8(body.to_vec()).expect("utf-8 export");
    assert!(
        exported.contains("APP \"Wild IP\" \"WildIp.App\""),
        "{exported}"
    );

    // Delete every APP record at one owner.
    let (status, _, body) = server
        .send(server.json(
            Method::DELETE,
            "/api/zones/example.com/records",
            json!({ "owner": "app.example.com." }),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["removed"], 1);

    // Adding an APP record with invalid fields is a client error.
    let (status, _, _) = server
        .send(server.json(
            Method::POST,
            "/api/zones/example.com/records",
            json!({ "owner": "x.example.com.", "appName": "Wild IP" }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
