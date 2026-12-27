//! Runtime settings API: live updates, backup and restore.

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
    config::{Config, REDACTED, RecursionMode},
    control::ServerControl,
};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";

/// 32 bytes, long enough for `TsigKey::from_config`.
const TSIG_SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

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
        config.recursion.mode = RecursionMode::Deny;

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        // `ServerControl::new` already returns an `Arc`.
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
        body_json(&body)["token"]
            .as_str()
            .expect("token")
            .to_owned()
    }

    async fn create_user(&self, token: &str, username: &str, password: &str) {
        let request = with_token(
            json_request(
                Method::POST,
                "/api/users",
                json!({ "username": username, "password": password, "groups": json!(["Everyone"]) }),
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

#[tokio::test]
async fn settings_update_applies_live_and_reports_changes() {
    let server = TestServer::new();
    let token = server.login().await;

    // Unknown top-level keys are reported, not rejected, so a client can
    // submit a whole settings document.
    let patch = json!({
        "recursion": { "mode": "allow" },
        "server": { "domain": "changed.example" },
    });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", patch),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["changed"], true);
    assert_eq!(value["restartRequired"], json!(["server"]));

    // The overlay is in force immediately.
    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/status"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["recursion_mode"], "allow");

    // Applying the same patch again changes nothing.
    let patch = json!({ "recursion": { "mode": "allow" } });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", patch),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["changed"], false);
}

#[tokio::test]
async fn settings_update_rejects_invalid_values_atomically() {
    let server = TestServer::new();
    let token = server.login().await;

    let patch = json!({
        "recursion": { "mode": "useSpecifiedNetworkAcl" },
        "allow_axfr_from": ["not-a-network"],
    });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", patch),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert!(
        body_json(&body)["error"]
            .as_str()
            .expect("error")
            .contains("network")
    );
    // Nothing was applied, not even the valid recursion mode.
    assert_eq!(
        server.control.effective_config().recursion.mode,
        RecursionMode::Deny
    );
}

#[tokio::test]
async fn settings_update_requires_modify_permission() {
    let server = TestServer::new();
    // Unauthenticated requests are refused by the auth layer.
    let (status, _, _) = server
        .send(json_request(Method::POST, "/api/settings", json!({})))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Everyone can view but not modify settings.
    let admin = server.login().await;
    server
        .create_user(&admin, "viewer", "viewer password")
        .await;
    let viewer = server.login_as(Some("viewer"), "viewer password").await;
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", json!({})),
            &viewer,
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
}

#[tokio::test]
async fn settings_backup_is_redacted_and_restorable() {
    let server = TestServer::new();
    let token = server.login().await;

    // Store a real key first so the backup has a secret to redact.
    let patch = json!({
        "tsig_keys": [{ "name": "xfr-key.", "secret_base64": TSIG_SECRET }],
    });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", patch),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    let (status, headers, body) = server
        .send(with_token(
            request(Method::GET, "/api/settings/backup"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_DISPOSITION)
            .expect("attachment")
            .to_str()
            .unwrap()
            .contains("tdns-settings.json")
    );
    let backup = body_json(&body);
    assert_eq!(backup["schema"], "tdns-settings-backup-v1");
    assert_eq!(
        backup["config"]["zones"]["tsig_keys"][0]["secret_base64"],
        REDACTED
    );

    // Restoring the redacted document keeps the stored secret (an empty one
    // would fail TSIG validation) and changes nothing.
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings/restore", backup),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["changed"], false);
    assert_eq!(value["restartRequired"], json!([]));
    assert_eq!(
        server.control.effective_config().zones.tsig_keys[0].secret_base64,
        TSIG_SECRET
    );
}

#[tokio::test]
async fn settings_restore_validates_schema_and_flags_restart_fields() {
    let server = TestServer::new();
    let token = server.login().await;

    let (status, _, body) = server
        .send(with_token(
            json_request(
                Method::POST,
                "/api/settings/restore",
                json!({ "schema": "other", "config": {} }),
            ),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    assert!(
        body_json(&body)["error"]
            .as_str()
            .expect("error")
            .contains("schema")
    );

    // A document with a startup-only change applies the live part and names
    // what needs a restart.
    let mut config =
        serde_json::to_value(server.control.effective_config().redacted()).expect("config json");
    config["server"]["domain"] = json!("restored.example");
    config["recursion"]["mode"] = json!("allow");
    let backup = json!({ "schema": "tdns-settings-backup-v1", "config": config });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings/restore", backup),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["changed"], true);
    assert_eq!(value["restartRequired"], json!(["server"]));
    assert_eq!(
        server.control.effective_config().recursion.mode,
        RecursionMode::Allow
    );

    // An invalid document is refused and changes nothing.
    let mut config =
        serde_json::to_value(server.control.effective_config().redacted()).expect("config json");
    config["cache"]["min_ttl"] = json!(900);
    config["cache"]["max_ttl"] = json!(60);
    let backup = json!({ "schema": "tdns-settings-backup-v1", "config": config });
    let (status, _, _) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings/restore", backup),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn settings_cache_persistence_change_requires_restart() {
    let server = TestServer::new();
    let token = server.login().await;
    let (status, _, body) = server
        .send(with_token(
            json_request(
                Method::POST,
                "/api/settings",
                json!({ "cache": { "persist": true, "persist_file": "state/cache.json" } }),
            ),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert!(
        value["restartRequired"]
            .as_array()
            .expect("restartRequired array")
            .iter()
            .any(|field| field == "cache.persist/persistFile"),
        "{value}"
    );
    // The running cache keeps the startup persistence settings (persistence
    // is enabled by default, with the default snapshot file).
    assert!(server.control.cache().config().persist);
    assert!(server.control.cache().config().persist_file.is_none());
}

#[tokio::test]
async fn settings_patch_persists_and_deep_merges_sections() {
    let server = TestServer::new();
    let token = server.login().await;
    let path = server._dir.path().join("tdns.toml");
    server.control.set_config_path(&path);

    let patch = json!({
        "server": { "domain": "portal.example", "max_udp_payload": 1400 },
        "api": { "ldap": {
            "enabled": false,
            "server": "ldap.example",
            "port": 1389,
            "bind_password": "ldap-secret"
        }},
        "transports": { "doh3_listen": ["0.0.0.0:444"] },
    });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", patch),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["changed"], true);
    assert_eq!(value["persisted"], true);
    let restart = value["restartRequired"].as_array().expect("restart list");
    for field in ["server", "api", "transports"] {
        assert!(restart.iter().any(|f| f == field), "{field} in {value}");
    }

    // The file holds the merged configuration: changed fields plus the
    // untouched defaults of the same sections.
    let saved = Config::load(Some(&path)).expect("saved config loads");
    assert_eq!(saved.server.domain, "portal.example");
    assert_eq!(saved.server.max_udp_payload, 1400);
    assert_eq!(
        saved.server.tcp_max_connections,
        Config::default().server.tcp_max_connections
    );
    assert_eq!(saved.api.ldap.server, "ldap.example");
    assert_eq!(saved.api.ldap.port, 1389);
    assert_eq!(saved.api.ldap.bind_password, "ldap-secret");
    assert_eq!(saved.api.listen, Config::default().api.listen);
    assert_eq!(
        saved.transports.doh3_listen,
        vec!["0.0.0.0:444".parse::<SocketAddr>().unwrap()]
    );

    // GET /api/settings shows the saved (next-start) values with secrets
    // redacted, and a second identical patch reports no change.
    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/settings"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let shown = body_json(&body);
    assert_eq!(shown["server"]["domain"], "portal.example");
    assert_eq!(shown["api"]["ldap"]["bind_password"], REDACTED);

    // Round-tripping the redacted document keeps the stored secret.
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/settings", shown),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["changed"], false);
    let saved = Config::load(Some(&path)).expect("saved config loads");
    assert_eq!(saved.api.ldap.bind_password, "ldap-secret");
}

#[tokio::test]
async fn dhcp_scopes_can_be_created_updated_and_deleted() {
    let server = TestServer::new();
    let token = server.login().await;
    let path = server._dir.path().join("tdns.toml");
    server.control.set_config_path(&path);

    let scope = json!({
        "name": "lan",
        "enabled": true,
        "bind": "0.0.0.0:67",
        "starting_address": "192.168.10.100",
        "ending_address": "192.168.10.200",
        "subnet_mask": "255.255.255.0",
        "lease_time_secs": 86400,
        "router": "192.168.10.1",
        "dns_servers": ["192.168.10.1"],
    });
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::POST, "/api/dhcp/scopes", scope.clone()),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let created = body_json(&body);
    assert_eq!(created["created"], true);
    assert_eq!(created["scope"]["name"], "lan");
    assert!(
        created["restartRequired"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "dhcp")
    );

    let (status, _, body) = server
        .send(with_token(request(Method::GET, "/api/dhcp/scopes"), &token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["scopes"].as_array().unwrap().len(), 1);

    let mut updated = scope.clone();
    updated["ending_address"] = json!("192.168.10.150");
    let (status, _, body) = server
        .send(with_token(
            json_request(Method::PUT, "/api/dhcp/scopes/lan", updated),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        body_json(&body)["scope"]["ending_address"],
        "192.168.10.150"
    );
    let saved = Config::load(Some(&path)).expect("saved config loads");
    assert_eq!(saved.dhcp.scopes.len(), 1);
    assert_eq!(
        saved.dhcp.scopes[0].ending_address,
        "192.168.10.150".parse::<std::net::Ipv4Addr>().unwrap()
    );

    // Invalid scope (range outside subnet) is refused and changes nothing.
    let mut bad = scope.clone();
    bad["name"] = json!("bad");
    bad["ending_address"] = json!("10.0.0.5");
    let (status, _, _) = server
        .send(with_token(
            json_request(Method::POST, "/api/dhcp/scopes", bad),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = server
        .send(with_token(
            request(Method::DELETE, "/api/dhcp/scopes/lan"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body_json(&body)["deleted"], true);
    let saved = Config::load(Some(&path)).expect("saved config loads");
    assert!(saved.dhcp.scopes.is_empty());

    let (status, _, _) = server
        .send(with_token(
            request(Method::DELETE, "/api/dhcp/scopes/lan"),
            &token,
        ))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
