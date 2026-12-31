//! End-to-end tests for two-factor authentication, password policy and the
//! secret redaction of `/api/settings`.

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
    config::{Config, RecursionMode, TsigKeyConfig},
    control::ServerControl,
    totp,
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
        config.recursion.mode = RecursionMode::Deny;
        config.zones.tsig_keys = vec![TsigKeyConfig {
            name: "xfr-key.".into(),
            secret_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        }];
        config.cluster.api_token = Some("super-secret-cluster-token".into());

        let init = AuthService::load(&config.api).expect("auth service");
        init.service.set_password(PASSWORD).expect("password");
        let control = ServerControl::new(config, Arc::new(init.service)).expect("control");

        Self {
            app: router(ApiState::new(control.clone())),
            control,
            _dir: dir,
        }
    }

    fn auth(&self) -> &AuthService {
        self.control.auth()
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

    async fn login(&self, body: Value) -> (StatusCode, Value) {
        let request = with_connect_info(json_request(Method::POST, "/api/login", body));
        let (status, _, body) = self.send(request).await;
        (status, body_json(&body))
    }

    async fn login_password(&self) -> String {
        let (status, value) = self.login(json!({ "password": PASSWORD })).await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        value["token"].as_str().expect("token").to_owned()
    }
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
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

/// TOTP code for `secret`, `offset` steps from now.
fn code_at(secret: &str, offset: i64) -> String {
    let bytes = totp::decode_secret(secret).expect("secret");
    let now = totp::unix_now() as i64 + offset * totp::PERIOD_SECS as i64;
    let value = totp::totp_at(&bytes, now.max(0) as u64, totp::DIGITS);
    totp::format_code(value, totp::DIGITS)
}

#[tokio::test]
async fn totp_login_flow() {
    let server = TestServer::new();
    let token = server.login_password().await;

    // Status starts disabled.
    let request = with_token(
        Request::builder()
            .uri("/api/auth/2fa")
            .body(Body::empty())
            .unwrap(),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["totpEnabled"], false);

    // Initialize returns the secret, the otpauth URI and a QR SVG.
    let request = with_token(
        Request::builder()
            .method(Method::POST)
            .uri("/api/auth/2fa/initialize")
            .body(Body::empty())
            .unwrap(),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let value = body_json(&body);
    let secret = value["secret"].as_str().expect("secret").to_owned();
    assert!(
        value["otpauthUri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    assert!(value["qrSvg"].as_str().unwrap().contains("<svg"));

    // A wrong code does not enable it.
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/2fa/enable",
            json!({ "totp": "000000" }),
        ),
        &token,
    );
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The current code enables it.
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/2fa/enable",
            json!({ "totp": code_at(&secret, 0) }),
        ),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // Password-only login now asks for the code.
    let (status, value) = server.login(json!({ "password": PASSWORD })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["totpRequired"], true);
    // A wrong code is rejected.
    let (status, _) = server
        .login(json!({ "password": PASSWORD, "totp": "000000" }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The next step's code logs in.
    let (status, value) = server
        .login(json!({ "password": PASSWORD, "totp": code_at(&secret, 1) }))
        .await;
    assert_eq!(status, StatusCode::OK, "{value:?}");
    let session = value["token"].as_str().unwrap().to_owned();

    // Changing the password requires the code as well.
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/password",
            json!({ "current_password": PASSWORD, "new_password": "a new long password" }),
        ),
        &session,
    );
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn totp_codes_cannot_be_replayed_to_disable() {
    let server = TestServer::new();
    // Pre-enable 2FA on the admin account with a known secret: going through
    // the enrollment API would consume the current time step, leaving no
    // in-window code for the rest of the test.
    let secret = {
        let auth = server.auth();
        let secret = totp::generate_secret();
        let mut users = auth.export_users();
        users[0].totp_secret = Some(secret.clone());
        users[0].totp_enabled = true;
        auth.replace_users(users).expect("replace users");
        secret
    };

    // Capture both codes once: recomputing the time later could cross a 30 s
    // step boundary and turn the replay attempt into a fresh valid code.
    let current_code = code_at(&secret, 0);
    let next_code = code_at(&secret, 1);

    // Log in with the current step's code.
    let (status, value) = server
        .login(json!({ "password": PASSWORD, "totp": current_code }))
        .await;
    assert_eq!(status, StatusCode::OK, "{value:?}");
    let session = value["token"].as_str().unwrap().to_owned();

    // Replaying that code to disable 2FA is refused; the next step's works.
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/2fa/disable",
            json!({ "totp": current_code }),
        ),
        &session,
    );
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/2fa/disable",
            json!({ "totp": next_code }),
        ),
        &session,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // Back to a single factor.
    let (status, _) = server.login(json!({ "password": PASSWORD })).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn administrator_can_reset_another_users_totp() {
    let server = TestServer::new();
    let token = server.login_password().await;
    let request = with_token(
        json_request(
            Method::POST,
            "/api/users",
            json!({ "username": "alice", "password": "alice password", "groups": ["Administrators"] }),
        ),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");

    // Alice enrolls.
    let (status, value) = server
        .login(json!({ "username": "alice", "password": "alice password" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let alice = value["token"].as_str().unwrap().to_owned();
    let request = with_token(
        Request::builder()
            .method(Method::POST)
            .uri("/api/auth/2fa/initialize")
            .body(Body::empty())
            .unwrap(),
        &alice,
    );
    let (_, _, body) = server.send(request).await;
    let secret = body_json(&body)["secret"].as_str().unwrap().to_owned();
    let request = with_token(
        json_request(
            Method::POST,
            "/api/auth/2fa/enable",
            json!({ "totp": code_at(&secret, 0) }),
        ),
        &alice,
    );
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);

    // The admin resets it; alice's own account cannot be reset this way.
    let request = with_token(
        Request::builder()
            .method(Method::POST)
            .uri("/api/users/alice/2fa/disable")
            .body(Body::empty())
            .unwrap(),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let request = with_token(
        Request::builder()
            .method(Method::POST)
            .uri("/api/users/admin/2fa/disable")
            .body(Body::empty())
            .unwrap(),
        &token,
    );
    let (status, _, _) = server.send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Alice logs in with just her password again.
    let (status, _) = server
        .login(json!({ "username": "alice", "password": "alice password" }))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn settings_redacts_secrets() {
    let server = TestServer::new();
    let token = server.login_password().await;
    let request = with_token(
        Request::builder()
            .uri("/api/settings")
            .body(Body::empty())
            .unwrap(),
        &token,
    );
    let (status, _, body) = server.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let value = body_json(&body);
    assert_eq!(
        value["zones"]["tsig_keys"][0]["secret_base64"],
        "************"
    );
    assert_eq!(value["cluster"]["api_token"], "************");
    // Empty secrets stay empty rather than becoming a redaction placeholder.
    assert_eq!(value["api"]["ldap"]["bind_password"], "");
    assert_eq!(value["api"]["sso"]["client_secret"], "");
}
