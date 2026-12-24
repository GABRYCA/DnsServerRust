//! OpenID Connect single sign-on for the web console (`[api.sso]`).
//!
//! Implements the authorization code flow with PKCE (S256), `state` and
//! `nonce` on top of the [`openidconnect`] crate. The three routes are public
//! (no bearer token) because they run before a session exists; they are
//! mounted next to `/api/login`:
//!
//! - `GET /api/sso/status` - whether SSO and self sign up are enabled,
//! - `GET /api/sso/login` - starts the flow by redirecting to the provider,
//! - `GET /api/sso/callback` - redeems the code and redirects to the console.
//!
//! # Security notes
//!
//! - The redirect that ends the flow is always the RELATIVE console URL
//!   `/#token=<session>` (or `/#error=<message>`). The session token therefore
//!   never leaves this origin: a poisoned `Host` header can only make the
//!   provider reject the authorization request, it can never leak the token
//!   to another host. `redirect_uri` is derived from `Host` solely because it
//!   has to match what is registered at the IdP.
//! - Discovery documents, the JWKS and token requests go through one HTTP
//!   client with redirects disabled and a bounded timeout, so a hostile or
//!   broken provider cannot redirect us elsewhere or hang a request.
//! - Pending logins live in a bounded map (cap 1024, 10 minute TTL, single
//!   use, purged on insert); provider metadata is cached for an hour.
//! - Codes, tokens, nonces, state values and secrets are never logged.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use openidconnect::{
    AdditionalClaims, AsyncHttpClient, AuthorizationCode, Client, ClientId, ClientSecret,
    CsrfToken, EmptyExtraTokenFields, EndpointNotSet, EndpointSet, HttpClientError, HttpRequest,
    HttpResponse, IdTokenClaims, IdTokenFields, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, StandardErrorResponse, StandardTokenResponse, TokenResponse,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
        CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
        CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
        CoreTokenIntrospectionResponse, CoreTokenType,
    },
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use tdns_core::{
    auth::SsoIdentity, config::SsoConfig, control::ServerControl, error::Error as CoreError,
};
use tracing::{debug, warn};

use crate::{ApiState, error::ApiError};

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// Timeout for every HTTP request to the identity provider.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest discovery document we are willing to buffer and parse.
const MAX_METADATA_BYTES: usize = 1024 * 1024;
/// Provider metadata (and its JWKS) is reused for this long, so a rotated
/// signing key is picked up within the hour without a restart.
const METADATA_TTL: Duration = Duration::from_secs(60 * 60);
/// Maximum number of in-flight authorization requests.
const PENDING_CAPACITY: usize = 1024;
/// How long an authorization request may take to come back.
const PENDING_TTL: Duration = Duration::from_secs(10 * 60);

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// The public SSO routes, merged into the unauthenticated part of the API.
pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/sso/status", get(status))
        .route("/api/sso/login", get(login))
        .route("/api/sso/callback", get(callback))
        .layer(Extension(SsoState::default()))
}

/// `GET /api/sso/status`
async fn status(State(state): State<ApiState>) -> Json<Value> {
    let config = sso_config(&state);
    Json(json!({
        "enabled": config.enabled,
        "signup": config.allow_signup,
    }))
}

/// `GET /api/sso/login` - redirect the browser to the identity provider.
async fn login(
    State(state): State<ApiState>,
    Extension(sso): Extension<SsoState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let config = sso_config(&state);
    if !config.enabled {
        return Err(ApiError::not_found("single sign-on is not enabled"));
    }
    let http = http_client()?;
    let redirect_uri = redirect_uri(&config, &headers).map_err(ApiError::bad_request)?;
    let metadata = provider_metadata(&http, &sso, &config)
        .await
        .map_err(|detail| {
            warn!(%detail, "SSO discovery failed");
            ApiError::service_unavailable("single sign-on provider is unavailable")
        })?;
    let client = build_client(&metadata, &config, redirect_uri.clone()).map_err(|detail| {
        warn!(%detail, "SSO client configuration is invalid");
        ApiError::service_unavailable("single sign-on is misconfigured")
    })?;

    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let state_value = random_state();
    let nonce_value = random_state();
    let (auth_url, csrf, nonce) = client
        .authorize_url(
            openidconnect::core::CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state_value),
            move || Nonce::new(nonce_value),
        )
        .add_scopes(config.scopes.iter().map(|scope| Scope::new(scope.clone())))
        .set_pkce_challenge(challenge)
        .url();

    sso.pending.insert(
        csrf.secret().clone(),
        PendingLogin {
            nonce,
            pkce_verifier: verifier,
            redirect_uri,
            created: Instant::now(),
        },
    );
    Ok(redirect(auth_url.to_string()))
}

/// `GET /api/sso/callback` - finish the flow.
///
/// Always answers with a redirect to the console fragment, except when SSO is
/// disabled (404 JSON, mirroring `/api/sso/login`).
async fn callback(
    State(state): State<ApiState>,
    Extension(sso): Extension<SsoState>,
    Query(params): Query<CallbackParams>,
) -> Response {
    let config = sso_config(&state);
    if !config.enabled {
        return ApiError::not_found("single sign-on is not enabled").into_response();
    }
    let Some(login_state) = params.state.as_deref() else {
        return error_redirect("login state is missing from the provider response");
    };
    // Single use: the entry is removed whatever the outcome.
    let Some(pending) = sso.pending.take(login_state) else {
        return error_redirect("login state is invalid, expired or already used");
    };
    if let Some(error) = params.error.as_deref() {
        let message = match params.error_description.as_deref() {
            Some(description) => format!("{error}: {description}"),
            None => error.to_owned(),
        };
        warn!(provider_error = error, "SSO provider reported an error");
        return error_redirect(&format!("provider error: {message}"));
    }
    let Some(code) = params.code.as_deref() else {
        return error_redirect("authorization code is missing from the provider response");
    };
    let http = match http_client() {
        Ok(http) => http,
        Err(_) => return error_redirect("single sign-on is not available"),
    };
    match complete_login(state.control(), &sso, &http, &config, pending, code).await {
        Ok(token) => token_redirect(&token),
        Err(CallbackFailure::UserFacing(message)) => error_redirect(&message),
        Err(CallbackFailure::Internal(detail)) => {
            warn!(%detail, "SSO callback failed");
            error_redirect("single sign-on failed, contact your administrator")
        }
    }
}

/// Query parameters the provider appends to the callback URL.
#[derive(Debug, Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// SSO state shared by the three routes for the lifetime of the process.
#[derive(Clone, Debug, Default)]
struct SsoState {
    pending: Arc<PendingStore>,
    metadata: Arc<Mutex<Option<CachedMetadata>>>,
}

/// Provider metadata plus the discovery URL it came from. Refetched after
/// [`METADATA_TTL`] or when the configured URL changes (config reload).
#[derive(Debug, Clone)]
struct CachedMetadata {
    url: String,
    fetched: Instant,
    metadata: CoreProviderMetadata,
}

/// One in-flight authorization request, keyed by its `state` value.
#[derive(Debug)]
struct PendingLogin {
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
    redirect_uri: RedirectUrl,
    created: Instant,
}

/// Bounded map of in-flight authorization requests.
#[derive(Debug, Default)]
struct PendingStore {
    entries: Mutex<HashMap<String, PendingLogin>>,
}

impl PendingStore {
    /// Store a login, purging expired entries first and evicting the oldest
    /// one when the map is full.
    fn insert(&self, state: String, login: PendingLogin) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let now = Instant::now();
        entries.retain(|_, login| now.duration_since(login.created) < PENDING_TTL);
        if entries.len() >= PENDING_CAPACITY
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, login)| login.created)
                .map(|(state, _)| state.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(state, login);
    }

    /// Remove and return a pending login. Each state can be redeemed once;
    /// expired entries count as missing.
    fn take(&self, state: &str) -> Option<PendingLogin> {
        let mut entries = self.entries.lock().ok()?;
        let login = entries.remove(state)?;
        (login.created.elapsed() < PENDING_TTL).then_some(login)
    }
}

/// 256 bits from the OS-seeded CSPRNG, hex encoded.
fn random_state() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

/// Build the HTTP client used for all identity provider traffic.
///
/// Redirects are never followed (SSRF protection) and every request is
/// bounded by [`HTTP_TIMEOUT`].
fn http_client() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|error| {
            tracing::error!(%error, "failed to initialize the SSO HTTP client");
            ApiError::internal("single sign-on is unavailable")
        })
}

/// Adapter that lets the `openidconnect`/`oauth2` machinery use the
/// workspace's `reqwest` 0.13 client (the crate itself only implements its
/// HTTP client trait for the `reqwest` 0.12 it depends on).
#[derive(Clone, Debug)]
struct HttpClient(reqwest::Client);

impl<'c> AsyncHttpClient<'c> for HttpClient {
    type Error = HttpClientError<reqwest::Error>;
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self
                .0
                .execute(request.try_into().map_err(Box::new)?)
                .await
                .map_err(Box::new)?;
            let mut builder = http::Response::builder()
                .status(response.status())
                .version(response.version());
            for (name, value) in response.headers() {
                builder = builder.header(name, value);
            }
            builder
                .body(response.bytes().await.map_err(Box::new)?.to_vec())
                .map_err(HttpClientError::Http)
        })
    }
}

// ---------------------------------------------------------------------------
// OIDC types
// ---------------------------------------------------------------------------

/// Non-standard ID token claims used for group mapping and username hints.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct SsoAdditionalClaims {
    /// Group names (`groups`), a string or an array.
    #[serde(default, deserialize_with = "string_or_seq")]
    groups: Vec<String>,
    /// Role names (`roles`), a string or an array.
    #[serde(default, deserialize_with = "string_or_seq")]
    roles: Vec<String>,
    /// Microsoft-style user principal name.
    #[serde(default)]
    upn: Option<String>,
}

impl AdditionalClaims for SsoAdditionalClaims {}

/// Accept either a single string or an array of strings.
fn string_or_seq<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrSeq {
        String(String),
        Seq(Vec<String>),
    }
    Ok(match Option::<StringOrSeq>::deserialize(deserializer)? {
        Some(StringOrSeq::String(value)) => vec![value],
        Some(StringOrSeq::Seq(values)) => values,
        None => Vec::new(),
    })
}

type SsoTokenResponse = StandardTokenResponse<
    IdTokenFields<
        SsoAdditionalClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;

/// The OIDC client specialised for [`SsoAdditionalClaims`].
type SsoClient<
    HasAuthUrl = EndpointNotSet,
    HasDeviceAuthUrl = EndpointNotSet,
    HasIntrospectionUrl = EndpointNotSet,
    HasRevocationUrl = EndpointNotSet,
    HasTokenUrl = EndpointNotSet,
    HasUserInfoUrl = EndpointNotSet,
> = Client<
    SsoAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    SsoTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    HasAuthUrl,
    HasDeviceAuthUrl,
    HasIntrospectionUrl,
    HasRevocationUrl,
    HasTokenUrl,
    HasUserInfoUrl,
>;

/// A client with both the authorization and token endpoints configured.
type SsoReadyClient = SsoClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointNotSet,
>;

type SsoIdTokenClaims = IdTokenClaims<SsoAdditionalClaims, CoreGenderClaim>;

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// Fetch (or reuse) the provider metadata document and its JWKS.
async fn provider_metadata(
    http: &reqwest::Client,
    sso: &SsoState,
    config: &SsoConfig,
) -> Result<CoreProviderMetadata, String> {
    let url = config
        .discovery_url()
        .ok_or_else(|| "api.sso.authority or api.sso.metadata_address is required".to_string())?;
    if let Ok(cache) = sso.metadata.lock()
        && let Some(cached) = cache.as_ref()
        && cached.url == url
        && cached.fetched.elapsed() < METADATA_TTL
    {
        return Ok(cached.metadata.clone());
    }

    let response = http
        .get(&url)
        .send()
        .await
        .map_err(|error| format!("discovery request failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "discovery endpoint returned HTTP {}",
            response.status()
        ));
    }
    let body = response
        .bytes()
        .await
        .map_err(|error| format!("discovery response could not be read: {error}"))?;
    if body.len() > MAX_METADATA_BYTES {
        return Err("discovery document is too large".to_string());
    }
    let mut metadata: CoreProviderMetadata = serde_json::from_slice(&body)
        .map_err(|error| format!("invalid discovery document: {error}"))?;

    // The authority is the trust anchor: never accept metadata claiming to be
    // a different issuer (the ID token issuer check would otherwise be
    // anchored on whatever the document says).
    let expected = config.authority.trim().trim_end_matches('/');
    if !expected.is_empty() && metadata.issuer().as_str().trim_end_matches('/') != expected {
        return Err(format!(
            "discovery document issuer {:?} does not match api.sso.authority",
            metadata.issuer().as_str()
        ));
    }

    let http_client = HttpClient(http.clone());
    let jwks = CoreJsonWebKeySet::fetch_async(metadata.jwks_uri(), &http_client)
        .await
        .map_err(|error| format!("JWKS fetch failed: {error}"))?;
    metadata = metadata.set_jwks(jwks);

    if let Ok(mut cache) = sso.metadata.lock() {
        *cache = Some(CachedMetadata {
            url,
            fetched: Instant::now(),
            metadata: metadata.clone(),
        });
    }
    Ok(metadata)
}

/// Build a client with the authorization and token endpoints configured.
///
/// The ID token verifier accepts the algorithms mainstream providers sign
/// with: RS256 (the crate default), plus the ECDSA pair the crate can
/// actually verify (ES256/P-256, ES384/P-384). HMAC, RSA-PSS and EdDSA
/// remain disabled, so an attacker cannot downgrade the token signature or
/// use a symmetric algorithm with a public client. ES512/P-521 stays
/// unsupported because the verifier has no P-521 implementation.
fn build_client(
    metadata: &CoreProviderMetadata,
    config: &SsoConfig,
    redirect_uri: RedirectUrl,
) -> Result<SsoReadyClient, String> {
    if config.client_id.trim().is_empty() {
        return Err("api.sso.client_id is required".to_string());
    }
    let token_endpoint = metadata
        .token_endpoint()
        .ok_or_else(|| "discovery document has no token endpoint".to_string())?;
    let client = SsoClient::new(
        ClientId::new(config.client_id.clone()),
        metadata.issuer().clone(),
        metadata.jwks().clone(),
    )
    .set_auth_uri(metadata.authorization_endpoint().clone())
    .set_token_uri(token_endpoint.clone())
    .set_redirect_uri(redirect_uri);
    let client = if config.client_secret.trim().is_empty() {
        client
    } else {
        client.set_client_secret(ClientSecret::new(config.client_secret.clone()))
    };
    Ok(client)
}

// ---------------------------------------------------------------------------
// Callback processing
// ---------------------------------------------------------------------------

/// Why a callback could not produce a session.
#[derive(Debug)]
enum CallbackFailure {
    /// Safe to show in the console fragment (e.g. a disabled account).
    UserFacing(String),
    /// Provider or server detail: logged, never shown verbatim.
    Internal(String),
}

async fn complete_login(
    control: &ServerControl,
    sso: &SsoState,
    http: &reqwest::Client,
    config: &SsoConfig,
    pending: PendingLogin,
    code: &str,
) -> Result<String, CallbackFailure> {
    let metadata = provider_metadata(http, sso, config)
        .await
        .map_err(CallbackFailure::Internal)?;
    let client = build_client(&metadata, config, pending.redirect_uri.clone())
        .map_err(CallbackFailure::Internal)?;

    let http_client = HttpClient(http.clone());
    let token_response = client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .set_pkce_verifier(pending.pkce_verifier)
        .request_async(&http_client)
        .await
        .map_err(|error| CallbackFailure::Internal(format!("token exchange failed: {error}")))?;

    let id_token = token_response
        .id_token()
        .ok_or_else(|| CallbackFailure::Internal("token response has no ID token".into()))?;
    let verifier = client.id_token_verifier().set_allowed_algs([
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
        CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    ]);
    // Checks signature (JWKS), issuer, audience, expiry and the nonce.
    let claims = id_token
        .claims(&verifier, &pending.nonce)
        .map_err(|error| CallbackFailure::Internal(format!("ID token rejected: {error}")))?;
    let identity = identity_from_claims(claims);
    if identity.subject.is_empty() {
        return Err(CallbackFailure::Internal(
            "ID token has an empty subject".into(),
        ));
    }

    let username = control
        .auth()
        .sso_provision(&identity)
        .map_err(callback_auth_error)?;
    let token = control
        .auth()
        .create_session(&username)
        .map_err(callback_auth_error)?;
    debug!(username = %username, "single sign-on login succeeded");
    Ok(token)
}

fn callback_auth_error(error: CoreError) -> CallbackFailure {
    match error {
        CoreError::Auth(message) => CallbackFailure::UserFacing(message),
        other => CallbackFailure::Internal(other.to_string()),
    }
}

/// Turn verified ID token claims into the identity handed to
/// [`tdns_core::auth::AuthService::sso_provision`].
fn identity_from_claims(claims: &SsoIdTokenClaims) -> SsoIdentity {
    let extra = claims.additional_claims();
    let mut groups = extra.groups.clone();
    for role in &extra.roles {
        if !groups.contains(role) {
            groups.push(role.clone());
        }
    }
    SsoIdentity {
        subject: claims.subject().as_str().to_owned(),
        username: claims
            .preferred_username()
            .map(|name| name.as_str().to_owned())
            .or_else(|| extra.upn.clone())
            .or_else(|| {
                claims
                    .nickname()
                    .and_then(|name| name.get(None))
                    .map(|name| name.as_str().to_owned())
            }),
        email: claims.email().map(|email| email.as_str().to_owned()),
        display_name: claims
            .name()
            .and_then(|name| name.get(None))
            .map(|name| name.as_str().to_owned())
            .or_else(|| {
                claims
                    .given_name()
                    .and_then(|name| name.get(None))
                    .map(|name| name.as_str().to_owned())
            }),
        groups,
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn sso_config(state: &ApiState) -> SsoConfig {
    state.control().config().api.sso.clone()
}

/// Work out the `redirect_uri` to send to the provider.
///
/// An explicit `api.sso.redirect_url` wins. Otherwise it is
/// `scheme://<Host>/api/sso/callback`, where the scheme honours
/// `X-Forwarded-Proto: https` from a TLS-terminating proxy. The operator must
/// register exactly this URI at the provider; it is only used for that
/// round-trip, because the final redirect into the console is RELATIVE
/// (`/#token=...`) and can never send the session token to another origin.
fn redirect_uri(config: &SsoConfig, headers: &HeaderMap) -> Result<RedirectUrl, String> {
    let explicit = config.redirect_url.trim();
    if !explicit.is_empty() {
        return RedirectUrl::new(explicit.to_owned())
            .map_err(|error| format!("invalid api.sso.redirect_url: {error}"));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "missing Host header; set api.sso.redirect_url".to_string())?;
    if !host.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']' | b'_')
    }) {
        return Err("invalid Host header".to_string());
    }
    let scheme = forwarded_scheme(headers);
    RedirectUrl::new(format!("{scheme}://{host}/api/sso/callback"))
        .map_err(|error| format!("invalid redirect URI: {error}"))
}

/// `https` when a proxy says the original request was TLS, `http` otherwise.
fn forwarded_scheme(headers: &HeaderMap) -> &'static str {
    let https = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("https"));
    if https { "https" } else { "http" }
}

/// 302 to `location`.
fn redirect(location: String) -> Response {
    match HeaderValue::from_str(&location) {
        Ok(value) => (StatusCode::FOUND, [(header::LOCATION, value)]).into_response(),
        Err(_) => ApiError::internal("invalid redirect target").into_response(),
    }
}

/// 302 to the console with `/#token=<token>`.
fn token_redirect(token: &str) -> Response {
    redirect(format!("/#token={}", percent_encode(token)))
}

/// 302 to the console with `/#error=<message>`.
fn error_redirect(message: &str) -> Response {
    redirect(format!("/#error={}", percent_encode(message)))
}

/// Percent-encode everything outside the unreserved set (RFC 3986), so the
/// value survives as a fragment component.
fn percent_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char)
            }
            _ => {
                encoded.push('%');
                encoded.push(HEX[(byte >> 4) as usize] as char);
                encoded.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }
    encoded
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use axum::{
        Router as AxumRouter,
        body::{Body, Bytes},
        extract::{Form, State as AxumState},
        http::{HeaderMap, Method, Request, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use base64::Engine;
    use http_body_util::BodyExt;
    use rsa::{
        RsaPrivateKey, RsaPublicKey,
        pkcs1v15::SigningKey,
        rand_core::OsRng,
        signature::{SignatureEncoding, Signer},
        traits::PublicKeyParts,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tdns_core::{
        auth::AuthService,
        config::{Config, RecursionMode, SsoConfig},
        control::ServerControl,
    };
    use tower::ServiceExt;

    use super::*;
    use crate::{ApiState, router};

    const CLIENT_ID: &str = "test-client";
    const CLIENT_SECRET: &str = "test-secret";
    const TEST_CODE: &str = "test-code";

    // -- RSA test key ------------------------------------------------------

    struct TestKey {
        signing_key: SigningKey<Sha256>,
        jwks: Value,
    }

    /// One 2048-bit RSA key per test binary: key generation is the slow part.
    fn test_key() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| {
            let private = RsaPrivateKey::new(&mut OsRng, 2048).expect("generate RSA key");
            let public = RsaPublicKey::from(&private);
            let jwks = json!({
                "keys": [{
                    "kty": "RSA",
                    "kid": "test-key",
                    "use": "sig",
                    "alg": "RS256",
                    "n": base64_url(public.n().to_bytes_be()),
                    "e": base64_url(public.e().to_bytes_be()),
                }],
            });
            TestKey {
                signing_key: SigningKey::new(private),
                jwks,
            }
        })
    }

    fn base64_url(bytes: impl AsRef<[u8]>) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    // -- Mock identity provider -------------------------------------------

    #[derive(Default)]
    struct MockIdpState {
        nonce: Option<String>,
        code_challenge: Option<String>,
        redirect_uri: Option<String>,
        /// Overrides for negative tests.
        audience: Option<String>,
        id_token_issuer: Option<String>,
        metadata_issuer: Option<String>,
    }

    struct MockIdp {
        issuer: String,
        state: Mutex<MockIdpState>,
        discovery_hits: AtomicUsize,
    }

    impl MockIdp {
        /// Start the provider on an ephemeral loopback port.
        async fn start() -> (Arc<Self>, String) {
            // Generate the shared RSA key off the async runtime: key
            // generation is CPU heavy and would otherwise stall both the
            // mock server and the client on the single-threaded test runtime.
            tokio::task::spawn_blocking(test_key)
                .await
                .expect("rsa key");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock IdP");
            let issuer = format!("http://{}", listener.local_addr().expect("mock address"));
            let idp = Arc::new(Self {
                issuer: issuer.clone(),
                state: Mutex::new(MockIdpState::default()),
                discovery_hits: AtomicUsize::new(0),
            });
            let app = AxumRouter::new()
                .route("/.well-known/openid-configuration", get(mock_discovery))
                .route("/jwks", get(mock_jwks))
                .route("/token", post(mock_token))
                .route("/authorize", get(mock_authorize))
                .with_state(Arc::clone(&idp));
            tokio::spawn(async move {
                axum::serve(listener, app).await.expect("mock IdP server");
            });
            (idp, issuer)
        }

        fn set(&self, change: impl FnOnce(&mut MockIdpState)) {
            change(&mut self.state.lock().expect("mock state"));
        }

        fn get<T>(&self, read: impl FnOnce(&MockIdpState) -> T) -> T {
            read(&self.state.lock().expect("mock state"))
        }
    }

    async fn mock_discovery(AxumState(idp): AxumState<Arc<MockIdp>>) -> Json<Value> {
        idp.discovery_hits.fetch_add(1, Ordering::SeqCst);
        let issuer = idp.get(|state| {
            state
                .metadata_issuer
                .clone()
                .unwrap_or_else(|| idp.issuer.clone())
        });
        Json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/authorize", idp.issuer),
            "token_endpoint": format!("{}/token", idp.issuer),
            "jwks_uri": format!("{}/jwks", idp.issuer),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
    }

    async fn mock_jwks() -> Json<Value> {
        Json(test_key().jwks.clone())
    }

    async fn mock_authorize() -> &'static str {
        "not exercised: the test drives the callback directly"
    }

    async fn mock_token(
        AxumState(idp): AxumState<Arc<MockIdp>>,
        headers: HeaderMap,
        Form(params): Form<HashMap<String, String>>,
    ) -> Response {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        if headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            != Some(expected.as_str())
        {
            return (StatusCode::UNAUTHORIZED, "bad client credentials").into_response();
        }
        if params.get("grant_type").map(String::as_str) != Some("authorization_code") {
            return (StatusCode::BAD_REQUEST, "unsupported grant_type").into_response();
        }
        if params.get("code").map(String::as_str) != Some(TEST_CODE) {
            return (StatusCode::BAD_REQUEST, "unknown code").into_response();
        }
        let Some(verifier) = params.get("code_verifier") else {
            return (StatusCode::BAD_REQUEST, "missing code_verifier").into_response();
        };
        let (nonce, audience, id_token_issuer, challenge, redirect_uri) = idp.get(|state| {
            (
                state.nonce.clone(),
                state.audience.clone(),
                state.id_token_issuer.clone(),
                state.code_challenge.clone(),
                state.redirect_uri.clone(),
            )
        });
        if let Some(challenge) = challenge {
            let digest = Sha256::digest(verifier.as_bytes());
            if base64_url(digest) != challenge {
                return (StatusCode::BAD_REQUEST, "pkce mismatch").into_response();
            }
        }
        if params.get("redirect_uri").cloned() != redirect_uri {
            return (StatusCode::BAD_REQUEST, "redirect_uri mismatch").into_response();
        }
        let id_token = sign_id_token(
            id_token_issuer.as_deref().unwrap_or(&idp.issuer),
            audience.as_deref().unwrap_or(CLIENT_ID),
            nonce.as_deref(),
        );
        Json(json!({
            "access_token": "test-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        }))
        .into_response()
    }

    fn sign_id_token(issuer: &str, audience: &str, nonce: Option<&str>) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0) as i64;
        let header = json!({"alg": "RS256", "kid": "test-key", "typ": "JWT"});
        let mut claims = json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": audience,
            "exp": now + 300,
            "iat": now,
            "preferred_username": "alice",
            "email": "alice@example.com",
            "name": "Alice Example",
            "groups": ["admins"],
            "roles": ["operators"],
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        let header = base64_url(serde_json::to_vec(&header).expect("header json"));
        let claims = base64_url(serde_json::to_vec(&claims).expect("claims json"));
        let signing_input = format!("{header}.{claims}");
        let signature = test_key()
            .signing_key
            .try_sign(signing_input.as_bytes())
            .expect("sign ID token");
        format!("{signing_input}.{}", base64_url(signature.to_vec()))
    }

    // -- API harness -------------------------------------------------------

    struct ApiHarness {
        app: AxumRouter,
        control: Arc<ServerControl>,
        _dir: tempfile::TempDir,
    }

    impl ApiHarness {
        fn new(sso: SsoConfig) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut config = Config::default();
            config.zones.dir = dir.path().join("zones");
            config.api.auth_file = dir.path().join("auth.json");
            config.recursion.mode = RecursionMode::Deny;
            config.api.sso = sso;
            let init = AuthService::load(&config.api).expect("auth service");
            init.service
                .set_password("test-password")
                .expect("admin password");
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

        async fn get(&self, uri: &str) -> (StatusCode, HeaderMap, Bytes) {
            self.send(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(header::HOST, "console.example")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
        }
    }

    fn json_body(body: &Bytes) -> Value {
        serde_json::from_slice(body).expect("json body")
    }

    fn location(headers: &HeaderMap) -> String {
        headers
            .get(header::LOCATION)
            .expect("location header")
            .to_str()
            .expect("ascii location")
            .to_owned()
    }

    fn query_params(location: &str) -> HashMap<String, String> {
        let query = location.split_once('?').map_or("", |(_, query)| query);
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    /// Split a `/#key=value` console redirect into its decoded parameters.
    fn fragment(location: &str) -> HashMap<String, String> {
        let fragment = location.strip_prefix("/#").expect("console fragment");
        form_urlencoded::parse(fragment.as_bytes())
            .into_owned()
            .collect()
    }

    fn sso_config(issuer: &str) -> SsoConfig {
        SsoConfig {
            enabled: true,
            authority: issuer.to_owned(),
            client_id: CLIENT_ID.to_owned(),
            client_secret: CLIENT_SECRET.to_owned(),
            ..SsoConfig::default()
        }
    }

    /// Start a login and feed the provider the values the browser would send
    /// back (nonce, PKCE challenge, redirect URI).
    async fn start_login(harness: &ApiHarness, idp: &MockIdp) -> HashMap<String, String> {
        let (status, headers, _) = harness.get("/api/sso/login").await;
        assert_eq!(status, StatusCode::FOUND);
        let params = query_params(&location(&headers));
        idp.set(|state| {
            state.nonce = params.get("nonce").cloned();
            state.code_challenge = params.get("code_challenge").cloned();
            state.redirect_uri = params.get("redirect_uri").cloned();
        });
        params
    }

    async fn callback(harness: &ApiHarness, query: &str) -> HashMap<String, String> {
        let (status, headers, _) = harness.get(&format!("/api/sso/callback?{query}")).await;
        assert_eq!(status, StatusCode::FOUND);
        fragment(&location(&headers))
    }

    fn pending(created: Instant, nonce: &str) -> PendingLogin {
        PendingLogin {
            nonce: Nonce::new(nonce.to_owned()),
            pkce_verifier: PkceCodeVerifier::new("verifier".to_owned()),
            redirect_uri: RedirectUrl::new("http://localhost/api/sso/callback".to_owned())
                .expect("redirect url"),
            created,
        }
    }

    // -- Pending state store ----------------------------------------------

    #[test]
    fn pending_store_keeps_entries_distinct() {
        let store = PendingStore::default();
        for index in 0..100 {
            store.insert(
                format!("state-{index}"),
                pending(Instant::now(), &format!("nonce-{index}")),
            );
        }
        for index in 0..100 {
            let login = store.take(&format!("state-{index}")).expect("entry");
            assert_eq!(login.nonce.secret(), &format!("nonce-{index}"));
        }
    }

    #[test]
    fn pending_store_is_single_use() {
        let store = PendingStore::default();
        store.insert("state".to_owned(), pending(Instant::now(), "nonce"));
        assert!(store.take("state").is_some());
        assert!(store.take("state").is_none());
    }

    #[test]
    fn pending_store_expires_entries() {
        let store = PendingStore::default();
        let Some(stale) = Instant::now().checked_sub(PENDING_TTL + Duration::from_secs(1)) else {
            return; // machine uptime too short to place an instant in the past
        };
        store.insert("fresh".to_owned(), pending(Instant::now(), "fresh"));
        store.insert("stale".to_owned(), pending(stale, "stale"));
        assert!(store.take("stale").is_none());
        assert!(store.take("fresh").is_some());
    }

    #[test]
    fn pending_store_is_bounded() {
        let store = PendingStore::default();
        let created = Instant::now();
        for index in 0..PENDING_CAPACITY + 50 {
            // Increasing timestamps make eviction order deterministic.
            store.insert(
                format!("state-{index}"),
                pending(
                    created + Duration::from_millis(index as u64),
                    &format!("nonce-{index}"),
                ),
            );
        }
        assert_eq!(
            store.entries.lock().expect("entries").len(),
            PENDING_CAPACITY
        );
        // The oldest entries were evicted, the newest survive.
        assert!(store.take("state-0").is_none());
        assert!(
            store
                .take(&format!("state-{}", PENDING_CAPACITY + 49))
                .is_some()
        );
    }

    #[test]
    fn additional_claims_accept_strings_and_arrays() {
        let claims: SsoAdditionalClaims = serde_json::from_value(json!({
            "groups": "admins",
            "roles": ["operator", "auditor"],
            "upn": "alice@example.com",
        }))
        .expect("claims");
        assert_eq!(claims.groups, vec!["admins"]);
        assert_eq!(claims.roles, vec!["operator", "auditor"]);
        assert_eq!(claims.upn.as_deref(), Some("alice@example.com"));
    }

    // -- Status and login --------------------------------------------------

    #[tokio::test]
    async fn status_reports_disabled_sso() {
        let harness = ApiHarness::new(SsoConfig::default());
        let (status, _, body) = harness.get("/api/sso/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_body(&body), json!({"enabled": false, "signup": true}));
    }

    #[tokio::test]
    async fn status_reports_enabled_sso() {
        let harness = ApiHarness::new(SsoConfig {
            enabled: true,
            allow_signup: false,
            ..SsoConfig::default()
        });
        let (status, _, body) = harness.get("/api/sso/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_body(&body), json!({"enabled": true, "signup": false}));
    }

    #[tokio::test]
    async fn login_is_not_found_when_disabled() {
        let harness = ApiHarness::new(SsoConfig::default());
        let (status, _, body) = harness.get("/api/sso/login").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            json_body(&body)["error"]
                .as_str()
                .is_some_and(|error| error.contains("not enabled"))
        );
    }

    #[tokio::test]
    async fn login_builds_authorization_url_with_pkce_state_and_nonce() {
        let (_idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let (status, headers, _) = harness.get("/api/sso/login").await;
        assert_eq!(status, StatusCode::FOUND);
        let location = location(&headers);
        assert!(
            location.starts_with(&format!("{issuer}/authorize?")),
            "{location}"
        );
        let params = query_params(&location);
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert!(
            params
                .get("code_challenge")
                .is_some_and(|value| !value.is_empty())
        );
        assert!(params.get("state").is_some_and(|value| value.len() == 64));
        assert!(params.get("nonce").is_some_and(|value| value.len() == 64));
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("http://console.example/api/sso/callback")
        );
        assert!(
            params
                .get("scope")
                .is_some_and(|scope| scope.split(' ').any(|scope| scope == "openid"))
        );
    }

    #[tokio::test]
    async fn redirect_uri_honours_forwarded_proto_and_explicit_config() {
        let (_idp, issuer) = MockIdp::start().await;

        let harness = ApiHarness::new(sso_config(&issuer));
        let request = Request::builder()
            .method(Method::GET)
            .uri("/api/sso/login")
            .header(header::HOST, "dns.example")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .expect("request");
        let (status, headers, _) = harness.send(request).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            query_params(&location(&headers))
                .get("redirect_uri")
                .map(String::as_str),
            Some("https://dns.example/api/sso/callback")
        );

        let harness = ApiHarness::new(SsoConfig {
            redirect_url: "https://console.example/sso/return".to_owned(),
            ..sso_config(&issuer)
        });
        let (status, headers, _) = harness.get("/api/sso/login").await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            query_params(&location(&headers))
                .get("redirect_uri")
                .map(String::as_str),
            Some("https://console.example/sso/return")
        );
    }

    #[tokio::test]
    async fn discovery_is_cached_between_logins() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        start_login(&harness, &idp).await;
        start_login(&harness, &idp).await;
        assert_eq!(idp.discovery_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discovery_rejects_a_mismatched_issuer() {
        let (idp, issuer) = MockIdp::start().await;
        idp.set(|state| state.metadata_issuer = Some("http://attacker.example".to_owned()));
        let harness = ApiHarness::new(sso_config(&issuer));
        let (status, _, body) = harness.get("/api/sso/login").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body:?}");
    }

    // -- Callback: happy path ---------------------------------------------

    #[tokio::test]
    async fn callback_creates_an_authenticated_session() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(SsoConfig {
            group_map: [("admins".to_owned(), "Administrators".to_owned())]
                .into_iter()
                .collect(),
            ..sso_config(&issuer)
        });
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        let token = fragment.get("token").expect("session token");
        let session = harness
            .control
            .auth()
            .validate_session(token)
            .expect("valid session");
        assert_eq!(session.username, "alice");
        // Provider groups (and roles) are mapped to local groups.
        let user = harness
            .control
            .auth()
            .user_view("alice")
            .expect("provisioned user");
        assert!(user.groups.contains(&"Administrators".to_owned()));
        assert!(user.groups.contains(&"Everyone".to_owned()));
    }

    #[tokio::test]
    async fn callback_state_is_single_use() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        assert!(fragment.contains_key("token"), "{fragment:?}");

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        assert!(
            fragment
                .get("error")
                .is_some_and(|error| error.contains("already used")),
            "{fragment:?}"
        );
    }

    // -- Callback: error paths --------------------------------------------

    #[tokio::test]
    async fn callback_is_not_found_when_disabled() {
        let harness = ApiHarness::new(SsoConfig::default());
        let (status, _, body) = harness
            .get(&format!("/api/sso/callback?code={TEST_CODE}&state=unknown"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            json_body(&body)["error"]
                .as_str()
                .is_some_and(|error| error.contains("not enabled"))
        );
    }

    #[tokio::test]
    async fn callback_rejects_unknown_state() {
        let harness = ApiHarness::new(SsoConfig {
            enabled: true,
            ..SsoConfig::default()
        });
        let fragment = callback(&harness, &format!("code={TEST_CODE}&state=unknown")).await;
        assert!(
            fragment
                .get("error")
                .is_some_and(|error| error.contains("invalid")),
            "{fragment:?}"
        );
    }

    #[tokio::test]
    async fn callback_reports_provider_error() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();

        let fragment = callback(
            &harness,
            &format!("error=access_denied&error_description=user%20cancelled&state={state}"),
        )
        .await;
        let error = fragment.get("error").expect("error");
        assert!(error.contains("access_denied"), "{error}");
        assert!(error.contains("user cancelled"), "{error}");
    }

    #[tokio::test]
    async fn callback_rejects_a_wrong_nonce() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();
        idp.set(|state| state.nonce = Some("not-the-nonce".to_owned()));

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        assert!(fragment.contains_key("error"), "{fragment:?}");
        assert!(!fragment.contains_key("token"), "{fragment:?}");
    }

    #[tokio::test]
    async fn callback_rejects_a_wrong_audience() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();
        idp.set(|state| state.audience = Some("another-client".to_owned()));

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        assert!(fragment.contains_key("error"), "{fragment:?}");
        assert!(!fragment.contains_key("token"), "{fragment:?}");
    }

    #[tokio::test]
    async fn callback_rejects_a_wrong_issuer() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(sso_config(&issuer));
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();
        idp.set(|state| state.id_token_issuer = Some("http://attacker.example".to_owned()));

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        assert!(fragment.contains_key("error"), "{fragment:?}");
        assert!(!fragment.contains_key("token"), "{fragment:?}");
    }

    #[tokio::test]
    async fn callback_surfaces_provisioning_errors() {
        let (idp, issuer) = MockIdp::start().await;
        let harness = ApiHarness::new(SsoConfig {
            allow_signup: false,
            ..sso_config(&issuer)
        });
        let params = start_login(&harness, &idp).await;
        let state = params.get("state").expect("state").clone();

        let fragment = callback(&harness, &format!("code={TEST_CODE}&state={state}")).await;
        let error = fragment.get("error").expect("error");
        assert!(error.contains("sign up"), "{error}");
    }
}
