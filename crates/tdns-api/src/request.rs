//! Request extraction, authentication middleware and security headers.

use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use axum::{
    Json,
    extract::{
        ConnectInfo, FromRequest, FromRequestParts, Request, State, rejection::JsonRejection,
    },
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::Next,
    response::Response,
};
use serde::de::DeserializeOwned;
use tdns_core::{
    auth::{Permissions, Principal, Section},
    config::Config,
    control::ServerControl,
};

use crate::{ApiState, error::ApiError};

/// Bearer token presented on an authenticated request.
#[derive(Debug, Clone)]
pub struct AuthToken(pub String);

/// Client address, honouring `X-Forwarded-For` only from trusted proxies.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<ApiState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(client_ip(parts, state.control().config())))
    }
}

/// JSON body extractor that reports rejections as [`ApiError`] JSON.
#[derive(Debug, Clone, Copy)]
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::payload_too_large("request body too large"))
            }
            Err(rejection) => Err(ApiError::bad_request(rejection.body_text())),
        }
    }
}

/// The peer address, or the first `X-Forwarded-For` entry when the peer is a
/// configured trusted proxy.
pub(crate) fn client_ip(parts: &Parts, config: &Config) -> IpAddr {
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    if !config.api.trusted_proxies.contains(&peer) {
        return peer;
    }
    let Some(forwarded) = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    else {
        return peer;
    };

    // Walk from the right: entries appended by trusted proxies are skipped,
    // the first untrusted address is the client. Anything to its left was
    // supplied by the client and must never be trusted.
    for element in forwarded.split(',').rev() {
        let Ok(address) = element.trim().parse::<IpAddr>() else {
            return peer;
        };
        if config.api.trusted_proxies.contains(&address) {
            continue;
        }
        return address;
    }
    peer
}

/// Extract a bearer token from the `Authorization` header.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Reject requests without a valid session or API token.
///
/// Comparison happens inside [`tdns_core::auth::AuthService`], which uses
/// constant-time checks for the API token. Tokens are never logged. On success
/// the raw token and the resolved [`Principal`] are attached as request
/// extensions for the handlers.
pub async fn require_auth(
    State(state): State<ApiState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = bearer_token(request.headers())
        .map(str::to_owned)
        .ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    let principal = state
        .control()
        .auth()
        .authenticate(&token)
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
    request.extensions_mut().insert(AuthToken(token));
    request.extensions_mut().insert(principal);
    Ok(next.run(request).await)
}

/// Whether this node is currently a read-only cluster secondary.
///
/// The role is read from the runtime state, so a promotion or step-down takes
/// effect without a restart.
pub(crate) fn is_read_only_secondary(control: &ServerControl) -> bool {
    use tdns_core::config::ClusterRole;

    let cluster = &control.config().cluster;
    cluster.enabled
        && cluster.secondary_read_only
        && control.cluster_role() == ClusterRole::Secondary
}

/// Reject mutating API calls on a cluster secondary when
/// `cluster.secondary_read_only` is set. Node-local auth operations stay
/// allowed, and so does the notify endpoint (it is outside the protected
/// router). Requests handled by the compatibility layer are skipped here: it
/// enforces the same guard itself so the rejection uses its own envelope.
/// Upstream instead proxies primary-only calls to the primary; a hard lock is
/// simpler and matches this project's documented intent.
pub async fn enforce_secondary_read_only(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let control = state.control();
    let mutating = matches!(
        *request.method(),
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    );
    if is_read_only_secondary(control) && mutating && !crate::compat::handles_read_only(&request) {
        let path = request.uri().path();
        let node_local = matches!(
            path,
            "/api/logout"
                | "/api/auth/token"
                | "/api/auth/password"
                | "/api/cluster/promote"
                | "/api/status"
                | "/api/user/login"
                | "/api/user/logout"
                | "/api/user/session/get"
                | "/api/user/createToken"
        );
        if !node_local {
            return Err(ApiError::conflict(
                "this node is a read-only cluster secondary",
            ));
        }
    }
    Ok(next.run(request).await)
}

/// Enforce a permission on a non-zone-scoped operation.
pub fn require(principal: &Principal, section: Section, flag: Permissions) -> Result<(), ApiError> {
    if principal.can(section, flag, None) {
        Ok(())
    } else {
        Err(denied(section, flag))
    }
}

/// Enforce a permission on a zone-scoped operation, applying per-zone
/// overrides.
pub fn require_zone(
    principal: &Principal,
    section: Section,
    flag: Permissions,
    zone: &str,
) -> Result<(), ApiError> {
    if principal.can(section, flag, Some(zone)) {
        Ok(())
    } else {
        Err(denied(section, flag))
    }
}

fn denied(section: Section, flag: Permissions) -> ApiError {
    ApiError::forbidden(format!(
        "permission denied: {} access to {section} is required",
        flag.label()
    ))
}

/// Add hardening headers and prevent caching of API responses.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );

    if path.starts_with("/api") || path == "/metrics" {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }

    if path == "/" {
        headers.insert(
            header::HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; \
                 style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; \
                 img-src 'self' data:; base-uri 'none'; form-action 'none'; \
                 frame-ancestors 'none'",
            ),
        );
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    fn parts(peer: &str, forwarded: Option<&str>) -> Parts {
        let mut builder = Request::builder().uri("/");
        if let Some(value) = forwarded {
            builder = builder.header("x-forwarded-for", value);
        }
        let request = builder.body(()).expect("request");
        let (mut parts, _) = request.into_parts();
        parts
            .extensions
            .insert(ConnectInfo(peer.parse::<SocketAddr>().expect("peer")));
        parts
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("ip")
    }

    #[test]
    fn forwarded_for_is_ignored_from_untrusted_peers() {
        let config = Config::default();
        assert!(config.api.trusted_proxies.is_empty());
        let parts = parts("127.0.0.1:1234", Some("203.0.113.9"));
        assert_eq!(client_ip(&parts, &config), ip("127.0.0.1"));
    }

    #[test]
    fn forwarded_for_is_honoured_from_trusted_proxies() {
        let mut config = Config::default();
        config.api.trusted_proxies = vec![ip("127.0.0.1")];
        let parts = parts("127.0.0.1:1234", Some("203.0.113.9, 127.0.0.1"));
        assert_eq!(client_ip(&parts, &config), ip("203.0.113.9"));
    }

    #[test]
    fn unparsable_forwarded_for_falls_back_to_peer() {
        let mut config = Config::default();
        config.api.trusted_proxies = vec![ip("127.0.0.1")];
        let parts = parts("127.0.0.1:1234", Some("not-an-ip"));
        assert_eq!(client_ip(&parts, &config), ip("127.0.0.1"));
    }

    #[test]
    fn spoofed_leftmost_forwarded_entry_is_ignored() {
        let mut config = Config::default();
        config.api.trusted_proxies = vec![ip("127.0.0.1")];
        let parts = parts("127.0.0.1:1234", Some("1.2.3.4, 203.0.113.9"));
        assert_eq!(client_ip(&parts, &config), ip("203.0.113.9"));
    }
}
