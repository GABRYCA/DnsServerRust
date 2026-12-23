//! Cluster configuration endpoints.
//!
//! Mounted only when `[cluster] enabled = true` (see [`routes`]). They are
//! part of the authenticated API: a session with Administration access or the
//! API token principal may use them.

use axum::{
    Json, Router,
    extract::{Extension, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    cluster::{ClusterSnapshot, build_snapshot, snapshot_hash},
    config::ClusterRole,
    control::ServerControl,
};

use crate::{ApiState, error::ApiError, request::require};

/// The cluster routes that use the normal API authentication middleware.
pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/cluster/state", get(state))
        .route("/api/cluster/status", get(status))
        .route("/api/cluster/transferConfig", get(transfer_config))
}

/// The notify receiver. It authenticates itself instead of going through
/// [`crate::request::require_auth`] because the configured cluster token is
/// shared between nodes and is not part of the local auth file.
pub(crate) fn notify_routes() -> Router<ApiState> {
    Router::new().route("/api/cluster/notify", post(notify))
}

/// `GET /api/cluster/state`
///
/// Announces the current configuration hash (also as `ETag`) so a secondary
/// can skip the transfer when `If-None-Match` matches.
pub async fn state(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    let control = state.control();
    let snapshot = build_snapshot(control)?;
    let config_hash = snapshot_hash(&snapshot);
    if if_none_match(&headers, &config_hash) {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }
    let etag = HeaderValue::from_str(&format!("\"{config_hash}\""))
        .map_err(|_| ApiError::internal("cannot encode configuration hash"))?;
    let body = Json(json!({
        "role": control.cluster_role(),
        "config_hash": config_hash,
        "zone_count": snapshot.zones.len(),
        "exported_unix": snapshot.exported_unix,
    }));
    Ok(([(header::ETAG, etag)], body).into_response())
}

/// `GET /api/cluster/status`
///
/// The cluster view of this node: the role and primary URL in force (after
/// any promotion or step-down), the configured cluster name and self URL, and
/// the outcome of the last sync.
pub async fn status(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    Ok(Json(cluster_status(state.control())))
}

/// JSON body of `/api/cluster/status`, shared with the transition endpoints.
fn cluster_status(control: &ServerControl) -> Value {
    let cluster = control.cluster_state();
    let cfg = &control.config().cluster;
    json!({
        "role": cluster.role,
        "primary_url": cluster.primary_url,
        "cluster_domain": cfg.cluster_domain,
        "self_url": cfg.self_url,
        "last_sync_unix": control.cluster_last_sync_unix(),
        "last_error": control.cluster_last_error(),
        "generation": cluster.generation,
    })
}

/// `GET /api/cluster/transferConfig`
///
/// The full configuration snapshot. It contains TSIG secrets (needed by a
/// secondary to transfer zones) and the API user table (password hashes and
/// TOTP secrets) and therefore requires an authenticated cluster member; the
/// cluster token itself is never included. Prefer TLS: the cluster token
/// authenticates the peers but does not encrypt the transfer.
pub async fn transfer_config(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<ClusterSnapshot>, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    Ok(Json(build_snapshot(state.control())?))
}

/// `POST /api/cluster/notify`
///
/// Asks a secondary to poll the primary immediately. Accepted with either the
/// configured cluster token (the one the primary uses to talk to its
/// secondaries) or a normal API credential holding Administration modify
/// access. A primary has nothing to poll, so it answers `409 Conflict`.
pub async fn notify(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let control = state.control();
    let token =
        bearer_token(&headers).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    let cluster_token = control
        .config()
        .cluster
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty());
    let is_cluster_token = cluster_token
        .is_some_and(|expected| constant_time_eq(token.as_bytes(), expected.as_bytes()));
    if !is_cluster_token {
        let principal = control
            .auth()
            .authenticate(token)
            .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
        require(&principal, Section::Administration, Permissions::MODIFY)?;
    }
    if control.cluster_role() == ClusterRole::Primary {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({ "error": "notify is only meaningful on a secondary node" })),
        )
            .into_response());
    }
    control.trigger_cluster_sync();
    Ok(Json(json!({ "notified": true })).into_response())
}

/// Whether an `If-None-Match` header lists `config_hash` (quoted or not).
fn if_none_match(headers: &HeaderMap, config_hash: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value.split(',').any(|candidate| {
                let candidate = candidate.trim();
                let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
                candidate.trim_matches('"') == config_hash || candidate == "*"
            })
        })
        .unwrap_or(false)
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

/// Constant-time byte comparison for the shared cluster token. The length is
/// not secret (it is compared first).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
