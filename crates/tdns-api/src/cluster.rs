//! Cluster configuration endpoints.
//!
//! Mounted only when `[cluster] enabled = true` (see [`routes`]). The read
//! endpoints and the role transitions are part of the authenticated API: a
//! session with Administration modify access or the API token principal may
//! use them. The peer endpoints ([`notify_routes`]) authenticate themselves
//! because the configured cluster token is shared between nodes and is not
//! part of the local auth file.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Extension, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    cluster::{ClusterActionError, ClusterSnapshot, build_snapshot, snapshot_hash},
    config::{ClusterRole, validate_api_url},
    control::ServerControl,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, require},
};

/// The cluster routes that use the normal API authentication middleware.
pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/cluster/state", get(state))
        .route("/api/cluster/status", get(status))
        .route("/api/cluster/promote", post(promote))
        .route("/api/cluster/transferConfig", get(transfer_config))
}

/// The peer endpoints: they accept the shared cluster token, so they
/// authenticate themselves instead of going through
/// [`crate::request::require_auth`].
pub(crate) fn notify_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/cluster/notify", post(notify))
        .route("/api/cluster/stepDown", post(step_down))
        .route("/api/cluster/updatePrimary", post(update_primary))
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
/// TOTP secrets, which are second-factor credentials) and therefore requires
/// Administration modify access; a read-only administrator must not receive
/// them. The cluster token itself is never included. Prefer TLS: the cluster
/// token authenticates the peers but does not encrypt the transfer.
pub async fn transfer_config(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<ClusterSnapshot>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    Ok(Json(build_snapshot(state.control())?))
}

#[derive(Debug, Default, Deserialize)]
struct PromoteBody {
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Default, Deserialize)]
struct NotifyBody {
    #[serde(default)]
    primary_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PrimaryUrlBody {
    primary_url: String,
}

/// `POST /api/cluster/promote`
///
/// Promotes this secondary to primary: a final sync (unless `force`), a
/// persisted role change and a best-effort step-down of the former primary.
/// Administration modify access is required.
pub async fn promote(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let body: PromoteBody = if body.is_empty() {
        PromoteBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|error| ApiError::bad_request(format!("invalid JSON body: {error}")))?
    };
    let control = state.control();
    control
        .promote_to_primary(body.force)
        .await
        .map_err(action_error)?;
    Ok(Json(cluster_status(control)))
}

/// `POST /api/cluster/notify`
///
/// Asks a secondary to poll the primary immediately. Accepted with either the
/// configured cluster token (the one the primary uses to talk to its
/// secondaries) or a normal API credential holding Administration modify
/// access. An optional `{ "primary_url": ... }` body is applied like
/// [`update_primary`] first (a promoted primary announces itself that way).
/// A primary with nothing to poll answers `409 Conflict`.
pub async fn notify(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let control = state.control();
    authorize_peer(control, &headers)?;
    let body: NotifyBody = if body.is_empty() {
        NotifyBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|error| ApiError::bad_request(format!("invalid JSON body: {error}")))?
    };
    if let Some(primary_url) = body.primary_url {
        let primary_url = validate_url_param(&primary_url)?;
        control.update_primary(primary_url).map_err(action_error)?;
        return Ok(Json(cluster_status(control)).into_response());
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

/// `POST /api/cluster/stepDown`
///
/// Demotes this primary to secondary and points it at `primary_url`. Every
/// configured secondary URL is told the new primary. Accepted with the
/// cluster token or Administration modify access.
pub async fn step_down(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PrimaryUrlBody>,
) -> Result<Json<Value>, ApiError> {
    let control = state.control();
    authorize_peer(control, &headers)?;
    let primary_url = validate_url_param(&body.primary_url)?;
    control.step_down(primary_url).await.map_err(action_error)?;
    Ok(Json(cluster_status(control)))
}

/// `POST /api/cluster/updatePrimary`
///
/// Points this secondary at another primary URL and triggers a sync.
/// Accepted with the cluster token or Administration modify access.
pub async fn update_primary(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PrimaryUrlBody>,
) -> Result<Json<Value>, ApiError> {
    let control = state.control();
    authorize_peer(control, &headers)?;
    let primary_url = validate_url_param(&body.primary_url)?;
    control.update_primary(primary_url).map_err(action_error)?;
    Ok(Json(cluster_status(control)))
}

/// A peer credential: the shared cluster token or a local API principal.
enum Caller {
    ClusterToken,
    Principal(Principal),
}

/// Authenticate a cluster endpoint that accepts the shared cluster token (not
/// in the local auth file) or a normal API credential. A principal must still
/// hold Administration modify access; the cluster token is accepted as is.
fn authorize_peer(control: &ServerControl, headers: &HeaderMap) -> Result<(), ApiError> {
    let caller = authenticate_peer(control, headers)?;
    if let Caller::Principal(principal) = caller {
        require(&principal, Section::Administration, Permissions::MODIFY)?;
    }
    Ok(())
}

fn authenticate_peer(control: &ServerControl, headers: &HeaderMap) -> Result<Caller, ApiError> {
    let token =
        bearer_token(headers).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    let cluster_token = control
        .config()
        .cluster
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty());
    if cluster_token.is_some_and(|expected| constant_time_eq(token.as_bytes(), expected.as_bytes()))
    {
        return Ok(Caller::ClusterToken);
    }
    let principal = control
        .auth()
        .authenticate(token)
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
    Ok(Caller::Principal(principal))
}

/// Validate and normalize a `primary_url` request field.
fn validate_url_param(value: &str) -> Result<String, ApiError> {
    validate_api_url("primary_url", value)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(value.trim().trim_end_matches('/').to_owned())
}

/// Map a failed cluster transition to its HTTP status: a role/sync conflict
/// is 409, a failure while applying it (catalog conversion, state file) is
/// 500.
fn action_error(error: ClusterActionError) -> ApiError {
    match error {
        ClusterActionError::Conflict(message) => ApiError::conflict(message),
        ClusterActionError::Core(error) => ApiError::internal(error.to_string()),
    }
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
