//! Server status, settings and metrics.

use axum::{
    Json,
    extract::{Extension, State},
    http::header,
    response::IntoResponse,
};
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    config::Config,
    stats::StatsSnapshot,
};

use crate::{ApiState, error::ApiError, request::require};

/// `GET /api/status`
pub async fn status(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Dashboard, Permissions::VIEW)?;
    let control = state.control();
    let config = control.config();
    let cache = control.cache().stats();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "domain": config.server.domain,
        "started_at_unix": control.unix_started_at(),
        "uptime_secs": control.uptime_secs(),
        "listen": config.server.listen,
        "api_listen": config.api.listen,
        "recursion_mode": config.recursion.mode,
        "forwarders": config.recursion.forwarders,
        "zones": control.zones().list().len(),
        "cache": cache,
        "blocklist": control.blocklist().stats(),
        "stats": control.stats().snapshot(cache),
    })))
}

/// `GET /api/dashboard/stats`
pub async fn dashboard_stats(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<StatsSnapshot>, ApiError> {
    require(&principal, Section::Dashboard, Permissions::VIEW)?;
    let control = state.control();
    Ok(Json(control.stats().snapshot(control.cache().stats())))
}

/// `GET /api/settings` - the full configuration; secrets (TSIG keys, LDAP
/// bind password, SSO client secret, cluster token) are redacted.
pub async fn settings(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Config>, ApiError> {
    require(&principal, Section::Settings, Permissions::VIEW)?;
    Ok(Json(state.control().config().redacted()))
}

/// `GET /metrics` - Prometheus text exposition.
pub async fn metrics(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<impl IntoResponse, ApiError> {
    require(&principal, Section::Dashboard, Permissions::VIEW)?;
    let control = state.control();
    let text = control.stats().prometheus(control.cache().stats());
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    ))
}
