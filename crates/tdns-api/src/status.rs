//! Server status, settings and metrics.

use axum::{Json, extract::State, http::header, response::IntoResponse};
use serde_json::{Value, json};
use tdns_core::{config::Config, stats::StatsSnapshot};

use crate::ApiState;

/// `GET /api/status`
pub async fn status(State(state): State<ApiState>) -> Json<Value> {
    let control = state.control();
    let config = control.config();
    let cache = control.cache().stats();
    Json(json!({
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
    }))
}

/// `GET /api/dashboard/stats`
pub async fn dashboard_stats(State(state): State<ApiState>) -> Json<StatsSnapshot> {
    let control = state.control();
    Json(control.stats().snapshot(control.cache().stats()))
}

/// `GET /api/settings` - the full configuration; it holds no secrets.
pub async fn settings(State(state): State<ApiState>) -> Json<Config> {
    Json(state.control().config().clone())
}

/// `GET /metrics` - Prometheus text exposition.
pub async fn metrics(State(state): State<ApiState>) -> impl IntoResponse {
    let control = state.control();
    let text = control.stats().prometheus(control.cache().stats());
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
}
