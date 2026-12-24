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
    // The runtime overlay, so a cluster-synced recursion policy shows up.
    let config = control.effective_config();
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
        "upstream_endpoints": config.recursion.upstream_endpoints,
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

/// `GET /api/settings` - the effective configuration (startup values with the
/// live runtime overlay); secrets (TSIG keys, LDAP bind password, SSO client
/// secret, cluster token) are redacted.
pub async fn settings(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Config>, ApiError> {
    require(&principal, Section::Settings, Permissions::VIEW)?;
    Ok(Json(state.control().effective_config().redacted()))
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::{Extension, State};
    use tdns_core::{
        auth::AuthService,
        config::{Config, RecursionMode, TsigKeyConfig},
        control::{RuntimeSettingsUpdate, ServerControl},
    };

    use super::*;

    #[tokio::test]
    async fn settings_reflects_runtime_values_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.zones.dir = dir.path().join("zones");
        config.api.auth_file = dir.path().join("auth.json");
        config.recursion.mode = RecursionMode::Deny;
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        let token = auth.rotate_api_token().unwrap();
        let control = ServerControl::new(config, auth).unwrap();
        let principal = control.auth().authenticate(&token).unwrap();

        let mut recursion = control.runtime().recursion().clone();
        recursion.mode = RecursionMode::Allow;
        control
            .apply_runtime_settings(&RuntimeSettingsUpdate {
                recursion: Some(recursion),
                tsig_keys: Some(vec![TsigKeyConfig {
                    name: "sync-key.".into(),
                    // base64 of 32 bytes.
                    secret_base64: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into(),
                }]),
                ..RuntimeSettingsUpdate::default()
            })
            .unwrap();

        let Json(effective) = settings(State(ApiState::new(control)), Extension(principal))
            .await
            .unwrap();
        // The runtime overlay is visible...
        assert_eq!(effective.recursion.mode, RecursionMode::Allow);
        assert_eq!(effective.zones.tsig_keys[0].name, "sync-key.");
        // ...but its secrets stay redacted.
        assert_eq!(effective.zones.tsig_keys[0].secret_base64, "************");
    }
}
