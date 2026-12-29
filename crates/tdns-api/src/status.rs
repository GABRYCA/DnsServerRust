//! Server status, settings and metrics.

use std::path::PathBuf;
use std::time::Duration;

use axum::{
    Json,
    extract::{Extension, State},
    http::header,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    config::{Config, REDACTED},
    stats::StatsSnapshot,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, require},
};

/// `GET|POST /api/status`
///
/// Dual behaviour for compatibility with upstream Technitium's public status
/// endpoint:
/// - without a token (no `Authorization: Bearer` header and no `token` query
///   parameter) it returns only the upstream public fields,
/// - with a valid token it returns the detailed server summary (plus the
///   upstream fields).
///
/// `hasDefaultCredentials` is always `false`: TechnitiumDNSRust never seeds a
/// known default password (it generates a random one at first start and
/// requires at least 8 characters when one is set).
pub async fn status(
    State(state): State<ApiState>,
    request: axum::extract::Request,
) -> Result<Json<Value>, ApiError> {
    let (parts, _body) = request.into_parts();
    let bearer = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("Bearer") {
                let token = token.trim();
                (!token.is_empty()).then_some(token.to_owned())
            } else {
                None
            }
        });
    let query_token = parts.uri.query().and_then(|query| {
        form_urlencoded::parse(query.as_bytes()).find_map(|(key, value)| {
            (key == "token" && !value.is_empty()).then(|| value.into_owned())
        })
    });
    let sso_enabled = state.control().config().api.sso.enabled;
    let server = state.control().config().server.domain.clone();
    let Some(token) = bearer.or(query_token) else {
        return Ok(Json(json!({
            "hasDefaultCredentials": false,
            "ssoEnabled": sso_enabled,
            "server": server,
            "status": "ok",
        })));
    };
    let principal = state
        .control()
        .auth()
        .authenticate(&token)
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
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
        "upstreams": control.forwarder().upstream_stats(),
        "zones": control.zones().list().len(),
        "cache": cache,
        "blocklist": control.blocklist().stats(),
        "stats": control.stats().snapshot(cache),
        "hasDefaultCredentials": false,
        "ssoEnabled": sso_enabled,
        "server": server,
        "status": "ok",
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
    Ok(Json(state.control().configured_config().redacted()))
}

/// Schema marker of the document returned by `GET /api/settings/backup`.
///
/// Restore requires it so a partial JSON document cannot silently reset the
/// sections it omits to their defaults.
const SETTINGS_BACKUP_SCHEMA: &str = "tdns-settings-backup-v1";

/// Top-level configuration sections accepted by a settings patch.
const SETTINGS_SECTIONS: [&str; 11] = [
    "server",
    "recursion",
    "cache",
    "zones",
    "blocklist",
    "api",
    "logging",
    "dhcp",
    "transports",
    "apps",
    "cluster",
];

/// The document produced by `GET /api/settings/backup`.
#[derive(Debug, Deserialize)]
pub struct SettingsBackup {
    schema: String,
    config: Config,
}

/// Replace every redacted or blank secret in `config` with the value in
/// force, so a backup restored unchanged does not wipe credentials.
fn preserve_secrets(config: &mut Config, current: &Config) {
    if config.api.ldap.bind_password.is_empty() || config.api.ldap.bind_password == REDACTED {
        config.api.ldap.bind_password = current.api.ldap.bind_password.clone();
    }
    if config.api.sso.client_secret.is_empty() || config.api.sso.client_secret == REDACTED {
        config.api.sso.client_secret = current.api.sso.client_secret.clone();
    }
    if matches!(
        config.recursion.proxy.password.as_deref(),
        Some("" | REDACTED)
    ) {
        config.recursion.proxy.password = current.recursion.proxy.password.clone();
    }
    if matches!(config.server.cookie_secret.as_deref(), Some("" | REDACTED)) {
        config.server.cookie_secret = current.server.cookie_secret.clone();
    }
    if let Some(token) = &mut config.cluster.api_token
        && (token.is_empty() || *token == REDACTED)
    {
        *token = current.cluster.api_token.clone().unwrap_or_default();
    }
    for key in &mut config.zones.tsig_keys {
        if (key.secret_base64.is_empty() || key.secret_base64 == REDACTED)
            && let Some(existing) = current
                .zones
                .tsig_keys
                .iter()
                .find(|candidate| candidate.name.eq_ignore_ascii_case(&key.name))
        {
            key.secret_base64 = existing.secret_base64.clone();
        }
    }
}

/// Recursively merge `patch` into `base`: objects merge key by key, every
/// other value (scalars, arrays, null) replaces the base value. A patch with
/// a partial section therefore keeps the fields it does not mention.
fn merge_json(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(base_map), Value::Object(patch_map)) => {
            for (key, value) in patch_map {
                match base_map.get_mut(key) {
                    Some(existing) if existing.is_object() && value.is_object() => {
                        merge_json(existing, value);
                    }
                    _ => {
                        base_map.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (base, _) => *base = patch.clone(),
    }
}

/// Apply a JSON settings patch to the effective configuration and persist it.
///
/// Known top-level sections are deep-merged into the current configuration;
/// unknown top-level keys are reported in `restartRequired` instead of being
/// rejected, so a client can send the document it got from `GET /api/settings`.
/// Redacted or blank secrets keep their stored values. The whole document is
/// validated before anything changes.
fn apply_settings_patch(
    control: &tdns_core::control::ServerControl,
    patch: &Value,
) -> Result<Value, ApiError> {
    let current = control.configured_config();
    let Value::Object(patch_map) = patch else {
        return Err(ApiError::bad_request(
            "settings patch must be a JSON object",
        ));
    };
    let mut patch_map = patch_map.clone();
    // Legacy top-level zone shorthands (`allow_axfr_from`, `allow_update_from`,
    // `tsig_keys`) fold into the `zones` section.
    let mut zone_aliases = serde_json::Map::new();
    for alias in ["allow_axfr_from", "allow_update_from", "tsig_keys"] {
        if let Some(value) = patch_map.remove(alias) {
            zone_aliases.insert(alias.to_owned(), value);
        }
    }
    if !zone_aliases.is_empty() {
        match patch_map.get_mut("zones") {
            Some(Value::Object(zones)) => zones.extend(zone_aliases),
            _ => {
                patch_map.insert("zones".to_owned(), Value::Object(zone_aliases));
            }
        }
    }
    let mut unknown = Vec::new();
    let mut known = serde_json::Map::new();
    for (key, value) in patch_map {
        if SETTINGS_SECTIONS.contains(&key.as_str()) {
            known.insert(key, value);
        } else {
            unknown.push(key);
        }
    }
    let mut merged = serde_json::to_value(&current)
        .map_err(|err| ApiError::bad_request(format!("cannot serialize settings: {err}")))?;
    merge_json(&mut merged, &Value::Object(known));
    let mut next: Config = serde_json::from_value(merged)
        .map_err(|err| ApiError::bad_request(format!("invalid settings: {err}")))?;
    preserve_secrets(&mut next, &current);
    let outcome = control.apply_full_config(next)?;
    let mut restart = outcome.restart_required;
    restart.extend(unknown);
    restart.sort();
    restart.dedup();
    Ok(json!({
        "status": "ok",
        "changed": outcome.changed,
        "restartRequired": restart,
        "persisted": outcome.persisted,
    }))
}

/// `POST /api/settings` - apply a settings patch (or a whole settings
/// document).
///
/// Known sections are deep-merged into the effective configuration and
/// validated atomically: a rejected value changes nothing. Live settings
/// apply immediately; startup-only changes are reported in `restartRequired`
/// and written to the configuration file (when the server was started with
/// one) so they apply on the next restart.
pub async fn update_settings(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(patch): ApiJson<Value>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Settings, Permissions::MODIFY)?;
    let before = state.control().configured_config().blocklist;
    let result = apply_settings_patch(state.control(), &patch)?;
    let after = state.control().configured_config().blocklist;
    reload_blocklist_if_needed(state.control(), &before, &after).await;
    Ok(Json(result))
}

/// Re-download block lists right away when a settings change touched the
/// list sources (URLs, files, allow-list) while blocking is enabled, instead
/// of waiting for the next refresh interval.
async fn reload_blocklist_if_needed(
    control: &tdns_core::control::ServerControl,
    before: &tdns_core::config::BlocklistConfig,
    after: &tdns_core::config::BlocklistConfig,
) {
    if !after.enabled {
        return;
    }
    if before.enabled && !crate::compat::blocklist_sources_changed(before, after) {
        return;
    }
    match control.reload_blocklist().await {
        Ok(stats) => tracing::info!(
            rules = stats.blocked_rules,
            errors = stats.errors.len(),
            "block list reloaded after settings change"
        ),
        Err(error) => tracing::warn!(%error, "block list reload after settings change failed"),
    }
}

/// `GET /api/update` - cached result of the GitHub release check (runs a
/// check on demand when none has completed yet).
pub async fn update_info(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<tdns_core::release::ReleaseInfo>, ApiError> {
    require(&principal, Section::Dashboard, Permissions::VIEW)?;
    let control = state.control();
    if let Some(info) = control.update_info() {
        return Ok(Json(info));
    }
    let info = tdns_core::release::check_latest(env!("CARGO_PKG_VERSION"))
        .await
        .map_err(|error| ApiError::internal(error.to_string()))?;
    control.set_update_info(info.clone());
    Ok(Json(info))
}

/// `POST /api/update/apply` - download, verify and install the latest release,
/// then exit so the service manager restarts the server with the new binary.
pub async fn update_apply(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Settings, Permissions::MODIFY)?;
    let control = state.control();
    let info = match control.update_info() {
        Some(info) => info,
        None => {
            let info = tdns_core::release::check_latest(env!("CARGO_PKG_VERSION"))
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            control.set_update_info(info.clone());
            info
        }
    };
    if !info.update_available {
        return Err(ApiError::bad_request("the server is already up to date"));
    }
    let fallback_dir = control
        .config_path()
        .and_then(|path| path.parent().map(PathBuf::from));
    tdns_core::release::apply_update(&info, fallback_dir.as_deref())
        .await
        .map_err(|error| ApiError::internal(error.to_string()))?;
    // Let the HTTP response reach the client, then ask the server to stop
    // cleanly so its final stats/cache snapshot is written before the
    // process exits non-zero (systemd Restart=on-failure and the Windows
    // service then start the staged binary).
    let control = state.control_arc();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        control.request_restart();
        control.shutdown().cancel();
    });
    Ok(Json(json!({
        "status": "ok",
        "latestVersion": info.latest_version,
        "message": "Update installed; the server is restarting.",
    })))
}

/// `POST /api/restart` - stop the server cleanly so its service manager starts
/// it again with the saved configuration (systemd `Restart=on-failure`, Windows
/// service recovery, Docker restart policy). Sessions live in memory, so the
/// caller signs in again after the restart.
pub async fn restart(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Settings, Permissions::MODIFY)?;
    // Let the HTTP response reach the client, then ask the server to stop.
    let control = state.control_arc();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        control.request_restart();
        control.shutdown().cancel();
    });
    Ok(Json(json!({
        "status": "ok",
        "message": "The server is restarting.",
    })))
}

/// `GET /api/settings/backup` - the effective configuration as a downloadable
/// document. Secrets are redacted; `POST /api/settings/restore` keeps the
/// stored values for them.
pub async fn settings_backup(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<impl IntoResponse, ApiError> {
    require(&principal, Section::Settings, Permissions::VIEW)?;
    let config = state.control().configured_config();
    let body = json!({
        "schema": SETTINGS_BACKUP_SCHEMA,
        "version": env!("CARGO_PKG_VERSION"),
        "generated_at_unix": state.control().unix_started_at(),
        "config": config.redacted(),
    });
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"tdns-settings.json\"",
        )],
        Json(body),
    ))
}

/// `POST /api/settings/restore` - validate a backup document and apply it.
///
/// Live sections apply immediately; the rest is reported in
/// `restartRequired` and takes effect on the next start. Redacted or blank
/// secrets keep their current values.
pub async fn settings_restore(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(backup): ApiJson<SettingsBackup>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Settings, Permissions::MODIFY)?;
    if backup.schema != SETTINGS_BACKUP_SCHEMA {
        return Err(ApiError::bad_request(format!(
            "unsupported settings backup schema {:?}; expected {SETTINGS_BACKUP_SCHEMA}",
            backup.schema
        )));
    }
    let control = state.control();
    let current = control.configured_config();
    let mut restored = backup.config;
    preserve_secrets(&mut restored, &current);
    // Run the same checks the server performs at startup, so a restored
    // document cannot install a configuration the server would refuse.
    let before = current.blocklist.clone();
    let outcome = control.apply_full_config(restored)?;
    let after = control.configured_config().blocklist;
    reload_blocklist_if_needed(control, &before, &after).await;

    Ok(Json(json!({
        "status": "ok",
        "changed": outcome.changed,
        "restartRequired": outcome.restart_required,
        "persisted": outcome.persisted,
    })))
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
