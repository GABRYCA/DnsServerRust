//! Server status, settings and metrics.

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
    config::{BlocklistConfig, CacheConfig, Config, REDACTED, RecursionConfig, TsigKeyConfig},
    control::RuntimeSettingsUpdate,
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
    Ok(Json(state.control().effective_config().redacted()))
}

/// Schema marker of the document returned by `GET /api/settings/backup`.
///
/// Restore requires it so a partial JSON document cannot silently reset the
/// sections it omits to their defaults.
const SETTINGS_BACKUP_SCHEMA: &str = "tdns-settings-backup-v1";

/// A settings patch: every field is optional and `None` keeps the value in
/// force. Unknown top-level keys are reported as requiring a restart instead
/// of being rejected, so a client can PUT the document it got from
/// `GET /api/settings` and learn which parts were not applied.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SettingsPatch {
    recursion: Option<RecursionConfig>,
    cache: Option<CacheConfig>,
    blocklist: Option<BlocklistConfig>,
    zones: Option<ZonesPatch>,
    allow_axfr_from: Option<Vec<String>>,
    allow_update_from: Option<Vec<String>>,
    tsig_keys: Option<Vec<TsigKeyConfig>>,
    #[serde(flatten)]
    restart: std::collections::HashMap<String, Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ZonesPatch {
    allow_axfr_from: Option<Vec<String>>,
    allow_update_from: Option<Vec<String>>,
    tsig_keys: Option<Vec<TsigKeyConfig>>,
    #[serde(flatten)]
    restart: std::collections::HashMap<String, Value>,
}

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

/// Fields a running server cannot change, taken from a restored document.
fn restart_required(restored: &Config, current: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if restored.server != current.server {
        out.push("server".to_owned());
    }
    if restored.api != current.api {
        out.push("api".to_owned());
    }
    if restored.logging != current.logging {
        out.push("logging".to_owned());
    }
    if restored.dhcp != current.dhcp {
        out.push("dhcp".to_owned());
    }
    if restored.transports != current.transports {
        out.push("transports".to_owned());
    }
    if restored.apps != current.apps {
        out.push("apps".to_owned());
    }
    if restored.cluster != current.cluster {
        out.push("cluster".to_owned());
    }
    if restored.zones.dir != current.zones.dir
        || restored.zones.auto_reload != current.zones.auto_reload
        || restored.zones.default_ttl != current.zones.default_ttl
    {
        out.push("zones.dir/autoReload/defaultTtl".to_owned());
    }
    if restored.cache.max_entries != current.cache.max_entries
        || restored.cache.max_bytes != current.cache.max_bytes
    {
        out.push("cache.maxEntries/maxBytes".to_owned());
    }
    if restored.cache.persist != current.cache.persist
        || restored.cache.persist_file != current.cache.persist_file
    {
        out.push("cache.persist/persistFile".to_owned());
    }
    // The recursor owns these and keeps its startup values.
    let (restored, current) = (&restored.recursion, &current.recursion);
    if restored.root_hints != current.root_hints {
        out.push("recursion.rootHints".to_owned());
    }
    if restored.dnssec_validation != current.dnssec_validation {
        out.push("recursion.dnssecValidation".to_owned());
    }
    if restored.trust_anchors != current.trust_anchors {
        out.push("recursion.trustAnchors".to_owned());
    }
    if restored.qname_minimisation != current.qname_minimisation {
        out.push("recursion.qnameMinimisation".to_owned());
    }
    out
}

/// `POST /api/settings` - apply settings that work on a running server.
///
/// Accepts a patch (or a whole settings document): recursion/forwarders,
/// AXFR and dynamic-update ACLs, TSIG keys, cache and block-list apply
/// immediately and atomically — a rejected value changes nothing. Anything
/// else is listed in `restartRequired`.
pub async fn update_settings(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(patch): ApiJson<SettingsPatch>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Settings, Permissions::MODIFY)?;
    let control = state.control();
    let current = control.effective_config();

    let mut tsig_keys = patch.tsig_keys.clone().or_else(|| {
        patch
            .zones
            .as_ref()
            .and_then(|zones| zones.tsig_keys.clone())
    });
    if let Some(keys) = &mut tsig_keys {
        // A form round-trip sends the redaction placeholder back; keep the
        // stored secret for names that still exist.
        for key in keys.iter_mut() {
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

    let update = RuntimeSettingsUpdate {
        recursion: patch.recursion.clone(),
        allow_axfr_from: patch.allow_axfr_from.clone().or_else(|| {
            patch
                .zones
                .as_ref()
                .and_then(|zones| zones.allow_axfr_from.clone())
        }),
        allow_update_from: patch.allow_update_from.clone().or_else(|| {
            patch
                .zones
                .as_ref()
                .and_then(|zones| zones.allow_update_from.clone())
        }),
        tsig_keys,
        cache: patch.cache.clone(),
        blocklist: patch.blocklist.clone(),
    };
    let changed = control.apply_runtime_settings(&update)?;

    let mut restart: Vec<String> = patch.restart.keys().cloned().collect();
    if let Some(zones) = &patch.zones {
        restart.extend(zones.restart.keys().map(|key| format!("zones.{key}")));
    }
    if let Some(recursion) = &patch.recursion {
        restart.extend(
            restart_required(
                &Config {
                    recursion: recursion.clone(),
                    ..current.clone()
                },
                &current,
            )
            .into_iter()
            .filter(|field| field.starts_with("recursion.")),
        );
    }
    if let Some(cache) = &patch.cache
        && (cache.persist != current.cache.persist
            || cache.persist_file != current.cache.persist_file)
    {
        restart.push("cache.persist/persistFile".to_owned());
    }
    restart.sort();
    restart.dedup();

    Ok(Json(json!({
        "status": "ok",
        "changed": changed,
        "restartRequired": restart,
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
    let config = state.control().effective_config();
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
    let current = control.effective_config();
    let mut restored = backup.config;
    preserve_secrets(&mut restored, &current);
    // Run the same checks the server performs at startup, so a restored
    // document cannot install a configuration the server would refuse.
    restored.validate()?;

    let update = RuntimeSettingsUpdate {
        recursion: Some(restored.recursion.clone()),
        allow_axfr_from: Some(restored.zones.allow_axfr_from.clone()),
        allow_update_from: Some(restored.zones.allow_update_from.clone()),
        tsig_keys: Some(restored.zones.tsig_keys.clone()),
        cache: Some(restored.cache.clone()),
        blocklist: Some(restored.blocklist.clone()),
    };
    let changed = control.apply_runtime_settings(&update)?;
    let restart = restart_required(&restored, &current);

    Ok(Json(json!({
        "status": "ok",
        "changed": changed,
        "restartRequired": restart,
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
