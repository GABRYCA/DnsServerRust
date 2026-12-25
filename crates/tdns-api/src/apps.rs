//! DNS app management routes.
//!
//! Apps live in `apps.folder` (one directory per app with an `app.toml`
//! manifest). Installing, removing or reconfiguring an app swaps the running
//! registry atomically: in-flight queries finish with their old app set.
//!
//! `POST /api/apps/install` accepts a JSON body with the app zip archive
//! base64-encoded (`{"zipBase64": "...", "overwrite": false}`) instead of
//! upstream's multipart upload; downloading an app from a URL is deliberately
//! not supported (SSRF).

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Extension, Path, State},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    apps::loader,
    auth::{Permissions, Principal, Section},
};

use crate::{ApiState, error::ApiError, request::require};

/// Largest accepted install payload (base64 characters).
const MAX_INSTALL_BASE64: usize = 32 * 1024 * 1024;

fn app_json(info: &tdns_core::apps::AppInfo) -> Value {
    json!({
        "name": info.name,
        "preference": info.preference,
        "builtin": info.builtin,
        "classPath": info.class_path,
        "classPaths": info.class_paths,
        "description": info.description,
        "version": info.version,
        "isAppRecordRequestHandler": info.class_path.is_some(),
    })
}

/// Loaded and installed apps plus loader warnings. Shared by the native
/// `/api/apps` route and the Technitium-compatible `/api/apps/list` route.
pub(crate) fn apps_value(control: &tdns_core::control::ServerControl) -> Value {
    let config = &control.config().apps;
    let (installed, warnings) = loader::scan_installed(config);

    let mut by_folder: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut unowned = Vec::new();
    for info in control.apps().infos() {
        let entry = app_json(&info);
        match &info.folder {
            Some(folder) => by_folder.entry(folder.clone()).or_default().push(entry),
            None => unowned.push(entry),
        }
    }

    let mut apps = Vec::new();
    for app in &installed {
        apps.push(json!({
            "name": app.folder,
            "displayName": app.manifest.name.clone().unwrap_or_else(|| app.folder.clone()),
            "version": app.manifest.version,
            "description": app.manifest.description,
            "preference": app.manifest.preference.unwrap_or(100),
            "builtin": false,
            "config": loader::effective_config(config, app),
            "dnsApps": by_folder.remove(&app.folder).unwrap_or_default(),
        }));
    }
    apps.extend(unowned);
    json!({ "apps": apps, "warnings": warnings })
}

/// `GET /api/apps` - installed apps with their loaded DNS apps.
pub async fn list(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::VIEW)?;
    Ok(Json(apps_value(state.control())))
}

/// `GET /api/apps/{name}/config`
pub async fn get_config(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::VIEW)?;
    let config = loader::read_config(&state.control().config().apps, &name)
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "name": name, "config": config })))
}

#[derive(Debug, Deserialize)]
pub struct ConfigBody {
    config: String,
}

/// `PUT /api/apps/{name}/config` - write `dnsApp.config` and reload.
pub async fn put_config(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    Json(body): Json<ConfigBody>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::MODIFY)?;
    let config = &state.control().config().apps;
    loader::write_config(config, &name, &body.config).map_err(ApiError::bad_request)?;
    let (loaded, warnings) = loader::reload(state.control());
    let effective = loader::read_config(config, &name).map_err(ApiError::bad_request)?;
    Ok(Json(json!({
        "status": "ok",
        "config": effective,
        "loaded": loaded,
        "warnings": warnings,
    })))
}

#[derive(Debug, Deserialize)]
pub struct InstallApp {
    /// The app package zip, base64 encoded.
    #[serde(rename = "zipBase64")]
    zip_base64: String,
    #[serde(default)]
    overwrite: bool,
}

/// `POST /api/apps/install`
pub async fn install(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<InstallApp>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::MODIFY)?;
    if body.zip_base64.len() > MAX_INSTALL_BASE64 {
        return Err(ApiError::payload_too_large("app package is too large"));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.zip_base64.trim())
        .map_err(|error| ApiError::bad_request(format!("invalid zipBase64: {error}")))?;
    let folder = loader::install_zip(&state.control().config().apps, &bytes, body.overwrite)
        .map_err(ApiError::bad_request)?;
    let (loaded, warnings) = loader::reload(state.control());
    Ok(Json(json!({
        "status": "ok",
        "installed": folder,
        "loaded": loaded,
        "warnings": warnings,
    })))
}

/// `DELETE /api/apps/{name}`
pub async fn delete(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::DELETE)?;
    let removed =
        loader::uninstall(&state.control().config().apps, &name).map_err(ApiError::bad_request)?;
    let (loaded, warnings) = loader::reload(state.control());
    Ok(Json(json!({
        "status": "ok",
        "name": name,
        "deleted": removed,
        "loaded": loaded,
        "warnings": warnings,
    })))
}

/// `POST /api/apps/reload` - rescan `apps.folder` and rebuild the registry.
pub async fn reload(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::MODIFY)?;
    let (loaded, warnings) = loader::reload(state.control());
    Ok(Json(
        json!({ "status": "ok", "loaded": loaded, "warnings": warnings }),
    ))
}
