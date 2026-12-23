//! DNS app inspection routes.
//!
//! v1 only lists the enabled apps: built-in apps are configured in the
//! server's configuration file and are immutable at runtime, so the upstream
//! app management actions (install, reload, delete) have no endpoint yet.

use axum::{
    Json,
    extract::{Extension, State},
};
use serde_json::{Value, json};
use tdns_core::auth::{Permissions, Principal, Section};

use crate::{ApiState, error::ApiError, request::require};

/// `GET /api/apps` - the enabled apps in execution order.
pub async fn list(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Apps, Permissions::VIEW)?;
    let apps: Vec<Value> = state
        .control()
        .apps()
        .apps()
        .iter()
        .map(|app| {
            json!({
                "name": app.name(),
                "preference": app.preference(),
            })
        })
        .collect();
    Ok(Json(json!({ "apps": apps })))
}
