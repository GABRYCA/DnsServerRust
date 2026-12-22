//! Authenticated administration routes: auth, cache, blocklist and resolver.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Extension, Query, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::blocklist::BlocklistStats;
use tdns_proto::{
    dns::{Message, Query as DnsQuery, Record, RecordType},
    message::RequestView,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, AuthToken, ClientIp},
    util::{parse_name, rcode_label},
};

/// `POST /api/logout`
pub async fn logout(
    State(state): State<ApiState>,
    Extension(token): Extension<AuthToken>,
) -> Json<Value> {
    state.control().auth().logout(&token.0);
    Json(json!({ "status": "ok" }))
}

/// `POST /api/auth/token` - replaces any existing API token.
pub async fn create_token(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let token = state.control().auth().rotate_api_token()?;
    Ok(Json(json!({ "token": token })))
}

/// `DELETE /api/auth/token`
pub async fn revoke_token(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    state.control().auth().revoke_api_token()?;
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Debug, Deserialize)]
pub struct PasswordChange {
    current_password: String,
    new_password: String,
}

/// `POST /api/auth/password`
pub async fn change_password(
    State(state): State<ApiState>,
    ApiJson(body): ApiJson<PasswordChange>,
) -> Result<Json<Value>, ApiError> {
    if !state
        .control()
        .auth()
        .verify_password(&body.current_password)
    {
        return Err(ApiError::unauthorized("invalid current password"));
    }
    state.control().auth().set_password(&body.new_password)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `POST /api/cache/flush`
pub async fn flush_cache(State(state): State<ApiState>) -> Json<Value> {
    state.control().cache().flush().await;
    Json(json!({ "status": "ok" }))
}

/// `GET /api/blocklist`
pub async fn blocklist(State(state): State<ApiState>) -> Json<BlocklistStats> {
    Json(state.control().blocklist().stats())
}

/// `POST /api/blocklist/reload`
pub async fn reload_blocklist(
    State(state): State<ApiState>,
) -> Result<Json<BlocklistStats>, ApiError> {
    Ok(Json(state.control().reload_blocklist().await?))
}

#[derive(Debug, Deserialize)]
pub struct ResolveParams {
    name: Option<String>,
    #[serde(rename = "type")]
    record_type: Option<String>,
}

/// `GET /api/dnsClient/resolve?name=example.com&type=A`
pub async fn resolve(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    Query(params): Query<ResolveParams>,
) -> Result<Json<Value>, ApiError> {
    let name = parse_name(params.name.as_deref().unwrap_or_default())?;
    let record_type = match params.record_type.as_deref().map(str::trim) {
        None | Some("") => RecordType::A,
        Some(value) => RecordType::from_str(value).map_err(|error| {
            ApiError::bad_request(format!("invalid record type {value:?}: {error}"))
        })?,
    };

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(DnsQuery::query(name, record_type));

    let view =
        RequestView::new(&message).map_err(|error| ApiError::bad_request(error.to_string()))?;
    let response = state.control().resolve(&view, ip).await;

    Ok(Json(json!({
        "rcode": rcode_label(response.metadata.response_code),
        "authoritative": response.metadata.authoritative,
        "answers": record_strings(&response.answers),
        "authorities": record_strings(&response.authorities),
        "additionals": record_strings(&response.additionals),
    })))
}

fn record_strings(records: &[Record]) -> Vec<String> {
    records.iter().map(ToString::to_string).collect()
}
