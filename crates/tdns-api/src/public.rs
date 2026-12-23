//! Unauthenticated routes: dashboard, health and login.

use axum::{Json, extract::State, response::Html};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, ClientIp},
};

/// `GET /health`
pub async fn health(State(state): State<ApiState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.control().uptime_secs(),
    }))
}

/// `GET /` - the embedded web console.
pub async fn index() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// Defaults to `admin` so `{"password": ...}` clients keep working.
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    /// TOTP code, required when the account has 2FA enabled.
    #[serde(default)]
    pub totp: Option<String>,
}

/// `POST /api/login`
pub async fn login(
    State(state): State<ApiState>,
    ClientIp(ip): ClientIp,
    ApiJson(body): ApiJson<LoginRequest>,
) -> Result<Json<Value>, ApiError> {
    let _permit = state
        .login_limit()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("login limiter closed"))?;
    match state
        .control()
        .auth()
        .login(
            body.username.as_deref(),
            &body.password,
            body.totp.as_deref(),
            ip,
        )
        .await
    {
        Ok(token) => Ok(Json(json!({ "status": "ok", "token": token }))),
        Err(tdns_core::error::Error::TotpRequired) => Err(ApiError::totp_required(
            "a time-based one-time password is required",
        )),
        Err(error) => Err(ApiError::unauthorized(error.to_string())),
    }
}
