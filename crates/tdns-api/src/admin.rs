//! Authenticated administration routes: auth, users, cache, blocklist and
//! resolver.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Extension, Path, Query, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    blocklist::BlocklistStats,
};
use tdns_proto::{
    dns::{ClientSubnet, Edns, EdnsOption, Message, Query as DnsQuery, Record, RecordType},
    message::RequestView,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, AuthToken, ClientIp, require},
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
pub async fn create_token(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let token = state.control().auth().rotate_api_token()?;
    Ok(Json(json!({ "token": token })))
}

/// `DELETE /api/auth/token`
pub async fn revoke_token(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    state.control().auth().revoke_api_token()?;
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Debug, Deserialize)]
pub struct PasswordChange {
    current_password: String,
    new_password: String,
    /// TOTP code, required when the caller has 2FA enabled.
    #[serde(default)]
    totp: Option<String>,
    /// Target account for an administrative reset; defaults to the caller.
    #[serde(default)]
    username: Option<String>,
}

/// `POST /api/auth/password`
///
/// A user may always change their own password (after proving the current
/// one, and the TOTP code when 2FA is enabled); changing somebody else's
/// needs Administration access.
pub async fn change_password(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<PasswordChange>,
) -> Result<Json<Value>, ApiError> {
    let auth = state.control().auth();
    let target = body
        .username
        .as_deref()
        .map(|username| username.trim().to_ascii_lowercase())
        .unwrap_or_else(|| principal.username().to_owned());
    let is_self = target == principal.username();

    if !is_self {
        require(&principal, Section::Administration, Permissions::MODIFY)?;
    }
    // Self-service changes must prove the current password; administrators
    // resetting another account do not need it.
    if is_self {
        if !auth.verify_user_password(&target, &body.current_password) {
            return Err(ApiError::unauthorized("invalid current password"));
        }
        if auth.totp_status(&target) == Some(true) {
            let code = body.totp.as_deref().unwrap_or_default();
            if !auth.verify_totp(&target, code) {
                return Err(ApiError::unauthorized(
                    "invalid two-factor authentication code",
                ));
            }
        }
    }
    auth.set_user_password(&target, &body.new_password)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `GET /api/auth/2fa` - whether the caller has TOTP enabled.
pub async fn two_factor_status(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    let enabled = state
        .control()
        .auth()
        .totp_status(principal.username())
        .unwrap_or(false);
    Ok(Json(json!({ "totpEnabled": enabled })))
}

#[derive(Debug, Deserialize)]
pub struct TotpCode {
    totp: String,
}

/// `POST /api/auth/2fa/initialize` - generate a pending TOTP secret.
pub async fn initialize_two_factor(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    let issuer = state.control().config().server.domain.clone();
    let setup = state
        .control()
        .auth()
        .initialize_totp(principal.username(), &issuer)?;
    // Render the otpauth URI as an SVG QR code the console can display
    // inline (no external image service, no client-side QR library).
    let qr_svg = qrcode::QrCode::new(setup.otpauth_uri.as_bytes())
        .ok()
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .build()
        });
    Ok(Json(json!({
        "secret": setup.secret,
        "otpauthUri": setup.otpauth_uri,
        "qrSvg": qr_svg,
    })))
}

/// `POST /api/auth/2fa/enable` - confirm the pending secret with a code.
pub async fn enable_two_factor(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<TotpCode>,
) -> Result<Json<Value>, ApiError> {
    state
        .control()
        .auth()
        .enable_totp(principal.username(), &body.totp)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `POST /api/auth/2fa/disable` - the caller disables their own TOTP after
/// proving a code.
pub async fn disable_two_factor(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<TotpCode>,
) -> Result<Json<Value>, ApiError> {
    let auth = state.control().auth();
    if auth.totp_status(principal.username()) != Some(true) {
        return Err(ApiError::bad_request(
            "two-factor authentication is not enabled",
        ));
    }
    if !auth.verify_totp(principal.username(), &body.totp) {
        return Err(ApiError::unauthorized(
            "invalid two-factor authentication code",
        ));
    }
    auth.disable_totp(principal.username())?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `POST /api/users/{username}/2fa/disable` - administrator reset for a user
/// who lost their authenticator. Resetting your own account goes through the
/// code-verified self endpoint instead.
pub async fn reset_user_two_factor(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let username = username.trim().to_ascii_lowercase();
    if username == principal.username() {
        return Err(ApiError::bad_request(
            "use /api/auth/2fa/disable to reset your own two-factor authentication",
        ));
    }
    state.control().auth().disable_totp(&username)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `GET /api/users`
pub async fn list_users(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    Ok(Json(json!({ "users": state.control().auth().users() })))
}

#[derive(Debug, Deserialize)]
pub struct CreateUser {
    username: String,
    password: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    disabled: bool,
}

/// `POST /api/users`
pub async fn create_user(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<CreateUser>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let user = state.control().auth().create_user(
        &body.username,
        &body.password,
        &body.groups,
        body.disabled,
    )?;
    Ok(Json(json!(user)))
}

/// `DELETE /api/users/{username}`
pub async fn delete_user(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    state
        .control()
        .auth()
        .delete_user(&username, principal.username())?;
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Debug, Deserialize)]
pub struct NewPassword {
    password: String,
}

/// `POST /api/users/{username}/password` - administrative reset.
pub async fn set_user_password(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
    ApiJson(body): ApiJson<NewPassword>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    state
        .control()
        .auth()
        .set_user_password(&username, &body.password)?;
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateUser {
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    groups: Option<Vec<String>>,
}

/// `PATCH /api/users/{username}` - enable/disable an account or replace its
/// group memberships without touching its password.
pub async fn update_user(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
    ApiJson(body): ApiJson<UpdateUser>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let auth = state.control().auth();
    let target = username.trim().to_ascii_lowercase();
    if let Some(disabled) = body.disabled {
        if disabled && target == principal.username() {
            return Err(ApiError::bad_request("cannot disable your own account"));
        }
        auth.set_user_disabled(&target, disabled)?;
    }
    if let Some(groups) = body.groups.as_deref() {
        auth.set_user_groups(&target, groups)?;
    }
    let user = auth
        .user_view(&target)
        .ok_or_else(|| ApiError::not_found(format!("user {target:?} not found")))?;
    Ok(Json(json!(user)))
}

/// `GET /api/sessions` - live login sessions.
pub async fn list_sessions(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    Ok(Json(
        json!({ "sessions": state.control().auth().list_sessions() }),
    ))
}

/// `DELETE /api/sessions/{id}` - revoke a login session.
pub async fn delete_session(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::DELETE)?;
    let removed = state.control().auth().revoke_sessions(&id);
    if removed == 0 {
        return Err(ApiError::not_found(format!("session {id:?} not found")));
    }
    Ok(Json(json!({ "status": "ok", "revoked": removed })))
}

#[derive(Debug, Deserialize)]
pub struct GroupChange {
    groups: Vec<String>,
}

/// `POST /api/users/{username}/groups`
pub async fn set_user_groups(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
    ApiJson(body): ApiJson<GroupChange>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let user = state
        .control()
        .auth()
        .set_user_groups(&username, &body.groups)?;
    Ok(Json(json!(user)))
}

/// `GET /api/groups` - built-in and custom groups with members.
pub async fn list_groups(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    Ok(Json(json!({ "groups": state.control().auth().groups() })))
}

/// `GET /api/groups/{name}`
pub async fn get_group(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::VIEW)?;
    let group = state
        .control()
        .auth()
        .group_view(&name)
        .ok_or_else(|| ApiError::not_found(format!("group {name:?} not found")))?;
    Ok(Json(json!(group)))
}

/// Permissions as the API accepts them: a map of section name to flag list.
type PermissionMap = std::collections::HashMap<Section, Permissions>;
type ZonePermissionMap = std::collections::HashMap<String, Permissions>;

#[derive(Debug, Deserialize)]
pub struct CreateGroup {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    permissions: PermissionMap,
    #[serde(default)]
    zone_permissions: ZonePermissionMap,
}

/// `POST /api/groups`
pub async fn create_group(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<CreateGroup>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let group = state.control().auth().create_group(
        &body.name,
        &body.description,
        &body.permissions,
        &body.zone_permissions,
    )?;
    Ok(Json(json!(group)))
}

#[derive(Debug, Deserialize)]
pub struct PatchGroup {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    permissions: Option<PermissionMap>,
    #[serde(default)]
    zone_permissions: Option<ZonePermissionMap>,
    #[serde(default)]
    members: Option<Vec<String>>,
}

/// `PATCH /api/groups/{name}` - rename, describe, re-permission or re-member
/// a custom group. Each field is optional; only the given ones change.
pub async fn patch_group(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    ApiJson(body): ApiJson<PatchGroup>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::MODIFY)?;
    let auth = state.control().auth();
    let mut current = name;
    if let Some(new_name) = body.name.as_deref()
        && !new_name.trim().eq_ignore_ascii_case(&current)
    {
        auth.rename_group(&current, new_name)?;
        current = new_name.trim().to_owned();
    }
    if let Some(description) = body.description.as_deref() {
        auth.set_group_description(&current, description)?;
    }
    if let (Some(permissions), Some(zone_permissions)) =
        (body.permissions.as_ref(), body.zone_permissions.as_ref())
    {
        auth.set_group_permissions(&current, permissions, zone_permissions)?;
    } else if let Some(permissions) = body.permissions.as_ref() {
        let zones = auth
            .group_view(&current)
            .map(|group| group.zone_permissions)
            .unwrap_or_default();
        auth.set_group_permissions(&current, permissions, &zones)?;
    } else if let Some(zone_permissions) = body.zone_permissions.as_ref() {
        let sections = auth
            .group_view(&current)
            .map(|group| group.permissions)
            .unwrap_or_default();
        auth.set_group_permissions(&current, &sections, zone_permissions)?;
    }
    if let Some(members) = body.members.as_deref() {
        auth.set_group_members(&current, members)?;
    }
    let group = auth
        .group_view(&current)
        .ok_or_else(|| ApiError::not_found(format!("group {current:?} not found")))?;
    Ok(Json(json!(group)))
}

/// `DELETE /api/groups/{name}`
pub async fn delete_group(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::Administration, Permissions::DELETE)?;
    state.control().auth().delete_group(&name)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// `GET /api/blocklist`
pub async fn blocklist(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<BlocklistStats>, ApiError> {
    require(&principal, Section::Blocked, Permissions::VIEW)?;
    Ok(Json(state.control().blocklist().stats()))
}

/// `POST /api/blocklist/reload`
pub async fn reload_blocklist(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<BlocklistStats>, ApiError> {
    require(&principal, Section::Blocked, Permissions::MODIFY)?;
    Ok(Json(state.control().reload_blocklist().await?))
}

#[derive(Debug, Deserialize)]
pub struct ResolveParams {
    name: Option<String>,
    #[serde(rename = "type")]
    record_type: Option<String>,
    /// Recursion desired (default true, like the console's DNS Client).
    rd: Option<bool>,
    /// Set the EDNS DNSSEC OK (DO) bit so signed records are returned.
    #[serde(rename = "do")]
    dnssec_ok: Option<bool>,
    /// Set the Checking Disabled (CD) bit to skip validation.
    cd: Option<bool>,
    /// EDNS Client Subnet, `ip` or `ip/prefix` (IPv4 or IPv6).
    ecs: Option<String>,
}

/// Parse an EDNS Client Subnet from `ip` or `ip/prefix`. A bare address uses
/// the configured-family default prefix (/24 for IPv4, /56 for IPv6).
fn parse_ecs(raw: &str) -> Result<ClientSubnet, ApiError> {
    let raw = raw.trim();
    let (addr_raw, prefix_raw) = match raw.split_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (raw, None),
    };
    let address: std::net::IpAddr = addr_raw
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid ECS address {addr_raw:?}")))?;
    let max_prefix: u8 = if address.is_ipv4() { 32 } else { 128 };
    let default_prefix: u8 = if address.is_ipv4() { 24 } else { 56 };
    let prefix: u8 = match prefix_raw {
        Some(value) => value
            .parse()
            .ok()
            .filter(|prefix: &u8| (1..=max_prefix).contains(prefix))
            .ok_or_else(|| ApiError::bad_request(format!("invalid ECS prefix {value:?}")))?,
        None => default_prefix,
    };
    Ok(ClientSubnet::new(address, prefix, 0))
}

/// `GET /api/dnsClient/resolve?name=example.com&type=A`
///
/// Optional query parameters: `rd` (default true), `do` (DNSSEC OK),
/// `cd` (checking disabled) and `ecs` (`ip` or `ip/prefix`).
pub async fn resolve(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ClientIp(ip): ClientIp,
    Query(params): Query<ResolveParams>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DnsClient, Permissions::VIEW)?;
    let name = parse_name(params.name.as_deref().unwrap_or_default())?;
    let record_type = match params.record_type.as_deref().map(str::trim) {
        None | Some("") => RecordType::A,
        Some(value) => RecordType::from_str(value).map_err(|error| {
            ApiError::bad_request(format!("invalid record type {value:?}: {error}"))
        })?,
    };
    let ecs = match params
        .ecs
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(parse_ecs(raw)?),
        None => None,
    };
    let dnssec_ok = params.dnssec_ok.unwrap_or(false);

    let mut message = Message::query();
    message.metadata.recursion_desired = params.rd.unwrap_or(true);
    message.metadata.checking_disabled = params.cd.unwrap_or(false);
    message.add_query(DnsQuery::query(name, record_type));
    if dnssec_ok || ecs.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(dnssec_ok);
        if let Some(subnet) = ecs {
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
        }
        message.set_edns(edns);
    }

    let view =
        RequestView::new(&message).map_err(|error| ApiError::bad_request(error.to_string()))?;
    let response = state.control().resolve(&view, ip).await;

    Ok(Json(json!({
        "rcode": rcode_label(response.metadata.response_code),
        "authoritative": response.metadata.authoritative,
        "authenticatedData": response.metadata.authentic_data,
        "recursionAvailable": response.metadata.recursion_available,
        "answers": record_strings(&response.answers),
        "authorities": record_strings(&response.authorities),
        "additionals": record_strings(&response.additionals),
    })))
}

fn record_strings(records: &[Record]) -> Vec<String> {
    records.iter().map(ToString::to_string).collect()
}
