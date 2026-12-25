//! Technitium-compatible HTTP API routes.
//!
//! Upstream Technitium exposes `GET`/`POST` endpoints that take parameters from
//! the query string or an `application/x-www-form-urlencoded` body, authenticate
//! with either `Authorization: Bearer` or a `token` parameter, and always reply
//! HTTP 200 with a JSON envelope:
//!
//! - success: `{"response": {...}, "server": "...", "status": "ok"}`
//!   (session endpoints are flat and omit `response`),
//! - failure: `{"server": "...", "status": "error", "errorMessage": "..."}`
//!   (`"invalid-token"` for a missing/expired token, `"2fa-required"` on login).
//!
//! This module maps a first subset of those routes onto the existing
//! [`tdns_core::control::ServerControl`] operations. Routes that clash with the
//! native API (`/api/status`, `/api/cache/flush`) are handled with dual
//! behaviour; see `docs/API.md` for the exact compatibility matrix.

use std::{
    collections::HashMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::UNIX_EPOCH,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use tdns_core::{
    apps::{
        loader,
        record::{APP_RECORD_TYPE, AppRecordData, is_app_type},
    },
    auth::{Permissions, Principal, Section, UserType, UserView},
    control::ServerControl,
    zone::{FwdProtocol, FwdTarget, Zone, ZoneCreateOptions, ZoneInfo, ZoneKind},
};
use tdns_proto::{
    dns::{Name, RData, Record, RecordType},
    name::NameExt,
    record as rr,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{self, client_ip},
};

/// Largest form body accepted by the compatibility layer.
const MAX_FORM_BODY: usize = 8 * 1024 * 1024;

/// Build the Technitium-compatible route surface.
pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/user/login", get(login).post(login))
        .route("/api/user/logout", get(logout).post(logout))
        .route("/api/user/session/get", get(session_get).post(session_get))
        .route(
            "/api/dashboard/metrics/json",
            get(dashboard_metrics_json).post(dashboard_metrics_json),
        )
        .route(
            "/api/dashboard/metrics/text",
            get(dashboard_metrics_text).post(dashboard_metrics_text),
        )
        .route("/api/zones/list", get(zones_list).post(zones_list))
        .route("/api/zones/create", get(zones_create).post(zones_create))
        .route("/api/zones/delete", get(zones_delete).post(zones_delete))
        .route("/api/zones/enable", get(zones_enable).post(zones_enable))
        .route("/api/zones/disable", get(zones_disable).post(zones_disable))
        .route("/api/zones/resync", get(zones_resync).post(zones_resync))
        .route("/api/zones/export", get(zones_export).post(zones_export))
        .route("/api/zones/records/get", get(records_get).post(records_get))
        .route("/api/zones/records/add", get(records_add).post(records_add))
        .route(
            "/api/zones/records/delete",
            get(records_delete).post(records_delete),
        )
        .route("/api/apps/list", get(apps_list).post(apps_list))
        .route(
            "/api/apps/config/get",
            get(apps_config_get).post(apps_config_get),
        )
        .route(
            "/api/apps/config/set",
            get(apps_config_set).post(apps_config_set),
        )
        .route(
            "/api/apps/uninstall",
            get(apps_uninstall).post(apps_uninstall),
        )
        // `/api/cache/flush` keeps working for the native API (Bearer, JSON
        // response) while accepting the upstream GET/POST + token parameter.
        .route("/api/cache/flush", get(cache_flush).post(cache_flush))
}

/// Whether the compatibility layer owns this request for the cluster
/// secondary read-only guard. Compatibility routes enforce that guard
/// themselves (after token authentication) so rejection uses the Technitium
/// error envelope instead of the native HTTP 409 response.
pub(crate) fn handles_read_only(request: &axum::extract::Request) -> bool {
    let path = request.uri().path();
    if matches!(
        path,
        "/api/user/login"
            | "/api/user/logout"
            | "/api/user/session/get"
            | "/api/dashboard/metrics/json"
            | "/api/dashboard/metrics/text"
            | "/api/zones/list"
            | "/api/zones/create"
            | "/api/zones/delete"
            | "/api/zones/enable"
            | "/api/zones/disable"
            | "/api/zones/resync"
            | "/api/zones/export"
            | "/api/zones/records/get"
            | "/api/zones/records/add"
            | "/api/zones/records/delete"
            | "/api/apps/list"
            | "/api/apps/config/get"
            | "/api/apps/config/set"
            | "/api/apps/uninstall"
    ) {
        return true;
    }
    if path != "/api/cache/flush" {
        return false;
    }
    // `/api/cache/flush` is shared with the native API. Only the compat
    // variants (GET, form POST and `token` parameter) are handled here.
    if request.method() == Method::GET {
        return true;
    }
    let is_form = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or("").trim())
        .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    let has_token_query = request.uri().query().is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "token")
    });
    is_form || has_token_query
}

// ---------------------------------------------------------------------------
// Request parsing and envelopes
// ---------------------------------------------------------------------------

struct Incoming {
    method: Method,
    headers: HeaderMap,
    client: IpAddr,
    params: HashMap<String, String>,
    is_form: bool,
}

impl Incoming {
    fn get(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    fn has(&self, key: &str) -> bool {
        self.params.contains_key(key)
    }

    fn token(&self) -> Option<&str> {
        bearer_token(&self.headers).or_else(|| {
            self.get("token")
                .map(str::trim)
                .filter(|token| !token.is_empty())
        })
    }

    fn compat_mode(&self) -> bool {
        self.method == Method::GET || self.is_form || self.has("token")
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

async fn parse_incoming(state: &ApiState, request: Request) -> Result<Incoming, Response> {
    let (parts, body) = request.into_parts();
    let mut params = HashMap::new();
    if let Some(query) = parts.uri.query() {
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            params.insert(key.into_owned(), value.into_owned());
        }
    }
    let is_form = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or("").trim())
        .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    if parts.method != Method::GET && is_form {
        let bytes = axum::body::to_bytes(body, MAX_FORM_BODY)
            .await
            .map_err(|_| {
                compat_error_with_status(
                    state,
                    "error",
                    "request body too large",
                    StatusCode::PAYLOAD_TOO_LARGE,
                )
            })?;
        for (key, value) in form_urlencoded::parse(&bytes) {
            params.insert(key.into_owned(), value.into_owned());
        }
    }
    let client = client_ip(&parts, state.control().config());
    Ok(Incoming {
        method: parts.method,
        headers: parts.headers,
        client,
        params,
        is_form,
    })
}

#[derive(Debug)]
struct CompatError {
    status: &'static str,
    message: String,
}

impl CompatError {
    fn error(message: impl Into<String>) -> Self {
        Self {
            status: "error",
            message: message.into(),
        }
    }

    fn invalid_token() -> Self {
        Self {
            status: "invalid-token",
            message: "Invalid token or session expired.".to_owned(),
        }
    }

    fn denied() -> Self {
        Self::error("Access was denied.")
    }
}

impl From<tdns_core::error::Error> for CompatError {
    fn from(error: tdns_core::error::Error) -> Self {
        Self::error(error.to_string())
    }
}

fn server_name(state: &ApiState) -> String {
    state.control().config().server.domain.clone()
}

fn compat_error_with_status(
    state: &ApiState,
    status: &str,
    message: &str,
    code: StatusCode,
) -> Response {
    (
        code,
        Json(json!({
            "server": server_name(state),
            "status": status,
            "errorMessage": message,
        })),
    )
        .into_response()
}

fn compat_error_response(state: &ApiState, error: CompatError) -> Response {
    compat_error_with_status(state, error.status, &error.message, StatusCode::OK)
}

fn flat_ok(state: &ApiState, mut body: Map<String, Value>) -> Response {
    body.insert("server".into(), Value::String(server_name(state)));
    body.insert("status".into(), Value::String("ok".into()));
    (StatusCode::OK, Json(Value::Object(body))).into_response()
}

fn wrapped_ok(state: &ApiState, response: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "response": response,
            "server": server_name(state),
            "status": "ok",
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Parameters, names, auth and formatting helpers
// ---------------------------------------------------------------------------

fn required<'a>(incoming: &'a Incoming, key: &str) -> Result<&'a str, CompatError> {
    incoming
        .get(key)
        .ok_or_else(|| CompatError::error(format!("Parameter '{key}' missing.")))
}

fn alt<'a>(incoming: &'a Incoming, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| incoming.get(key))
}

fn required_alt<'a>(
    incoming: &'a Incoming,
    keys: &[&str],
    label: &str,
) -> Result<&'a str, CompatError> {
    alt(incoming, keys).ok_or_else(|| CompatError::error(format!("Parameter '{label}' missing.")))
}

fn opt_bool(incoming: &Incoming, key: &str, default: bool) -> Result<bool, CompatError> {
    match incoming.get(key) {
        None => Ok(default),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(value) => Err(CompatError::error(format!(
            "Invalid boolean value for '{key}': {value}"
        ))),
    }
}

fn required_u16(incoming: &Incoming, key: &str) -> Result<u16, CompatError> {
    let value = required(incoming, key)?.trim();
    value
        .parse::<u16>()
        .map_err(|_| CompatError::error(format!("Invalid value for '{key}': {value}")))
}

fn parse_dns_name(value: &str) -> Result<Name, CompatError> {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(CompatError::error(format!(
            "Invalid domain name: {value:?}"
        )));
    }
    let fqdn = format!("{trimmed}.");
    Name::from_ascii(&fqdn)
        .map_err(|error| CompatError::error(format!("Invalid domain name {value:?}: {error}")))
}

/// Upstream JSON domain names carry no trailing dot; the root name is `""`.
fn name_text(name: &Name) -> String {
    let text = name.to_string();
    if text == "." {
        String::new()
    } else {
        text.trim_end_matches('.').to_owned()
    }
}

/// Parse a TTL with optional compound `w`/`d`/`h`/`m`/`s` suffixes.
fn parse_ttl_value(value: &str) -> Result<u32, CompatError> {
    let text = value.trim();
    if text.is_empty() {
        return Err(CompatError::error("Invalid TTL value."));
    }
    let invalid = || CompatError::error(format!("Invalid TTL value: {value:?}"));
    let mut total: u64 = 0;
    let mut number: Option<u64> = None;
    for ch in text.chars() {
        if let Some(digit) = ch.to_digit(10) {
            let next = number
                .unwrap_or(0)
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(digit)))
                .ok_or_else(invalid)?;
            number = Some(next);
        } else {
            let unit: u64 = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return Err(invalid()),
            };
            let count = number.take().ok_or_else(invalid)?;
            total = total
                .checked_add(count.checked_mul(unit).ok_or_else(invalid)?)
                .ok_or_else(invalid)?;
        }
    }
    if let Some(count) = number {
        total = total.checked_add(count).ok_or_else(invalid)?;
    }
    u32::try_from(total).map_err(|_| CompatError::error("TTL value is too large."))
}

fn parse_record_type(value: &str) -> Result<RecordType, CompatError> {
    let upper = value.trim().to_ascii_uppercase();
    if upper == "APP" {
        return Ok(APP_RECORD_TYPE);
    }
    RecordType::from_str(&upper)
        .map_err(|_| CompatError::error(format!("Invalid record type: {value:?}")))
}

fn record_type_mnemonic(record_type: RecordType) -> String {
    if is_app_type(record_type) {
        "APP".to_owned()
    } else {
        record_type.to_string()
    }
}

fn ttl_string(ttl: u32) -> String {
    if ttl == 0 {
        return "0s".to_owned();
    }
    let mut rest = ttl;
    let mut out = String::new();
    for (unit, suffix) in [
        (604_800u32, "w"),
        (86_400, "d"),
        (3600, "h"),
        (60, "m"),
        (1, "s"),
    ] {
        if rest >= unit {
            let count = rest / unit;
            rest %= unit;
            let _ = write!(out, "{count}{suffix}");
        }
    }
    out
}

/// Convert Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (civil date from days).
fn iso_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let seconds = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

fn file_modified_iso(path: &std::path::Path) -> Option<String> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let seconds = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(iso_utc(seconds))
}

fn authenticate(state: &ApiState, incoming: &Incoming) -> Result<Principal, CompatError> {
    let token = incoming.token().ok_or_else(CompatError::invalid_token)?;
    state
        .control()
        .auth()
        .authenticate(token)
        .ok_or_else(CompatError::invalid_token)
}

/// Reject mutations on a read-only cluster secondary with the compat envelope.
fn ensure_writable(state: &ApiState) -> Result<(), CompatError> {
    if request::is_read_only_secondary(state.control()) {
        return Err(CompatError::error(
            "this node is a read-only cluster secondary",
        ));
    }
    Ok(())
}

fn require_global(
    principal: &Principal,
    section: Section,
    flag: Permissions,
) -> Result<(), CompatError> {
    if principal.can(section, flag, None) {
        Ok(())
    } else {
        Err(CompatError::denied())
    }
}

fn require_zone(principal: &Principal, zone: &str, flag: Permissions) -> Result<(), CompatError> {
    if principal.can(Section::Zones, flag, Some(zone)) {
        Ok(())
    } else {
        Err(CompatError::denied())
    }
}

fn upstream_section_name(section: Section) -> &'static str {
    match section {
        Section::Dashboard => "Dashboard",
        Section::Zones => "Zones",
        Section::Cache => "Cache",
        Section::Allowed => "Allowed",
        Section::Blocked => "Blocked",
        Section::Apps => "Apps",
        Section::DnsClient => "DnsClient",
        Section::Settings => "Settings",
        Section::DhcpServer => "DhcpServer",
        Section::Administration => "Administration",
        Section::Logs => "Logs",
    }
}

// ---------------------------------------------------------------------------
// Session endpoints
// ---------------------------------------------------------------------------

fn session_info(state: &ApiState, principal: &Principal) -> Value {
    let control = state.control();
    let config = control.config();
    let mut permissions = Map::new();
    for section in Section::ALL {
        permissions.insert(
            upstream_section_name(section).to_owned(),
            json!({
                "canView": principal.can(section, Permissions::VIEW, None),
                "canModify": principal.can(section, Permissions::MODIFY, None),
                "canDelete": principal.can(section, Permissions::DELETE, None),
            }),
        );
    }
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptimestamp": iso_utc(control.unix_started_at()),
        "dnsServerDomain": config.server.domain,
        "defaultRecordTtl": config.zones.default_ttl,
        "defaultNsRecordTtl": config.zones.default_ttl,
        "defaultSoaRecordTtl": config.zones.default_ttl,
        "useSoaSerialDateScheme": false,
        "dnssecValidation": config.recursion.dnssec_validation,
        "clusterInitialized": config.cluster.enabled,
        "permissions": Value::Object(permissions),
    })
}

fn session_details(
    state: &ApiState,
    view: &UserView,
    principal: &Principal,
    token: &str,
    include_info: bool,
) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert(
        "displayName".into(),
        json!(
            view.display_name
                .clone()
                .unwrap_or_else(|| view.username.clone())
        ),
    );
    body.insert("username".into(), json!(view.username));
    body.insert(
        "type".into(),
        json!(match view.user_type {
            UserType::Local => "Local",
            UserType::Ldap => "RemoteLDAP",
            UserType::Sso => "RemoteSSO",
        }),
    );
    body.insert("isSsoUser".into(), json!(view.user_type == UserType::Sso));
    if view.user_type != UserType::Sso {
        body.insert("totpEnabled".into(), json!(view.totp_enabled));
    }
    body.insert("token".into(), json!(token));
    if include_info {
        body.insert("info".into(), session_info(state, principal));
    }
    body
}

async fn login(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let _permit = match state.login_limit().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return compat_error_response(&state, CompatError::error("login limiter closed")),
    };
    let password = match required(&incoming, "pass") {
        Ok(password) => password.to_owned(),
        Err(error) => return compat_error_response(&state, error),
    };
    let include_info = match opt_bool(&incoming, "includeInfo", false) {
        Ok(value) => value,
        Err(error) => return compat_error_response(&state, error),
    };
    let requested_user = incoming.get("user");
    let totp = incoming.get("totp").filter(|value| !value.is_empty());
    let token = match state
        .control()
        .auth()
        .login(requested_user, &password, totp, incoming.client)
        .await
    {
        Ok(token) => token,
        Err(tdns_core::error::Error::TotpRequired) => {
            return compat_error_response(
                &state,
                CompatError {
                    status: "2fa-required",
                    message: "Two-factor authentication is required.".to_owned(),
                },
            );
        }
        Err(error) => return compat_error_response(&state, CompatError::error(error.to_string())),
    };
    let auth = state.control().auth();
    let username = auth
        .validate_session(&token)
        .map(|session| session.username)
        .or_else(|| requested_user.map(|user| user.trim().to_ascii_lowercase()))
        .unwrap_or_else(|| "admin".to_owned());
    let Some(view) = auth.user_view(&username) else {
        return compat_error_response(&state, CompatError::error("User account was not found."));
    };
    let Some(principal) = auth.authenticate(&token) else {
        return compat_error_response(&state, CompatError::invalid_token());
    };
    let body = session_details(&state, &view, &principal, &token, include_info);
    flat_ok(&state, body)
}

async fn logout(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    if let Some(token) = incoming.token() {
        state.control().auth().logout(token);
    }
    flat_ok(&state, Map::new())
}

async fn session_get(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match session_get_inner(&state, &incoming) {
        Ok(body) => flat_ok(&state, body),
        Err(error) => compat_error_response(&state, error),
    }
}

fn session_get_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Map<String, Value>, CompatError> {
    let token = incoming.token().ok_or_else(CompatError::invalid_token)?;
    let auth = state.control().auth();
    if let Some(session) = auth.validate_session(token) {
        let view = auth
            .user_view(&session.username)
            .ok_or_else(CompatError::invalid_token)?;
        let principal = auth
            .authenticate(token)
            .ok_or_else(CompatError::invalid_token)?;
        return Ok(session_details(state, &view, &principal, token, true));
    }
    if let Some(principal) = auth.authenticate(token)
        && principal.via_api_token()
    {
        let mut body = Map::new();
        body.insert("username".into(), json!("api-token"));
        body.insert("tokenName".into(), json!("api-token"));
        body.insert("token".into(), json!(token));
        body.insert("info".into(), session_info(state, &principal));
        return Ok(body);
    }
    Err(CompatError::invalid_token())
}

// ---------------------------------------------------------------------------
// Dashboard metrics
// ---------------------------------------------------------------------------

struct Metrics {
    uptime_seconds: u64,
    start_time_ms: u64,
    uptimestamp: String,
    total_queries: u64,
    total_no_error: u64,
    total_server_failure: u64,
    total_nx_domain: u64,
    total_refused: u64,
    total_authoritative: u64,
    total_recursive: u64,
    total_cached: u64,
    total_blocked: u64,
    total_dropped: u64,
    total_clients: u64,
}

fn collect_metrics(state: &ApiState) -> Metrics {
    let control = state.control();
    let snapshot = control.stats().snapshot(control.cache().stats());
    let rcode = |label: &str| -> u64 {
        snapshot
            .by_rcode
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(label))
            .map(|(_, count)| *count)
            .sum()
    };
    let source = |label: &str| -> u64 {
        snapshot
            .by_source
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(label))
            .map(|(_, count)| *count)
            .sum()
    };
    let start = control.unix_started_at();
    Metrics {
        uptime_seconds: control.uptime_secs(),
        start_time_ms: start.saturating_mul(1000),
        uptimestamp: iso_utc(start),
        total_queries: snapshot.total_queries,
        total_no_error: rcode("NOERROR"),
        total_server_failure: rcode("SERVFAIL"),
        total_nx_domain: rcode("NXDOMAIN"),
        total_refused: rcode("REFUSED"),
        total_authoritative: source("authoritative"),
        total_recursive: source("forwarder") + source("recursor"),
        total_cached: source("cache"),
        total_blocked: source("blocked"),
        total_dropped: snapshot.qpm_limited,
        total_clients: 0,
    }
}

fn metrics_json_value(metrics: &Metrics) -> Value {
    json!({
        "uptimestamp": metrics.uptimestamp,
        "uptimeSeconds": metrics.uptime_seconds,
        "lifetimeCounters": {
            "totalQueries": metrics.total_queries,
            "totalNoError": metrics.total_no_error,
            "totalServerFailure": metrics.total_server_failure,
            "totalNxDomain": metrics.total_nx_domain,
            "totalRefused": metrics.total_refused,
            "totalAuthoritative": metrics.total_authoritative,
            "totalRecursive": metrics.total_recursive,
            "totalCached": metrics.total_cached,
            "totalBlocked": metrics.total_blocked,
            "totalDropped": metrics.total_dropped,
            "totalClients": metrics.total_clients,
        }
    })
}

fn metrics_text_body(metrics: &Metrics) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "# HELP uptime_seconds Uptime of the DNS Server in seconds"
    );
    let _ = writeln!(out, "# TYPE uptime_seconds gauge");
    let _ = writeln!(out, "uptime_seconds {}", metrics.uptime_seconds);
    let _ = writeln!(
        out,
        "# HELP start_time Start time of the DNS Server since epoch (milliseconds)"
    );
    let _ = writeln!(out, "# TYPE start_time gauge");
    let _ = writeln!(out, "start_time {}", metrics.start_time_ms);
    let counters = [
        ("queries_total", metrics.total_queries),
        ("no_error_total", metrics.total_no_error),
        ("server_failure_total", metrics.total_server_failure),
        ("nx_domain_total", metrics.total_nx_domain),
        ("refused_total", metrics.total_refused),
        ("authoritative_total", metrics.total_authoritative),
        ("recursive_total", metrics.total_recursive),
        ("cached_total", metrics.total_cached),
        ("blocked_total", metrics.total_blocked),
        ("dropped_total", metrics.total_dropped),
        ("clients_total", metrics.total_clients),
    ];
    for (name, value) in counters {
        let _ = writeln!(out, "# TYPE {name} counter");
        let _ = writeln!(out, "{name} {value}");
    }
    out
}

async fn dashboard_metrics_json(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        require_global(&principal, Section::Dashboard, Permissions::VIEW)?;
        Ok(metrics_json_value(&collect_metrics(&state)))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn dashboard_metrics_text(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<String, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        require_global(&principal, Section::Dashboard, Permissions::VIEW)?;
        Ok(metrics_text_body(&collect_metrics(&state)))
    })();
    match result {
        Ok(text) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
            text,
        )
            .into_response(),
        Err(error) => compat_error_response(&state, error),
    }
}

// ---------------------------------------------------------------------------
// Zone and record JSON helpers
// ---------------------------------------------------------------------------

fn zone_type_name(kind: &ZoneKind) -> &'static str {
    match kind {
        ZoneKind::Primary => "Primary",
        ZoneKind::Secondary { .. } => "Secondary",
        ZoneKind::Stub { .. } => "Stub",
        ZoneKind::Forwarder { .. } => "Forwarder",
    }
}

fn zone_json(control: &ServerControl, info: &ZoneInfo) -> Value {
    let zone = control.zones().find_zone(&info.name);
    let disabled = zone.as_ref().is_some_and(|zone| zone.meta().disabled);
    let dnssec_status = match info.dnssec_status.as_str() {
        "unsigned" => "Unsigned",
        value if value.starts_with("signed-nsec3") => "SignedWithNSEC3",
        value if value.starts_with("signed-nsec") => "SignedWithNSEC",
        _ => "Unsigned",
    };
    let mut object = Map::new();
    object.insert("name".into(), json!(name_text(&info.name)));
    object.insert("type".into(), json!(zone_type_name(&info.kind)));
    object.insert(
        "lastModified".into(),
        json!(file_modified_iso(&info.file).unwrap_or_else(|| iso_utc(0))),
    );
    object.insert("disabled".into(), json!(disabled));
    object.insert("soaSerial".into(), json!(info.serial));
    match &info.kind {
        ZoneKind::Primary | ZoneKind::Secondary { .. } => {
            object.insert("dnssecStatus".into(), json!(dnssec_status));
            object.insert(
                "hasDnssecPrivateKeys".into(),
                json!(zone.as_ref().is_some_and(|zone| zone.is_signed())),
            );
        }
        ZoneKind::Stub { .. } | ZoneKind::Forwarder { .. } => {}
    }
    if matches!(&info.kind, ZoneKind::Secondary { .. }) {
        object.insert("validationFailed".into(), json!(false));
        object.insert(
            "isExpired".into(),
            json!(
                zone.as_ref()
                    .map(|zone| !zone.secondary_active())
                    .unwrap_or(true)
            ),
        );
        object.insert("syncFailed".into(), json!(false));
    }
    Value::Object(object)
}

fn record_json(record: &Record) -> Value {
    let record_type = record.record_type();
    let rdata = match &record.data {
        RData::A(address) => json!({"ipAddress": address.0.to_string()}),
        RData::AAAA(address) => json!({"ipAddress": address.0.to_string()}),
        RData::NS(target) => json!({"nameServer": name_text(&target.0)}),
        RData::CNAME(target) => json!({"cname": name_text(&target.0)}),
        RData::PTR(target) => json!({"ptrName": name_text(&target.0)}),
        RData::MX(mx) => json!({
            "preference": mx.preference,
            "exchange": name_text(&mx.exchange),
        }),
        RData::SRV(srv) => json!({
            "priority": srv.priority,
            "weight": srv.weight,
            "port": srv.port,
            "target": name_text(&srv.target),
        }),
        RData::TXT(txt) => {
            let chunks: Vec<&[u8]> = txt.txt_data.iter().map(|chunk| chunk.as_ref()).collect();
            let text: String = chunks
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk))
                .collect();
            let split_text = chunks.len() > 1
                && chunks
                    .iter()
                    .take(chunks.len() - 1)
                    .any(|chunk| chunk.len() != 255);
            let character_strings: Vec<String> = chunks
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect();
            let strings_base64: Vec<String> = chunks
                .iter()
                .map(|chunk| base64::engine::general_purpose::STANDARD.encode(chunk))
                .collect();
            json!({
                "text": text,
                "splitText": split_text,
                "characterStrings": character_strings,
                "characterStringsBase64": strings_base64,
            })
        }
        RData::SOA(soa) => {
            let refresh = soa.refresh.max(0) as u32;
            let retry = soa.retry.max(0) as u32;
            let expire = soa.expire.max(0) as u32;
            json!({
                "primaryNameServer": name_text(&soa.mname),
                "responsiblePerson": name_text(&soa.rname),
                "serial": soa.serial,
                "refresh": refresh,
                "retry": retry,
                "expire": expire,
                "minimum": soa.minimum,
                "refreshString": ttl_string(refresh),
                "retryString": ttl_string(retry),
                "expireString": ttl_string(expire),
                "minimumString": ttl_string(soa.minimum),
                "useSerialDateScheme": false,
            })
        }
        _ if is_app_type(record_type) => match AppRecordData::from_record(record) {
            Some(app) => json!({
                "appName": app.app_name(),
                "classPath": app.class_path(),
                "data": app.data(),
            }),
            None => json!({
                "dataType": record_type_mnemonic(record_type),
                "data": record.data.to_string(),
            }),
        },
        _ => json!({"data": record.data.to_string()}),
    };
    json!({
        "name": name_text(&record.name),
        "type": record_type_mnemonic(record_type),
        "ttl": record.ttl,
        "ttlString": ttl_string(record.ttl),
        "disabled": false,
        "rData": rdata,
    })
}

fn sort_records(records: &mut [Record]) {
    records.sort_by(|left, right| {
        name_text(&left.name)
            .cmp(&name_text(&right.name))
            .then_with(|| {
                record_type_mnemonic(left.record_type())
                    .cmp(&record_type_mnemonic(right.record_type()))
            })
            .then_with(|| left.data.to_string().cmp(&right.data.to_string()))
    });
}

fn resolve_zone(
    control: &ServerControl,
    incoming: &Incoming,
    domain: &Name,
) -> Result<(Name, Arc<Zone>), CompatError> {
    let lookup = match incoming
        .get("zone")
        .map(str::trim)
        .filter(|zone| !zone.is_empty())
    {
        Some(zone) => parse_dns_name(zone)?,
        None => domain.canonical(),
    };
    let (zone, _kind) = control.zones().find_kind_zone(&lookup).ok_or_else(|| {
        CompatError::error(format!("No such zone was found for: {}", name_text(domain)))
    })?;
    let name = zone.info().name;
    Ok((name, zone))
}

// ---------------------------------------------------------------------------
// Zones
// ---------------------------------------------------------------------------

fn filter_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim().to_lowercase();
    let name = name.to_lowercase();
    if pattern.contains('*') {
        glob_match(&pattern, &name)
    } else {
        substring_match(&pattern, &name)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(star_position) = star {
            pi = star_position + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn substring_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    if pattern.is_empty() {
        return true;
    }
    if pattern.len() > text.len() {
        return false;
    }
    (0..=text.len() - pattern.len()).any(|start| {
        pattern
            .iter()
            .enumerate()
            .all(|(offset, ch)| *ch == '?' || *ch == text[start + offset])
    })
}

fn parse_filter_type(value: &str) -> Result<&'static str, CompatError> {
    if value.is_empty() || value.eq_ignore_ascii_case("Unknown") {
        return Err(CompatError::error("Invalid filter type."));
    }
    match value.to_ascii_lowercase().as_str() {
        "primary" => Ok("Primary"),
        "secondary" => Ok("Secondary"),
        "stub" => Ok("Stub"),
        "forwarder" => Ok("Forwarder"),
        _ => Err(CompatError::error(format!(
            "Invalid zone filter type: {value}"
        ))),
    }
}

async fn zones_list(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match zones_list_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn zones_list_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Zones, Permissions::VIEW)?;
    let filter_type = match incoming
        .get("filterType")
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("Unknown"))
    {
        Some(value) => Some(parse_filter_type(value)?),
        None => None,
    };
    let filter_name = incoming.get("filterName");
    if let Some(name) = filter_name
        && name.chars().count() > 255
    {
        return Err(CompatError::error(
            "Parameter 'filterName' length cannot exceed 255 characters.",
        ));
    }
    let control = state.control();
    let mut zones: Vec<ZoneInfo> = control
        .zones()
        .list()
        .into_iter()
        .filter(|info| {
            let text = name_text(&info.name);
            principal.can(Section::Zones, Permissions::VIEW, Some(&text))
                && filter_type.is_none_or(|wanted| zone_type_name(&info.kind) == wanted)
                && filter_name.is_none_or(|pattern| filter_matches(pattern, &text))
        })
        .collect();
    let mut response = Map::new();
    if let Some(page_raw) = incoming.get("pageNumber") {
        let mut page_number: i64 = page_raw
            .trim()
            .parse()
            .map_err(|_| CompatError::error("Invalid page number."))?;
        let zones_per_page: i64 = match incoming.get("zonesPerPage") {
            Some(value) => value
                .trim()
                .parse()
                .map_err(|_| CompatError::error("Invalid zones per page."))?,
            None => 10,
        };
        if zones_per_page <= 0 {
            return Err(CompatError::error(
                "zonesPerPage must be greater than zero.",
            ));
        }
        let zones_per_page = zones_per_page.min(10_000) as usize;
        let total_zones = zones.len();
        let (total_pages, page_zones) = if total_zones > 0 {
            let total_pages = total_zones.div_ceil(zones_per_page);
            if page_number == 0 {
                page_number = 1;
            }
            if page_number < 0 || page_number as usize > total_pages {
                return Err(CompatError::error("Invalid page number."));
            }
            let start = (page_number as usize - 1)
                .saturating_mul(zones_per_page)
                .min(total_zones);
            let end = start.saturating_add(zones_per_page).min(total_zones);
            (total_pages, zones[start..end].to_vec())
        } else {
            page_number = 0;
            (0, Vec::new())
        };
        response.insert("pageNumber".into(), json!(page_number));
        response.insert("totalPages".into(), json!(total_pages));
        response.insert("totalZones".into(), json!(total_zones));
        zones = page_zones;
    }
    response.insert(
        "zones".into(),
        Value::Array(zones.iter().map(|info| zone_json(control, info)).collect()),
    );
    Ok(Value::Object(response))
}

fn parse_zone_input(value: &str) -> Result<Name, CompatError> {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.contains('/') {
        return Err(CompatError::error(
            "IP subnet notation for reverse zones is not supported; specify the zone name.",
        ));
    }
    if let Ok(address) = trimmed.parse::<Ipv4Addr>() {
        let octets = address.octets();
        return parse_dns_name(&format!(
            "{}.{}.{}.{}.in-addr.arpa",
            octets[3], octets[2], octets[1], octets[0]
        ));
    }
    if let Ok(address) = trimmed.parse::<Ipv6Addr>() {
        let mut labels = Vec::with_capacity(32);
        for octet in address.octets() {
            labels.push(format!("{:x}", octet >> 4));
            labels.push(format!("{:x}", octet & 0x0f));
        }
        labels.reverse();
        return parse_dns_name(&format!("{}.ip6.arpa", labels.join(".")));
    }
    parse_dns_name(value)
}

fn parse_host_sockets(
    value: &str,
    default_port: u16,
    label: &str,
) -> Result<Vec<SocketAddr>, CompatError> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let address = if let Ok(socket) = part.parse::<SocketAddr>() {
            socket
        } else if let Ok(ip) = part.parse::<IpAddr>() {
            SocketAddr::new(ip, default_port)
        } else {
            return Err(CompatError::error(format!(
                "Invalid {label} address {part:?}: expected an IP address or ip:port."
            )));
        };
        if address.port() == 0 {
            return Err(CompatError::error(format!(
                "Invalid {label} address {part:?}: port must not be zero."
            )));
        }
        if !out.contains(&address) {
            out.push(address);
        }
    }
    if out.is_empty() {
        return Err(CompatError::error(format!(
            "Parameter '{label}' must contain at least one server address."
        )));
    }
    Ok(out)
}

fn validate_transfer_protocol(incoming: &Incoming) -> Result<(), CompatError> {
    match incoming
        .get("zoneTransferProtocol")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => Ok(()),
        Some(value) if value.eq_ignore_ascii_case("Tcp") => Ok(()),
        Some(other) => Err(CompatError::error(format!(
            "Zone transfer protocol {other:?} is not supported; only Tcp is available."
        ))),
    }
}

async fn zones_create(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match zones_create_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn zones_create_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    require_global(&principal, Section::Zones, Permissions::MODIFY)?;
    let zone_value = alt(incoming, &["zone", "domain"])
        .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
    let zone_name = parse_zone_input(zone_value)?;
    let zone_text = name_text(&zone_name);
    if state.control().zones().find_zone(&zone_name).is_some() {
        return Err(CompatError::error(format!(
            "Zone already exists: {zone_text}"
        )));
    }
    let type_input = incoming
        .get("type")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Primary");
    let kind = match type_input.to_ascii_lowercase().as_str() {
        "primary" => ZoneKind::Primary,
        "secondary" => {
            validate_transfer_protocol(incoming)?;
            let addresses = required(incoming, "primaryNameServerAddresses")?;
            let primaries = parse_host_sockets(addresses, 53, "primaryNameServerAddresses")?;
            let tsig_key = match incoming
                .get("tsigKeyName")
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(name) => {
                    if state.control().tsig_key_by_str(name).is_none() {
                        return Err(CompatError::error(format!("Unknown TSIG key: {name}")));
                    }
                    Some(name.to_owned())
                }
                None => None,
            };
            ZoneKind::Secondary {
                primaries,
                tsig_key,
            }
        }
        "stub" => {
            if incoming
                .get("tsigKeyName")
                .map(str::trim)
                .is_some_and(|value| !value.is_empty())
            {
                return Err(CompatError::error(
                    "TSIG keys are only valid for secondary zones.",
                ));
            }
            let addresses = required(incoming, "primaryNameServerAddresses")?;
            ZoneKind::Stub {
                primaries: parse_host_sockets(addresses, 53, "primaryNameServerAddresses")?,
            }
        }
        "forwarder" => {
            let forwarder = required(incoming, "forwarder")?;
            let protocol_input = incoming
                .get("protocol")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("Udp");
            let protocol = match protocol_input.to_ascii_lowercase().as_str() {
                "udp" => FwdProtocol::Udp,
                "tcp" => FwdProtocol::Tcp,
                "tls" | "dot" => FwdProtocol::Tls,
                "https" | "doh" | "httpsjson" => FwdProtocol::Https,
                other => {
                    return Err(CompatError::error(format!(
                        "Unsupported forwarder protocol: {other}"
                    )));
                }
            };
            let default_port = match protocol {
                FwdProtocol::Tls => 853,
                FwdProtocol::Https => 443,
                _ => 53,
            };
            let targets = parse_host_sockets(forwarder, default_port, "forwarder")?
                .into_iter()
                .map(|socket| FwdTarget {
                    socket,
                    protocol,
                    host: None,
                    path: None,
                    sni: None,
                })
                .collect();
            ZoneKind::Forwarder { targets }
        }
        other => {
            return Err(CompatError::error(format!(
                "Zone type not supported: {other}"
            )));
        }
    };
    let refreshable = matches!(&kind, ZoneKind::Secondary { .. } | ZoneKind::Stub { .. });
    let options = ZoneCreateOptions {
        kind,
        xfr_tsig_keys: Vec::new(),
    };
    state
        .control()
        .zones()
        .create_with_options(&zone_name, options)
        .map_err(|error| {
            let message = error.to_string();
            if message.contains("already exists") {
                CompatError::error(format!("Zone already exists: {zone_text}"))
            } else {
                CompatError::error(message)
            }
        })?;
    if refreshable {
        state.control().trigger_zone_refresh(&zone_name);
    }
    let domain = if zone_name.is_root() {
        ".".to_owned()
    } else {
        zone_text
    };
    Ok(json!({ "domain": domain }))
}

fn delete_zone_one(
    state: &ApiState,
    principal: &Principal,
    raw_name: &str,
) -> Result<String, CompatError> {
    let name = parse_dns_name(raw_name)?;
    let text = name_text(&name);
    if state.control().zones().find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {text}"
        )));
    }
    require_zone(principal, &text, Permissions::DELETE)?;
    let deleted = state.control().zones().delete(&name)?;
    if !deleted {
        return Err(CompatError::error(format!(
            "No such zone was found: {text}"
        )));
    }
    Ok(text)
}

async fn zones_delete(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match zones_delete_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn zones_delete_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    if let Some(list) = incoming.get("zones") {
        require_global(&principal, Section::Zones, Permissions::DELETE)?;
        let mut deleted = Vec::new();
        let mut failed = Map::new();
        for raw in list.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let key = raw.trim_end_matches('.').to_ascii_lowercase();
            match delete_zone_one(state, &principal, raw) {
                Ok(name) => deleted.push(name),
                Err(error) => {
                    failed.insert(key, Value::String(error.message));
                }
            }
        }
        return Ok(json!({ "deleted": deleted, "failed": Value::Object(failed) }));
    }
    let zone_value = alt(incoming, &["zone", "domain"])
        .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
    delete_zone_one(state, &principal, zone_value)?;
    Ok(json!({}))
}

fn set_zone_disabled(
    state: &ApiState,
    incoming: &Incoming,
    disabled: bool,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_value = alt(incoming, &["zone", "domain"])
        .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
    let name = parse_dns_name(zone_value)?;
    let text = name_text(&name);
    require_zone(&principal, &text, Permissions::MODIFY)?;
    state
        .control()
        .zones()
        .set_disabled(&name, disabled)
        .map_err(|error| {
            let message = error.to_string();
            if message.contains("not found") {
                CompatError::error(format!("No such zone was found: {text}"))
            } else {
                CompatError::error(message)
            }
        })?;
    if !disabled {
        state.control().trigger_zone_refresh(&name);
    }
    Ok(json!({}))
}

async fn zones_enable(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match set_zone_disabled(&state, &incoming, false) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn zones_disable(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match set_zone_disabled(&state, &incoming, true) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn zones_resync(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        ensure_writable(&state)?;
        let zone_value = alt(&incoming, &["zone", "domain"])
            .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
        let name = parse_dns_name(zone_value)?;
        let text = name_text(&name);
        require_zone(&principal, &text, Permissions::MODIFY)?;
        let zone = state
            .control()
            .zones()
            .find_zone(&name)
            .ok_or_else(|| CompatError::error(format!("No such zone was found: {text}")))?;
        if !matches!(
            zone.kind(),
            ZoneKind::Secondary { .. } | ZoneKind::Stub { .. }
        ) {
            return Err(CompatError::error(format!(
                "Zone '{text}' is not a secondary or stub zone."
            )));
        }
        state.control().trigger_zone_refresh(&name);
        Ok(json!({}))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn sanitize_zone_filename(zone: &str) -> String {
    let cleaned: String = zone
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." {
        "root.zone".to_owned()
    } else {
        format!("{cleaned}.zone")
    }
}

async fn zones_export(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<(String, String), CompatError> {
        let principal = authenticate(&state, &incoming)?;
        require_global(&principal, Section::Zones, Permissions::VIEW)?;
        let zone_value = required(&incoming, "zone")?;
        let name = parse_dns_name(zone_value)?;
        let text = name_text(&name);
        require_zone(&principal, &text, Permissions::VIEW)?;
        if state.control().zones().find_zone(&name).is_none() {
            return Err(CompatError::error(format!(
                "No such zone was found: {text}"
            )));
        }
        let body = state.control().zones().export(&name)?;
        Ok((sanitize_zone_filename(&text), body))
    })();
    match result {
        Ok((filename, body)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment;filename={filename}"),
            )
            .body(Body::from(body))
            .unwrap_or_else(|_| {
                compat_error_response(&state, CompatError::error("Export failed."))
            }),
        Err(error) => compat_error_response(&state, error),
    }
}

// ---------------------------------------------------------------------------
// Zone records
// ---------------------------------------------------------------------------

fn build_record(
    incoming: &Incoming,
    owner: &Name,
    ttl: u32,
    record_type: RecordType,
    client: Option<IpAddr>,
) -> Result<(Record, bool), CompatError> {
    if is_app_type(record_type) {
        let app_name = required_alt(incoming, &["appName", "value"], "appName")?;
        let class_path = required(incoming, "classPath")?;
        let data = incoming.get("recordData").unwrap_or("");
        let app = AppRecordData::new(app_name, class_path, data)
            .map_err(|error| CompatError::error(error.to_string()))?;
        let record = app
            .to_record(owner.clone(), ttl)
            .map_err(|error| CompatError::error(error.to_string()))?;
        return Ok((record, true));
    }
    let (record, force_overwrite) = match record_type {
        RecordType::A => {
            let value = required_alt(incoming, &["ipAddress", "value"], "ipAddress")?;
            let address = parse_ipv4(value, client)?;
            (rr::a(owner.clone(), ttl, address), false)
        }
        RecordType::AAAA => {
            let value = required_alt(incoming, &["ipAddress", "value"], "ipAddress")?;
            let address = parse_ipv6(value, client)?;
            (rr::aaaa(owner.clone(), ttl, address), false)
        }
        RecordType::NS => {
            let target = parse_dns_name(required_alt(
                incoming,
                &["nameServer", "value"],
                "nameServer",
            )?)?;
            (rr::ns(owner.clone(), ttl, target), false)
        }
        RecordType::CNAME => {
            let target = parse_dns_name(required_alt(incoming, &["cname", "value"], "cname")?)?;
            if target.canonical() == owner.canonical() {
                return Err(CompatError::error(
                    "CNAME domain name cannot be same as that of the record name.",
                ));
            }
            (rr::cname(owner.clone(), ttl, target), true)
        }
        RecordType::PTR => {
            let target = parse_dns_name(required_alt(incoming, &["ptrName", "value"], "ptrName")?)?;
            (rr::ptr(owner.clone(), ttl, target), false)
        }
        RecordType::MX => {
            let preference = required_u16(incoming, "preference")?;
            let exchange =
                parse_dns_name(required_alt(incoming, &["exchange", "value"], "exchange")?)?;
            (rr::mx(owner.clone(), ttl, preference, exchange), false)
        }
        RecordType::TXT => {
            if incoming.has("characterStringsBase64") {
                return Err(CompatError::error(
                    "characterStringsBase64 is not supported by the compatibility API.",
                ));
            }
            if opt_bool(incoming, "splitText", false)? {
                return Err(CompatError::error(
                    "splitText is not supported by the compatibility API.",
                ));
            }
            let text = required_alt(incoming, &["text", "value"], "text")?;
            (rr::txt(owner.clone(), ttl, text.to_owned()), false)
        }
        RecordType::SRV => {
            let priority = required_u16(incoming, "priority")?;
            let weight = required_u16(incoming, "weight")?;
            let port = required_u16(incoming, "port")?;
            let target = parse_dns_name(required_alt(incoming, &["target", "value"], "target")?)?;
            (
                rr::srv(owner.clone(), ttl, priority, weight, port, target),
                false,
            )
        }
        other => {
            return Err(CompatError::error(format!(
                "Record type '{}' is not supported by the compatibility API.",
                record_type_mnemonic(other)
            )));
        }
    };
    Ok((record, force_overwrite))
}

fn parse_ipv4(value: &str, client: Option<IpAddr>) -> Result<Ipv4Addr, CompatError> {
    let value = value.trim();
    if value == "request-ip-address" {
        return match client {
            Some(IpAddr::V4(address)) => Ok(address),
            Some(IpAddr::V6(_)) => Err(CompatError::error(
                "Cannot use request-ip-address for an A record from an IPv6 client.",
            )),
            None => Err(CompatError::error(
                "Invalid IPv4 address: request-ip-address",
            )),
        };
    }
    value
        .parse()
        .map_err(|_| CompatError::error(format!("Invalid IPv4 address: {value}")))
}

fn parse_ipv6(value: &str, client: Option<IpAddr>) -> Result<Ipv6Addr, CompatError> {
    let value = value.trim();
    if value == "request-ip-address" {
        return match client {
            Some(IpAddr::V6(address)) => Ok(address),
            Some(IpAddr::V4(_)) => Err(CompatError::error(
                "Cannot use request-ip-address for an AAAA record from an IPv4 client.",
            )),
            None => Err(CompatError::error(
                "Invalid IPv6 address: request-ip-address",
            )),
        };
    }
    value
        .parse()
        .map_err(|_| CompatError::error(format!("Invalid IPv6 address: {value}")))
}

async fn records_get(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match records_get_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn records_get_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    let domain = parse_dns_name(required(incoming, "domain")?)?;
    let (zone_name, zone) = resolve_zone(state.control(), incoming, &domain)?;
    let zone_text = name_text(&zone_name);
    require_zone(&principal, &zone_text, Permissions::VIEW)?;
    let list_zone = opt_bool(incoming, "listZone", false)?;
    let mut records = zone.records();
    if !list_zone {
        records.retain(|record| record.name.canonical() == domain.canonical());
    }
    sort_records(&mut records);
    let info = zone.info();
    Ok(json!({
        "zone": zone_json(state.control(), &info),
        "records": records.iter().map(record_json).collect::<Vec<_>>(),
    }))
}

async fn records_add(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match records_add_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn records_add_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let domain = parse_dns_name(required(incoming, "domain")?)?;
    let (zone_name, _zone) = resolve_zone(state.control(), incoming, &domain)?;
    let zone_text = name_text(&zone_name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    if opt_bool(incoming, "ptr", false)? {
        return Err(CompatError::error(
            "ptr parameter is not supported by the compatibility API.",
        ));
    }
    let record_type = parse_record_type(required(incoming, "type")?)?;
    let ttl = match incoming.get("ttl") {
        Some(value) => parse_ttl_value(value)?,
        None => state.control().config().zones.default_ttl,
    };
    let overwrite = opt_bool(incoming, "overwrite", false)?;
    let (record, force_overwrite) =
        build_record(incoming, &domain, ttl, record_type, Some(incoming.client))?;
    let zones = state.control().zones();
    let existing = zones.records(&zone_name)?;
    if !overwrite {
        let same_owner_type: Vec<&Record> = existing
            .iter()
            .filter(|record| {
                record.name.canonical() == domain.canonical() && record.record_type() == record_type
            })
            .collect();
        if (record_type == RecordType::CNAME || is_app_type(record_type))
            && !same_owner_type.is_empty()
        {
            return Err(CompatError::error(
                "Record already exists. Use overwrite option if you wish to overwrite existing record.",
            ));
        }
        if same_owner_type
            .iter()
            .any(|candidate| candidate.data == record.data)
        {
            return Err(CompatError::error(
                "Cannot add record: record already exists.",
            ));
        }
    }
    if overwrite || force_overwrite {
        let matching: Vec<Record> = existing
            .iter()
            .filter(|candidate| {
                candidate.name.canonical() == domain.canonical()
                    && candidate.record_type() == record_type
            })
            .cloned()
            .collect();
        if !matching.is_empty() {
            zones.remove_records(&zone_name, &matching)?;
        }
    }
    zones.add_records(&zone_name, std::slice::from_ref(&record))?;
    let zone = zones
        .find_zone(&zone_name)
        .ok_or_else(|| CompatError::error(format!("No such zone was found: {zone_text}")))?;
    let info = zone.info();
    Ok(json!({
        "zone": zone_json(state.control(), &info),
        "addedRecord": record_json(&record),
    }))
}

async fn records_delete(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match records_delete_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn records_delete_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let domain = parse_dns_name(required(incoming, "domain")?)?;
    let (zone_name, _zone) = resolve_zone(state.control(), incoming, &domain)?;
    let zone_text = name_text(&zone_name);
    require_zone(&principal, &zone_text, Permissions::DELETE)?;
    let record_type = parse_record_type(required(incoming, "type")?)?;
    let zones = state.control().zones();
    let existing = zones.records(&zone_name)?;
    if record_type == RecordType::CNAME || is_app_type(record_type) {
        let matching: Vec<Record> = existing
            .into_iter()
            .filter(|record| {
                record.name.canonical() == domain.canonical() && record.record_type() == record_type
            })
            .collect();
        if matching.is_empty() {
            return Err(CompatError::error(
                "Cannot delete record: no such record exists.",
            ));
        }
        zones.remove_records(&zone_name, &matching)?;
        return Ok(json!({}));
    }
    let (record, _) = build_record(incoming, &domain, 0, record_type, None)?;
    let removed = zones.remove_records(&zone_name, std::slice::from_ref(&record))?;
    if removed == 0 {
        return Err(CompatError::error(
            "Cannot delete record: no such record exists.",
        ));
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Apps
// ---------------------------------------------------------------------------

fn apps_permitted(principal: &Principal) -> bool {
    [Section::Apps, Section::Zones, Section::Logs]
        .into_iter()
        .any(|section| principal.can(section, Permissions::VIEW, None))
}

async fn apps_list(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        if !apps_permitted(&principal) {
            return Err(CompatError::denied());
        }
        let value = crate::apps::apps_value(state.control());
        Ok(json!({ "apps": value.get("apps").cloned().unwrap_or_else(|| json!([])) }))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn apps_config_get(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        require_global(&principal, Section::Apps, Permissions::VIEW)?;
        let name = required(&incoming, "name")?.trim();
        if name.is_empty() {
            return Err(CompatError::error("Parameter 'name' missing."));
        }
        let config = loader::read_config(&state.control().config().apps, name)
            .map_err(CompatError::error)?;
        Ok(json!({ "config": config }))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn apps_config_set(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        ensure_writable(&state)?;
        require_global(&principal, Section::Apps, Permissions::MODIFY)?;
        let name = required(&incoming, "name")?.trim();
        if name.is_empty() {
            return Err(CompatError::error("Parameter 'name' missing."));
        }
        let config = required(&incoming, "config")?;
        let control = state.control();
        loader::write_config(&control.config().apps, name, config).map_err(CompatError::error)?;
        loader::reload(control);
        Ok(json!({}))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn apps_uninstall(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| -> Result<Value, CompatError> {
        let principal = authenticate(&state, &incoming)?;
        ensure_writable(&state)?;
        require_global(&principal, Section::Apps, Permissions::DELETE)?;
        let name = required(&incoming, "name")?.trim();
        if name.is_empty() {
            return Err(CompatError::error("Parameter 'name' missing."));
        }
        let control = state.control();
        let removed =
            loader::uninstall(&control.config().apps, name).map_err(CompatError::error)?;
        if !removed {
            return Err(CompatError::error(format!(
                "DNS application was not found: {name}"
            )));
        }
        loader::reload(control);
        Ok(json!({}))
    })();
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

// ---------------------------------------------------------------------------
// Cache flush (dual native/compat behaviour)
// ---------------------------------------------------------------------------

pub(crate) async fn cache_flush(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    if incoming.compat_mode() {
        let result = (|| async {
            let principal = authenticate(&state, &incoming)?;
            ensure_writable(&state)?;
            require_global(&principal, Section::Cache, Permissions::DELETE)?;
            state.control().cache().flush().await;
            Ok::<Value, CompatError>(json!({}))
        })()
        .await;
        return match result {
            Ok(value) => wrapped_ok(&state, value),
            Err(error) => compat_error_response(&state, error),
        };
    }
    let Some(token) = bearer_token(&incoming.headers).map(str::to_owned) else {
        return ApiError::unauthorized("missing bearer token").into_response();
    };
    let Some(principal) = state.control().auth().authenticate(&token) else {
        return ApiError::unauthorized("invalid or expired token").into_response();
    };
    if let Err(error) = request::require(&principal, Section::Cache, Permissions::MODIFY) {
        return error.into_response();
    }
    state.control().cache().flush().await;
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "server": server_name(&state),
            "response": {},
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_formatter_matches_known_timestamps() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn ttl_parsing_accepts_plain_and_compound_values() {
        assert_eq!(parse_ttl_value("300").unwrap(), 300);
        assert_eq!(parse_ttl_value("5m").unwrap(), 300);
        assert_eq!(parse_ttl_value("1h30m").unwrap(), 5400);
        assert_eq!(parse_ttl_value("2d").unwrap(), 172_800);
        assert!(parse_ttl_value("").is_err());
        assert!(parse_ttl_value("5x").is_err());
        assert!(parse_ttl_value("m").is_err());
        assert!(parse_ttl_value("999999999999w").is_err());
    }

    #[test]
    fn wildcard_filter_matches_like_upstream() {
        assert!(filter_matches("example.com", "example.com"));
        assert!(filter_matches("ample", "example.com"));
        assert!(!filter_matches("other", "example.com"));
        assert!(filter_matches("example*", "example.com"));
        assert!(filter_matches("example*", "example.org"));
        assert!(!filter_matches("example*", "myexample.com"));
        assert!(filter_matches("*example*", "myexample.com"));
        assert!(filter_matches("ex?mple.com", "example.com"));
        assert!(filter_matches("*", "anything"));
        // Without '*' upstream treats the filter as an unanchored substring.
        assert!(filter_matches("example.com", "example.com.au"));
        assert!(!filter_matches("example.org", "example.com"));
    }

    #[test]
    fn zone_input_converts_ip_addresses_to_reverse_zones() {
        assert_eq!(
            name_text(&parse_zone_input("1.2.3.4").unwrap()),
            "4.3.2.1.in-addr.arpa"
        );
        assert_eq!(
            name_text(&parse_zone_input("2001:db8::1").unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert!(parse_zone_input("192.0.2.0/24").is_err());
        assert_eq!(
            name_text(&parse_zone_input("Example.COM.").unwrap()),
            "Example.COM"
        );
    }

    #[test]
    fn host_socket_parsing_requires_ip_literals() {
        let parsed = parse_host_sockets("192.0.2.1, 192.0.2.2:5353", 53, "test").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].port(), 53);
        assert_eq!(parsed[1].port(), 5353);
        assert!(parse_host_sockets("dns.example:53", 53, "test").is_err());
        assert!(parse_host_sockets("", 53, "test").is_err());
    }

    #[test]
    fn filename_sanitisation_strips_separators() {
        assert_eq!(sanitize_zone_filename("example.com"), "example.com.zone");
        assert_eq!(sanitize_zone_filename("../x"), ".._x.zone");
        assert_eq!(sanitize_zone_filename(""), "root.zone");
    }
}
