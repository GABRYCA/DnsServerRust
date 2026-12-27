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
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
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
    config::{
        BlockingMode, ForwarderProtocol, RecursionMode, UpstreamEndpointConfig,
        parse_upstream_endpoint,
    },
    control::ServerControl,
    dnssec::{DNSKEY_TTL, DnssecAlgorithm, Nsec3Params},
    stats::{
        DashboardData, DashboardRange, STATS_TOP_LIMIT, TopClient, TopStatsKind,
        normalize_client_ip,
    },
    zone::{FwdProtocol, FwdTarget, Zone, ZoneCreateOptions, ZoneInfo, ZoneKind},
};
use tdns_proto::{
    dns::{DNSSECRData, Name, RData, Record, RecordType},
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
        .route(
            "/api/dashboard/stats/get",
            get(dashboard_stats_get).post(dashboard_stats_get),
        )
        .route(
            "/api/dashboard/stats/getTop",
            get(dashboard_stats_top).post(dashboard_stats_top),
        )
        .route("/api/settings/get", get(settings_get).post(settings_get))
        .route("/api/settings/set", get(settings_set).post(settings_set))
        .route(
            "/api/settings/temporaryDisableBlocking",
            get(settings_temporary_disable_blocking).post(settings_temporary_disable_blocking),
        )
        .route("/api/logs/query", get(logs_query).post(logs_query))
        .route("/api/allowed/add", get(allowed_add).post(allowed_add))
        .route(
            "/api/allowed/delete",
            get(allowed_delete).post(allowed_delete),
        )
        .route("/api/blocked/add", get(blocked_add).post(blocked_add))
        .route(
            "/api/blocked/delete",
            get(blocked_delete).post(blocked_delete),
        )
        .route("/api/zones/list", get(zones_list).post(zones_list))
        .route("/api/zones/create", get(zones_create).post(zones_create))
        .route("/api/zones/delete", get(zones_delete).post(zones_delete))
        .route("/api/zones/enable", get(zones_enable).post(zones_enable))
        .route("/api/zones/disable", get(zones_disable).post(zones_disable))
        .route("/api/zones/resync", get(zones_resync).post(zones_resync))
        .route("/api/zones/export", get(zones_export).post(zones_export))
        .route("/api/zones/import", get(zones_import).post(zones_import))
        .route("/api/zones/clone", get(zones_clone).post(zones_clone))
        .route("/api/zones/convert", get(zones_convert).post(zones_convert))
        .route("/api/zones/dnssec/sign", get(dnssec_sign).post(dnssec_sign))
        .route(
            "/api/zones/dnssec/unsign",
            get(dnssec_unsign).post(dnssec_unsign),
        )
        .route(
            "/api/zones/dnssec/viewDS",
            get(dnssec_view_ds).post(dnssec_view_ds),
        )
        .route(
            "/api/zones/dnssec/properties/get",
            get(dnssec_properties_get).post(dnssec_properties_get),
        )
        .route(
            "/api/zones/dnssec/properties/convertToNSEC",
            get(dnssec_convert_to_nsec).post(dnssec_convert_to_nsec),
        )
        .route(
            "/api/zones/dnssec/properties/convertToNSEC3",
            get(dnssec_convert_to_nsec3).post(dnssec_convert_to_nsec3),
        )
        .route(
            "/api/zones/dnssec/properties/updateNSEC3Params",
            get(dnssec_update_nsec3_params).post(dnssec_update_nsec3_params),
        )
        .route("/api/zones/records/get", get(records_get).post(records_get))
        .route("/api/zones/records/add", get(records_add).post(records_add))
        .route(
            "/api/zones/records/update",
            get(records_update).post(records_update),
        )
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
        .route(
            "/api/zones/options/get",
            get(zone_options_get).post(zone_options_get),
        )
        .route(
            "/api/zones/options/set",
            get(zone_options_set).post(zone_options_set),
        )
        .route(
            "/api/settings/forceUpdateBlockLists",
            get(settings_force_update_blocklists).post(settings_force_update_blocklists),
        )
        .route(
            "/api/settings/getTsigKeyNames",
            get(settings_get_tsig_key_names).post(settings_get_tsig_key_names),
        )
        .route("/api/allowed/list", get(allowed_list).post(allowed_list))
        .route("/api/allowed/flush", get(allowed_flush).post(allowed_flush))
        .route(
            "/api/allowed/import",
            get(allowed_import).post(allowed_import),
        )
        .route(
            "/api/allowed/export",
            get(allowed_export).post(allowed_export),
        )
        .route("/api/blocked/list", get(blocked_list).post(blocked_list))
        .route("/api/blocked/flush", get(blocked_flush).post(blocked_flush))
        .route(
            "/api/blocked/import",
            get(blocked_import).post(blocked_import),
        )
        .route(
            "/api/blocked/export",
            get(blocked_export).post(blocked_export),
        )
        // `/api/cache/flush` keeps working for the native API (Bearer, JSON
        // response) while accepting the upstream GET/POST + token parameter.
        .route("/api/cache/flush", get(cache_flush).post(cache_flush))
        .route("/api/cache/list", get(cache_list).post(cache_list))
        .route("/api/cache/delete", get(cache_delete).post(cache_delete))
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
            | "/api/dashboard/stats/get"
            | "/api/dashboard/stats/getTop"
            | "/api/settings/get"
            | "/api/settings/set"
            | "/api/settings/temporaryDisableBlocking"
            | "/api/settings/forceUpdateBlockLists"
            | "/api/settings/getTsigKeyNames"
            | "/api/logs/query"
            | "/api/allowed/add"
            | "/api/allowed/delete"
            | "/api/allowed/list"
            | "/api/allowed/flush"
            | "/api/allowed/import"
            | "/api/allowed/export"
            | "/api/blocked/add"
            | "/api/blocked/delete"
            | "/api/blocked/list"
            | "/api/blocked/flush"
            | "/api/blocked/import"
            | "/api/blocked/export"
            | "/api/cache/list"
            | "/api/cache/delete"
            | "/api/zones/options/get"
            | "/api/zones/options/set"
            | "/api/zones/list"
            | "/api/zones/create"
            | "/api/zones/delete"
            | "/api/zones/enable"
            | "/api/zones/disable"
            | "/api/zones/resync"
            | "/api/zones/export"
            | "/api/zones/import"
            | "/api/zones/clone"
            | "/api/zones/convert"
            | "/api/zones/dnssec/sign"
            | "/api/zones/dnssec/unsign"
            | "/api/zones/dnssec/viewDS"
            | "/api/zones/dnssec/properties/get"
            | "/api/zones/dnssec/properties/convertToNSEC"
            | "/api/zones/dnssec/properties/convertToNSEC3"
            | "/api/zones/dnssec/properties/updateNSEC3Params"
            | "/api/zones/records/get"
            | "/api/zones/records/add"
            | "/api/zones/records/update"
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
    /// Every parameter occurrence, in order, for repeated keys such as
    /// `characterStringsBase64`.
    all_params: Vec<(String, String)>,
    /// Raw request body for `text/plain` requests (zone import).
    body_text: Option<String>,
    is_form: bool,
}

impl Incoming {
    fn get(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    fn has(&self, key: &str) -> bool {
        self.params.contains_key(key)
    }

    /// All values supplied for `key`, in order.
    fn all_values(&self, key: &str) -> Vec<&str> {
        self.all_params
            .iter()
            .filter(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
            .collect()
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
    let mut all_params = Vec::new();
    let push = |key: String,
                value: String,
                params: &mut HashMap<String, String>,
                all: &mut Vec<(String, String)>| {
        params.insert(key.clone(), value.clone());
        all.push((key, value));
    };
    if let Some(query) = parts.uri.query() {
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            push(
                key.into_owned(),
                value.into_owned(),
                &mut params,
                &mut all_params,
            );
        }
    }
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
    let is_form = content_type
        .as_deref()
        .is_some_and(|mime| mime == "application/x-www-form-urlencoded");
    let is_text_plain = content_type
        .as_deref()
        .is_some_and(|mime| mime == "text/plain");
    let mut body_text = None;
    if parts.method != Method::GET && (is_form || is_text_plain) {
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
        if is_form {
            for (key, value) in form_urlencoded::parse(&bytes) {
                push(
                    key.into_owned(),
                    value.into_owned(),
                    &mut params,
                    &mut all_params,
                );
            }
        } else {
            body_text = Some(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    let client = client_ip(&parts, state.control().config());
    Ok(Incoming {
        method: parts.method,
        headers: parts.headers,
        client,
        params,
        all_params,
        body_text,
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

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parse an ISO-8601-like date or date-time as UTC. Accepts the formats the
/// upstream dashboard sends (`2026-12-26T10:00:00.000Z`, offsets included)
/// and bare `YYYY-MM-DD[ HH:MM[:SS]]` values.
fn parse_datetime_utc(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (date_part, rest) = match value.find(['T', 't', ' ']) {
        Some(index) => (&value[..index], &value[index + 1..]),
        None => (value, ""),
    };
    let mut date = date_part.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: u32 = date.next()?.parse().ok()?;
    let day: u32 = date.next()?.parse().ok()?;
    if date.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let (check_year, check_month, check_day) = civil_from_days(days);
    if (check_year, check_month, check_day) != (year, month, day) {
        return None;
    }

    let mut time = rest.trim();
    let mut offset_secs: i64 = 0;
    if let Some(stripped) = time.strip_suffix(['Z', 'z']) {
        time = stripped;
    } else if let Some(index) = time.rfind(['+', '-']) {
        let (clock, offset) = time.split_at(index);
        let sign = if offset.starts_with('-') { -1i64 } else { 1 };
        let offset = &offset[1..];
        let (hours, minutes) = offset.split_once(':').unwrap_or((offset, "0"));
        let hours: i64 = hours.parse().ok()?;
        let minutes: i64 = minutes.parse().ok()?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        offset_secs = sign * (hours * 3600 + minutes * 60);
        time = clock;
    }

    let mut hours: i64 = 0;
    let mut minutes: i64 = 0;
    let mut seconds: i64 = 0;
    if !time.is_empty() {
        let mut parts = time.split(':');
        hours = parts.next()?.parse().ok()?;
        minutes = parts.next().unwrap_or("0").parse().ok()?;
        let sec = parts.next().unwrap_or("0");
        let sec = sec.split(['.', ',']).next().unwrap_or(sec);
        seconds = sec.parse().ok()?;
        if parts.next().is_some() || hours > 23 || minutes > 59 || seconds > 60 {
            return None;
        }
    }
    let unix = days
        .checked_mul(86_400)?
        .checked_add(hours * 3600 + minutes * 60 + seconds)?
        .checked_sub(offset_secs)?;
    u64::try_from(unix).ok()
}

/// Format a timestamp with the dashboard's `labelFormat` in UTC (used when
/// the caller did not request `utc=true`; the console always requests UTC
/// labels and formats them locally in the browser).
fn format_chart_label(unix_secs: u64, label_format: &str) -> String {
    let days = (unix_secs / 86_400) as i64;
    let seconds = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    match label_format {
        "HH:mm" => format!("{hours:02}:{minutes:02}"),
        "MM/DD HH:00" => format!("{month:02}/{day:02} {hours:02}:00"),
        "DD/MM HH:00" => format!("{day:02}/{month:02} {hours:02}:00"),
        "MM/DD" => format!("{month:02}/{day:02}"),
        "DD/MM" => format!("{day:02}/{month:02}"),
        "MM/YYYY" => format!("{month:02}/{year:04}"),
        "MM/DD HH:mm" => format!("{month:02}/{day:02} {hours:02}:{minutes:02}"),
        "DD/MM HH:mm" => format!("{day:02}/{month:02} {hours:02}:{minutes:02}"),
        other => format!("{other}:{unix_secs}"),
    }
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
        total_dropped: snapshot.dropped_queries,
        total_clients: snapshot.total_clients,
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
// Dashboard stats and blocking controls
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatsKind {
    LastHour,
    LastDay,
    LastWeek,
    LastMonth,
    LastYear,
    Custom,
}

struct ParsedStatsRange {
    range: DashboardRange,
    kind: StatsKind,
}

fn parse_stats_range(incoming: &Incoming) -> Result<ParsedStatsRange, CompatError> {
    let raw = incoming.get("type").unwrap_or("lastHour");
    let kind = match raw.trim().to_ascii_lowercase().as_str() {
        "lasthour" => StatsKind::LastHour,
        "lastday" => StatsKind::LastDay,
        "lastweek" => StatsKind::LastWeek,
        "lastmonth" => StatsKind::LastMonth,
        "lastyear" => StatsKind::LastYear,
        "custom" => StatsKind::Custom,
        _ => {
            return Err(CompatError::error(format!(
                "Unknown stats type requested: {raw}"
            )));
        }
    };
    if kind != StatsKind::Custom {
        let range = match kind {
            StatsKind::LastHour => DashboardRange::LastHour,
            StatsKind::LastDay => DashboardRange::LastDay,
            StatsKind::LastWeek => DashboardRange::LastWeek,
            StatsKind::LastMonth => DashboardRange::LastMonth,
            StatsKind::LastYear => DashboardRange::LastYear,
            StatsKind::Custom => unreachable!(),
        };
        return Ok(ParsedStatsRange { range, kind });
    }
    let start_raw = incoming
        .get("start")
        .ok_or_else(|| CompatError::error("Invalid start date format."))?;
    let end_raw = incoming
        .get("end")
        .ok_or_else(|| CompatError::error("Invalid end date format."))?;
    let start = parse_datetime_utc(start_raw)
        .ok_or_else(|| CompatError::error("Invalid start date format."))?;
    let end = parse_datetime_utc(end_raw)
        .ok_or_else(|| CompatError::error("Invalid end date format."))?;
    if start > end {
        return Err(CompatError::error(
            "Start date must be less than or equal to end date.",
        ));
    }
    Ok(ParsedStatsRange {
        range: DashboardRange::Custom {
            start_unix: start,
            end_unix: end,
        },
        kind,
    })
}

fn label_format_for(kind: StatsKind, range: DashboardRange, en_us: bool) -> &'static str {
    match kind {
        StatsKind::LastHour => "HH:mm",
        StatsKind::LastDay => {
            if en_us {
                "MM/DD HH:00"
            } else {
                "DD/MM HH:00"
            }
        }
        StatsKind::LastWeek | StatsKind::LastMonth => {
            if en_us {
                "MM/DD"
            } else {
                "DD/MM"
            }
        }
        StatsKind::LastYear => "MM/YYYY",
        StatsKind::Custom => {
            let DashboardRange::Custom {
                start_unix,
                end_unix,
            } = range
            else {
                return "MM/DD";
            };
            let span = end_unix.saturating_sub(start_unix);
            if span / 86_400 + 1 > 7 {
                if en_us { "MM/DD" } else { "DD/MM" }
            } else if span / 3600 + 1 > 3 {
                if en_us { "MM/DD HH:00" } else { "DD/MM HH:00" }
            } else {
                "MM/DD HH:mm"
            }
        }
    }
}

fn chart_dataset(label: &str, background: &str, border: &str, data: Vec<u64>) -> Value {
    json!({
        "label": label,
        "backgroundColor": background,
        "borderColor": border,
        "borderWidth": 2,
        "fill": true,
        "data": data,
    })
}

fn main_chart_json(data: &DashboardData, label_format: &str, utc: bool) -> Value {
    let labels: Vec<String> = data
        .points
        .iter()
        .map(|point| {
            if utc {
                iso_utc(point.label_unix)
            } else {
                format_chart_label(point.label_unix, label_format)
            }
        })
        .collect();
    let series = |extract: fn(&tdns_core::stats::SeriesCounts) -> u64| -> Vec<u64> {
        data.points
            .iter()
            .map(|point| extract(&point.counts))
            .collect()
    };
    let datasets = vec![
        chart_dataset(
            "Total",
            "rgba(102, 153, 255, 0.1)",
            "rgb(102, 153, 255)",
            series(|c| c.total_queries),
        ),
        chart_dataset(
            "No Error",
            "rgba(92, 184, 92, 0.1)",
            "rgb(92, 184, 92)",
            series(|c| c.total_no_error),
        ),
        chart_dataset(
            "Server Failure",
            "rgba(217, 83, 79, 0.1)",
            "rgb(217, 83, 79)",
            series(|c| c.total_server_failure),
        ),
        chart_dataset(
            "NX Domain",
            "rgba(120, 120, 120, 0.1)",
            "rgb(120, 120, 120)",
            series(|c| c.total_nx_domain),
        ),
        chart_dataset(
            "Refused",
            "rgba(91, 192, 222, 0.1)",
            "rgb(91, 192, 222)",
            series(|c| c.total_refused),
        ),
        chart_dataset(
            "Authoritative",
            "rgba(150, 150, 0, 0.1)",
            "rgb(150, 150, 0)",
            series(|c| c.total_authoritative),
        ),
        chart_dataset(
            "Recursive",
            "rgba(23, 162, 184, 0.1)",
            "rgb(23, 162, 184)",
            series(|c| c.total_recursive),
        ),
        chart_dataset(
            "Cached",
            "rgba(111, 84, 153, 0.1)",
            "rgb(111, 84, 153)",
            series(|c| c.total_cached),
        ),
        chart_dataset(
            "Blocked",
            "rgba(255, 165, 0, 0.1)",
            "rgb(255, 165, 0)",
            series(|c| c.total_blocked),
        ),
        chart_dataset(
            "Dropped",
            "rgba(30, 30, 30, 0.1)",
            "rgb(30, 30, 30)",
            series(|c| c.total_dropped),
        ),
        chart_dataset(
            "Clients",
            "rgba(51, 122, 183, 0.1)",
            "rgb(51, 122, 183)",
            series(|c| c.total_clients),
        ),
    ];
    json!({
        "labelFormat": label_format,
        "labels": labels,
        "datasets": datasets,
    })
}

fn doughnut_chart(labels: Vec<String>, data: Vec<u64>, colors: &[&str]) -> Value {
    json!({
        "labels": labels,
        "datasets": [{
            "data": data,
            "backgroundColor": colors,
        }],
    })
}

fn query_response_chart_json(data: &DashboardData) -> Value {
    let stats = &data.stats;
    doughnut_chart(
        vec![
            "Authoritative".to_owned(),
            "Recursive".to_owned(),
            "Cached".to_owned(),
            "Blocked".to_owned(),
            "Dropped".to_owned(),
        ],
        vec![
            stats.total_authoritative,
            stats.total_recursive,
            stats.total_cached,
            stats.total_blocked,
            stats.total_dropped,
        ],
        &[
            "rgba(150, 150, 0, 0.5)",
            "rgba(23, 162, 184, 0.5)",
            "rgba(111, 84, 153, 0.5)",
            "rgba(255, 165, 0, 0.5)",
            "rgba(7, 7, 7, 0.5)",
        ],
    )
}

fn query_type_chart_json(data: &DashboardData, trim: bool) -> Value {
    let mut entries: Vec<(String, u64)> = data
        .stats
        .query_types
        .iter()
        .map(|(name, count)| (name.clone(), *count))
        .collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if trim && entries.len() > 10 {
        let others: u64 = entries[9..].iter().map(|(_, count)| *count).sum();
        entries.truncate(9);
        entries.push(("Others".to_owned(), others));
    }
    let labels = entries.iter().map(|(name, _)| name.clone()).collect();
    let values = entries.iter().map(|(_, count)| *count).collect();
    doughnut_chart(
        labels,
        values,
        &[
            "rgba(102, 153, 255, 0.5)",
            "rgba(92, 184, 92, 0.5)",
            "rgba(7, 7, 7, 0.5)",
            "rgba(91, 192, 222, 0.5)",
            "rgba(150, 150, 0, 0.5)",
            "rgba(23, 162, 184, 0.5)",
            "rgba(111, 84, 153, 0.5)",
            "rgba(255, 165, 0, 0.5)",
            "rgba(51, 122, 183, 0.5)",
            "rgba(150, 150, 150, 0.5)",
        ],
    )
}

fn protocol_type_chart_json(data: &DashboardData) -> Value {
    let mut entries: Vec<(String, u64)> = data
        .stats
        .protocol_types
        .iter()
        .map(|(name, count)| (name.clone(), *count))
        .collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let labels = entries.iter().map(|(name, _)| name.clone()).collect();
    let values = entries.iter().map(|(_, count)| *count).collect();
    doughnut_chart(
        labels,
        values,
        &[
            "rgba(111, 84, 153, 0.5)",
            "rgba(150, 150, 0, 0.5)",
            "rgba(23, 162, 184, 0.5)",
            "rgba(255, 165, 0, 0.5)",
            "rgba(91, 192, 222, 0.5)",
        ],
    )
}

fn top_clients_json(clients: &[TopClient]) -> Vec<Value> {
    clients
        .iter()
        .map(|client| {
            let mut object = Map::new();
            object.insert("name".into(), json!(client.name));
            if client
                .name
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
            {
                object.insert("domain".into(), json!("localhost"));
            }
            object.insert("hits".into(), json!(client.hits));
            object.insert("rateLimited".into(), json!(client.rate_limited));
            Value::Object(object)
        })
        .collect()
}

fn top_domains_json(entries: &[tdns_core::stats::TopStat]) -> Vec<Value> {
    entries
        .iter()
        .map(|entry| json!({ "name": entry.name, "hits": entry.hits }))
        .collect()
}

fn accept_language_en_us(incoming: &Incoming) -> bool {
    match incoming
        .headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
    {
        Some(value) => value.trim().to_ascii_lowercase().starts_with("en-us"),
        None => true,
    }
}

fn dashboard_stats_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Dashboard, Permissions::VIEW)?;
    let parsed = parse_stats_range(incoming)?;
    let utc = opt_bool(incoming, "utc", false)?;
    let trim = !opt_bool(incoming, "dontTrimQueryTypeData", false)?;
    let en_us = accept_language_en_us(incoming);
    let label_format = label_format_for(parsed.kind, parsed.range, en_us);

    let control = state.control();
    let data = control.stats().dashboard(parsed.range);
    let cache_stats = control.cache().stats();
    let blocklist_stats = control.blocklist().stats();
    let stats = &data.stats;
    let stats_json = json!({
        "totalQueries": stats.total_queries,
        "totalNoError": stats.total_no_error,
        "totalServerFailure": stats.total_server_failure,
        "totalNxDomain": stats.total_nx_domain,
        "totalRefused": stats.total_refused,
        "totalAuthoritative": stats.total_authoritative,
        "totalRecursive": stats.total_recursive,
        "totalCached": stats.total_cached,
        "totalBlocked": stats.total_blocked,
        "totalDropped": stats.total_dropped,
        "totalClients": stats.total_clients,
        "zones": control.zones().list().len(),
        "cachedEntries": cache_stats.entries,
        "allowedZones": control.blocklist().allowed_overrides().len(),
        "blockedZones": control.blocklist().blocked_overrides().len(),
        "allowListZones": blocklist_stats.allowed_rules,
        "blockListZones": blocklist_stats.blocked_rules,
        // Lifetime latency and recent throughput for the console performance
        // panel. Not part of the upstream schema; extra fields are additive.
        "avgLatencyUs": control.stats().avg_latency_us(),
        "latencySamples": control.stats().latency_samples(),
        "qps1m": control.stats().qps_1m(),
        // Configured forwarders and their process-lifetime health counters for
        // the console upstreams panel (additive, not in the upstream schema).
        "upstreamMode": if control.forwarder().is_configured() { "forwarders" } else { "recursive" },
        "upstreams": control.forwarder().upstream_stats(),
    });

    Ok(json!({
        "stats": stats_json,
        "mainChartData": main_chart_json(&data, label_format, utc),
        "queryResponseChartData": query_response_chart_json(&data),
        "queryTypeChartData": query_type_chart_json(&data, trim),
        "protocolTypeChartData": protocol_type_chart_json(&data),
        "topClients": top_clients_json(&data.top_clients),
        "topDomains": top_domains_json(&data.top_domains),
        "topBlockedDomains": top_domains_json(&data.top_blocked_domains),
    }))
}

async fn dashboard_stats_get(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match dashboard_stats_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn dashboard_stats_top_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Dashboard, Permissions::VIEW)?;
    let parsed = parse_stats_range(incoming)?;
    let stats_type = incoming
        .get("statsType")
        .map(str::trim)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let limit = match incoming.get("limit") {
        Some(raw) => raw
            .trim()
            .parse::<i64>()
            .map_err(|_| CompatError::error(format!("Invalid value for 'limit': {raw}")))?
            .clamp(1, STATS_TOP_LIMIT as i64) as usize,
        None => STATS_TOP_LIMIT,
    };
    let control = state.control();
    match stats_type.as_str() {
        "topclients" => {
            let no_reverse_lookup = opt_bool(incoming, "noReverseLookup", false)?;
            let only_rate_limited = opt_bool(incoming, "onlyRateLimitedClients", false)?;
            let mut clients = control.stats().top_clients(parsed.range, limit);
            if only_rate_limited {
                clients.retain(|client| client.rate_limited);
            }
            if no_reverse_lookup {
                // Reverse lookups are not performed by the stats layer; the
                // flag is accepted for API compatibility.
            }
            Ok(json!({ "topClients": top_clients_json(&clients) }))
        }
        "topdomains" => {
            let entries = control
                .stats()
                .top_stats(parsed.range, TopStatsKind::TopDomains, limit);
            Ok(json!({ "topDomains": top_domains_json(&entries) }))
        }
        "topblockeddomains" => {
            let entries =
                control
                    .stats()
                    .top_stats(parsed.range, TopStatsKind::TopBlockedDomains, limit);
            Ok(json!({ "topBlockedDomains": top_domains_json(&entries) }))
        }
        _ => Err(CompatError::error("Invalid value for 'statsType'.")),
    }
}

async fn dashboard_stats_top(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match dashboard_stats_top_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn settings_get_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Settings, Permissions::VIEW)?;
    let control = state.control();
    let config = control.effective_config();
    let blocklist = control.blocklist();
    let temporary_until = blocklist.temporary_disabled_until();
    let mut value = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptimestamp": iso_utc(control.unix_started_at()),
        "clusterInitialized": config.cluster.enabled,
        "dnsServerDomain": config.server.domain,
        "dnsServerLocalEndPoints": config.server.listen.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "defaultRecordTtl": config.zones.default_ttl,
        "defaultNsRecordTtl": config.zones.default_ttl,
        "defaultSoaRecordTtl": config.zones.default_ttl,
        "udpPayloadSize": config.server.max_udp_payload,
        "dnssecValidation": config.recursion.dnssec_validation,
        "enableBlocking": blocklist.blocking_active(),
        "allowTxtBlockingReport": config.blocklist.txt_report,
        "blockingBypassList": [],
        "blockingType": match config.blocklist.mode {
            BlockingMode::NxDomain => "NxDomain",
            BlockingMode::Refused => "Refused",
            BlockingMode::Address => "CustomAddress",
        },
        "blockingAnswerTtl": config.blocklist.block_ttl,
        "customBlockingAddresses": [
            config.blocklist.block_a.to_string(),
            config.blocklist.block_aaaa.to_string(),
        ],
        "blockListUrls": config.blocklist.urls,
        "blockListFilePaths": config.blocklist.files.iter().map(|path| path.display().to_string()).collect::<Vec<_>>(),
        "allowListUrls": config.blocklist.allowlist_urls,
        "allowListFilePaths": config.blocklist.allowlist,
        "allowListDomains": config.blocklist.allowlist,
        "recursion": match config.recursion.mode {
            RecursionMode::Allow => "Allow",
            RecursionMode::Deny => "Deny",
            RecursionMode::AllowOnlyForPrivateNetworks => "AllowOnlyForPrivateNetworks",
            RecursionMode::UseSpecifiedNetworkAcl => "UseSpecifiedNetworkAcl",
        },
        "recursionNetworkACL": config.recursion.network_acl,
        "forwarders": if !config.recursion.upstream_endpoints.is_empty() {
            config
                .recursion
                .upstream_endpoints
                .iter()
                .map(UpstreamEndpointConfig::to_endpoint_string)
                .collect::<Vec<_>>()
        } else {
            config.recursion.forwarders.iter().map(ToString::to_string).collect::<Vec<_>>()
        },
        "forwarderProtocol": match config.recursion.forwarder_protocol {
            ForwarderProtocol::Udp => "Udp",
            ForwarderProtocol::Tcp => "Tcp",
            ForwarderProtocol::Tls => "Tls",
            ForwarderProtocol::Https => "Https",
            ForwarderProtocol::Doq => "Doq",
        },
        "randomizeName": config.recursion.randomize_name,
        "qnameMinimization": config.recursion.qname_minimisation,
        "eDnsClientSubnet": config.recursion.ecs_enabled,
        "eDnsClientSubnetIPv4PrefixLength": config.recursion.ecs_ipv4_prefix,
        "eDnsClientSubnetIPv6PrefixLength": config.recursion.ecs_ipv6_prefix,
        "eDnsClientSubnetIpv4Override": config.recursion.ecs_ipv4_override.map(|ip| ip.to_string()),
        "eDnsClientSubnetIpv6Override": config.recursion.ecs_ipv6_override.map(|ip| ip.to_string()),
        "resolverRetries": config.recursion.retries,
        "resolverTimeout": config.recursion.timeout_ms,
        "saveCache": config.cache.persist,
        "serveStale": config.cache.serve_stale,
        "serveStaleTtl": config.cache.serve_stale_ttl_secs,
        "serveStaleAnswerTtl": config.cache.serve_stale_answer_ttl_secs,
        "serveStaleResetTtl": config.cache.serve_stale_reset_ttl_secs,
        "serveStaleMaxWaitTime": config.cache.serve_stale_max_wait_ms,
        "enableCachePrefetch": config.cache.prefetch_enabled,
        "cachePrefetchTrigger": config.cache.prefetch_trigger_secs,
        "cachePrefetchEligibility": config.cache.prefetch_eligibility_secs,
        "cacheMaximumEntries": config.cache.max_entries,
        "cacheMinimumRecordTtl": config.cache.min_ttl,
        "cacheMaximumRecordTtl": config.cache.max_ttl,
        "cacheNegativeRecordTtl": config.cache.negative_ttl,
        "maxLogFileDays": config.logging.max_file_days,
    });
    if let Some(until) = temporary_until {
        value["temporaryDisableBlockingTill"] = json!(iso_utc(until));
    }
    Ok(value)
}

async fn settings_get(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match settings_get_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn parse_setting_bool(raw: &str, key: &str) -> Result<bool, CompatError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" => Ok(true),
        "false" | "0" | "off" => Ok(false),
        _ => Err(CompatError::error(format!(
            "Invalid boolean value for '{key}': {raw}"
        ))),
    }
}

fn parse_setting_number<T: FromStr>(raw: &str, key: &str) -> Result<T, CompatError> {
    raw.trim()
        .parse::<T>()
        .map_err(|_| CompatError::error(format!("Invalid value for '{key}': {raw}")))
}

/// Whether a settings change touched anything the block-list loader reads.
pub(crate) fn blocklist_sources_changed(
    before: &tdns_core::config::BlocklistConfig,
    after: &tdns_core::config::BlocklistConfig,
) -> bool {
    before.urls != after.urls
        || before.allowlist_urls != after.allowlist_urls
        || before.files != after.files
        || before.allowlist != after.allowlist
        || before.cache_dir != after.cache_dir
}

fn split_setting_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Split forwarder lines, keeping the `host (pinned-ip)` form intact. A line
/// without parentheses may also hold comma-separated entries.
fn split_forwarder_entries(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains('(') {
            out.push(line.to_owned());
        } else {
            for item in line.split(',') {
                let item = item.trim();
                if !item.is_empty() {
                    out.push(item.to_owned());
                }
            }
        }
    }
    out
}

/// Parse a plain `ip` or `ip:port` forwarder entry. Returns `None` for a
/// scheme URL, hostname or pinned-IP entry (handled as a structured endpoint).
fn parse_plain_forwarder(item: &str, default_port: u16) -> Result<Option<SocketAddr>, CompatError> {
    if item.contains('(') || item.contains("://") {
        return Ok(None);
    }
    if let Ok(socket) = item.parse::<SocketAddr>() {
        if socket.port() == 0 {
            return Err(CompatError::error(format!(
                "Invalid forwarder address '{item}': port must not be zero."
            )));
        }
        return Ok(Some(socket));
    }
    if let Ok(ip) = item.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, default_port)));
    }
    Ok(None)
}

fn split_setting_words(raw: &str) -> Vec<String> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

async fn settings_set_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Settings, Permissions::MODIFY)?;
    ensure_writable(state)?;
    let control = state.control();
    let current = control.configured_config();
    let mut server = current.server.clone();
    let mut zones = current.zones.clone();
    let mut recursion = current.recursion.clone();
    let mut cache = current.cache.clone();
    let mut blocklist = current.blocklist.clone();
    let mut enable_blocking_given = false;
    let mut restart_required: Vec<String> = Vec::new();

    // The protocol applies to forwarder entries without a scheme, so read it
    // first: the form field order must not matter.
    if let Some((_, raw)) = incoming
        .params
        .iter()
        .find(|(key, _)| key.as_str() == "forwarderProtocol")
    {
        recursion.forwarder_protocol = raw
            .trim()
            .parse::<ForwarderProtocol>()
            .map_err(CompatError::error)?;
    }

    for (key, raw) in &incoming.params {
        match key.as_str() {
            "token" => {}
            "enableBlocking" => {
                blocklist.enabled = parse_setting_bool(raw, key)?;
                enable_blocking_given = true;
            }
            "blockingType" => {
                blocklist.mode = match raw.trim().to_ascii_lowercase().as_str() {
                    "nxdomain" => BlockingMode::NxDomain,
                    "refused" => BlockingMode::Refused,
                    "customaddress" | "address" => BlockingMode::Address,
                    _ => {
                        return Err(CompatError::error(format!(
                            "Invalid blocking type '{raw}'."
                        )));
                    }
                };
            }
            "customBlockingAddresses" => {
                for item in split_setting_words(raw) {
                    let address: IpAddr = item.parse().map_err(|_| {
                        CompatError::error(format!("Invalid blocking address '{item}'."))
                    })?;
                    match address {
                        IpAddr::V4(ipv4) => blocklist.block_a = ipv4,
                        IpAddr::V6(ipv6) => blocklist.block_aaaa = ipv6,
                    }
                }
            }
            "blockingAnswerTtl" => blocklist.block_ttl = parse_setting_number(raw, key)?,
            "allowTxtBlockingReport" => blocklist.txt_report = parse_setting_bool(raw, key)?,
            "blockListUrls" => blocklist.urls = split_setting_words(raw),
            "allowListUrls" => blocklist.allowlist_urls = split_setting_words(raw),
            "blockListFilePaths" => {
                blocklist.files = split_setting_lines(raw)
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .collect();
            }
            "allowListDomains" | "allowListFilePaths" => {
                blocklist.allowlist = split_setting_words(raw)
            }
            "recursion" => {
                recursion.mode = raw
                    .trim()
                    .parse::<RecursionMode>()
                    .map_err(CompatError::error)?;
            }
            "recursionNetworkACL" => recursion.network_acl = split_setting_words(raw),
            "forwarderProtocol" => {}
            "forwarders" => {
                let items = split_forwarder_entries(raw);
                if items.is_empty() {
                    recursion.forwarders.clear();
                    recursion.upstream_endpoints.clear();
                } else {
                    let default_port = recursion.forwarder_protocol.default_port();
                    let mut plain = Vec::new();
                    let mut all_plain = recursion.forwarder_protocol != ForwarderProtocol::Doq;
                    if all_plain {
                        for item in &items {
                            match parse_plain_forwarder(item, default_port)? {
                                Some(address) => {
                                    if !plain.contains(&address) {
                                        plain.push(address);
                                    }
                                }
                                None => {
                                    all_plain = false;
                                    break;
                                }
                            }
                        }
                    }
                    if all_plain {
                        recursion.forwarders = plain;
                        recursion.upstream_endpoints.clear();
                    } else {
                        let mut endpoints = Vec::new();
                        for item in &items {
                            endpoints.push(
                                parse_upstream_endpoint(item, recursion.forwarder_protocol)
                                    .map_err(|error| CompatError::error(error.to_string()))?,
                            );
                        }
                        recursion.upstream_endpoints = endpoints;
                        recursion.forwarders.clear();
                    }
                }
            }
            "randomizeName" => recursion.randomize_name = parse_setting_bool(raw, key)?,
            "eDnsClientSubnet" => recursion.ecs_enabled = parse_setting_bool(raw, key)?,
            "eDnsClientSubnetIPv4PrefixLength" => {
                recursion.ecs_ipv4_prefix = parse_setting_number(raw, key)?;
            }
            "eDnsClientSubnetIPv6PrefixLength" => {
                recursion.ecs_ipv6_prefix = parse_setting_number(raw, key)?;
            }
            "eDnsClientSubnetIpv4Override" => {
                let value = raw.trim();
                recursion.ecs_ipv4_override = if value.is_empty() {
                    None
                } else {
                    Some(value.parse::<Ipv4Addr>().map_err(|_| {
                        CompatError::error(format!("Invalid IPv4 ECS override '{value}'."))
                    })?)
                };
            }
            "eDnsClientSubnetIpv6Override" => {
                let value = raw.trim();
                recursion.ecs_ipv6_override = if value.is_empty() {
                    None
                } else {
                    Some(value.parse::<Ipv6Addr>().map_err(|_| {
                        CompatError::error(format!("Invalid IPv6 ECS override '{value}'."))
                    })?)
                };
            }
            "blockListUpdateIntervalHours" => {
                let hours: u64 = parse_setting_number(raw, key)?;
                blocklist.refresh_interval_secs = hours.saturating_mul(3600);
            }
            "resolverRetries" => recursion.retries = parse_setting_number(raw, key)?,
            "resolverTimeout" => recursion.timeout_ms = parse_setting_number(raw, key)?,
            "serveStale" => cache.serve_stale = parse_setting_bool(raw, key)?,
            "serveStaleTtl" => cache.serve_stale_ttl_secs = parse_setting_number(raw, key)?,
            "serveStaleAnswerTtl" => {
                cache.serve_stale_answer_ttl_secs = parse_setting_number(raw, key)?;
            }
            "serveStaleResetTtl" => {
                cache.serve_stale_reset_ttl_secs = parse_setting_number(raw, key)?;
            }
            "serveStaleMaxWaitTime" => {
                cache.serve_stale_max_wait_ms = parse_setting_number(raw, key)?;
            }
            "enableCachePrefetch" => cache.prefetch_enabled = parse_setting_bool(raw, key)?,
            "cachePrefetchTrigger" => {
                cache.prefetch_trigger_secs = parse_setting_number(raw, key)?;
            }
            "cachePrefetchEligibility" => {
                cache.prefetch_eligibility_secs = parse_setting_number(raw, key)?;
            }
            "cacheMinimumRecordTtl" => cache.min_ttl = parse_setting_number(raw, key)?,
            "cacheMaximumRecordTtl" => cache.max_ttl = parse_setting_number(raw, key)?,
            "cacheNegativeRecordTtl" => {
                cache.negative_ttl = parse_setting_number(raw, key)?;
            }
            // Startup-only settings: accepted, but a changed value is reported
            // in `restartRequired` instead of being silently discarded.
            "dnsServerDomain" => {
                if raw.trim() != current.server.domain {
                    restart_required.push("dnsServerDomain".into());
                }
                server.domain = raw.trim().to_owned();
            }
            "defaultRecordTtl" => {
                let value: u32 = parse_setting_number(raw, key)?;
                if value != current.zones.default_ttl {
                    restart_required.push("defaultRecordTtl".into());
                }
                zones.default_ttl = value;
            }
            "defaultNsRecordTtl" | "defaultSoaRecordTtl" => {
                let value: u32 = parse_setting_number(raw, key)?;
                if value != current.zones.default_ttl {
                    restart_required.push(key.clone());
                }
                zones.default_ttl = value;
            }
            "udpPayloadSize" | "ednsUdpPayloadSize" => {
                let value: u16 = parse_setting_number(raw, key)?;
                if value != current.server.max_udp_payload {
                    restart_required.push("udpPayloadSize".into());
                }
                server.max_udp_payload = value;
            }
            "dnssecValidation" => {
                let value = parse_setting_bool(raw, key)?;
                if value != current.recursion.dnssec_validation {
                    restart_required.push("dnssecValidation".into());
                }
                recursion.dnssec_validation = value;
            }
            "qnameMinimization" => {
                let value = parse_setting_bool(raw, key)?;
                if value != current.recursion.qname_minimisation {
                    restart_required.push("qnameMinimization".into());
                }
                recursion.qname_minimisation = value;
            }
            "saveCache" => {
                let value = parse_setting_bool(raw, key)?;
                if value != current.cache.persist {
                    restart_required.push("saveCache".into());
                }
                cache.persist = value;
            }
            "cacheMaximumEntries" => {
                let value: u64 = parse_setting_number(raw, key)?;
                if value != current.cache.max_entries {
                    restart_required.push("cacheMaximumEntries".into());
                }
                cache.max_entries = value;
            }
            "cacheMaximumBytes" => {
                let value: u64 = parse_setting_number(raw, key)?;
                if value != current.cache.max_bytes {
                    restart_required.push("cacheMaximumBytes".into());
                }
                cache.max_bytes = value;
            }
            other => {
                return Err(CompatError::error(format!(
                    "Unsupported setting parameter '{other}'."
                )));
            }
        }
    }

    let mut next = current.clone();
    next.server = server;
    next.zones = zones;
    next.recursion = recursion;
    next.cache = cache;
    next.blocklist = blocklist;
    let before = current.blocklist.clone();
    let outcome = control.apply_full_config(next)?;
    if enable_blocking_given {
        control.blocklist().clear_temporary_disable();
    }
    let _ = outcome;
    let after = control.configured_config().blocklist;
    let reload_blocklist =
        after.enabled && (!before.enabled || blocklist_sources_changed(&before, &after));
    if reload_blocklist {
        match control.reload_blocklist().await {
            Ok(stats) => tracing::info!(
                rules = stats.blocked_rules,
                errors = stats.errors.len(),
                "block list reloaded after settings change"
            ),
            Err(error) => tracing::warn!(%error, "block list reload after settings change failed"),
        }
    }

    let mut response = json!({});
    if !restart_required.is_empty() {
        response["restartRequired"] = json!(restart_required);
    }
    Ok(response)
}

async fn settings_set(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match settings_set_inner(&state, &incoming).await {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn settings_temporary_disable_blocking_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Settings, Permissions::MODIFY)?;
    ensure_writable(state)?;
    let raw = required(incoming, "minutes")?;
    let minutes: i64 = raw
        .trim()
        .parse()
        .map_err(|_| CompatError::error(format!("Invalid value for 'minutes': {raw}")))?;
    if !(0..=525_600).contains(&minutes) {
        return Err(CompatError::error("minutes must be between 0 and 525600."));
    }
    let until = state.control().temporary_disable_blocking(minutes as u64);
    Ok(json!({ "temporaryDisableBlockingTill": iso_utc(until) }))
}

async fn settings_temporary_disable_blocking(
    State(state): State<ApiState>,
    request: Request,
) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match settings_temporary_disable_blocking_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn override_domain_inner(
    state: &ApiState,
    incoming: &Incoming,
    section: Section,
    flag: Permissions,
    action: fn(&ServerControl, &str) -> tdns_core::Result<bool>,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, section, flag)?;
    ensure_writable(state)?;
    let domain = required(incoming, "domain")?;
    action(state.control(), domain)?;
    Ok(json!({}))
}

async fn allowed_add(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match override_domain_inner(
        &state,
        &incoming,
        Section::Allowed,
        Permissions::MODIFY,
        |control, domain| control.blocklist().allow_domain(domain),
    ) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn allowed_delete(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match override_domain_inner(
        &state,
        &incoming,
        Section::Allowed,
        Permissions::DELETE,
        |control, domain| control.blocklist().unallow_domain(domain),
    ) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn blocked_add(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match override_domain_inner(
        &state,
        &incoming,
        Section::Blocked,
        Permissions::MODIFY,
        |control, domain| control.blocklist().block_domain(domain),
    ) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn logs_query_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Logs, Permissions::VIEW)?;

    let mut page_number: i64 = match incoming.get("pageNumber") {
        Some(raw) => raw
            .trim()
            .parse()
            .map_err(|_| CompatError::error(format!("Invalid value for 'pageNumber': {raw}")))?,
        None => 1,
    };
    if page_number == 0 {
        page_number = 1;
    }
    let entries_per_page: usize = match incoming.get("entriesPerPage") {
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|value| (1..=1000).contains(value))
            .ok_or_else(|| {
                CompatError::error(format!(
                    "Invalid value for 'entriesPerPage': {raw} (must be between 1 and 1000)"
                ))
            })?,
        None => 25,
    };
    let descending = opt_bool(incoming, "descendingOrder", true)?;

    let start = match incoming
        .get("start")
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => Some(
            parse_datetime_utc(raw)
                .ok_or_else(|| CompatError::error("Invalid start date format."))?,
        ),
        None => None,
    };
    let end = match incoming.get("end").map(str::trim).filter(|v| !v.is_empty()) {
        Some(raw) => Some(
            parse_datetime_utc(raw)
                .ok_or_else(|| CompatError::error("Invalid end date format."))?,
        ),
        None => None,
    };

    let client_filter = match incoming
        .get("clientIpAddress")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => {
            let address: IpAddr = raw.parse().map_err(|_| {
                CompatError::error(format!("Invalid value for 'clientIpAddress': {raw}"))
            })?;
            Some(normalize_client_ip(address).to_string())
        }
        None => None,
    };

    let protocol_filter = incoming
        .get("protocol")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|raw| {
            let known = ["udp", "tcp", "https", "tls", "quic"];
            if !known.contains(&raw.to_ascii_lowercase().as_str()) {
                return Err(CompatError::error(format!(
                    "Invalid value for 'protocol': {raw}"
                )));
            }
            Ok(raw.to_ascii_lowercase())
        })
        .transpose()?;
    let response_type_filter = incoming
        .get("responseType")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase);
    let rcode_filter = incoming
        .get("rcode")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_uppercase);
    let qtype_filter = incoming
        .get("qtype")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_uppercase);
    let qclass_filter = incoming
        .get("qclass")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_uppercase);
    let qname_filter = incoming
        .get("qname")
        .map(str::trim)
        .map(|value| value.trim_end_matches('.').to_ascii_lowercase());

    let mut entries = state.control().stats().recent_queries();
    if !descending {
        entries.reverse();
    }
    entries.retain(|entry| {
        if let Some(start) = start
            && entry.timestamp_unix < start
        {
            return false;
        }
        if let Some(end) = end
            && entry.timestamp_unix > end
        {
            return false;
        }
        if let Some(client) = &client_filter
            && &entry.client != client
        {
            return false;
        }
        if let Some(protocol) = &protocol_filter
            && entry.protocol.to_ascii_lowercase() != *protocol
        {
            return false;
        }
        if let Some(response_type) = &response_type_filter
            && entry.response_type.to_ascii_lowercase() != *response_type
        {
            return false;
        }
        if let Some(rcode) = &rcode_filter
            && entry.rcode.to_ascii_uppercase() != *rcode
        {
            return false;
        }
        if let Some(qname) = &qname_filter {
            if qname.contains('*') {
                if !wildcard_match(qname, &entry.domain) {
                    return false;
                }
            } else if &entry.domain != qname {
                return false;
            }
        }
        if let Some(qtype) = &qtype_filter
            && entry.query_type.to_ascii_uppercase() != *qtype
        {
            return false;
        }
        if let Some(qclass) = &qclass_filter
            && qclass != "IN"
        {
            return false;
        }
        true
    });

    let total_entries = entries.len();
    let total_pages = total_entries.div_ceil(entries_per_page);
    let effective_page = if total_pages < 1 {
        1
    } else if page_number > total_pages as i64 || page_number < 0 {
        total_pages as i64
    } else {
        page_number
    };
    let offset = (effective_page as usize - 1).saturating_mul(entries_per_page);
    let page_entries: Vec<Value> = entries
        .iter()
        .skip(offset)
        .take(entries_per_page)
        .enumerate()
        .map(|(index, entry)| {
            let mut object = Map::new();
            object.insert("rowNumber".into(), json!(offset + index + 1));
            object.insert("timestamp".into(), json!(iso_utc(entry.timestamp_unix)));
            object.insert("clientIpAddress".into(), json!(entry.client));
            object.insert("protocol".into(), json!(entry.protocol));
            object.insert("responseType".into(), json!(entry.response_type));
            object.insert("rcode".into(), json!(entry.rcode));
            object.insert("qname".into(), json!(entry.domain));
            object.insert("qtype".into(), json!(entry.query_type));
            object.insert("qclass".into(), json!("IN"));
            object.insert("answer".into(), json!(""));
            Value::Object(object)
        })
        .collect();

    Ok(json!({
        "pageNumber": effective_page,
        "totalPages": total_pages,
        "totalEntries": total_entries,
        "entries": page_entries,
    }))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if index == 0 {
            let Some(stripped) = rest.strip_prefix(part) else {
                return false;
            };
            rest = stripped;
        } else if index == parts.len() - 1 && !pattern.ends_with('*') {
            return rest.ends_with(part);
        } else if let Some(found) = rest.find(part) {
            rest = &rest[found + part.len()..];
        } else {
            return false;
        }
    }
    true
}

async fn logs_query(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match logs_query_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn blocked_delete(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match override_domain_inner(
        &state,
        &incoming,
        Section::Blocked,
        Permissions::DELETE,
        |control, domain| control.blocklist().unblock_domain(domain),
    ) {
        Ok(value) => wrapped_ok(&state, value),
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
    let disabled = control
        .zones()
        .zone_meta(&info.name)
        .is_some_and(|meta| meta.disabled);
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
        RData::ANAME(target) => json!({"aname": name_text(&target.0)}),
        RData::CAA(caa) => json!({
            "flags": caa.flags(),
            "tag": caa.tag,
            "value": String::from_utf8_lossy(&caa.value),
        }),
        RData::NAPTR(naptr) => json!({
            "order": naptr.order,
            "preference": naptr.preference,
            "flags": String::from_utf8_lossy(&naptr.flags),
            "services": String::from_utf8_lossy(&naptr.services),
            "regexp": String::from_utf8_lossy(&naptr.regexp),
            "replacement": name_text(&naptr.replacement),
        }),
        RData::SSHFP(sshfp) => {
            let algorithm = u8::from(sshfp.algorithm);
            let fingerprint_type = u8::from(sshfp.fingerprint_type);
            json!({
                "algorithm": sshfp_algorithm_name(algorithm),
                "fingerprintType": sshfp_fingerprint_name(fingerprint_type),
                "fingerprint": hex::encode_upper(&sshfp.fingerprint),
            })
        }
        RData::TLSA(tlsa) => {
            let usage = u8::from(tlsa.cert_usage);
            let selector = u8::from(tlsa.selector);
            let matching = u8::from(tlsa.matching);
            json!({
                "certificateUsage": tlsa_usage_name(usage),
                "selector": tlsa_selector_name(selector),
                "matchingType": tlsa_matching_name(matching),
                "certificateAssociationData": hex::encode_upper(&tlsa.cert_data),
            })
        }
        RData::DNSSEC(DNSSECRData::DS(ds)) => {
            let algorithm_number: u8 = ds.algorithm().into();
            let digest_type_number: u8 = ds.digest_type().into();
            json!({
                "keyTag": ds.key_tag(),
                "algorithm": ds.algorithm().to_string(),
                "algorithmNumber": algorithm_number,
                "digestType": ds_digest_name(digest_type_number),
                "digestTypeNumber": digest_type_number,
                "digest": hex::encode_upper(ds.digest()),
            })
        }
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
        .list_all()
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

/// Parse `type` and the type-specific parameters (`primaryNameServerAddresses`,
/// `forwarder`, `protocol`, `tsigKeyName`) shared by create and convert.
fn parse_zone_kind(state: &ApiState, incoming: &Incoming) -> Result<ZoneKind, CompatError> {
    let type_input = incoming
        .get("type")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Primary");
    match type_input.to_ascii_lowercase().as_str() {
        "primary" => Ok(ZoneKind::Primary),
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
            Ok(ZoneKind::Secondary {
                primaries,
                tsig_key,
            })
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
            Ok(ZoneKind::Stub {
                primaries: parse_host_sockets(addresses, 53, "primaryNameServerAddresses")?,
            })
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
            Ok(ZoneKind::Forwarder { targets })
        }
        other => Err(CompatError::error(format!(
            "Zone type not supported: {other}"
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
    let kind = parse_zone_kind(state, incoming)?;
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

const DS_ALGORITHMS: &[(&str, u8)] = &[
    ("RSAMD5", 1),
    ("DSA", 3),
    ("RSASHA1", 5),
    ("RSASHA1-NSEC3-SHA1", 7),
    ("RSASHA256", 8),
    ("RSASHA512", 10),
    ("ECDSAP256SHA256", 13),
    ("ECDSAP384SHA384", 14),
    ("ED25519", 15),
    ("ED448", 16),
];

const DS_DIGEST_TYPES: &[(&str, u8)] = &[
    ("SHA1", 1),
    ("SHA-1", 1),
    ("SHA256", 2),
    ("SHA-256", 2),
    ("GOST", 3),
    ("SHA384", 4),
    ("SHA-384", 4),
];

const SSHFP_ALGORITHMS: &[(&str, u8)] = &[
    ("RESERVED", 0),
    ("RSA", 1),
    ("DSA", 2),
    ("ECDSA", 3),
    ("ED25519", 4),
    ("ED448", 6),
];

const SSHFP_FINGERPRINT_TYPES: &[(&str, u8)] = &[
    ("RESERVED", 0),
    ("SHA1", 1),
    ("SHA-1", 1),
    ("SHA256", 2),
    ("SHA-256", 2),
];

const TLSA_USAGES: &[(&str, u8)] = &[
    ("PKIX-TA", 0),
    ("PKIX-EE", 1),
    ("DANE-TA", 2),
    ("DANE-EE", 3),
    ("PRIVATE", 255),
];

const TLSA_SELECTORS: &[(&str, u8)] = &[("FULL", 0), ("CERT", 0), ("SPKI", 1), ("PRIVATE", 255)];

const TLSA_MATCHING_TYPES: &[(&str, u8)] = &[
    ("FULL", 0),
    ("SHA2-256", 1),
    ("SHA256", 1),
    ("SHA2-512", 2),
    ("SHA512", 2),
    ("PRIVATE", 255),
];

fn parse_u8_field(incoming: &Incoming, key: &str) -> Result<u8, CompatError> {
    let raw = required(incoming, key)?.trim();
    raw.parse::<u8>()
        .map_err(|_| CompatError::error(format!("Invalid value for '{key}': {raw}")))
}

fn parse_u8_named(value: &str, names: &[(&str, u8)], field: &str) -> Result<u8, CompatError> {
    let trimmed = value.trim();
    if let Ok(number) = trimmed.parse::<u8>() {
        return Ok(number);
    }
    let normalized = trimmed.to_ascii_uppercase().replace('_', "-");
    names
        .iter()
        .find(|(name, _)| *name == normalized)
        .map(|(_, value)| *value)
        .ok_or_else(|| CompatError::error(format!("Invalid value for '{field}': {value:?}")))
}

fn parse_hex_field(value: &str, field: &str) -> Result<Vec<u8>, CompatError> {
    let cleaned: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let cleaned = cleaned.strip_prefix("0x").unwrap_or(&cleaned);
    hex::decode(cleaned)
        .map_err(|_| CompatError::error(format!("Invalid hex value for '{field}'.")))
}

fn sshfp_algorithm_name(value: u8) -> String {
    match value {
        0 => "Reserved".to_owned(),
        1 => "RSA".to_owned(),
        2 => "DSA".to_owned(),
        3 => "ECDSA".to_owned(),
        4 => "ED25519".to_owned(),
        6 => "ED448".to_owned(),
        other => other.to_string(),
    }
}

fn sshfp_fingerprint_name(value: u8) -> String {
    match value {
        0 => "Reserved".to_owned(),
        1 => "SHA1".to_owned(),
        2 => "SHA256".to_owned(),
        other => other.to_string(),
    }
}

fn tlsa_usage_name(value: u8) -> String {
    match value {
        0 => "PKIX-TA".to_owned(),
        1 => "PKIX-EE".to_owned(),
        2 => "DANE-TA".to_owned(),
        3 => "DANE-EE".to_owned(),
        255 => "PRIVATE".to_owned(),
        other => other.to_string(),
    }
}

fn tlsa_selector_name(value: u8) -> String {
    match value {
        0 => "Cert".to_owned(),
        1 => "SPKI".to_owned(),
        255 => "PrivSel".to_owned(),
        other => other.to_string(),
    }
}

fn tlsa_matching_name(value: u8) -> String {
    match value {
        0 => "FULL".to_owned(),
        1 => "SHA2-256".to_owned(),
        2 => "SHA2-512".to_owned(),
        255 => "PRIVATE".to_owned(),
        other => other.to_string(),
    }
}

fn ds_digest_name(value: u8) -> String {
    match value {
        1 => "SHA1".to_owned(),
        2 => "SHA256".to_owned(),
        3 => "GOST".to_owned(),
        4 => "SHA384".to_owned(),
        other => other.to_string(),
    }
}

fn build_txt(
    owner: &Name,
    ttl: u32,
    base64_values: &[&str],
    text: Option<&str>,
    split_text: bool,
) -> Result<Record, CompatError> {
    if !base64_values.is_empty() {
        let mut chunks = Vec::new();
        for raw in base64_values {
            for item in raw.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(item)
                    .map_err(|_| {
                        CompatError::error("Invalid base64 value in 'characterStringsBase64'.")
                    })?;
                if decoded.len() > 255 {
                    return Err(CompatError::error(
                        "A TXT character-string cannot exceed 255 bytes.",
                    ));
                }
                chunks.push(decoded);
            }
        }
        if chunks.is_empty() {
            chunks.push(Vec::new());
        }
        return rr::txt_chunks(owner.clone(), ttl, chunks)
            .map_err(|error| CompatError::error(error.to_string()));
    }
    let text = text.ok_or_else(|| CompatError::error("Parameter 'text' missing."))?;
    if !split_text {
        return Ok(rr::txt(owner.clone(), ttl, text.to_owned()));
    }
    let chunks = split_character_strings(text)?;
    rr::txt_chunks(owner.clone(), ttl, chunks)
        .map_err(|error| CompatError::error(error.to_string()))
}

fn split_character_strings(text: &str) -> Result<Vec<Vec<u8>>, CompatError> {
    let mut chunks = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let decoded = unescape_dns_text(line);
        if decoded.len() > 255 {
            return Err(CompatError::error(
                "A TXT character-string cannot exceed 255 bytes.",
            ));
        }
        chunks.push(decoded);
    }
    if chunks.is_empty() {
        chunks.push(Vec::new());
    }
    Ok(chunks)
}

fn unescape_dns_text(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            match bytes[index + 1] {
                b'n' => {
                    out.push(b'\n');
                    index += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    index += 2;
                }
                b't' => {
                    out.push(b'\t');
                    index += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    index += 2;
                }
                b'"' => {
                    out.push(b'"');
                    index += 2;
                }
                digit
                    if digit.is_ascii_digit()
                        && index + 3 < bytes.len()
                        && bytes[index + 2].is_ascii_digit()
                        && bytes[index + 3].is_ascii_digit() =>
                {
                    let value = u16::from(bytes[index + 1] - b'0') * 100
                        + u16::from(bytes[index + 2] - b'0') * 10
                        + u16::from(bytes[index + 3] - b'0');
                    out.push((value & 0xff) as u8);
                    index += 4;
                }
                other => {
                    out.push(other);
                    index += 2;
                }
            }
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    out
}

/// Full reverse-domain name of an address at the given prefix length
/// (`/32` or `/24` for IPv4, `/128` or `/64` for IPv6).
fn reverse_fqdn(address: IpAddr, prefix: u8) -> Result<Name, CompatError> {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let count = usize::from(prefix.min(32).div_ceil(8)).min(4);
            let labels: Vec<String> = octets[..count].iter().rev().map(u8::to_string).collect();
            parse_dns_name(&format!("{}.in-addr.arpa", labels.join(".")))
        }
        IpAddr::V6(v6) => {
            let count = usize::from(prefix.min(128).div_ceil(4)).min(32);
            let mut nibbles = Vec::with_capacity(32);
            for octet in v6.octets() {
                nibbles.push(format!("{:x}", octet >> 4));
                nibbles.push(format!("{:x}", octet & 0x0f));
            }
            nibbles.truncate(count);
            nibbles.reverse();
            parse_dns_name(&format!("{}.ip6.arpa", nibbles.join(".")))
        }
    }
}

/// Create (or find) the reverse zone for `address` and add a PTR record for
/// `domain` when the request asked for one (`ptr` and `createPtrZone`).
fn add_ptr_record(
    state: &ApiState,
    principal: &Principal,
    domain: &Name,
    address: IpAddr,
    ttl: u32,
    create_ptr_zone: bool,
) -> Result<(), CompatError> {
    let exact = reverse_fqdn(address, if address.is_ipv4() { 32 } else { 128 })?;
    let zones = state.control().zones();
    let mut zone_name = match zones.find_kind_zone(&exact) {
        Some((zone, _)) => zone.info().name,
        None => {
            if !create_ptr_zone {
                return Err(CompatError::error(
                    "No reverse zone available to add PTR record.",
                ));
            }
            let zone_prefix = if address.is_ipv4() { 24 } else { 64 };
            let zone_name = reverse_fqdn(address, zone_prefix)?;
            let zone_text = name_text(&zone_name);
            if !principal.can(Section::Zones, Permissions::MODIFY, Some(&zone_text)) {
                return Err(CompatError::error(
                    "Cannot create reverse zone to add PTR record: access was denied.",
                ));
            }
            zones
                .create_with_options(&zone_name, ZoneCreateOptions::default())
                .map_err(|error| {
                    CompatError::error(format!(
                        "Failed to create reverse zone to add PTR record: {zone_text}: {error}"
                    ))
                })?;
            zone_name
        }
    };
    let zone_text = name_text(&zone_name);
    if !principal.can(Section::Zones, Permissions::MODIFY, Some(&zone_text)) {
        return Err(CompatError::error(
            "Cannot update reverse zone to add PTR record: access was denied.",
        ));
    }
    let Some((zone, kind)) = zones.find_kind_zone(&zone_name) else {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    };
    zone_name = zone.info().name;
    if !matches!(kind, ZoneKind::Primary | ZoneKind::Forwarder { .. }) {
        return Err(CompatError::error(format!(
            "Reverse zone '{zone_text}' is not a primary or forwarder zone."
        )));
    }
    let record = rr::ptr(exact, ttl, domain.clone());
    let existing = zones.records(&zone_name)?;
    if !existing
        .iter()
        .any(|candidate| candidate.name == record.name && candidate.data == record.data)
    {
        zones.add_records(&zone_name, std::slice::from_ref(&record))?;
    }
    Ok(())
}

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
            let base64_values = incoming.all_values("characterStringsBase64");
            let text = alt(incoming, &["text", "value"]);
            let split_text = opt_bool(incoming, "splitText", false)?;
            (
                build_txt(owner, ttl, &base64_values, text, split_text)?,
                false,
            )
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
        RecordType::ANAME => {
            let target = parse_dns_name(required_alt(incoming, &["aname", "value"], "aname")?)?;
            (rr::aname(owner.clone(), ttl, target), false)
        }
        RecordType::CAA => {
            let flags = parse_u8_field(incoming, "flags")?;
            let tag = required(incoming, "tag")?.trim();
            if tag.is_empty() || !tag.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(CompatError::error(format!("Invalid CAA tag: {tag:?}")));
            }
            let value = required(incoming, "value")?;
            (
                rr::caa(owner.clone(), ttl, flags, tag, value)
                    .map_err(|error| CompatError::error(error.to_string()))?,
                false,
            )
        }
        RecordType::DS => {
            let key_tag = required_u16(incoming, "keyTag")?;
            let algorithm =
                parse_u8_named(required(incoming, "algorithm")?, DS_ALGORITHMS, "algorithm")?;
            let digest_type = parse_u8_named(
                required(incoming, "digestType")?,
                DS_DIGEST_TYPES,
                "digestType",
            )?;
            let digest = parse_hex_field(
                required_alt(incoming, &["digest", "value"], "digest")?,
                "digest",
            )?;
            (
                rr::ds(owner.clone(), ttl, key_tag, algorithm, digest_type, digest),
                false,
            )
        }
        RecordType::SSHFP => {
            let algorithm = parse_u8_named(
                required(incoming, "sshfpAlgorithm")?,
                SSHFP_ALGORITHMS,
                "sshfpAlgorithm",
            )?;
            let fingerprint_type = parse_u8_named(
                required(incoming, "sshfpFingerprintType")?,
                SSHFP_FINGERPRINT_TYPES,
                "sshfpFingerprintType",
            )?;
            let fingerprint =
                parse_hex_field(required(incoming, "sshfpFingerprint")?, "sshfpFingerprint")?;
            (
                rr::sshfp(owner.clone(), ttl, algorithm, fingerprint_type, fingerprint),
                false,
            )
        }
        RecordType::TLSA => {
            let cert_usage = parse_u8_named(
                required(incoming, "tlsaCertificateUsage")?,
                TLSA_USAGES,
                "tlsaCertificateUsage",
            )?;
            let selector = parse_u8_named(
                required(incoming, "tlsaSelector")?,
                TLSA_SELECTORS,
                "tlsaSelector",
            )?;
            let matching = parse_u8_named(
                required(incoming, "tlsaMatchingType")?,
                TLSA_MATCHING_TYPES,
                "tlsaMatchingType",
            )?;
            let data = parse_hex_field(
                required(incoming, "tlsaCertificateAssociationData")?,
                "tlsaCertificateAssociationData",
            )?;
            (
                rr::tlsa(owner.clone(), ttl, cert_usage, selector, matching, data),
                false,
            )
        }
        RecordType::NAPTR => {
            let order = required_u16(incoming, "naptrOrder")?;
            let preference = required_u16(incoming, "naptrPreference")?;
            let flags = incoming.get("naptrFlags").unwrap_or("");
            let services = incoming.get("naptrServices").unwrap_or("");
            let regexp = incoming.get("naptrRegexp").unwrap_or("");
            let replacement = match incoming
                .get("naptrReplacement")
                .map(str::trim)
                .filter(|value| !value.is_empty() && *value != ".")
            {
                Some(value) => parse_dns_name(value)?,
                None => Name::root(),
            };
            (
                rr::naptr(
                    owner.clone(),
                    ttl,
                    order,
                    preference,
                    flags.as_bytes(),
                    services.as_bytes(),
                    regexp.as_bytes(),
                    replacement,
                ),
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
    let record_type = parse_record_type(required(incoming, "type")?)?;
    let ttl = match incoming.get("ttl") {
        Some(value) => parse_ttl_value(value)?,
        None => state.control().config().zones.default_ttl,
    };
    let overwrite = opt_bool(incoming, "overwrite", false)?;
    let (record, force_overwrite) =
        build_record(incoming, &domain, ttl, record_type, Some(incoming.client))?;
    if opt_bool(incoming, "ptr", false)? {
        let address = match &record.data {
            RData::A(address) => Some(IpAddr::V4(address.0)),
            RData::AAAA(address) => Some(IpAddr::V6(address.0)),
            _ => None,
        };
        if let Some(address) = address {
            let create_ptr_zone = opt_bool(incoming, "createPtrZone", false)?;
            add_ptr_record(state, &principal, &domain, address, ttl, create_ptr_zone)?;
        }
    }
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
    // Deleting an A/AAAA record also removes a matching PTR record from the
    // reverse zone, as upstream does.
    let address = match &record.data {
        RData::A(address) => Some(IpAddr::V4(address.0)),
        RData::AAAA(address) => Some(IpAddr::V6(address.0)),
        _ => None,
    };
    if let Some(address) = address
        && let Ok(ptr_name) = reverse_fqdn(address, if address.is_ipv4() { 32 } else { 128 })
        && let Some((reverse_zone, kind)) = zones.find_kind_zone(&ptr_name)
        && matches!(kind, ZoneKind::Primary | ZoneKind::Forwarder { .. })
    {
        let reverse_name = reverse_zone.info().name;
        if principal.can(
            Section::Zones,
            Permissions::DELETE,
            Some(&name_text(&reverse_name)),
        ) {
            let ptr_records: Vec<Record> = zones
                .records(&reverse_name)?
                .into_iter()
                .filter(|candidate| {
                    candidate.name.canonical() == ptr_name.canonical()
                        && matches!(&candidate.data, RData::PTR(target) if target.0.canonical() == domain.canonical())
                })
                .collect();
            if !ptr_records.is_empty() {
                zones.remove_records(&reverse_name, &ptr_records)?;
            }
        }
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Record update
// ---------------------------------------------------------------------------

fn pick<'a>(
    incoming: &'a Incoming,
    new_keys: &[&str],
    old_keys: &[&str],
    new: bool,
) -> Option<&'a str> {
    if new && let Some(value) = new_keys.iter().find_map(|key| incoming.get(key)) {
        return Some(value);
    }
    old_keys.iter().find_map(|key| incoming.get(key))
}

fn pick_required<'a>(
    incoming: &'a Incoming,
    new_keys: &[&str],
    old_keys: &[&str],
    new: bool,
    label: &str,
) -> Result<&'a str, CompatError> {
    pick(incoming, new_keys, old_keys, new)
        .ok_or_else(|| CompatError::error(format!("Parameter '{label}' missing.")))
}

/// Build the old (when `new == false`) or new revision of a record for
/// `/api/zones/records/update`.
fn build_update_record(
    incoming: &Incoming,
    owner: &Name,
    ttl: u32,
    record_type: RecordType,
    new: bool,
) -> Result<Record, CompatError> {
    let u16_field = |new_keys: &[&str], old_key: &str, label: &str| -> Result<u16, CompatError> {
        let raw = pick_required(incoming, new_keys, &[old_key], new, label)?;
        raw.trim()
            .parse::<u16>()
            .map_err(|_| CompatError::error(format!("Invalid value for '{label}': {raw}")))
    };
    let u8_field = |new_keys: &[&str], old_key: &str, label: &str| -> Result<u8, CompatError> {
        let raw = pick_required(incoming, new_keys, &[old_key], new, label)?;
        raw.trim()
            .parse::<u8>()
            .map_err(|_| CompatError::error(format!("Invalid value for '{label}': {raw}")))
    };
    let named_u8 = |new_keys: &[&str], old_key: &str, names: &[(&str, u8)], label: &str| {
        let raw = pick_required(incoming, new_keys, &[old_key], new, label)?;
        parse_u8_named(raw, names, label)
    };
    let record = match record_type {
        RecordType::A => {
            let value = pick_required(
                incoming,
                &["newIpAddress", "newValue"],
                &["ipAddress", "value"],
                new,
                "ipAddress",
            )?;
            rr::a(owner.clone(), ttl, parse_ipv4(value, None)?)
        }
        RecordType::AAAA => {
            let value = pick_required(
                incoming,
                &["newIpAddress", "newValue"],
                &["ipAddress", "value"],
                new,
                "ipAddress",
            )?;
            rr::aaaa(owner.clone(), ttl, parse_ipv6(value, None)?)
        }
        RecordType::NS => {
            let value = pick_required(
                incoming,
                &["newNameServer", "newValue"],
                &["nameServer", "value"],
                new,
                "nameServer",
            )?;
            rr::ns(owner.clone(), ttl, parse_dns_name(value)?)
        }
        RecordType::CNAME => {
            let value = pick_required(
                incoming,
                &["newCname", "newValue"],
                &["cname", "value"],
                new,
                "cname",
            )?;
            let target = parse_dns_name(value)?;
            if target.canonical() == owner.canonical() {
                return Err(CompatError::error(
                    "CNAME domain name cannot be same as that of the record name.",
                ));
            }
            rr::cname(owner.clone(), ttl, target)
        }
        RecordType::PTR => {
            let value = pick_required(
                incoming,
                &["newPtrName", "newValue"],
                &["ptrName", "value"],
                new,
                "ptrName",
            )?;
            rr::ptr(owner.clone(), ttl, parse_dns_name(value)?)
        }
        RecordType::MX => {
            let preference = u16_field(&["newPreference"], "preference", "preference")?;
            let exchange = pick_required(
                incoming,
                &["newExchange", "newValue"],
                &["exchange", "value"],
                new,
                "exchange",
            )?;
            rr::mx(owner.clone(), ttl, preference, parse_dns_name(exchange)?)
        }
        RecordType::TXT => {
            if new {
                let base64_values: Vec<&str> = incoming.all_values("newCharacterStringsBase64");
                let text = alt(incoming, &["newText", "newValue"])
                    .or_else(|| alt(incoming, &["text", "value"]));
                let split = match incoming.get("newSplitText") {
                    Some(value) => value.eq_ignore_ascii_case("true"),
                    None => opt_bool(incoming, "splitText", false)?,
                };
                build_txt(owner, ttl, &base64_values, text, split)?
            } else {
                let base64_values = incoming.all_values("characterStringsBase64");
                let text = alt(incoming, &["text", "value"]);
                let split = opt_bool(incoming, "splitText", false)?;
                build_txt(owner, ttl, &base64_values, text, split)?
            }
        }
        RecordType::SRV => {
            let priority = u16_field(&["newPriority"], "priority", "priority")?;
            let weight = u16_field(&["newWeight"], "weight", "weight")?;
            let port = u16_field(&["newPort"], "port", "port")?;
            let target = pick_required(
                incoming,
                &["newTarget", "newValue"],
                &["target", "value"],
                new,
                "target",
            )?;
            rr::srv(
                owner.clone(),
                ttl,
                priority,
                weight,
                port,
                parse_dns_name(target)?,
            )
        }
        RecordType::ANAME => {
            let value = pick_required(
                incoming,
                &["newAname", "newValue"],
                &["aname", "value"],
                new,
                "aname",
            )?;
            rr::aname(owner.clone(), ttl, parse_dns_name(value)?)
        }
        RecordType::CAA => {
            let flags = u8_field(&["newFlags"], "flags", "flags")?;
            let tag = pick_required(incoming, &["newTag"], &["tag"], new, "tag")?;
            let value = pick_required(incoming, &["newValue"], &["value"], new, "value")?;
            rr::caa(owner.clone(), ttl, flags, tag.trim(), value)
                .map_err(|error| CompatError::error(error.to_string()))?
        }
        RecordType::DS => {
            let key_tag = u16_field(&["newKeyTag"], "keyTag", "keyTag")?;
            let algorithm = named_u8(&["newAlgorithm"], "algorithm", DS_ALGORITHMS, "algorithm")?;
            let digest_type = named_u8(
                &["newDigestType"],
                "digestType",
                DS_DIGEST_TYPES,
                "digestType",
            )?;
            let digest = pick_required(
                incoming,
                &["newDigest", "newValue"],
                &["digest", "value"],
                new,
                "digest",
            )?;
            rr::ds(
                owner.clone(),
                ttl,
                key_tag,
                algorithm,
                digest_type,
                parse_hex_field(digest, "digest")?,
            )
        }
        RecordType::SSHFP => {
            let algorithm = named_u8(
                &["newSshfpAlgorithm"],
                "sshfpAlgorithm",
                SSHFP_ALGORITHMS,
                "sshfpAlgorithm",
            )?;
            let fingerprint_type = named_u8(
                &["newSshfpFingerprintType"],
                "sshfpFingerprintType",
                SSHFP_FINGERPRINT_TYPES,
                "sshfpFingerprintType",
            )?;
            let fingerprint = pick_required(
                incoming,
                &["newSshfpFingerprint"],
                &["sshfpFingerprint"],
                new,
                "sshfpFingerprint",
            )?;
            rr::sshfp(
                owner.clone(),
                ttl,
                algorithm,
                fingerprint_type,
                parse_hex_field(fingerprint, "sshfpFingerprint")?,
            )
        }
        RecordType::TLSA => {
            let usage = named_u8(
                &["newTlsaCertificateUsage"],
                "tlsaCertificateUsage",
                TLSA_USAGES,
                "tlsaCertificateUsage",
            )?;
            let selector = named_u8(
                &["newTlsaSelector"],
                "tlsaSelector",
                TLSA_SELECTORS,
                "tlsaSelector",
            )?;
            let matching = named_u8(
                &["newTlsaMatchingType"],
                "tlsaMatchingType",
                TLSA_MATCHING_TYPES,
                "tlsaMatchingType",
            )?;
            let data = pick_required(
                incoming,
                &["newTlsaCertificateAssociationData"],
                &["tlsaCertificateAssociationData"],
                new,
                "tlsaCertificateAssociationData",
            )?;
            rr::tlsa(
                owner.clone(),
                ttl,
                usage,
                selector,
                matching,
                parse_hex_field(data, "tlsaCertificateAssociationData")?,
            )
        }
        RecordType::NAPTR => {
            let order = u16_field(&["naptrNewOrder"], "naptrOrder", "naptrOrder")?;
            let preference = u16_field(
                &["naptrNewPreference"],
                "naptrPreference",
                "naptrPreference",
            )?;
            let flags = pick(incoming, &["naptrNewFlags"], &["naptrFlags"], new).unwrap_or("");
            let services =
                pick(incoming, &["naptrNewServices"], &["naptrServices"], new).unwrap_or("");
            let regexp = pick(incoming, &["naptrNewRegexp"], &["naptrRegexp"], new).unwrap_or("");
            let replacement = pick(
                incoming,
                &["naptrNewReplacement"],
                &["naptrReplacement"],
                new,
            )
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != ".");
            let replacement = match replacement {
                Some(value) => parse_dns_name(value)?,
                None => Name::root(),
            };
            rr::naptr(
                owner.clone(),
                ttl,
                order,
                preference,
                flags.as_bytes(),
                services.as_bytes(),
                regexp.as_bytes(),
                replacement,
            )
        }
        other => {
            return Err(CompatError::error(format!(
                "Record type '{}' is not supported by the compatibility API.",
                record_type_mnemonic(other)
            )));
        }
    };
    Ok(record)
}

async fn records_update(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match records_update_inner(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn records_update_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let domain = parse_dns_name(required(incoming, "domain")?)?;
    let (zone_name, _zone) = resolve_zone(state.control(), incoming, &domain)?;
    let zone_text = name_text(&zone_name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let new_domain = match incoming
        .get("newDomain")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => parse_dns_name(value)?,
        None => domain.clone(),
    };
    if !new_domain.is_subdomain_of(&zone_name) {
        return Err(CompatError::error(
            "New domain name must be in the same zone.",
        ));
    }
    let record_type = parse_record_type(required(incoming, "type")?)?;
    let ttl = match incoming.get("ttl") {
        Some(value) => parse_ttl_value(value)?,
        None => state.control().config().zones.default_ttl,
    };
    let old_record = build_update_record(incoming, &domain, 0, record_type, false)?;
    let new_record = build_update_record(incoming, &new_domain, ttl, record_type, true)?;
    let zones = state.control().zones();
    let existing = zones.records(&zone_name)?;
    let found = existing.iter().any(|candidate| {
        candidate.name.canonical() == domain.canonical()
            && candidate.record_type() == record_type
            && candidate.data == old_record.data
    });
    if !found {
        return Err(CompatError::error(
            "Cannot update record: no such record exists.",
        ));
    }
    zones.remove_records(&zone_name, std::slice::from_ref(&old_record))?;
    let matching: Vec<Record> = existing
        .iter()
        .filter(|candidate| {
            candidate.name.canonical() == new_domain.canonical()
                && candidate.record_type() == record_type
                && candidate.data != old_record.data
        })
        .cloned()
        .collect();
    if record_type == RecordType::CNAME && !matching.is_empty() {
        zones.remove_records(&zone_name, &matching)?;
    }
    zones.add_records(&zone_name, std::slice::from_ref(&new_record))?;
    Ok(json!({ "updatedRecord": record_json(&new_record) }))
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

// ---------------------------------------------------------------------------
// Cache browser
// ---------------------------------------------------------------------------

fn normalize_domain_filter(value: Option<&str>) -> String {
    value
        .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

/// Immediate child zone names below `domain` (all names when `domain` is
/// empty), sorted, like upstream's `ListSubDomains`.
fn child_zone_names<'a>(names: impl Iterator<Item = &'a str>, domain: &str) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for name in names {
        let name = name.trim().trim_end_matches('.');
        if name.is_empty() {
            continue;
        }
        if domain.is_empty() {
            if let Some(label) = name.rsplit('.').next() {
                set.insert(label.to_owned());
            }
        } else if let Some(prefix) = name
            .strip_suffix(domain)
            .and_then(|rest| rest.strip_suffix('.'))
            && !prefix.is_empty()
            && let Some(label) = prefix.rsplit('.').next()
        {
            set.insert(format!("{label}.{domain}"));
        }
    }
    set.into_iter().collect()
}

async fn compat_json(
    state: ApiState,
    request: Request,
    handler: fn(&ApiState, &Incoming) -> Result<Value, CompatError>,
) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match handler(&state, &incoming) {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn cache_list_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Cache, Permissions::VIEW)?;
    let domain = normalize_domain_filter(incoming.get("domain"));
    let filter = (!domain.is_empty()).then_some(domain.as_str());
    let entries = state.control().cache().entries(filter).await;
    let zones = child_zone_names(entries.iter().map(|entry| entry.name.as_str()), &domain);
    let records: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "name": entry.name,
                "type": entry.qtype,
                "class": entry.qclass,
                "ttl": entry.ttl_secs,
                "stale": entry.stale,
                "dnssecOk": entry.dnssec_ok,
                "security": entry.security,
                "records": entry.records,
            })
        })
        .collect();
    Ok(json!({ "domain": domain, "zones": zones, "records": records }))
}

async fn cache_list(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match cache_list_inner(&state, &incoming).await {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

async fn cache_delete_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Cache, Permissions::DELETE)?;
    ensure_writable(state)?;
    let domain = normalize_domain_filter(incoming.get("domain"));
    let deleted = state.control().cache().delete_subtree(&domain).await;
    Ok(json!({ "deleted": deleted }))
}

async fn cache_delete(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    match cache_delete_inner(&state, &incoming).await {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

// ---------------------------------------------------------------------------
// Allowed / Blocked manual overrides
// ---------------------------------------------------------------------------

fn override_list_inner(
    state: &ApiState,
    incoming: &Incoming,
    section: Section,
    blocked: bool,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, section, Permissions::VIEW)?;
    let domain = normalize_domain_filter(incoming.get("domain"));
    let blocklist = state.control().blocklist();
    let all = if blocked {
        blocklist.blocked_overrides()
    } else {
        blocklist.allowed_overrides()
    };
    let mut domains: Vec<String> = all
        .into_iter()
        .map(|item| normalize_domain_filter(Some(&item)))
        .filter(|item| {
            !item.is_empty()
                && (domain.is_empty() || item == &domain || item.ends_with(&format!(".{domain}")))
        })
        .collect();
    let zones = child_zone_names(domains.iter().map(String::as_str), &domain);
    domains.sort();
    domains.dedup();
    Ok(json!({
        "domain": domain,
        "zones": zones,
        "records": [],
        "domains": domains,
    }))
}

fn override_flush_inner(
    state: &ApiState,
    incoming: &Incoming,
    section: Section,
    blocked: bool,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, section, Permissions::MODIFY)?;
    ensure_writable(state)?;
    let control = state.control();
    let blocklist = control.blocklist();
    let all = if blocked {
        blocklist.blocked_overrides()
    } else {
        blocklist.allowed_overrides()
    };
    for domain in all {
        if blocked {
            blocklist.unblock_domain(&domain)?;
        } else {
            blocklist.unallow_domain(&domain)?;
        }
    }
    Ok(json!({}))
}

fn override_import_inner(
    state: &ApiState,
    incoming: &Incoming,
    section: Section,
    blocked: bool,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, section, Permissions::MODIFY)?;
    ensure_writable(state)?;
    let param = if blocked {
        "blockedZones"
    } else {
        "allowedZones"
    };
    let raw = required(incoming, param)?;
    let control = state.control();
    let blocklist = control.blocklist();
    let mut imported = 0usize;
    for domain in split_setting_words(raw) {
        if blocked {
            blocklist.block_domain(&domain)?;
        } else {
            blocklist.allow_domain(&domain)?;
        }
        imported += 1;
    }
    Ok(json!({ "imported": imported }))
}

async fn override_export_response(
    state: &ApiState,
    incoming: &Incoming,
    section: Section,
    blocked: bool,
    filename: &str,
) -> Response {
    let result = (|| -> Result<String, CompatError> {
        let principal = authenticate(state, incoming)?;
        require_global(&principal, section, Permissions::VIEW)?;
        let blocklist = state.control().blocklist();
        let mut domains: Vec<String> = if blocked {
            blocklist.blocked_overrides()
        } else {
            blocklist.allowed_overrides()
        }
        .into_iter()
        .map(|item| normalize_domain_filter(Some(&item)))
        .filter(|item| !item.is_empty())
        .collect();
        domains.sort();
        domains.dedup();
        if domains.is_empty() {
            Ok(String::new())
        } else {
            Ok(domains.join("\n") + "\n")
        }
    })();
    match result {
        Ok(text) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            );
            (headers, text).into_response()
        }
        Err(error) => compat_error_response(state, error),
    }
}

async fn allowed_list(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_list_inner(state, incoming, Section::Allowed, false)
    })
    .await
}

async fn allowed_flush(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_flush_inner(state, incoming, Section::Allowed, false)
    })
    .await
}

async fn allowed_import(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_import_inner(state, incoming, Section::Allowed, false)
    })
    .await
}

async fn allowed_export(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    override_export_response(
        &state,
        &incoming,
        Section::Allowed,
        false,
        "AllowedZones.txt",
    )
    .await
}

async fn blocked_list(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_list_inner(state, incoming, Section::Blocked, true)
    })
    .await
}

async fn blocked_flush(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_flush_inner(state, incoming, Section::Blocked, true)
    })
    .await
}

async fn blocked_import(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, |state, incoming| {
        override_import_inner(state, incoming, Section::Blocked, true)
    })
    .await
}

async fn blocked_export(State(state): State<ApiState>, request: Request) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    override_export_response(
        &state,
        &incoming,
        Section::Blocked,
        true,
        "BlockedZones.txt",
    )
    .await
}

// ---------------------------------------------------------------------------
// Settings helpers and zone options
// ---------------------------------------------------------------------------

async fn settings_force_update_blocklists(
    State(state): State<ApiState>,
    request: Request,
) -> Response {
    let incoming = match parse_incoming(&state, request).await {
        Ok(incoming) => incoming,
        Err(response) => return response,
    };
    let result = (|| async {
        let principal = authenticate(&state, &incoming)?;
        require_global(&principal, Section::Settings, Permissions::MODIFY)?;
        ensure_writable(&state)?;
        state.control().reload_blocklist().await?;
        Ok::<Value, CompatError>(json!({}))
    })()
    .await;
    match result {
        Ok(value) => wrapped_ok(&state, value),
        Err(error) => compat_error_response(&state, error),
    }
}

fn settings_get_tsig_key_names_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    require_global(&principal, Section::Settings, Permissions::VIEW)?;
    let names: Vec<String> = state
        .control()
        .runtime()
        .tsig_key_configs()
        .iter()
        .map(|key| key.name.clone())
        .collect();
    Ok(json!({ "tsigKeyNames": names }))
}

async fn settings_get_tsig_key_names(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, settings_get_tsig_key_names_inner).await
}

fn zone_options_get_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    require_zone(&principal, &name_text(&name), Permissions::VIEW)?;
    let control = state.control();
    let loaded = control
        .zones()
        .zones_snapshot()
        .into_iter()
        .find(|zone| zone.info().name.canonical() == name);
    let meta = match &loaded {
        Some(zone) => zone.meta().clone(),
        None => control.zones().zone_meta(&name).ok_or_else(|| {
            CompatError::error(format!("No such zone was found: {}", name_text(&name)))
        })?,
    };
    let kind = meta.kind.clone();
    let mut value = json!({
        "name": name_text(&name),
        "type": zone_type_name(&kind),
        "disabled": meta.disabled,
        "notify": meta.notify,
        "isCatalog": meta.is_catalog,
        "catalogZone": meta.catalog_zone,
        "xfrTsigKeys": meta.xfr_tsig_keys,
        "zoneTransferTsigKeyNames": meta.xfr_tsig_keys,
        "updateAcl": meta.update_acl,
        "dynamicUpdateNetworkACL": meta.update_acl,
        "updateTsigKeys": meta.update_tsig_keys,
        "dynamicUpdateTsigKeyNames": meta.update_tsig_keys,
        "notifyNameServers": meta
            .notify_targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "queryAccess": "Allow",
        "queryAccessNetworkACL": [],
        "notifyFailed": false,
        "notifyFailedFor": [],
        "tsigKeyNames": control
            .runtime()
            .tsig_key_configs()
            .iter()
            .map(|key| key.name.clone())
            .collect::<Vec<_>>(),
    });
    if matches!(kind, ZoneKind::Primary | ZoneKind::Secondary { .. }) {
        let dnssec = loaded
            .as_ref()
            .map(|zone| zone.info().dnssec_status)
            .unwrap_or_default();
        let mapped = match dnssec.as_str() {
            "unsigned" => "Unsigned",
            value if value.starts_with("signed-nsec3") => "SignedWithNSEC3",
            value if value.starts_with("signed-nsec") => "SignedWithNSEC",
            _ => "Unsigned",
        };
        value["dnssecStatus"] = json!(mapped);
    }
    match &kind {
        ZoneKind::Secondary {
            primaries,
            tsig_key,
        } => {
            value["primaryNameServerAddresses"] = json!(
                primaries
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
            value["primaryZoneTransferTsigKeyName"] = json!(tsig_key.clone().unwrap_or_default());
        }
        ZoneKind::Stub { primaries } => {
            value["primaryNameServerAddresses"] = json!(
                primaries
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
        }
        ZoneKind::Forwarder { targets } => {
            value["forwarderTargets"] = serde_json::to_value(targets).unwrap_or(Value::Null);
        }
        ZoneKind::Primary => {}
    }
    Ok(value)
}

async fn zone_options_get(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, zone_options_get_inner).await
}

fn zone_options_set_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    require_zone(&principal, &name_text(&name), Permissions::MODIFY)?;
    ensure_writable(state)?;
    for key in incoming.params.keys() {
        if !matches!(
            key.as_str(),
            "token"
                | "zone"
                | "domain"
                | "disabled"
                | "notify"
                | "notifyNameServers"
                | "xfrTsigKeyNames"
                | "zoneTransferTsigKeyNames"
                | "updateAcl"
                | "dynamicUpdateNetworkAcl"
                | "updateTsigKeys"
                | "dynamicUpdateTsigKeyNames"
        ) {
            return Err(CompatError::error(format!(
                "Unsupported zone option '{key}'."
            )));
        }
    }
    let control = state.control();
    let mut xfr_keys: Option<Vec<String>> = None;
    if let Some(raw) = alt(incoming, &["xfrTsigKeyNames", "zoneTransferTsigKeyNames"]) {
        xfr_keys = Some(split_setting_lines(raw));
    }
    let mut update_acl: Option<Vec<String>> = None;
    if let Some(raw) = alt(incoming, &["updateAcl", "dynamicUpdateNetworkAcl"]) {
        let entries = split_setting_words(raw);
        tdns_core::acl::NetworkAcl::parse(&entries)?;
        update_acl = Some(entries);
    }
    let mut update_tsig: Option<Vec<String>> = None;
    if let Some(raw) = alt(incoming, &["updateTsigKeys", "dynamicUpdateTsigKeyNames"]) {
        update_tsig = Some(split_setting_lines(raw));
    }
    let mut notify_targets: Option<Vec<SocketAddr>> = None;
    if let Some(raw) = incoming.get("notifyNameServers") {
        let entries = split_setting_words(raw).join(",");
        notify_targets = if entries.is_empty() {
            Some(Vec::new())
        } else {
            Some(parse_host_sockets(&entries, 53, "notify")?)
        };
    }
    if xfr_keys.is_some()
        || update_acl.is_some()
        || update_tsig.is_some()
        || notify_targets.is_some()
        || incoming.has("notify")
    {
        control.zones().update_meta(&name, |meta| {
            if let Some(keys) = xfr_keys {
                meta.xfr_tsig_keys = keys;
            }
            if let Some(acl) = update_acl {
                meta.update_acl = acl;
            }
            if let Some(keys) = update_tsig {
                meta.update_tsig_keys = keys;
            }
            if let Some(targets) = notify_targets {
                meta.notify_targets = targets;
            }
            if incoming.has("notify")
                && let Ok(notify) = opt_bool(incoming, "notify", true)
            {
                meta.notify = notify;
            }
        })?;
    }
    if incoming.has("disabled") {
        let disabled = opt_bool(incoming, "disabled", false)?;
        control.zones().set_disabled(&name, disabled)?;
    }
    Ok(json!({}))
}

async fn zone_options_set(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, zone_options_set_inner).await
}

fn zones_import_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    require_global(&principal, Section::Zones, Permissions::MODIFY)?;
    let zone_raw = alt(incoming, &["zone", "domain"])
        .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let zone_file = incoming
        .body_text
        .clone()
        .or_else(|| incoming.get("records").map(str::to_owned))
        .ok_or_else(|| CompatError::error("The zone file to import is missing."))?;
    let records = tdns_core::zone::parse_records(&name, &zone_file)?;
    let overwrite = opt_bool(incoming, "overwrite", true)?;
    let overwrite_zone = opt_bool(incoming, "overwriteZone", false)?;
    let overwrite_soa_serial = opt_bool(incoming, "overwriteSoaSerial", false)?;
    zones.import_records(
        &name,
        &records,
        overwrite,
        overwrite_zone,
        overwrite_soa_serial,
    )?;
    Ok(json!({}))
}

async fn zones_import(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, zones_import_inner).await
}

fn zones_clone_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    require_global(&principal, Section::Zones, Permissions::MODIFY)?;
    let zone_raw = required(incoming, "zone")?;
    let source_raw = required(incoming, "sourceZone")?;
    let target = parse_dns_name(zone_raw)?;
    let source = parse_dns_name(source_raw)?;
    let source_text = name_text(&source);
    let target_text = name_text(&target);
    if state.control().zones().find_zone(&source).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {source_text}"
        )));
    }
    require_zone(&principal, &source_text, Permissions::VIEW)?;
    require_zone(&principal, &target_text, Permissions::MODIFY)?;
    state.control().zones().clone_zone(&source, &target)?;
    state.control().trigger_zone_refresh(&target);
    Ok(json!({}))
}

async fn zones_clone(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, zones_clone_inner).await
}

fn zones_convert_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    require_global(&principal, Section::Zones, Permissions::DELETE)?;
    let zone_raw = alt(incoming, &["zone", "domain"])
        .ok_or_else(|| CompatError::error("Parameter 'zone' missing."))?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    if state.control().zones().find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    require_zone(&principal, &zone_text, Permissions::DELETE)?;
    let kind = parse_zone_kind(state, incoming)?;
    state.control().zones().convert(&name, kind, true)?;
    state.control().trigger_zone_refresh(&name);
    Ok(json!({}))
}

async fn zones_convert(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, zones_convert_inner).await
}

// ---------------------------------------------------------------------------
// DNSSEC management
// ---------------------------------------------------------------------------

fn dnssec_status_name(status: &tdns_core::dnssec::DnssecStatus) -> &'static str {
    if status.status == "unsigned" {
        "Unsigned"
    } else if status.nsec3.is_some() {
        "SignedWithNSEC3"
    } else {
        "SignedWithNSEC"
    }
}

fn algorithm_api_name(algorithm: DnssecAlgorithm) -> &'static str {
    match algorithm {
        DnssecAlgorithm::Ed25519 => "ED25519",
        DnssecAlgorithm::EcdsaP256 => "ECDSAP256SHA256",
        DnssecAlgorithm::EcdsaP384 => "ECDSAP384SHA384",
        DnssecAlgorithm::RsaSha256 => "RSASHA256",
    }
}

fn parse_sign_algorithm(incoming: &Incoming) -> Result<DnssecAlgorithm, CompatError> {
    let raw = required(incoming, "algorithm")?.trim();
    if let Some(algorithm) = DnssecAlgorithm::parse(raw) {
        return Ok(algorithm);
    }
    let upper = raw.to_ascii_uppercase();
    let curve = incoming
        .get("curve")
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    match upper.as_str() {
        "EDDSA" => match curve.as_str() {
            "ED25519" => Ok(DnssecAlgorithm::Ed25519),
            other => Err(CompatError::error(format!(
                "EdDSA curve is not supported: {other}"
            ))),
        },
        "ECDSA" => match curve.as_str() {
            "P256" => Ok(DnssecAlgorithm::EcdsaP256),
            "P384" => Ok(DnssecAlgorithm::EcdsaP384),
            other => Err(CompatError::error(format!(
                "ECDSA curve is not supported: {other}"
            ))),
        },
        "RSA" => {
            let hash = incoming
                .get("hashAlgorithm")
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            match hash.as_str() {
                "SHA256" => Ok(DnssecAlgorithm::RsaSha256),
                other => Err(CompatError::error(format!(
                    "RSA hash algorithm is not supported: {other}"
                ))),
            }
        }
        other => Err(CompatError::error(format!(
            "Algorithm is not supported: {other}"
        ))),
    }
}

fn parse_nsec3_params(incoming: &Incoming) -> Result<Nsec3Params, CompatError> {
    let iterations = match incoming.get("iterations") {
        Some(value) => value
            .trim()
            .parse::<u16>()
            .map_err(|_| CompatError::error("Invalid value for 'iterations'."))?,
        None => 0,
    };
    let salt_length = match incoming.get("saltLength") {
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|_| CompatError::error("Invalid value for 'saltLength'."))?,
        None => 0,
    };
    Nsec3Params::random(iterations, salt_length, false)
        .map_err(|error| CompatError::error(error.to_string()))
}

fn dnssec_sign_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let algorithm = parse_sign_algorithm(incoming)?;
    let nx_proof = incoming
        .get("nxProof")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("NSEC");
    let proof = match nx_proof.to_ascii_uppercase().as_str() {
        "NSEC" => None,
        "NSEC3" => Some(parse_nsec3_params(incoming)?),
        other => {
            return Err(CompatError::error(format!(
                "Non-existence proof type is not supported: {other}"
            )));
        }
    };
    zones.sign_zone_with_proof(&name, algorithm, proof)?;
    Ok(json!({}))
}

async fn dnssec_sign(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_sign_inner).await
}

fn dnssec_unsign_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    zones.unsigned_zone(&name)?;
    Ok(json!({}))
}

async fn dnssec_unsign(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_unsign_inner).await
}

fn dnssec_view_ds_inner(state: &ApiState, incoming: &Incoming) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::VIEW)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let status = zones.dnssec_status(&name)?;
    if status.status == "unsigned" {
        return Err(CompatError::error("The zone must be signed with DNSSEC."));
    }
    let ds_records = zones.dnssec_ds_records(&name)?;
    let disabled = zones.zone_meta(&name).is_some_and(|meta| meta.disabled);
    let ds_json: Vec<Value> = ds_records
        .iter()
        .map(|record| {
            json!({
                "keyTag": record.key_tag,
                "dnsKeyState": "Active",
                "algorithm": record.algorithm,
                "algorithmNumber": record.algorithm_number,
                "publicKey": record.public_key,
                "digests": record.digests.iter().map(|digest| json!({
                    "digestType": digest.digest_type,
                    "digestTypeNumber": digest.digest_type_number,
                    "digest": digest.digest,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "name": zone_text,
        "type": "Primary",
        "internal": false,
        "disabled": disabled,
        "dnssecStatus": dnssec_status_name(&status),
        "dsRecords": ds_json,
    }))
}

async fn dnssec_view_ds(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_view_ds_inner).await
}

fn dnssec_properties_get_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::VIEW)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let status = zones.dnssec_status(&name)?;
    let disabled = zones.zone_meta(&name).is_some_and(|meta| meta.disabled);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut keys: Vec<Value> = Vec::new();
    if let Some(algorithm) = status.algorithm {
        let algorithm_name = algorithm_api_name(algorithm);
        if let Some(key_tag) = status.ksk_keytag {
            keys.push(json!({
                "keyTag": key_tag,
                "keyType": "KeySigningKey",
                "algorithm": algorithm_name,
                "state": "Active",
                "stateChangedOn": iso_utc(now),
                "stateReadyBy": iso_utc(now),
                "isRetiring": false,
                "rolloverDays": 0,
            }));
        }
        if let Some(zsk_keytag) = status.zsk_keytag {
            match &status.rollover {
                Some(rollover) if rollover.phase == "signing" => {
                    keys.push(json!({
                        "keyTag": zsk_keytag,
                        "keyType": "ZoneSigningKey",
                        "algorithm": algorithm_name,
                        "state": "Retiring",
                        "stateChangedOn": iso_utc(rollover.started_unix),
                        "isRetiring": true,
                        "rolloverDays": 0,
                    }));
                    keys.push(json!({
                        "keyTag": rollover.new_zsk_keytag,
                        "keyType": "ZoneSigningKey",
                        "algorithm": algorithm_name,
                        "state": "Active",
                        "stateChangedOn": iso_utc(rollover.started_unix),
                        "isRetiring": false,
                        "rolloverDays": 0,
                    }));
                }
                Some(rollover) => {
                    keys.push(json!({
                        "keyTag": zsk_keytag,
                        "keyType": "ZoneSigningKey",
                        "algorithm": algorithm_name,
                        "state": "Active",
                        "stateChangedOn": iso_utc(now),
                        "isRetiring": false,
                        "rolloverDays": 0,
                    }));
                    keys.push(json!({
                        "keyTag": rollover.new_zsk_keytag,
                        "keyType": "ZoneSigningKey",
                        "algorithm": algorithm_name,
                        "state": "Published",
                        "stateChangedOn": iso_utc(rollover.started_unix),
                        "isRetiring": false,
                        "rolloverDays": 0,
                    }));
                }
                None => keys.push(json!({
                    "keyTag": zsk_keytag,
                    "keyType": "ZoneSigningKey",
                    "algorithm": algorithm_name,
                    "state": "Active",
                    "stateChangedOn": iso_utc(now),
                    "isRetiring": false,
                    "rolloverDays": 0,
                })),
            }
        }
    }
    Ok(json!({
        "name": zone_text,
        "type": "Primary",
        "internal": false,
        "disabled": disabled,
        "dnssecStatus": dnssec_status_name(&status),
        "dnsKeyTtl": DNSKEY_TTL,
        "dnssecPrivateKeys": if status.status == "unsigned" { Value::Null } else { json!(keys) },
    }))
}

async fn dnssec_properties_get(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_properties_get_inner).await
}

fn dnssec_convert_to_nsec_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let status = zones.dnssec_status(&name)?;
    let Some(algorithm) = status.algorithm else {
        return Err(CompatError::error("The zone must be signed with DNSSEC."));
    };
    zones.sign_zone_with_proof(&name, algorithm, None)?;
    Ok(json!({}))
}

async fn dnssec_convert_to_nsec(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_convert_to_nsec_inner).await
}

fn dnssec_convert_to_nsec3_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let status = zones.dnssec_status(&name)?;
    let Some(algorithm) = status.algorithm else {
        return Err(CompatError::error("The zone must be signed with DNSSEC."));
    };
    let params = parse_nsec3_params(incoming)?;
    zones.sign_zone_with_proof(&name, algorithm, Some(params))?;
    Ok(json!({}))
}

async fn dnssec_convert_to_nsec3(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_convert_to_nsec3_inner).await
}

fn dnssec_update_nsec3_params_inner(
    state: &ApiState,
    incoming: &Incoming,
) -> Result<Value, CompatError> {
    let principal = authenticate(state, incoming)?;
    ensure_writable(state)?;
    let zone_raw = required(incoming, "zone")?;
    let name = parse_dns_name(zone_raw)?.canonical();
    let zone_text = name_text(&name);
    require_zone(&principal, &zone_text, Permissions::MODIFY)?;
    let zones = state.control().zones();
    if zones.find_zone(&name).is_none() {
        return Err(CompatError::error(format!(
            "No such zone was found: {zone_text}"
        )));
    }
    let status = zones.dnssec_status(&name)?;
    let Some(algorithm) = status.algorithm else {
        return Err(CompatError::error("The zone must be signed with DNSSEC."));
    };
    if status.nsec3.is_none() {
        return Err(CompatError::error("The zone must be signed with NSEC3."));
    }
    let params = parse_nsec3_params(incoming)?;
    zones.sign_zone_with_proof(&name, algorithm, Some(params))?;
    Ok(json!({}))
}

async fn dnssec_update_nsec3_params(State(state): State<ApiState>, request: Request) -> Response {
    compat_json(state, request, dnssec_update_nsec3_params_inner).await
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
