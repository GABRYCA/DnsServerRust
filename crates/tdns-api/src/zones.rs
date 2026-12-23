//! Zone management routes.

use axum::{
    Json,
    extract::{Extension, Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    dnssec::{DNSKEY_TTL, DnssecAlgorithm},
    zone::{self, ZoneInfo},
};
use tdns_proto::dns::Name;

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, require, require_zone},
    util::parse_name,
};

#[derive(Debug, Serialize)]
pub(crate) struct ZoneSummary {
    name: String,
    kind: &'static str,
    record_count: usize,
    serial: u32,
    file: String,
}

impl ZoneSummary {
    fn from_info(info: &ZoneInfo) -> Self {
        Self {
            name: info.name.to_string(),
            kind: info.kind.as_str(),
            record_count: info.record_count,
            serial: info.serial,
            file: info.file.display().to_string(),
        }
    }
}

fn require_zone_exists(state: &ApiState, name: &Name) -> Result<(), ApiError> {
    if state.control().zones().find_zone(name).is_some() {
        Ok(())
    } else {
        Err(ApiError::not_found(format!("zone {name} not found")))
    }
}

/// `GET /api/zones`
pub async fn list(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<ZoneSummary>>, ApiError> {
    require(&principal, Section::Zones, Permissions::VIEW)?;
    Ok(Json(
        state
            .control()
            .zones()
            .list()
            .iter()
            .map(ZoneSummary::from_info)
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateZone {
    name: String,
}

/// `POST /api/zones`
pub async fn create(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<CreateZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require(&principal, Section::Zones, Permissions::MODIFY)?;
    let name = parse_name(&body.name)?;
    let info = state.control().zones().create(&name)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}

/// `GET /api/zones/{zone}` - zone metadata plus its records.
pub async fn detail(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::VIEW, &zone)?;
    let name = parse_name(&zone)?;
    let zone = state
        .control()
        .zones()
        .find_zone(&name)
        .ok_or_else(|| ApiError::not_found(format!("zone {name} not found")))?;
    let info = zone.info();
    let records: Vec<String> = zone.records().iter().map(ToString::to_string).collect();
    Ok(Json(json!({
        "name": info.name.to_string(),
        "kind": info.kind.as_str(),
        "record_count": info.record_count,
        "serial": info.serial,
        "file": info.file.display().to_string(),
        "dnssec_status": info.dnssec_status,
        "records": records,
    })))
}

/// `DELETE /api/zones/{zone}`
pub async fn delete(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::DELETE, &zone)?;
    let name = parse_name(&zone)?;
    let deleted = state.control().zones().delete(&name)?;
    Ok(Json(json!({ "deleted": deleted })))
}

/// `GET /api/zones/{zone}/records`
pub async fn records(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Vec<String>>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::VIEW, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let records = state.control().zones().records(&name)?;
    Ok(Json(records.iter().map(ToString::to_string).collect()))
}

#[derive(Debug, Deserialize)]
pub struct RecordBody {
    record: String,
}

/// `POST /api/zones/{zone}/records`
pub async fn add_record(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<RecordBody>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let records = zone::parse_records(&name, &body.record)?;
    let added = state.control().zones().add_records(&name, &records)?;
    Ok(Json(json!({ "added": added })))
}

/// `DELETE /api/zones/{zone}/records`
pub async fn remove_record(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<RecordBody>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::DELETE, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let records = zone::parse_records(&name, &body.record)?;
    let removed = state.control().zones().remove_records(&name, &records)?;
    Ok(Json(json!({ "removed": removed })))
}

/// `GET /api/zones/{zone}/export`
pub async fn export(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Response, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::VIEW, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let text = state.control().zones().export(&name)?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response())
}

#[derive(Debug, Deserialize)]
pub struct ImportZone {
    zone_file: String,
}

/// `POST /api/zones/{zone}/import` - only for zones that do not exist yet.
pub async fn import(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<ImportZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    if state.control().zones().find_zone(&name).is_some() {
        return Err(ApiError::bad_request(format!("zone {name} already exists")));
    }
    let info = state.control().zones().import(&name, &body.zone_file)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}

#[derive(Debug, Deserialize)]
pub struct SignZone {
    /// `"ed25519"` (default) or `"ecdsa-p256"`.
    algorithm: Option<String>,
}

/// `GET /api/zones/{zone}/dnssec`
pub async fn dnssec_status(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::VIEW, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let status = state.control().zones().dnssec_status(&name)?;
    serde_json::to_value(status)
        .map(Json)
        .map_err(|error| ApiError::internal(error.to_string()))
}

/// `POST /api/zones/{zone}/dnssec/sign` - sign the zone with NSEC.
///
/// Signing an already-signed zone with the same algorithm is idempotent and
/// reuses the existing keys and key tags.
pub async fn dnssec_sign(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<SignZone>,
) -> Result<Response, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let algorithm = match body.algorithm.as_deref() {
        None | Some("") => DnssecAlgorithm::Ed25519,
        Some(value) => DnssecAlgorithm::parse(value).ok_or_else(|| {
            ApiError::bad_request(format!(
                "unknown DNSSEC algorithm {value:?}; use ed25519 or ecdsa-p256"
            ))
        })?,
    };

    let zones = state.control().zones();
    let current = zones.dnssec_status(&name)?;
    if let Some(existing) = current.algorithm
        && existing != algorithm
    {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!(
                    "zone {name} is already signed with {existing}; make it unsigned first"
                )
            })),
        )
            .into_response());
    }

    let status = zones.sign_zone(&name, algorithm)?;
    Ok(Json(json!({
        "status": status.status,
        "algorithm": status.algorithm,
        "ksk_keytag": status.ksk_keytag,
        "zsk_keytag": status.zsk_keytag,
        "dnskey_ttl": DNSKEY_TTL,
    }))
    .into_response())
}

/// `POST /api/zones/{zone}/dnssec/unsigned` - remove the signatures and
/// destroy the zone's keys.
pub async fn dnssec_unsigned(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    state.control().zones().unsigned_zone(&name)?;
    Ok(Json(json!({ "status": "unsigned" })))
}
