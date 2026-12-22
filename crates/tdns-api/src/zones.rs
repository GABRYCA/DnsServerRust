//! Zone management routes.

use axum::{
    Json,
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tdns_core::zone::{self, ZoneInfo};
use tdns_proto::dns::Name;

use crate::{ApiState, error::ApiError, request::ApiJson, util::parse_name};

#[derive(Debug, Serialize)]
pub(crate) struct ZoneSummary {
    name: String,
    kind: &'static str,
    records: usize,
    serial: u32,
    file: String,
}

impl ZoneSummary {
    fn from_info(info: &ZoneInfo) -> Self {
        Self {
            name: info.name.to_string(),
            kind: info.kind.as_str(),
            records: info.record_count,
            serial: info.serial,
            file: info.file.display().to_string(),
        }
    }
}

fn require_zone(state: &ApiState, name: &Name) -> Result<(), ApiError> {
    if state.control().zones().find_zone(name).is_some() {
        Ok(())
    } else {
        Err(ApiError::not_found(format!("zone {name} not found")))
    }
}

/// `GET /api/zones`
pub async fn list(State(state): State<ApiState>) -> Json<Vec<ZoneSummary>> {
    Json(
        state
            .control()
            .zones()
            .list()
            .iter()
            .map(ZoneSummary::from_info)
            .collect(),
    )
}

#[derive(Debug, Deserialize)]
pub struct CreateZone {
    name: String,
}

/// `POST /api/zones`
pub async fn create(
    State(state): State<ApiState>,
    ApiJson(body): ApiJson<CreateZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    let name = parse_name(&body.name)?;
    let info = state.control().zones().create(&name)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}

/// `GET /api/zones/{zone}` - zone metadata plus its records.
pub async fn detail(
    State(state): State<ApiState>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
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
        "records": records,
    })))
}

/// `DELETE /api/zones/{zone}`
pub async fn delete(
    State(state): State<ApiState>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let name = parse_name(&zone)?;
    let deleted = state.control().zones().delete(&name)?;
    Ok(Json(json!({ "deleted": deleted })))
}

/// `GET /api/zones/{zone}/records`
pub async fn records(
    State(state): State<ApiState>,
    Path(zone): Path<String>,
) -> Result<Json<Vec<String>>, ApiError> {
    let name = parse_name(&zone)?;
    require_zone(&state, &name)?;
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
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<RecordBody>,
) -> Result<Json<Value>, ApiError> {
    let name = parse_name(&zone)?;
    require_zone(&state, &name)?;
    let records = zone::parse_records(&name, &body.record)?;
    for record in &records {
        state.control().zones().add_record(&name, record.clone())?;
    }
    Ok(Json(json!({ "added": records.len() })))
}

/// `DELETE /api/zones/{zone}/records`
pub async fn remove_record(
    State(state): State<ApiState>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<RecordBody>,
) -> Result<Json<Value>, ApiError> {
    let name = parse_name(&zone)?;
    require_zone(&state, &name)?;
    let records = zone::parse_records(&name, &body.record)?;
    let mut removed = 0;
    for record in &records {
        if state.control().zones().remove_record(&name, record)? {
            removed += 1;
        }
    }
    Ok(Json(json!({ "removed": removed })))
}

/// `GET /api/zones/{zone}/export`
pub async fn export(
    State(state): State<ApiState>,
    Path(zone): Path<String>,
) -> Result<Response, ApiError> {
    let name = parse_name(&zone)?;
    require_zone(&state, &name)?;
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
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<ImportZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    let name = parse_name(&zone)?;
    if state.control().zones().find_zone(&name).is_some() {
        return Err(ApiError::bad_request(format!("zone {name} already exists")));
    }
    let info = state.control().zones().import(&name, &body.zone_file)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}
