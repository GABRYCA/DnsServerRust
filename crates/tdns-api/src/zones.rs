//! Zone management routes.

use std::net::SocketAddr;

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
    dnssec::{DNSKEY_TTL, DnssecAlgorithm, Nsec3Params},
    zone::{self, FwdProtocol, FwdTarget, ZoneCreateOptions, ZoneInfo, ZoneKind},
};
use tdns_proto::dns::Name;
use tdns_proto::name::NameExt;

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

/// DNSSEC operations only apply to primary zones.
fn require_primary_zone(state: &ApiState, name: &Name) -> Result<(), ApiError> {
    let zone = state
        .control()
        .zones()
        .find_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("zone {name} not found")))?;
    if !zone.kind().is_primary() {
        return Err(ApiError::bad_request(format!(
            "zone {name} is a {} zone; only primary zones support DNSSEC operations",
            zone.kind().as_str()
        )));
    }
    Ok(())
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
    /// `"primary"` (default), `"secondary"`, `"stub"` or `"forwarder"`.
    #[serde(default)]
    kind: Option<String>,
    /// Primary server addresses for secondary/stub zones.
    #[serde(default)]
    primaries: Vec<String>,
    /// TSIG key used for transfers from the primaries (secondary only).
    #[serde(default)]
    tsig_key: Option<String>,
    /// Upstreams of a forwarder zone.
    #[serde(default)]
    forwarder_targets: Vec<ForwarderTargetBody>,
    /// TSIG keys accepted for transfers *of* this zone.
    #[serde(default)]
    xfr_tsig_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ForwarderTargetBody {
    socket: String,
    #[serde(default)]
    protocol: Option<String>,
    /// TLS/HTTPS identity hostname pinned over `socket`'s IP.
    #[serde(default)]
    host: Option<String>,
    /// HTTPS request path (default `/dns-query`).
    #[serde(default)]
    path: Option<String>,
    /// TLS server name (SNI) override.
    #[serde(default)]
    sni: Option<String>,
}

fn parse_socket(value: &str) -> Result<SocketAddr, ApiError> {
    value.trim().parse::<SocketAddr>().map_err(|error| {
        ApiError::bad_request(format!(
            "invalid server address {value:?}: {error} (expected ip:port)"
        ))
    })
}

/// Turn the create-zone body into [`ZoneCreateOptions`], rejecting
/// combinations that make no sense for the selected kind.
fn zone_create_options(state: &ApiState, body: &CreateZone) -> Result<ZoneCreateOptions, ApiError> {
    let kind_text = body
        .kind
        .as_deref()
        .unwrap_or("primary")
        .trim()
        .to_ascii_lowercase();
    let primaries: Vec<SocketAddr> = body
        .primaries
        .iter()
        .map(|value| parse_socket(value))
        .collect::<Result<_, _>>()?;
    let reject_targets = || -> Result<(), ApiError> {
        if !body.forwarder_targets.is_empty() {
            return Err(ApiError::bad_request(
                "forwarder_targets are only valid for forwarder zones",
            ));
        }
        Ok(())
    };

    let kind = match kind_text.as_str() {
        "" | "primary" => {
            if !primaries.is_empty() {
                return Err(ApiError::bad_request(
                    "primaries are only valid for secondary or stub zones",
                ));
            }
            reject_targets()?;
            if body.tsig_key.is_some() {
                return Err(ApiError::bad_request(
                    "tsig_key is only valid for secondary zones",
                ));
            }
            ZoneKind::Primary
        }
        "secondary" => {
            if primaries.is_empty() {
                return Err(ApiError::bad_request(
                    "secondary zones require at least one primary server",
                ));
            }
            reject_targets()?;
            let tsig_key = match body.tsig_key.as_deref().map(str::trim) {
                Some(name) if !name.is_empty() => {
                    if state.control().tsig_key_by_str(name).is_none() {
                        return Err(ApiError::bad_request(format!("unknown TSIG key {name:?}")));
                    }
                    Some(name.to_owned())
                }
                _ => None,
            };
            ZoneKind::Secondary {
                primaries,
                tsig_key,
            }
        }
        "stub" => {
            if primaries.is_empty() {
                return Err(ApiError::bad_request(
                    "stub zones require at least one primary server",
                ));
            }
            reject_targets()?;
            if body.tsig_key.is_some() {
                return Err(ApiError::bad_request(
                    "tsig_key is only valid for secondary zones",
                ));
            }
            ZoneKind::Stub { primaries }
        }
        "forwarder" => {
            if !primaries.is_empty() {
                return Err(ApiError::bad_request(
                    "primaries are only valid for secondary or stub zones",
                ));
            }
            if body.tsig_key.is_some() {
                return Err(ApiError::bad_request(
                    "tsig_key is only valid for secondary zones",
                ));
            }
            if body.forwarder_targets.is_empty() {
                return Err(ApiError::bad_request(
                    "forwarder zones require at least one target",
                ));
            }
            let mut targets = Vec::new();
            for target in &body.forwarder_targets {
                let socket = parse_socket(&target.socket)?;
                let protocol = match target
                    .protocol
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_ascii_lowercase)
                {
                    None => FwdProtocol::Udp,
                    Some(value) if value.is_empty() || value == "udp" => FwdProtocol::Udp,
                    Some(value) if value == "tcp" => FwdProtocol::Tcp,
                    Some(value) if value == "tls" || value == "dot" => FwdProtocol::Tls,
                    // `httpsjson` is coerced to plain HTTPS, like upstream.
                    Some(value) if value == "https" || value == "doh" || value == "httpsjson" => {
                        FwdProtocol::Https
                    }
                    Some(other) => {
                        return Err(ApiError::bad_request(format!(
                            "unknown forwarder protocol {other:?}; use udp, tcp, tls or https"
                        )));
                    }
                };
                if (target.host.is_some() || target.sni.is_some())
                    && matches!(protocol, FwdProtocol::Udp | FwdProtocol::Tcp)
                {
                    return Err(ApiError::bad_request(
                        "forwarder target host/sni are only valid for tls/https targets",
                    ));
                }
                if target.path.is_some() && protocol != FwdProtocol::Https {
                    return Err(ApiError::bad_request(
                        "forwarder target path is only valid for https targets",
                    ));
                }
                targets.push(FwdTarget {
                    socket,
                    protocol,
                    host: target.host.clone(),
                    path: target.path.clone(),
                    sni: target.sni.clone(),
                });
            }
            ZoneKind::Forwarder { targets }
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "unknown zone kind {other:?}; use primary, secondary, stub or forwarder"
            )));
        }
    };

    for key in &body.xfr_tsig_keys {
        if state.control().tsig_key_by_str(key).is_none() {
            return Err(ApiError::bad_request(format!(
                "unknown TSIG key {key:?} in xfr_tsig_keys"
            )));
        }
    }

    Ok(ZoneCreateOptions {
        kind,
        xfr_tsig_keys: body.xfr_tsig_keys.clone(),
    })
}

/// `POST /api/zones`
pub async fn create(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<CreateZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require(&principal, Section::Zones, Permissions::MODIFY)?;
    let name = parse_name(&body.name)?;
    let options = zone_create_options(&state, &body)?;
    let info = state
        .control()
        .zones()
        .create_with_options(&name, options)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}

/// `POST /api/zones/{zone}/enable` - put a disabled zone back in service.
pub async fn enable(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    let info = state.control().zones().set_disabled(&name, false)?;
    // Secondary/stub zones should start refreshing right away.
    state.control().trigger_zone_refresh(&name);
    Ok(Json(ZoneSummary::from_info(&info)))
}

/// `POST /api/zones/{zone}/disable` - take a zone out of service.
///
/// The flag is persisted in the zone's metadata sidecar, so the zone also
/// stays down across restarts.
pub async fn disable(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    let info = state.control().zones().set_disabled(&name, true)?;
    Ok(Json(ZoneSummary::from_info(&info)))
}

/// `POST /api/zones/{zone}/resync` - force an immediate SOA check / transfer
/// of a secondary or stub zone instead of waiting for its timer.
pub async fn resync(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    let kind = state
        .control()
        .zones()
        .find_zone(&name)
        .map(|zone| zone.kind().as_str())
        .ok_or_else(|| ApiError::not_found(format!("zone {name} not found")))?;
    if !matches!(kind, "secondary" | "stub") {
        return Err(ApiError::bad_request(format!(
            "zone {name} is a {kind} zone; only secondary or stub zones refresh from servers"
        )));
    }
    state.control().trigger_zone_refresh(&name);
    Ok(Json(
        json!({ "status": "ok", "zone": name.to_string(), "kind": kind }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CloneZone {
    /// Origin of the new zone, e.g. `copy.example.com`.
    target: String,
}

/// `POST /api/zones/{zone}/clone` - copy the zone to a new origin.
pub async fn clone(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<CloneZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    require_zone(
        &principal,
        Section::Zones,
        Permissions::MODIFY,
        &body.target,
    )?;
    let source = parse_name(&zone)?;
    let target = parse_name(&body.target)?;
    let info = state.control().zones().clone_zone(&source, &target)?;
    state.control().trigger_zone_refresh(&target);
    Ok(Json(ZoneSummary::from_info(&info)))
}

#[derive(Debug, Deserialize)]
pub struct ConvertZone {
    /// New kind: `primary`, `secondary`, `stub` or `forwarder`.
    kind: String,
    #[serde(default)]
    primaries: Vec<String>,
    #[serde(default)]
    tsig_key: Option<String>,
    #[serde(default)]
    forwarder_targets: Vec<ForwarderTargetBody>,
    #[serde(default)]
    xfr_tsig_keys: Vec<String>,
    /// Confirm discarding records when converting away from primary.
    #[serde(default)]
    force: bool,
}

/// `POST /api/zones/{zone}/convert` - change the zone's kind.
///
/// Converting to primary keeps the current records (a transferred secondary
/// becomes an editable primary). Converting away from primary drops them, so
/// it needs `force: true` once the zone carries more than its apex SOA/NS.
pub async fn convert(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<ConvertZone>,
) -> Result<Json<ZoneSummary>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    // Reuse the create-zone parsing so both endpoints reject the same shapes.
    let create_body = CreateZone {
        name: zone.clone(),
        kind: Some(body.kind),
        primaries: body.primaries,
        tsig_key: body.tsig_key,
        forwarder_targets: body.forwarder_targets,
        xfr_tsig_keys: body.xfr_tsig_keys,
    };
    let options = zone_create_options(&state, &create_body)?;
    let changed = {
        let zones = state.control().zones();
        let current = zones
            .find_zone(&name)
            .ok_or_else(|| ApiError::not_found(format!("zone {name} not found")))?;
        current.kind() != &options.kind
    };
    if !changed {
        return Err(ApiError::bad_request(format!(
            "zone {name} is already a {} zone",
            options.kind.as_str()
        )));
    }
    let info = state
        .control()
        .zones()
        .convert(&name, options.kind, body.force)?;
    state.control().trigger_zone_refresh(&name);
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
    let records: Vec<String> = zone.records().iter().map(zone::record_text).collect();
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
    Ok(Json(records.iter().map(zone::record_text).collect()))
}

#[derive(Debug, Deserialize)]
pub struct RecordBody {
    /// Zone-file text of one or more records.
    #[serde(default)]
    record: Option<String>,
    /// Structured APP record fields (alternative to the zone-file text):
    /// owner name, TTL, app name, class path and app data. `appName` and
    /// `classPath` are required, `data` defaults to empty.
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    ttl: Option<u32>,
    #[serde(default, rename = "appName")]
    app_name: Option<String>,
    #[serde(default, rename = "classPath")]
    class_path: Option<String>,
    #[serde(default)]
    data: Option<String>,
}

impl RecordBody {
    /// The records described by this body, in wire form.
    fn records(&self, zone: &Name) -> Result<Vec<tdns_proto::dns::Record>, ApiError> {
        if let Some(app_name) = &self.app_name {
            let owner = self.owner.as_deref().ok_or_else(|| {
                ApiError::bad_request("owner is required for a structured APP record")
            })?;
            let class_path = self.class_path.as_deref().ok_or_else(|| {
                ApiError::bad_request("classPath is required for a structured APP record")
            })?;
            let owner = parse_name(owner)?;
            let data = tdns_core::apps::record::AppRecordData::new(
                app_name,
                class_path,
                self.data.clone().unwrap_or_default(),
            )
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
            return Ok(vec![
                data.to_record(owner, self.ttl.unwrap_or(300))
                    .map_err(|error| ApiError::bad_request(error.to_string()))?,
            ]);
        }
        let record = self.record.as_deref().ok_or_else(|| {
            ApiError::bad_request("record is required (or appName with owner/classPath)")
        })?;
        zone::parse_records(zone, record).map_err(Into::into)
    }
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
    let records = body.records(&name)?;
    let added = state.control().zones().add_records(&name, &records)?;
    Ok(Json(json!({ "added": added })))
}

/// `DELETE /api/zones/{zone}/records`
///
/// Two forms: an explicit record in `record`, or `owner` (with an optional
/// `appName` filter) to delete whole APP RRsets at that owner.
pub async fn remove_record(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<RecordBody>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::DELETE, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;

    if body.record.is_none() && (body.owner.is_some() || body.app_name.is_some()) {
        let owner = body
            .owner
            .as_deref()
            .ok_or_else(|| ApiError::bad_request("owner is required to delete APP records"))?;
        let owner = parse_name(owner)?;
        let existing = state.control().zones().records(&name)?;
        let matching: Vec<_> = existing
            .into_iter()
            .filter(|record| {
                if record.name.canonical() != owner.canonical()
                    || !tdns_core::apps::record::is_app_type(record.record_type())
                {
                    return false;
                }
                match (
                    &body.app_name,
                    tdns_core::apps::record::AppRecordData::from_record(record),
                ) {
                    (Some(filter), Some(app)) => app.app_name() == filter,
                    (Some(_), None) => false,
                    (None, _) => true,
                }
            })
            .collect();
        let removed = state.control().zones().remove_records(&name, &matching)?;
        return Ok(Json(json!({ "removed": removed })));
    }

    let records = body.records(&name)?;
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
    /// `"nsec"` or `"nsec3"`; omitted keeps the zone's current proof mode
    /// (NSEC for a new signing).
    #[serde(default)]
    nx_proof: Option<String>,
    /// NSEC3 iterations (upstream default 0, maximum 50).
    #[serde(default)]
    iterations: Option<u16>,
    /// NSEC3 random salt length in bytes (upstream default 0, maximum 32).
    /// Ignored when `salt` is present.
    #[serde(default)]
    salt_length: Option<u8>,
    /// Explicit NSEC3 salt as hex; wins over `salt_length`.
    #[serde(default)]
    salt: Option<String>,
    /// Enables NSEC3 Opt-Out (insecure delegations omitted). Default false.
    #[serde(default)]
    opt_out: Option<bool>,
}

/// Resolve the requested proof mode into signing parameters.
fn resolve_nsec3_params(
    nx_proof: Option<&str>,
    iterations: Option<u16>,
    salt_length: Option<u8>,
    salt: Option<&str>,
    opt_out: Option<bool>,
) -> Result<Option<Nsec3Params>, ApiError> {
    let Some(proof) = nx_proof else {
        return Ok(None);
    };
    match proof.to_ascii_lowercase().as_str() {
        "nsec" => Ok(None),
        "nsec3" => {
            let params = if let Some(hex_salt) = salt {
                if !hex_salt.is_empty() && hex_salt.len() % 2 != 0 {
                    return Err(ApiError::bad_request(
                        "NSEC3 salt hex must have even length",
                    ));
                }
                let bytes = hex::decode(hex_salt).map_err(|error| {
                    ApiError::bad_request(format!("invalid NSEC3 salt hex: {error}"))
                })?;
                Nsec3Params {
                    iterations: iterations.unwrap_or(0),
                    salt: bytes,
                    opt_out: opt_out.unwrap_or(false),
                }
            } else {
                Nsec3Params::random(
                    iterations.unwrap_or(0),
                    usize::from(salt_length.unwrap_or(0)),
                    opt_out.unwrap_or(false),
                )
                .map_err(|error| ApiError::bad_request(error.to_string()))?
            };
            params
                .validate()
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            Ok(Some(params))
        }
        other => Err(ApiError::bad_request(format!(
            "unknown nxProof {other:?}; use nsec or nsec3"
        ))),
    }
}

fn sign_response(status: &tdns_core::dnssec::DnssecStatus) -> Json<Value> {
    Json(json!({
        "status": status.status,
        "algorithm": status.algorithm,
        "ksk_keytag": status.ksk_keytag,
        "zsk_keytag": status.zsk_keytag,
        "nsec3": status.nsec3,
        "dnskey_ttl": DNSKEY_TTL,
    }))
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
    require_primary_zone(&state, &name)?;
    let algorithm = match body.algorithm.as_deref() {
        None | Some("") => DnssecAlgorithm::Ed25519,
        Some(value) => DnssecAlgorithm::parse(value).ok_or_else(|| {
            ApiError::bad_request(format!(
                "unknown DNSSEC algorithm {value:?}; use ed25519, ecdsa-p256, ecdsa-p384 or rsa-sha256"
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

    // Proof mode: explicit `nxProof` wins; omitted keeps the current mode
    // (sign_zone_with_proof receives the persisted parameters, if any).
    let proof = resolve_nsec3_params(
        body.nx_proof.as_deref(),
        body.iterations,
        body.salt_length,
        body.salt.as_deref(),
        body.opt_out,
    )?;
    let status = if body.nx_proof.is_none() {
        zones.sign_zone(&name, algorithm)?
    } else {
        zones.sign_zone_with_proof(&name, algorithm, proof)?
    };
    Ok(sign_response(&status).into_response())
}

/// `POST /api/zones/{zone}/dnssec/nsec3` - convert a signed zone to NSEC3 or
/// update its NSEC3 parameters (full re-signing).
pub async fn dnssec_convert_nsec3(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<SignZone>,
) -> Result<Response, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let zones = state.control().zones();
    let current = zones.dnssec_status(&name)?;
    let Some(algorithm) = current.algorithm else {
        return Err(ApiError::bad_request(format!(
            "zone {name} is not signed; sign it first"
        )));
    };
    let proof = resolve_nsec3_params(
        Some("nsec3"),
        body.iterations,
        body.salt_length,
        body.salt.as_deref(),
        body.opt_out,
    )?
    .ok_or_else(|| ApiError::internal("nsec3 proof resolution failed"))?;
    let status = zones.sign_zone_with_proof(&name, algorithm, Some(proof))?;
    Ok(sign_response(&status).into_response())
}

/// `POST /api/zones/{zone}/dnssec/nsec` - convert an NSEC3-signed zone back
/// to NSEC (full re-signing).
pub async fn dnssec_convert_nsec(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Response, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let zones = state.control().zones();
    let current = zones.dnssec_status(&name)?;
    let Some(algorithm) = current.algorithm else {
        return Err(ApiError::bad_request(format!(
            "zone {name} is not signed; sign it first"
        )));
    };
    if current.nsec3.is_none() {
        return Err(ApiError::bad_request(format!(
            "zone {name} is not NSEC3-signed"
        )));
    }
    let status = zones.sign_zone_with_proof(&name, algorithm, None)?;
    Ok(sign_response(&status).into_response())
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
    require_primary_zone(&state, &name)?;
    state.control().zones().unsigned_zone(&name)?;
    Ok(Json(json!({ "status": "unsigned" })))
}

/// `GET /api/zones/{zone}/dnssec/rollover` - current ZSK rollover state.
pub async fn dnssec_rollover_status(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::VIEW, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    let status = state.control().zones().dnssec_rollover(&name)?;
    serde_json::to_value(status)
        .map(Json)
        .map_err(|error| ApiError::internal(error.to_string()))
}

/// `POST /api/zones/{zone}/dnssec/rollover` - publish a fresh ZSK for a
/// pre-publish rollover (RFC 6781 §4.1.1.1).
pub async fn dnssec_rollover_start(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let status = state.control().zones().start_dnssec_rollover(&name)?;
    to_json(status)
}

/// `POST /api/zones/{zone}/dnssec/rollover/switch` - sign with the new ZSK
/// while the old one stays published.
pub async fn dnssec_rollover_switch(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let status = state.control().zones().switch_dnssec_rollover(&name)?;
    to_json(status)
}

/// `POST /api/zones/{zone}/dnssec/rollover/retire` - drop the old ZSK once
/// its signatures have expired.
pub async fn dnssec_rollover_retire(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let status = state.control().zones().retire_dnssec_rollover(&name)?;
    to_json(status)
}

/// `DELETE /api/zones/{zone}/dnssec/rollover` - abort a rollover that has not
/// switched yet, discarding the unpublished key.
pub async fn dnssec_rollover_abort(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_zone(&principal, Section::Zones, Permissions::MODIFY, &zone)?;
    let name = parse_name(&zone)?;
    require_zone_exists(&state, &name)?;
    require_primary_zone(&state, &name)?;
    let status = state.control().zones().abort_dnssec_rollover(&name)?;
    to_json(status)
}

fn to_json(status: tdns_core::dnssec::RolloverStatus) -> Result<Json<Value>, ApiError> {
    serde_json::to_value(status)
        .map(Json)
        .map_err(|error| ApiError::internal(error.to_string()))
}
