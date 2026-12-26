//! DHCPv4 scope and lease management routes.

use axum::{
    Json,
    extract::{Extension, Path, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    config::DhcpScopeConfig,
    dhcp::Lease,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, require},
};

/// `GET /api/dhcp/scopes` - configured scopes, even while DHCP is disabled.
pub async fn list_scopes(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::VIEW)?;
    let config = state.control().configured_config();
    let dhcp = &config.dhcp;
    Ok(Json(json!({
        "enabled": dhcp.enabled,
        "scopes": dhcp.scopes.iter().map(scope_json).collect::<Vec<_>>(),
    })))
}

fn scope_json(scope: &DhcpScopeConfig) -> Value {
    json!({
        "name": scope.name,
        "enabled": scope.enabled,
        "bind": scope.bind,
        "starting_address": scope.starting_address,
        "ending_address": scope.ending_address,
        "subnet_mask": scope.subnet_mask,
        "lease_time_secs": scope.lease_time_secs,
        "domain_name": scope.domain_name,
        "dns_servers": scope.dns_servers,
        "router": scope.router,
        "server_address": scope.server_address,
        "static_routes": scope.static_routes,
        "domain_search_list": scope.domain_search_list,
        "broadcast_address": scope.broadcast_address,
        "ntp_servers": scope.ntp_servers,
        "wins_servers": scope.wins_servers,
        "netbios_node_type": scope.netbios_node_type,
        "renewal_time_secs": scope.renewal_time_secs,
        "rebinding_time_secs": scope.rebinding_time_secs,
        "boot_file": scope.boot_file,
        "exclusions": scope.exclusions,
        "reservations": scope.reservations,
        "allow_only_reserved_leases": scope.allow_only_reserved_leases,
        "dns_updates": scope.dns_updates,
        "dns_ttl": scope.dns_ttl,
        "dns_zone": scope.dns_zone,
    })
}

/// `POST /api/dhcp/scopes` - create a scope, or replace the scope with the
/// same name. The running DHCP server keeps its startup scopes; a new DHCP
/// server configuration applies on the next restart (`restartRequired`).
pub async fn upsert_scope(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(scope): ApiJson<DhcpScopeConfig>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::MODIFY)?;
    if scope.name.trim().is_empty() {
        return Err(ApiError::bad_request("DHCP scope name must not be empty"));
    }
    let existed = state
        .control()
        .configured_config()
        .dhcp
        .scopes
        .iter()
        .any(|existing| existing.name == scope.name);
    let outcome = state.control().update_config(|config| {
        match config
            .dhcp
            .scopes
            .iter_mut()
            .find(|existing| existing.name == scope.name)
        {
            Some(existing) => *existing = scope.clone(),
            None => config.dhcp.scopes.push(scope.clone()),
        }
    })?;
    Ok(Json(json!({
        "created": !existed,
        "scope": scope_json(&scope),
        "persisted": outcome.persisted,
        "restartRequired": outcome.restart_required,
    })))
}

/// `PUT /api/dhcp/scopes/{name}` - replace an existing scope. The body is a
/// full scope; an empty `name` keeps the path name.
pub async fn update_scope(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    ApiJson(mut scope): ApiJson<DhcpScopeConfig>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::MODIFY)?;
    if scope.name.trim().is_empty() {
        scope.name = name.clone();
    }
    if scope.name != name {
        return Err(ApiError::bad_request(
            "scope name in the body must match the path",
        ));
    }
    let exists = state
        .control()
        .configured_config()
        .dhcp
        .scopes
        .iter()
        .any(|existing| existing.name == name);
    if !exists {
        return Err(ApiError::not_found(format!(
            "DHCP scope {name:?} not found"
        )));
    }
    let outcome = state.control().update_config(|config| {
        if let Some(existing) = config
            .dhcp
            .scopes
            .iter_mut()
            .find(|existing| existing.name == name)
        {
            *existing = scope.clone();
        }
    })?;
    Ok(Json(json!({
        "scope": scope_json(&scope),
        "persisted": outcome.persisted,
        "restartRequired": outcome.restart_required,
    })))
}

/// `DELETE /api/dhcp/scopes/{name}` - remove a scope.
pub async fn delete_scope(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::MODIFY)?;
    let exists = state
        .control()
        .configured_config()
        .dhcp
        .scopes
        .iter()
        .any(|existing| existing.name == name);
    if !exists {
        return Err(ApiError::not_found(format!(
            "DHCP scope {name:?} not found"
        )));
    }
    let outcome = state.control().update_config(|config| {
        config.dhcp.scopes.retain(|existing| existing.name != name);
    })?;
    Ok(Json(json!({
        "deleted": true,
        "persisted": outcome.persisted,
        "restartRequired": outcome.restart_required,
    })))
}

/// `GET /api/dhcp/leases` - current leases; empty when no DHCP server runs.
pub async fn list_leases(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::VIEW)?;
    let leases = state
        .control()
        .dhcp_server()
        .map(|server| server.leases())
        .unwrap_or_default();
    Ok(Json(json!({
        "leases": leases.iter().map(lease_json).collect::<Vec<_>>(),
    })))
}

fn lease_json(lease: &Lease) -> Value {
    json!({
        "client_key": lease.client_key,
        "mac": mac_string(lease.mac),
        "ip": lease.ip,
        "hostname": lease.hostname,
        "expires_unix": lease.expires_unix,
    })
}

fn mac_string(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|octet| format!("{octet:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Deserialize)]
pub struct ReleaseLease {
    client_key: String,
}

/// `POST /api/dhcp/leases/release` - drop a lease and its DNS records.
pub async fn release_lease(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<ReleaseLease>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::MODIFY)?;
    let server = state
        .control()
        .dhcp_server()
        .ok_or_else(|| ApiError::service_unavailable("DHCP server not running"))?;
    if server.release_by_client_key(&body.client_key).await {
        Ok(Json(json!({ "released": true })))
    } else {
        Err(ApiError::not_found(format!(
            "no lease for client key {:?}",
            body.client_key
        )))
    }
}
